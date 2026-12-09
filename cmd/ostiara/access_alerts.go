package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"gocloud.dev/pubsub"
	"k8s.io/client-go/kubernetes"

	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/kube"
	"github.com/ostiara/ostiara/internal/notify"
	"github.com/ostiara/ostiara/internal/protect"
)

// accessAlerts posts a chat alert for every way into a pod that didn't go through ostiara, as
// the API server's audit events arrive.
type accessAlerts struct {
	logger     *slog.Logger
	clientset  kubernetes.Interface
	brokerUser string
	auditLog   *audit.Log
	notifier   *notify.Dispatcher

	mu   sync.Mutex
	seen map[string]time.Time // audit ID -> when alerted, against redelivery
}

func newAccessAlerts(logger *slog.Logger, clientset kubernetes.Interface, brokerUser string, auditLog *audit.Log,
	notifier *notify.Dispatcher) *accessAlerts {
	return &accessAlerts{logger: logger, clientset: clientset, brokerUser: brokerUser, auditLog: auditLog,
		notifier: notifier, seen: map[string]time.Time{}}
}

// handle alerts on the direct accesses in one batch of audit events.
func (a *accessAlerts) handle(ctx context.Context, data []byte) {
	for _, f := range audit.Live(data, a.brokerUser) {
		if a.firstTime(f.AuditID) {
			a.alert(ctx, f)
		}
	}
}

func (a *accessAlerts) firstTime(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if _, ok := a.seen[id]; ok {
		return false
	}
	for k, t := range a.seen {
		if now.Sub(t) > time.Hour {
			delete(a.seen, k)
		}
	}
	a.seen[id] = now
	return true
}

func (a *accessAlerts) alert(ctx context.Context, f audit.Finding) {
	what := map[string]string{"portforward": "port-forward"}[f.Subresource]
	if what == "" {
		what = f.Subresource
	}
	why := protect.WhyAllowed(ctx, a.clientset, kube.OwnNamespace("ostiara-system"), f.Namespace)
	a.logger.Warn("direct access to a pod, not through ostiara", "user", f.User, "access", what,
		"pod", f.Target(), "auditID", f.AuditID, "why", why)
	if err := a.auditLog.Record(audit.Event{Kind: audit.AccessSeen, Actor: f.User, Access: what,
		Namespace: f.Namespace, Pod: f.Pod, AuditID: f.AuditID, Reason: why}); err != nil {
		a.logger.Error("audit log write failed", "err", err)
	}
	if a.notifier != nil && ctx.Err() == nil { // the notifier closes after shutdown
		text := fmt.Sprintf("🚨 Direct %s into %s by %s at %s, not through ostiara.", what, f.Target(), f.User,
			f.Time.UTC().Format(time.TimeOnly+" MST"))
		if why != "" {
			text += " " + why
		}
		a.notifier.Notify(notify.Event{Kind: notify.Text, Text: text + " Kubernetes audit ID " + f.AuditID + "."})
	}
}

// webhook accepts audit events from the API server's audit webhook backend
// (--audit-webhook-config-file), which sends the bearer token from its kubeconfig.
func (a *accessAlerts) webhook(token string) http.HandlerFunc {
	want := []byte("Bearer " + token)
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		a.handle(context.WithoutCancel(r.Context()), data)
		w.WriteHeader(http.StatusOK)
	}
}

// subscribe reads audit events from a subscription, e.g. Pub/Sub fed by a GKE log sink, until
// ctx ends. Every replica can read the same subscription: each message goes to one of them.
func (a *accessAlerts) subscribe(ctx context.Context, url string) {
	for ctx.Err() == nil {
		if err := a.receive(ctx, url); err != nil && ctx.Err() == nil {
			a.logger.Error("reading audit events", "subscription", url, "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
		}
	}
}

func (a *accessAlerts) receive(ctx context.Context, url string) error {
	sub, err := pubsub.OpenSubscription(ctx, url)
	if err != nil {
		return err
	}
	defer sub.Shutdown(context.Background())
	a.logger.Info("alerting on direct pod access from audit events", "subscription", url)
	for {
		msg, err := sub.Receive(ctx)
		if err != nil {
			return err
		}
		a.handle(ctx, msg.Body)
		msg.Ack()
	}
}

// readToken reads the audit webhook's bearer token from a file.
func readToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if len(t) < 32 {
		return "", fmt.Errorf("%s: the token is shorter than 32 characters", path)
	}
	return t, nil
}

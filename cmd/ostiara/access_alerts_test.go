package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"gocloud.dev/pubsub"
	_ "gocloud.dev/pubsub/mempubsub"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/notify"
)

type chat struct {
	mu  sync.Mutex
	got []string
}

func (c *chat) Name() string { return "test" }
func (c *chat) Send(_ context.Context, e notify.Event) error {
	c.mu.Lock()
	c.got = append(c.got, e.Text)
	c.mu.Unlock()
	return nil
}

func (c *chat) wait(t *testing.T, n int) []string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c.mu.Lock()
		if len(c.got) >= n {
			defer c.mu.Unlock()
			return append([]string(nil), c.got...)
		}
		c.mu.Unlock()
	}
	t.Fatalf("want %d messages, got %q", n, c.got)
	return nil
}

func newTestAlerts(t *testing.T) (*accessAlerts, *chat, *bytes.Buffer) {
	cs := fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "payments", Labels: map[string]string{"ostiara.io/enforce": "true"}}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "ostiara-admission", Namespace: "ostiara-system"}, Data: map[string]string{"exemptUsers": "alice"}},
	)
	c := &chat{}
	logger := slog.New(slog.DiscardHandler)
	d := notify.NewDispatcher(logger, c)
	t.Cleanup(d.Close)
	var buf bytes.Buffer
	return newAccessAlerts(logger, cs, defaultBrokerUser, audit.New(&buf), d), c, &buf
}

const execEvent = `{"kind":"Event","auditID":"e1","stage":"ResponseStarted","verb":"create","user":{"username":"alice"},` +
	`"objectRef":{"resource":"pods","subresource":"exec","namespace":"payments","name":"web"},` +
	`"responseStatus":{"code":101},"requestReceivedTimestamp":"2026-12-09T10:00:00Z"}`

func TestAuditWebhookAlerts(t *testing.T) {
	a, c, log := newTestAlerts(t)
	srv := httptest.NewServer(a.webhook(strings.Repeat("t", 32)))
	defer srv.Close()
	post := func(token, body string) int {
		req, _ := http.NewRequest("POST", srv.URL, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	list := `{"kind":"EventList","items":[` + execEvent + `]}`
	if code := post("wrong", list); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", code)
	}
	if code := post(strings.Repeat("t", 32), list); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	post(strings.Repeat("t", 32), list) // the API server retrying the same batch
	got := c.wait(t, 1)
	want := "🚨 Direct exec into payments/web by alice at 10:00:00 UTC, not through ostiara. Break-glass is open for user alice. Kubernetes audit ID e1."
	if len(got) != 1 || got[0] != want {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(log.String(), `"event":"access.direct"`) || !strings.Contains(log.String(), `"auditID":"e1"`) {
		t.Fatalf("audit log: %s", log)
	}
}

func TestSubscriptionAlerts(t *testing.T) {
	a, c, _ := newTestAlerts(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	topic, err := pubsub.OpenTopic(ctx, "mem://audit")
	if err != nil {
		t.Fatal(err)
	}
	defer topic.Shutdown(ctx)
	go a.subscribe(ctx, "mem://audit")
	time.Sleep(100 * time.Millisecond) // mempubsub drops messages sent before a subscription
	broker := strings.Replace(execEvent, `"alice"`, `"`+defaultBrokerUser+`"`, 1)
	for _, body := range []string{broker, strings.Replace(execEvent, `"e1"`, `"e2"`, 1)} {
		if err := topic.Send(ctx, &pubsub.Message{Body: []byte(body)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := c.wait(t, 1); len(got) != 1 || !strings.Contains(got[0], "audit ID e2") {
		t.Fatalf("got %q", got)
	}
}

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	short := dir + "/short"
	writeFile(t, short, "abc\n")
	if _, err := readToken(short); err == nil {
		t.Fatal("short token accepted")
	}
	long := dir + "/long"
	writeFile(t, long, strings.Repeat("x", 40)+"\n")
	if tok, err := readToken(long); err != nil || tok != strings.Repeat("x", 40) {
		t.Fatalf("%q %v", tok, err)
	}
}

func writeFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

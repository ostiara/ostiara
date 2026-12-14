package broker

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/ostiara/ostiara/internal/notify"
)

// ChatLink ties a chat account to the Kubernetes identity that proved it owns it.
type ChatLink struct {
	User      string    `json:"user"`
	Groups    []string  `json:"groups,omitempty"`
	ChatName  string    `json:"chatName,omitempty"`
	LinkedAt  time.Time `json:"linkedAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// pendingCode is a link code shown to one chat user, waiting for `ostiara chat link`.
type pendingCode struct {
	User      notify.SlackUser `json:"user"`
	ExpiresAt time.Time        `json:"expiresAt"`
}

// ErrBadCode means a link code is unknown, used or expired.
var ErrBadCode = errors.New("that link code is unknown, used or expired: type /ostiara link in Slack for a new one")

// LinkStore keeps chat links and pending codes where every broker replica sees them.
type LinkStore interface {
	// Change applies fn to the stored links and codes, retrying if another replica wrote first.
	Change(ctx context.Context, fn func(*Links) error) error
	Read(ctx context.Context) (*Links, error)
}

// Links is everything a LinkStore holds: chat user key -> link, and code hash -> pending code.
type Links struct {
	Users map[string]ChatLink
	Codes map[string]pendingCode
}

func (l *Links) prune(now time.Time) {
	for k, c := range l.Codes {
		if now.After(c.ExpiresAt) {
			delete(l.Codes, k)
		}
	}
	for k, u := range l.Users {
		if now.After(u.ExpiresAt) {
			delete(l.Users, k)
		}
	}
}

// MemoryLinks keeps links in this process, for a single replica.
type MemoryLinks struct {
	mu    sync.Mutex
	links Links
}

func (m *MemoryLinks) Read(context.Context) (*Links, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.copy(), nil
}

func (m *MemoryLinks) Change(_ context.Context, fn func(*Links) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.copy()
	if err := fn(l); err != nil {
		return err
	}
	m.links = *l
	return nil
}

func (m *MemoryLinks) copy() *Links {
	l := &Links{Users: map[string]ChatLink{}, Codes: map[string]pendingCode{}}
	for k, v := range m.links.Users {
		l.Users[k] = v
	}
	for k, v := range m.links.Codes {
		l.Codes[k] = v
	}
	return l
}

// ChatLinksConfigMap is where ConfigMapLinks keeps them. Only the broker may write it
// (deploy/admission-policy.yaml): an entry here lets a Slack account approve as someone.
const ChatLinksConfigMap = "ostiara-chat-links"

// ConfigMapLinks keeps links in a ConfigMap in the broker's namespace, shared by replicas.
type ConfigMapLinks struct {
	Client    kubernetes.Interface
	Namespace string
}

const (
	userPrefix = "user."
	codePrefix = "code."
)

func (c *ConfigMapLinks) Read(ctx context.Context) (*Links, error) {
	cm, err := c.Client.CoreV1().ConfigMaps(c.Namespace).Get(ctx, ChatLinksConfigMap, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return decodeLinks(cm.Data), nil
}

func (c *ConfigMapLinks) Change(ctx context.Context, fn func(*Links) error) error {
	for attempt := 0; ; attempt++ {
		cm, err := c.Client.CoreV1().ConfigMaps(c.Namespace).Get(ctx, ChatLinksConfigMap, metav1.GetOptions{})
		if err != nil {
			return err
		}
		l := decodeLinks(cm.Data)
		if err := fn(l); err != nil {
			return err
		}
		cm = cm.DeepCopy()
		cm.Data = encodeLinks(l)
		_, err = c.Client.CoreV1().ConfigMaps(c.Namespace).Update(ctx, cm, metav1.UpdateOptions{})
		if apierrors.IsConflict(err) && attempt < 10 {
			continue
		}
		return err
	}
}

func decodeLinks(data map[string]string) *Links {
	l := &Links{Users: map[string]ChatLink{}, Codes: map[string]pendingCode{}}
	for k, v := range data {
		switch {
		case strings.HasPrefix(k, userPrefix):
			var u ChatLink
			if json.Unmarshal([]byte(v), &u) == nil {
				l.Users[strings.TrimPrefix(k, userPrefix)] = u
			}
		case strings.HasPrefix(k, codePrefix):
			var p pendingCode
			if json.Unmarshal([]byte(v), &p) == nil {
				l.Codes[strings.TrimPrefix(k, codePrefix)] = p
			}
		}
	}
	return l
}

func encodeLinks(l *Links) map[string]string {
	data := map[string]string{}
	for k, u := range l.Users {
		b, _ := json.Marshal(u)
		data[userPrefix+k] = string(b)
	}
	for k, p := range l.Codes {
		b, _ := json.Marshal(p)
		data[codePrefix+k] = string(b)
	}
	return data
}

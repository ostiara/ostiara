package broker

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/notify"
)

func chatServer(t *testing.T, links LinkStore) (*Server, http.Handler, *bytes.Buffer) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "policy.yaml")
	os.WriteFile(file, []byte(`
rules:
  - namespaces: ["prod"]
    approverGroups: ["sre"]
  - namespaces: ["mfa"]
    approverExtra: {amr: [mfa]}
  - namespaces: ["nochat"]
    noChatApproval: true
`), 0o600)
	cs := fake.NewClientset()
	for _, ns := range []string{"prod", "mfa", "demo", "nochat"} {
		cs.CoreV1().Pods(ns).Create(context.Background(), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: ns}}, metav1.CreateOptions{})
	}
	var auditBuf bytes.Buffer
	srv, err := NewServer(NewStore(), groupAuth{}, cs, nil, slog.New(slog.DiscardHandler), audit.New(&auditBuf)).WithPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	srv.WithChat(links, nil, 30*24*time.Hour)
	return srv, srv.Handler(), &auditBuf
}

var codeRE = regexp.MustCompile(`[A-Z2-9]{4}-[A-Z2-9]{4}`)

// link runs /ostiara link as slack user u, then `ostiara chat link` as Kubernetes user k8s.
func link(t *testing.T, srv *Server, h http.Handler, u notify.SlackUser, k8s string) {
	t.Helper()
	reply := srv.SlackCommand(context.Background(), u, "link")
	code := codeRE.FindString(reply)
	if code == "" {
		t.Fatalf("no code in %q", reply)
	}
	if status, _, body := call(h, "POST", "/v1/chat/link", k8s, `{"code":"`+strings.ToLower(code)+`"}`); status != http.StatusOK {
		t.Fatalf("link: %d %s", status, body)
	}
}

func TestSlackApproval(t *testing.T) {
	for name, links := range map[string]LinkStore{"memory": &MemoryLinks{}, "configmap": nil} {
		t.Run(name, func(t *testing.T) {
			srv, h, auditBuf := chatServer(t, links)
			if links == nil { // the ConfigMap the manifests create, in the fake cluster
				cs := srv.clientset.(*fake.Clientset)
				cs.CoreV1().ConfigMaps("ostiara-system").Create(context.Background(),
					&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: ChatLinksConfigMap, Namespace: "ostiara-system"}}, metav1.CreateOptions{})
				srv.chat.links = &ConfigMapLinks{Client: cs, Namespace: "ostiara-system"}
			}
			ctx := context.Background()
			alice := notify.SlackUser{Team: "T1", ID: "UA", Name: "alice"}
			bob := notify.SlackUser{Team: "T1", ID: "UB", Name: "bob"}
			carol := notify.SlackUser{Team: "T1", ID: "UC", Name: "carol"}

			_, s, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"prod","pod":"p","reason":"look"}`)
			if r := srv.SlackAction(ctx, bob, s.ID, true); !strings.Contains(r, "isn't linked") {
				t.Fatalf("unlinked click: %q", r)
			}
			link(t, srv, h, alice, "alice:dev")
			link(t, srv, h, bob, "bob:sre")
			link(t, srv, h, carol, "carol:dev")
			if r := srv.SlackAction(ctx, alice, s.ID, true); !strings.Contains(r, "your own session") {
				t.Fatalf("self-approval from Slack: %q", r)
			}
			if r := srv.SlackAction(ctx, carol, s.ID, true); !strings.Contains(r, "can't approve sessions here") {
				t.Fatalf("carol isn't in sre: %q", r)
			}
			if r := srv.SlackAction(ctx, bob, s.ID, true); r != "" {
				t.Fatalf("bob's approval: %q", r)
			}
			if got, _ := srv.store.Get(s.ID); got.Status != api.StatusApproved || got.Approver != "bob" {
				t.Fatalf("session after bob's click: %+v", got)
			}
			if !strings.Contains(auditBuf.String(), `"event":"session.approved"`) || !strings.Contains(auditBuf.String(), `"via":"slack T1.UB (bob)"`) {
				t.Fatalf("audit: %s", auditBuf)
			}
			if !strings.Contains(auditBuf.String(), `"event":"chat.linked"`) {
				t.Fatal("linking isn't audited")
			}

			// A rule that needs an MFA claim can't be met from chat.
			_, m, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"mfa","pod":"p","reason":"x"}`)
			if r := srv.SlackAction(ctx, bob, m.ID, true); !strings.Contains(r, "amr=mfa") {
				t.Fatalf("mfa rule from Slack: %q", r)
			}

			_, n, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"nochat","pod":"p","reason":"x"}`)
			if r := srv.SlackAction(ctx, bob, n.ID, true); !strings.Contains(r, "not from chat") {
				t.Fatalf("noChatApproval: %q", r)
			}
			if status, _, body := call(h, "POST", "/v1/sessions/"+n.ID+"/approve", "bob:sre", ""); status != http.StatusOK {
				t.Fatalf("the CLI still works there: %d %s", status, body)
			}

			if r := srv.SlackCommand(ctx, bob, "whoami"); !strings.Contains(r, "`bob`") {
				t.Fatalf("whoami: %q", r)
			}
			if r := srv.SlackCommand(ctx, bob, "unlink"); !strings.HasPrefix(r, "Unlinked") {
				t.Fatalf("unlink: %q", r)
			}
			_, d, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"demo","pod":"p","reason":"x"}`)
			if r := srv.SlackAction(ctx, bob, d.ID, false); !strings.Contains(r, "isn't linked") {
				t.Fatalf("after unlink: %q", r)
			}
		})
	}
}

func TestChatLinkCodes(t *testing.T) {
	srv, h, auditBuf := chatServer(t, &MemoryLinks{})
	u := notify.SlackUser{Team: "T1", ID: "UB", Name: "bob"}
	if status, _, _ := call(h, "POST", "/v1/chat/link", "bob:sre", `{"code":"AAAA-BBBB"}`); status != http.StatusForbidden {
		t.Fatalf("made-up code: %d", status)
	}
	if !strings.Contains(auditBuf.String(), `"event":"session.refused"`) {
		t.Fatal("a wrong code isn't audited")
	}
	first := codeRE.FindString(srv.SlackCommand(context.Background(), u, "link"))
	second := codeRE.FindString(srv.SlackCommand(context.Background(), u, "link"))
	if status, _, _ := call(h, "POST", "/v1/chat/link", "bob:sre", `{"code":"`+first+`"}`); status != http.StatusForbidden {
		t.Fatal("an older code still works after a new one was made")
	}
	if status, _, _ := call(h, "POST", "/v1/chat/link", "bob:sre", `{"code":"`+second+`"}`); status != http.StatusOK {
		t.Fatal("the new code doesn't work")
	}
	if status, _, _ := call(h, "POST", "/v1/chat/link", "mallory:sre", `{"code":"`+second+`"}`); status != http.StatusForbidden {
		t.Fatal("a code works twice")
	}

	// Expired codes and links don't count.
	srv.chat.links.Change(context.Background(), func(l *Links) error {
		l.Codes[hashCode("CCCC-DDDD")] = pendingCode{User: u, ExpiresAt: time.Now().Add(-time.Second)}
		link := l.Users[u.Key()]
		link.ExpiresAt = time.Now().Add(-time.Second)
		l.Users[u.Key()] = link
		return nil
	})
	if status, _, _ := call(h, "POST", "/v1/chat/link", "bob:sre", `{"code":"CCCC-DDDD"}`); status != http.StatusForbidden {
		t.Fatal("an expired code works")
	}
	if r := srv.SlackCommand(context.Background(), u, "whoami"); !strings.HasPrefix(r, "Not linked") {
		t.Fatalf("expired link: %q", r)
	}
}

func TestChatOff(t *testing.T) {
	srv := NewServer(NewStore(), groupAuth{}, fake.NewClientset(), nil, slog.New(slog.DiscardHandler), nil)
	if status, _, _ := call(srv.Handler(), "POST", "/v1/chat/link", "bob:sre", `{"code":"x"}`); status != http.StatusNotFound {
		t.Fatalf("chat off: %d", status)
	}
	if r := srv.SlackAction(context.Background(), notify.SlackUser{}, "x", true); !strings.Contains(r, "aren't turned on") {
		t.Fatal(r)
	}
}

func TestUnlinkFromTheCLI(t *testing.T) {
	srv, h, auditBuf := chatServer(t, &MemoryLinks{})
	mallory := notify.SlackUser{Team: "T1", ID: "UM", Name: "mallory"}
	carol := notify.SlackUser{Team: "T1", ID: "UC", Name: "carol"}
	link(t, srv, h, mallory, "bob:sre") // bob was tricked into linking mallory's code
	link(t, srv, h, carol, "carol:dev")
	status, _, body := call(h, "DELETE", "/v1/chat/link", "bob:sre", "")
	if status != http.StatusOK || !strings.Contains(body, "slack T1.UM (mallory)") || strings.Contains(body, "carol") {
		t.Fatalf("unlink: %d %s", status, body)
	}
	_, s, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"demo","pod":"p","reason":"x"}`)
	if r := srv.SlackAction(context.Background(), mallory, s.ID, true); !strings.Contains(r, "isn't linked") {
		t.Fatalf("mallory after unlink: %q", r)
	}
	if r := srv.SlackCommand(context.Background(), carol, "whoami"); !strings.Contains(r, "`carol`") {
		t.Fatalf("carol's link should stay: %q", r)
	}
	if !strings.Contains(auditBuf.String(), `"event":"chat.unlinked","session":"","actor":"bob","via":"slack T1.UM (mallory)"`) {
		t.Fatalf("audit: %s", auditBuf)
	}
}

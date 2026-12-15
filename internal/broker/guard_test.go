package broker

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/notify"
)

func guardServer(t *testing.T) (*Server, http.Handler, *syncBuffer) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "policy.yaml")
	os.WriteFile(file, []byte(`
rules:
  - namespaces: ["prod"]
    approverGroups: ["sre"]
    commands:
      - {match: '\brm\s+-\S*r', action: approve, reason: recursive delete}
      - {match: '(?i)\bdrop\s+table\b', action: deny, reason: no dropping tables}
`), 0o600)
	cs := fake.NewClientset()
	for _, ns := range []string{"prod", "demo"} {
		cs.CoreV1().Pods(ns).Create(context.Background(), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: ns}}, metav1.CreateOptions{})
	}
	auditBuf := &syncBuffer{}
	srv, err := NewServer(NewStore(), groupAuth{}, cs, nil, slog.New(slog.DiscardHandler), audit.New(auditBuf)).WithPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	return srv, srv.Handler(), auditBuf
}

// syncBuffer is a bytes.Buffer safe for the guard's goroutine and the test to share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestGuardedSessionRequests(t *testing.T) {
	_, h, auditBuf := guardServer(t)
	status, s, body := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"prod","pod":"p","tty":true,"guarded":false}`)
	if status != http.StatusCreated || !s.Guarded || s.TTY || s.Flag != "" {
		t.Fatalf("shell in prod: %d %s", status, body)
	}
	if _, s, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"demo","pod":"p","tty":true,"guarded":true}`); s.Guarded || !s.TTY {
		t.Fatalf("demo has no command rules: %+v", s)
	}
	if _, s, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"prod","pod":"p","command":["rm","-rf","/data"]}`); s.Flag != "recursive delete" {
		t.Fatalf("flagged one-off command: %+v", s)
	}
	status, _, body = call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"prod","pod":"p","command":["psql","-c","DROP TABLE users"]}`)
	if status != http.StatusForbidden || !strings.Contains(body, "no dropping tables") {
		t.Fatalf("denied one-off command: %d %s", status, body)
	}
	if !strings.Contains(auditBuf.String(), `"event":"command.denied"`) {
		t.Fatalf("audit: %s", auditBuf)
	}
	if status, _, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"kind":"command","namespace":"prod","pod":"p","command":["ls"]}`); status != http.StatusBadRequest {
		t.Fatalf("callers can't make command sessions: %d", status)
	}
}

func TestGuardLines(t *testing.T) {
	CommandWait = 3 * time.Second
	defer func() { CommandWait = 10 * time.Minute }()
	srv, h, auditBuf := guardServer(t)
	_, sess, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"prod","pod":"p","reason":"INC-1"}`)

	var shell, say syncBuffer
	g := newGuard(srv, sess, "alice", &shell, &say)
	g.poll = 10 * time.Millisecond
	ctx := context.Background()

	// Allowed lines pass, in pieces as typed; denied ones never reach the shell.
	g.write(ctx, []byte("ls -l"))
	g.write(ctx, []byte("a\n\nSELECT 1; drop TABLE x;\n"))
	if shell.String() != "ls -la\n\n" || !strings.Contains(say.String(), "not run here: no dropping tables") {
		t.Fatalf("shell %q, said %q", shell.String(), say.String())
	}

	// A flagged line waits for a teammate allowed by the namespace's rule.
	decide := func(user string) (string, int) {
		for range 200 {
			if pending, _ := srv.store.List(api.StatusPending); len(pending) > 0 && pending[0].Kind == api.KindCommand {
				status, _, _ := call(h, "POST", "/v1/sessions/"+pending[0].ID+"/approve", user, "")
				return pending[0].ID, status
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("no command waiting")
		return "", 0
	}
	done := make(chan struct{})
	go func() { g.write(ctx, []byte("rm -rf /tmp/cache\n")); close(done) }()
	id, status := decide("alice:sre")
	if status != http.StatusForbidden {
		t.Fatalf("alice approved her own command: %d", status)
	}
	if status, _, _ := call(h, "POST", "/v1/sessions/"+id+"/approve", "carol:dev", ""); status != http.StatusForbidden {
		t.Fatalf("carol isn't in sre: %d", status)
	}
	if status, _, _ := call(h, "POST", "/v1/sessions/"+id+"/approve", "bob:sre", ""); status != http.StatusOK {
		t.Fatalf("bob: %d", status)
	}
	<-done
	if !strings.HasSuffix(shell.String(), "rm -rf /tmp/cache\n") || !strings.Contains(say.String(), "bob approved it") {
		t.Fatalf("after approval: shell %q, said %q", shell.String(), say.String())
	}
	if c, _ := srv.store.Get(id); c.Status != api.StatusUsed || c.Parent != sess.ID || c.Flag != "recursive delete" {
		t.Fatalf("command session: %+v", c)
	}

	// Denied by a teammate, given up with Ctrl-D, and no answer in time: none of them run.
	before := shell.String()
	whenPending := func(act func(id string)) {
		go func() {
			for range 200 {
				if p, _ := srv.store.List(api.StatusPending); len(p) > 0 && p[0].Kind == api.KindCommand {
					act(p[0].ID)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	whenPending(func(id string) { call(h, "POST", "/v1/sessions/"+id+"/deny", "bob:sre", "") })
	g.write(ctx, []byte("rm -r /a\n"))
	whenPending(func(string) { g.giveUp() })
	g.write(ctx, []byte("rm -r /b\n"))
	g = newGuard(srv, sess, "alice", &shell, &say) // the last one gave up for good
	g.poll = 10 * time.Millisecond
	g.write(ctx, []byte("rm -r /c\n"))
	if shell.String() != before || strings.Contains(shell.String(), "/a") {
		t.Fatalf("ran something it shouldn't: %q", shell.String())
	}
	for _, want := range []string{"bob denied it", "you ended the shell", "no approval within 3s"} {
		if !strings.Contains(say.String(), want) {
			t.Errorf("missing %q in %q", want, say.String())
		}
	}
	if p, _ := srv.store.List(api.StatusPending); len(p) != 1 || p[0].ID != sess.ID {
		t.Fatalf("commands left pending: %+v", p)
	}

	// A last line without a newline is still checked.
	g.write(ctx, []byte("drop table y"))
	g.close(ctx)
	if strings.Contains(shell.String(), "drop") {
		t.Fatal("unterminated line skipped the check")
	}

	log := auditBuf.String()
	for _, want := range []string{
		`"event":"command.allowed","session":"` + sess.ID,
		`"command":["ls -la"]`,
		`"rule":"no dropping tables"`,
		`"event":"command.approved"`,
		`"approver":"bob"`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, `"event":"command.allowed"`) && strings.Contains(line, `"approver"`) {
			t.Errorf("an allowed line names an approver: %s", line)
		}
	}
	if n := strings.Count(log, `"event":"command.denied"`); n != 5 {
		t.Errorf("want 5 command.denied (rule, teammate, gave up, timeout, last line), got %d", n)
	}
}

func TestGuardApprovedFromSlack(t *testing.T) {
	srv, h, auditBuf := guardServer(t)
	srv.WithChat(&MemoryLinks{}, nil, time.Hour)
	bob := notify.SlackUser{Team: "T1", ID: "UB", Name: "bob"}
	link(t, srv, h, bob, "bob:sre")
	_, sess, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"prod","pod":"p","reason":"INC-1"}`)

	var shell, say syncBuffer
	g := newGuard(srv, sess, "alice", &shell, &say)
	g.poll = 10 * time.Millisecond
	go func() {
		for range 200 {
			if p, _ := srv.store.List(api.StatusPending); len(p) > 0 && p[0].Kind == api.KindCommand {
				if r := srv.SlackAction(context.Background(), bob, p[0].ID, true); r != "" {
					t.Errorf("click: %q", r)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	g.write(context.Background(), []byte("rm -r /tmp/cache\n"))
	if shell.String() != "rm -r /tmp/cache\n" {
		t.Fatalf("not run after the Slack approval: %q / %q", shell.String(), say.String())
	}
	if !strings.Contains(auditBuf.String(), `"via":"slack T1.UB (bob)"`) || !strings.Contains(auditBuf.String(), `"event":"command.approved"`) {
		t.Fatalf("audit: %s", auditBuf)
	}
}

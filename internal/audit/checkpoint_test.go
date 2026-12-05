package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// signedRun writes n events with key and returns the lines and the checkpoint of each line.
func signedRun(t *testing.T, key []byte, n int) (*Log, []string, []Checkpoint) {
	t.Helper()
	var buf bytes.Buffer
	l := New(&buf).WithKey(key)
	var cps []Checkpoint
	for i := range n {
		if err := l.Record(Event{Kind: Requested, Session: fmt.Sprint("s", i), Actor: "alice"}); err != nil {
			t.Fatal(err)
		}
		chain, seq, hash := l.Head()
		cps = append(cps, Checkpoint{Chain: chain, Seq: seq, Hash: hash})
	}
	return l, strings.Split(strings.TrimSpace(buf.String()), "\n"), cps
}

func verifyWith(t *testing.T, lines []string, key []byte, cps []Checkpoint) []ChainReport {
	t.Helper()
	r, err := Verify(strings.NewReader(strings.Join(lines, "\n")), key, cps)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCheckpointNameRoundTrip(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	name := CheckpointName("0123456789ab", 42, hash)
	if len(name) > 253 {
		t.Fatalf("name too long for Kubernetes: %d", len(name))
	}
	cp, ok := parseCheckpoint(name)
	if !ok || cp.Chain != "0123456789ab" || cp.Seq != 42 || cp.Hash != hash {
		t.Fatalf("got %+v, %v", cp, ok)
	}
	for _, bad := range []string{"ostiara-ckpt-x", "ostiara-ckpt-0123456789ab-0-" + hash, "other-0123456789ab-1-" + hash} {
		if _, ok := parseCheckpoint(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestCheckpointerPublishesOnlyNewHeads(t *testing.T) {
	l := New(&bytes.Buffer{})
	var published []string
	fail := false
	c := &Checkpointer{Log: l, Publish: func(_ context.Context, name string) error {
		if fail {
			return errors.New("forbidden")
		}
		published = append(published, name)
		return nil
	}}
	ctx := context.Background()
	if ok, _ := c.Once(ctx); ok {
		t.Fatal("published an empty log")
	}
	l.Record(Event{Kind: Requested})
	if ok, err := c.Once(ctx); !ok || err != nil {
		t.Fatalf("first head not published: %v", err)
	}
	if ok, _ := c.Once(ctx); ok {
		t.Fatal("published the same head twice")
	}
	l.Record(Event{Kind: Approved})
	fail = true
	if _, err := c.Once(ctx); err == nil {
		t.Fatal("expected the publish error")
	}
	fail = false
	if ok, _ := c.Once(ctx); !ok {
		t.Fatal("a failed head should be retried")
	}
	if len(published) != 2 || !strings.Contains(published[1], "-2-") {
		t.Fatalf("published %v", published)
	}
}

func TestCheckpointerRunPublishesOnShutdown(t *testing.T) {
	l := New(&bytes.Buffer{})
	got := make(chan string, 1)
	c := &Checkpointer{Log: l, Publish: func(_ context.Context, name string) error { got <- name; return nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx, time.Hour, func(error) {}); close(done) }()
	l.Record(Event{Kind: Requested})
	cancel()
	<-done
	select {
	case name := <-got:
		if !strings.Contains(name, "-1-") {
			t.Fatalf("published %q", name)
		}
	default:
		t.Fatal("no checkpoint on shutdown")
	}
}

func TestCheckpointsFromKubernetesAuditLog(t *testing.T) {
	name := CheckpointName("0123456789ab", 7, strings.Repeat("cd", 32))
	raw := func(user, resource, objName string, code int) string {
		return fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"a","verb":"create","user":{"username":%q},`+
			`"objectRef":{"resource":%q,"namespace":"ostiara-system","name":%q},"responseStatus":{"code":%d},`+
			`"requestReceivedTimestamp":"2026-12-05T10:00:00Z"}`, user, resource, objName, code)
	}
	gke := `{"insertId":"g","timestamp":"2026-12-05T10:01:00Z","protoPayload":{"methodName":"io.k8s.coordination.v1.leases.create",` +
		`"resourceName":"coordination.k8s.io/v1/namespaces/ostiara-system/leases/` + strings.Replace(name, "-7-", "-8-", 1) + `",` +
		`"authenticationInfo":{"principalEmail":"` + broker + `"}}}`
	log := strings.Join([]string{
		raw(broker, "leases", name, 201),
		raw(broker, "leases", name, 403),             // refused: not a checkpoint
		raw("mallory", "leases", name, 201),          // someone else: ignored
		raw(broker, "configmaps", name, 201),         // not a lease
		raw(broker, "leases", "ostiara-ckpt-x", 201), // not a checkpoint name
		gke,
	}, "\n")
	cps, err := Checkpoints(strings.NewReader(log), broker)
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 2 || cps[0].Seq != 7 || cps[1].Seq != 8 || cps[0].Time.IsZero() {
		t.Fatalf("got %+v", cps)
	}
}

func TestVerifyAgainstCheckpoints(t *testing.T) {
	key := []byte("k")

	t.Run("anchored", func(t *testing.T) {
		_, lines, cps := signedRun(t, key, 5)
		r := verifyWith(t, lines, key, []Checkpoint{cps[1], cps[3]})
		if p := problems(r); p != "" || r[0].Anchored != 4 {
			t.Fatalf("anchored %d, problems:\n%s", r[0].Anchored, p)
		}
	})

	t.Run("rewritten by someone with the key", func(t *testing.T) {
		_, _, cps := signedRun(t, key, 4)
		// They rebuild the whole chain with the same chain id, so the hash chain itself is intact.
		var buf bytes.Buffer
		forged := New(&buf).WithKey(key)
		forged.chain = cps[0].Chain
		for i := range 4 {
			forged.Record(Event{Kind: Requested, Session: fmt.Sprint("s", i), Actor: map[bool]string{true: "mallory", false: "alice"}[i == 1]})
		}
		rewritten := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if p := problems(verifyWith(t, rewritten, key, nil)); p != "" {
			t.Fatalf("without checkpoints the forgery should pass the chain check, got:\n%s", p)
		}
		p := problems(verifyWith(t, rewritten, key, []Checkpoint{cps[2]}))
		if !strings.Contains(p, "seq 3): doesn't match the checkpoint") {
			t.Fatalf("rewrite not caught:\n%s", p)
		}
	})

	t.Run("end cut off", func(t *testing.T) {
		_, lines, cps := signedRun(t, key, 5)
		r := verifyWith(t, lines[:3], key, []Checkpoint{cps[1], cps[4]})
		if p := problems(r); !strings.Contains(p, "ends at seq 3, but seq 5 was published") {
			t.Fatalf("cut-off end not caught:\n%s", p)
		}
		if r[0].Anchored != 2 {
			t.Fatalf("anchored %d", r[0].Anchored)
		}
	})

	t.Run("whole run missing", func(t *testing.T) {
		l, _, _ := signedRun(t, key, 0)
		var buf bytes.Buffer
		l.w = &buf
		base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
		for i := range 3 {
			l.Record(Event{Kind: Requested, Time: base.Add(time.Duration(i) * time.Hour)})
		}
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		removed := Checkpoint{Chain: "aaaaaaaaaaaa", Seq: 4, Hash: strings.Repeat("0", 64), Time: base.Add(90 * time.Minute)}
		earlier := Checkpoint{Chain: "bbbbbbbbbbbb", Seq: 9, Hash: strings.Repeat("0", 64), Time: base.Add(-time.Hour)}
		r := verifyWith(t, lines, key, []Checkpoint{removed, earlier})
		if len(r) != 3 || !strings.Contains(problems(r[1:2]), "whole run was removed") {
			t.Fatalf("removed run not caught: %+v", r)
		}
		if !r[2].Elsewhere || len(r[2].Problems) != 0 || r[2].Last != 9 {
			t.Fatalf("an earlier run should only be noted: %+v", r[2])
		}
	})

	t.Run("log starting mid-chain", func(t *testing.T) {
		_, lines, cps := signedRun(t, key, 5)
		p := problems(verifyWith(t, lines[2:], key, []Checkpoint{cps[0], cps[4]}))
		if strings.Contains(p, "missing from the end") || !strings.Contains(p, "earlier lines are missing") {
			t.Fatalf("got:\n%s", p)
		}
	})
}

package broker

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"github.com/ostiara/ostiara/internal/api"
)

// Two brokers sharing a backend: one approval still opens exactly one shell.
func TestOneClaimAcrossBrokers(t *testing.T) {
	shared := NewMemoryBackend()
	a, b := NewStoreWith(shared).As("broker-0"), NewStoreWith(shared).As("broker-1")
	sess, _ := a.Create("alice", demoRequest)
	if _, err := b.Decide(sess.ID, "bob", true); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wins := make(chan string, 20)
	for i := range 20 {
		st := []*Store{a, b}[i%2]
		wg.Go(func() {
			if got, err := st.Claim(sess.ID, "alice"); err == nil {
				wins <- got.Broker
			} else if !errors.Is(err, ErrNotAttachable) {
				t.Errorf("claim: %v", err)
			}
		})
	}
	wg.Wait()
	close(wins)
	var got []string
	for w := range wins {
		got = append(got, w)
	}
	if len(got) != 1 {
		t.Fatalf("%d claims succeeded, want 1", len(got))
	}
	if after, _ := b.Get(sess.ID); after.Broker != got[0] {
		t.Fatalf("stored broker %q, the claim was on %q", after.Broker, got[0])
	}
}

// Approvals arriving at different brokers at once are all counted.
func TestConcurrentApprovalsAllCount(t *testing.T) {
	shared := NewMemoryBackend()
	stores := []*Store{NewStoreWith(shared), NewStoreWith(shared), NewStoreWith(shared)}
	sess, _ := stores[0].CreateWith("alice", demoRequest, 3)

	var wg sync.WaitGroup
	for i, who := range []string{"bob", "carol", "dave"} {
		wg.Go(func() {
			if _, err := stores[i].Decide(sess.ID, who, true); err != nil {
				t.Errorf("%s approving: %v", who, err)
			}
		})
	}
	wg.Wait()
	got, _ := stores[0].Get(sess.ID)
	slices.Sort(got.Approvers)
	if got.Status != api.StatusApproved || !slices.Equal(got.Approvers, []string{"bob", "carol", "dave"}) {
		t.Fatalf("status %s approvers %v, want approved by all three", got.Status, got.Approvers)
	}
}

func TestSweepKeepsLiveSessions(t *testing.T) {
	s, advance := newTestStore()
	done, _ := s.Create("alice", demoRequest)
	s.Decide(done.ID, "bob", false)
	approved, _ := s.Create("alice", demoRequest)
	s.Decide(approved.ID, "bob", true)
	advance(4 * time.Minute)
	pending, _ := s.Create("alice", demoRequest)

	if n, err := s.Sweep(time.Hour); err != nil || n != 0 {
		t.Fatalf("sweep right away removed %d (%v), want 0", n, err)
	}
	advance(2 * time.Hour)
	if n, err := s.Sweep(time.Hour); err != nil || n != 3 {
		t.Fatalf("sweep after 2h removed %d (%v), want 3 (denied, and the expired pending and approved ones)", n, err)
	}
	for _, id := range []string{done.ID, approved.ID, pending.ID} {
		if _, err := s.Get(id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s still there after sweep", id)
		}
	}
}

func TestKubeBackendRoundTrip(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{SessionsResource: "SessionList"})
	s := NewStoreWith(NewKubeBackend(client, "ostiara-system")).As("ostiara-broker-1")

	req := demoRequest
	req.Redact = "env" // never sent to clients, but must survive storage
	sess, err := s.CreateWith("alice", req, 2)
	if err != nil {
		t.Fatal(err)
	}
	s.Decide(sess.ID, "bob", true)
	s.Decide(sess.ID, "carol", true)
	got, err := s.Claim(sess.ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.Redact != "env" {
		t.Fatalf("redaction lost in storage: %q", got.Redact)
	}
	if got.Broker != "ostiara-broker-1" || !slices.Equal(got.Approvers, []string{"bob", "carol"}) || !slices.Equal(got.Command, []string{"sh"}) {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	list, err := s.List("")
	if err != nil || len(list) != 1 || list[0].Status != api.StatusUsed {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if _, err := s.Get("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing session: %v, want ErrNotFound", err)
	}
}

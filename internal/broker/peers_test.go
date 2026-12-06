package broker

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/recording"
)

type replica struct {
	srv   *Server
	rec   recording.Store
	audit *bytes.Buffer
	http  *httptest.Server
}

// twoReplicas starts brokers 0 and 1 sharing sessions, each with its own recordings.
func twoReplicas(t *testing.T) (*Store, []*replica) {
	t.Helper()
	cs := fake.NewClientset()
	cs.PrependReactor("create", "subjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		sar := a.(k8stesting.CreateAction).GetObject().(*authzv1.SubjectAccessReview)
		sar.Status.Allowed = sar.Spec.Groups[0] == "security"
		return true, sar, nil
	})
	shared := NewMemoryBackend()
	var rs []*replica
	addrs := map[string]string{}
	peers := NewPeers(addrs, nil)
	for i := range 2 {
		r := &replica{rec: recording.Store{Dir: t.TempDir()}, audit: &bytes.Buffer{}}
		r.srv = NewServer(NewStoreWith(shared), groupAuth{}, cs, nil, slog.New(slog.DiscardHandler), audit.New(r.audit)).
			WithRecordings(r.rec, false).WithReplicas([]string{"broker-0", "broker-1"}[i], peers)
		r.http = httptest.NewServer(r.srv.Handler())
		t.Cleanup(r.http.Close)
		addrs[r.srv.self] = strings.TrimPrefix(r.http.URL, "http://")
		rs = append(rs, r)
	}
	return NewStoreWith(shared), rs
}

// ranOn makes an approved shell that broker replica r ran and recorded.
func ranOn(t *testing.T, s *Store, r *replica) string {
	sess, _ := s.Create("alice", demoRequest)
	s.Decide(sess.ID, "bob", true)
	if _, err := r.srv.store.Claim(sess.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	rec, _ := r.rec.Create(sess.ID, "t", time.Now())
	rec.Output([]byte("output-of-" + sess.ID))
	rec.Close()
	return sess.ID
}

func TestReplayReachesTheReplicaThatRecorded(t *testing.T) {
	s, rs := twoReplicas(t)
	id := ranOn(t, s, rs[1])

	w := get(rs[0].srv.Handler(), "/v1/sessions/"+id+"/recording", "sam:security")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "output-of-"+id) {
		t.Fatalf("replay through replica 0: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(rs[1].audit.String(), audit.RecordingViewed) || strings.Contains(rs[0].audit.String(), audit.RecordingViewed) {
		t.Fatalf("the view should be audited where the recording is:\n0: %s\n1: %s", rs[0].audit, rs[1].audit)
	}

	// Refused before anything is passed on.
	if w := get(rs[0].srv.Handler(), "/v1/sessions/"+id+"/recording", "mallory:devs"); w.Code != http.StatusForbidden {
		t.Fatalf("mallory: %d", w.Code)
	}
	if strings.Contains(rs[1].audit.String(), "mallory") {
		t.Fatal("a refused view reached the other replica")
	}
}

func TestReplayOfASweptSessionSearchesReplicas(t *testing.T) {
	s, rs := twoReplicas(t)
	id := ranOn(t, s, rs[1])
	s.b.Delete(id)

	w := get(rs[0].srv.Handler(), "/v1/sessions/"+id+"/recording", "sam:security")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "output-of-"+id) {
		t.Fatalf("search: %d %s", w.Code, w.Body)
	}
	if w := get(rs[0].srv.Handler(), "/v1/sessions/aaaaaaaa/recording", "sam:security"); w.Code != http.StatusNotFound {
		t.Fatalf("nowhere: %d", w.Code)
	}
}

func TestReplayFromAPeerIsAnsweredLocally(t *testing.T) {
	s, rs := twoReplicas(t)
	id := ranOn(t, s, rs[1])
	req := httptest.NewRequest(http.MethodGet, "/v1/sessions/"+id+"/recording", nil)
	req.Header.Set("X-Ostiara-User", "sam:security")
	req.Header.Set(PeerHeader, "broker-1")
	w := httptest.NewRecorder()
	rs[0].srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("a passed-on request must not be passed on again: %d", w.Code)
	}
}

func TestDrainWaitsThenCuts(t *testing.T) {
	srv := NewServer(NewStore(), HeaderAuth{}, nil, nil, slog.New(slog.DiscardHandler), nil)
	if cut := srv.Drain(time.Second); cut != 0 {
		t.Fatalf("nothing open, cut %d", cut)
	}
	srv = NewServer(NewStore(), HeaderAuth{}, nil, nil, slog.New(slog.DiscardHandler), nil)
	srv.streams.Add(1)
	go func() { <-srv.streamCtx.Done(); srv.streams.Add(-1) }()
	start := time.Now()
	if cut := srv.Drain(300 * time.Millisecond); cut != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("cut %d after %s, want 1 shortly after the timeout", cut, time.Since(start))
	}
}

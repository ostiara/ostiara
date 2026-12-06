package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/recording"
)

// Replicas sharing a bucket serve each other's recordings without asking each other.
func TestShippedRecordingIsServedByAnyReplica(t *testing.T) {
	b, err := recording.OpenBucket(context.Background(), "file://"+t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, rs := twoReplicas(t)
	for _, r := range rs {
		r.rec.Bucket = b
		r.srv.WithRecordings(r.rec, false)
	}
	id := ranOn(t, s, rs[1])
	rs[1].srv.ship(id)

	var e audit.Event
	for _, line := range strings.Split(strings.TrimSpace(rs[1].audit.String()), "\n") {
		json.Unmarshal([]byte(line), &e)
	}
	if e.Kind != audit.RecordingStored || e.Stored == nil || e.Stored.SHA256 == "" || e.Actor != BrokerActor {
		t.Fatalf("last audit event = %+v", e)
	}
	rs[1].http.Close() // replica 1 is gone; its recording isn't
	w := get(rs[0].srv.Handler(), "/v1/sessions/"+id+"/recording", "sam:security")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "output-of-"+id) {
		t.Fatalf("replay with replica 1 down: %d %s", w.Code, w.Body)
	}
}

func TestShipRecordingsRetriesWhatsLeft(t *testing.T) {
	b, _ := recording.OpenBucket(context.Background(), "file://"+t.TempDir())
	st := recording.Store{Dir: t.TempDir(), Bucket: b}
	for _, id := range []string{"aaaaaaaa", "bbbbbbbb"} {
		r, _ := st.Create(id, "t", time.Now())
		r.Close()
	}
	var buf bytes.Buffer
	srv := NewServer(NewStore(), HeaderAuth{}, nil, nil, slog.New(slog.DiscardHandler), audit.New(&buf)).WithRecordings(st, false)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.ShipRecordings(ctx, time.Hour); close(done) }()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ids, _ := st.Unshipped(); len(ids) == 0 {
			break
		}
	}
	cancel()
	<-done
	if ids, _ := st.Unshipped(); len(ids) != 0 {
		t.Fatalf("still on disk: %v", ids)
	}
	if n := strings.Count(buf.String(), audit.RecordingStored); n != 2 {
		t.Fatalf("%d recording.stored events, want 2", n)
	}
}

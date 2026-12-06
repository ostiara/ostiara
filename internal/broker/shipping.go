package broker

import (
	"context"
	"time"

	"github.com/ostiara/ostiara/internal/audit"
)

// BrokerActor is the actor of events the broker does on its own, like storing a recording.
const BrokerActor = "ostiara:broker"

// ship moves one finished recording to the bucket and audits it. A failure leaves it on disk
// for ShipRecordings to try again.
func (s *Server) ship(id string) {
	if _, busy := s.shipping.LoadOrStore(id, true); busy {
		return
	}
	defer s.shipping.Delete(id)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	stored, err := s.recordings.Ship(ctx, id)
	if err != nil {
		s.log.Warn("recording not shipped to the bucket yet; will retry", "session", id, "err", err)
		return
	}
	s.record(audit.Event{Kind: audit.RecordingStored, Session: id, Actor: BrokerActor, Stored: &stored})
}

// ShipRecordings finishes recordings a crash left partial, then every interval ships those
// still on disk to the bucket, until ctx ends. Without a bucket it only does the first part.
func (s *Server) ShipRecordings(ctx context.Context, every time.Duration) {
	if s.recordings == nil {
		return
	}
	if ids, err := s.recordings.Recover(); err != nil {
		s.log.Error("recovering partial recordings", "err", err)
	} else if len(ids) > 0 {
		s.log.Warn("kept recordings of sessions a restart cut off", "sessions", ids)
	}
	if s.recordings.Bucket == nil {
		return
	}
	for {
		ids, err := s.recordings.Unshipped()
		if err != nil {
			s.log.Error("listing recordings to ship", "err", err)
		}
		for _, id := range ids {
			s.ship(id)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

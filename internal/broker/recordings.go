package broker

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"

	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ostiara/ostiara/internal/audit"
)

// RecordingsGroup is the API group RBAC uses to decide who may view recordings. It isn't served:
// RBAC rules can name it all the same, e.g. verbs [get] on resources [sessions/recording].
const RecordingsGroup = "ostiara.io"

// recording serves a session's recording to callers Kubernetes allows to view it. Every view,
// and every refused attempt, goes in the audit log.
func (s *Server) recording(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireIdentity(w, r)
	if !ok {
		return
	}
	if s.recordings == nil {
		writeError(w, http.StatusNotFound, "this broker doesn't record sessions")
		return
	}
	sessionID := r.PathValue("id")
	allowed, err := s.mayViewRecording(r.Context(), id, sessionID)
	if err != nil {
		s.log.Error("authorization check failed", "err", err)
		writeError(w, http.StatusBadGateway, "authorization unavailable")
		return
	}
	if !allowed {
		s.record(audit.Event{Kind: audit.Refused, Session: sessionID, Actor: id.Name, Error: "not allowed to view recordings"})
		writeError(w, http.StatusForbidden, "viewing recordings needs RBAC verb get on sessions/recording in API group "+RecordingsGroup)
		return
	}
	// The bucket, then this replica's disk, then the replica that ran it, then any replica.
	f, err := s.recordings.Open(r.Context(), sessionID)
	if errors.Is(err, fs.ErrNotExist) && (s.askPeers(w, r, sessionID) || s.searchPeers(w, r)) {
		return
	}
	if errors.Is(err, fs.ErrNotExist) {
		writeError(w, http.StatusNotFound, "no recording for session "+sessionID)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer f.Close()
	if err := s.record(audit.Event{Kind: audit.RecordingViewed, Session: sessionID, Actor: id.Name}); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; refusing an unlogged view")
		return
	}
	w.Header().Set("Content-Type", "application/x-asciicast")
	io.Copy(w, f)
}

// askPeers passes the request to the replica that ran the session, if that's another one. It
// returns false if this replica should answer.
func (s *Server) askPeers(w http.ResponseWriter, r *http.Request, sessionID string) bool {
	if s.peers == nil || r.Header.Get(PeerHeader) != "" {
		return false
	}
	sess, err := s.store.Get(sessionID)
	if err != nil || sess.Broker == "" || sess.Broker == s.self {
		return false // unknown or swept: look here, then everywhere
	}
	found, err := s.peers.ask(w, r, s.self, sess.Broker)
	if err != nil {
		s.log.Warn("recording on another broker replica unavailable", "session", sessionID, "replica", sess.Broker, "err", err)
		writeError(w, http.StatusBadGateway, "the recording is on broker replica "+sess.Broker+", which isn't answering; try again later")
		return true
	}
	if !found {
		writeError(w, http.StatusNotFound, "no recording for session "+sessionID)
	}
	return true
}

// searchPeers asks every other replica for a recording this one hasn't got.
func (s *Server) searchPeers(w http.ResponseWriter, r *http.Request) bool {
	if s.peers == nil || r.Header.Get(PeerHeader) != "" {
		return false
	}
	for _, name := range s.peers.others(s.self) {
		found, err := s.peers.ask(w, r, s.self, name)
		if err != nil {
			s.log.Warn("broker replica unavailable while looking for a recording", "replica", name, "err", err)
			continue
		}
		if found {
			return true
		}
	}
	return false
}

func (s *Server) mayViewRecording(ctx context.Context, id Identity, sessionID string) (bool, error) {
	review := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
		User:   id.Name,
		Groups: id.Groups,
		ResourceAttributes: &authzv1.ResourceAttributes{
			Group: RecordingsGroup, Resource: "sessions", Subresource: "recording", Verb: "get", Name: sessionID,
		},
	}}
	result, err := s.clientset.AuthorizationV1().SubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	return result.Status.Allowed, nil
}

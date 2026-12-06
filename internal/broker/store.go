// Package broker holds exec rights and uses them only after a teammate approves.
package broker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/ostiara/ostiara/internal/api"
)

var (
	ErrNotFound      = errors.New("session not found")
	ErrSelfApproval  = errors.New("you can't approve or deny your own session: ask a teammate")
	ErrNotPending    = errors.New("session is no longer pending")
	ErrNotRequester  = errors.New("only the person who requested this session can use it")
	ErrNotAttachable = errors.New("session isn't approved, was already used, or has expired")
	ErrWrongKind     = errors.New("this session is for a different kind of access")
	ErrAlreadyVoted  = errors.New("you've already approved this session: it needs a different teammate too")
)

// Backend keeps sessions. Save must fail with ErrConflict if the session changed since it was
// loaded at version, so two brokers can't both act on the same approval.
type Backend interface {
	Create(sess api.Session) error // ErrIDTaken if the id exists
	Load(id string) (sess api.Session, version string, err error)
	Save(sess api.Session, version string) error
	List() ([]api.Session, error)
	Delete(id string) error // a missing session is not an error
}

var (
	ErrConflict = errors.New("session changed concurrently")
	ErrIDTaken  = errors.New("session id taken")
)

// Store enforces the approval rules on top of a Backend.
type Store struct {
	b Backend

	pendingTTL time.Duration
	attachTTL  time.Duration
	now        func() time.Time // swapped for a fake clock in tests
	self       string           // this broker replica's name, recorded on the shells it runs
}

// NewStore keeps sessions in this process's memory: one broker replica only.
func NewStore() *Store {
	return NewStoreWith(NewMemoryBackend())
}

// NewStoreWith keeps sessions in b, which brokers may share.
func NewStoreWith(b Backend) *Store {
	return &Store{
		b:          b,
		pendingTTL: 15 * time.Minute,
		attachTTL:  5 * time.Minute,
		now:        time.Now,
	}
}

// As names this broker replica; Claim records it so a recording can be found later.
func (s *Store) As(replica string) *Store {
	s.self = replica
	return s
}

// Create records a new pending session that needs one approval.
func (s *Store) Create(requester string, req api.CreateSessionRequest) (api.Session, error) {
	return s.CreateWith(requester, req, 1)
}

// CreateWith records a new pending session that needs this many distinct approvers.
func (s *Store) CreateWith(requester string, req api.CreateSessionRequest, approvals int) (api.Session, error) {
	if approvals < 1 {
		approvals = 1
	}
	if req.Kind == "" {
		req.Kind = api.KindExec
	}
	for {
		id, err := newID()
		if err != nil {
			return api.Session{}, err
		}
		sess := api.Session{
			ID:                   id,
			Requester:            requester,
			CreateSessionRequest: req,
			Status:               api.StatusPending,
			CreatedAt:            s.now(),
			RequiredApprovals:    approvals,
		}
		err = s.b.Create(sess)
		if errors.Is(err, ErrIDTaken) {
			continue
		}
		return clone(sess), err
	}
}

func (s *Store) Get(id string) (api.Session, error) {
	sess, _, err := s.b.Load(id)
	if err != nil {
		return api.Session{}, err
	}
	s.expire(&sess)
	return sess, nil
}

// List returns sessions newest first; an empty status returns all.
func (s *Store) List(status api.Status) ([]api.Session, error) {
	all, err := s.b.List()
	if err != nil {
		return nil, err
	}
	var out []api.Session
	for _, sess := range all {
		s.expire(&sess)
		if status == "" || sess.Status == status {
			out = append(out, sess)
		}
	}
	slices.SortFunc(out, func(a, b api.Session) int {
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return out, nil
}

// Decide approves or denies a pending session. The requester can't decide their own.
func (s *Store) Decide(id, decider string, approve bool) (api.Session, error) {
	return s.DecideWith(id, decider, approve, false)
}

// DecideWith records one approval or a denial. A session is approved once enough distinct
// approvers have said yes; one denial ends it. allowSelf lets the requester approve alone.
func (s *Store) DecideWith(id, decider string, approve, allowSelf bool) (api.Session, error) {
	return s.update(id, func(sess *api.Session) error {
		if sess.Requester == decider && !allowSelf {
			return ErrSelfApproval
		}
		if sess.Status != api.StatusPending {
			return ErrNotPending
		}
		if !approve {
			sess.Approver = decider
			sess.Status = api.StatusDenied
			sess.DecidedAt = s.now()
			return nil
		}
		if slices.Contains(sess.Approvers, decider) {
			return ErrAlreadyVoted
		}
		sess.Approver = decider
		sess.Approvers = append(sess.Approvers, decider)
		if len(sess.Approvers) < max(1, sess.RequiredApprovals) {
			return nil // still pending: more approvers needed
		}
		sess.Status = api.StatusApproved
		sess.SelfApproved = decider == sess.Requester
		sess.DecidedAt = s.now()
		sess.ExpiresAt = sess.DecidedAt.Add(s.attachTTL)
		if sess.Kind == api.KindPortForward {
			sess.ExpiresAt = sess.DecidedAt.Add(time.Duration(sess.WindowSeconds) * time.Second)
		}
		return nil
	})
}

// Claim marks an approved session as used: one approval, one connection.
func (s *Store) Claim(id, user string) (api.Session, error) {
	return s.update(id, func(sess *api.Session) error {
		if err := s.checkUse(sess, user, api.KindExec); err != nil {
			return err
		}
		sess.Status = api.StatusUsed
		sess.Broker = s.self
		return nil
	})
}

// ClaimForward lets the requester open one more connection of an approved port-forward.
// Unlike Claim it doesn't use the session up: it lasts until ExpiresAt.
func (s *Store) ClaimForward(id, user string) (api.Session, error) {
	sess, err := s.Get(id)
	if err != nil {
		return api.Session{}, err
	}
	if err := s.checkUse(&sess, user, api.KindPortForward); err != nil {
		return api.Session{}, err
	}
	return sess, nil
}

func (s *Store) checkUse(sess *api.Session, user string, kind api.Kind) error {
	switch {
	case sess.Requester != user:
		return ErrNotRequester
	case sess.Kind != kind:
		return ErrWrongKind
	case sess.Status != api.StatusApproved:
		return ErrNotAttachable
	}
	return nil
}

// Sweep deletes sessions that ended longer ago than keep, and returns how many it deleted.
// Brokers sharing a backend may all sweep: deleting twice is harmless.
func (s *Store) Sweep(keep time.Duration) (int, error) {
	all, err := s.b.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, sess := range all {
		s.expire(&sess)
		if sess.Status == api.StatusPending || sess.Status == api.StatusApproved {
			continue
		}
		if s.now().Sub(lastChange(sess)) > keep {
			if err := s.b.Delete(sess.ID); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// lastChange is roughly when a finished session last changed.
func lastChange(sess api.Session) time.Time {
	t := sess.CreatedAt
	for _, u := range []time.Time{sess.DecidedAt, sess.ExpiresAt} {
		if u.After(t) {
			t = u
		}
	}
	return t
}

// update loads a session, applies change and saves it, retrying when another broker got there
// first. If change fails, nothing is saved.
func (s *Store) update(id string, change func(*api.Session) error) (api.Session, error) {
	for attempt := 0; ; attempt++ {
		sess, version, err := s.b.Load(id)
		if err != nil {
			return api.Session{}, err
		}
		s.expire(&sess)
		if err := change(&sess); err != nil {
			return api.Session{}, err
		}
		err = s.b.Save(sess, version)
		if errors.Is(err, ErrConflict) && attempt < 10 {
			continue
		}
		if err != nil {
			return api.Session{}, err
		}
		return clone(sess), nil
	}
}

// expire marks a session whose time ran out.
func (s *Store) expire(sess *api.Session) {
	now := s.now()
	switch sess.Status {
	case api.StatusPending:
		if now.Sub(sess.CreatedAt) > s.pendingTTL {
			sess.Status = api.StatusExpired
		}
	case api.StatusApproved:
		if now.After(sess.ExpiresAt) {
			sess.Status = api.StatusExpired
		}
	}
}

func newID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// clone copies a session so callers can't modify one a backend holds.
func clone(sess api.Session) api.Session {
	sess.Command = slices.Clone(sess.Command)
	sess.Approvers = slices.Clone(sess.Approvers)
	return sess
}

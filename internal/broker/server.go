package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/ostiara/ostiara/internal/actions"
	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/classify"
	"github.com/ostiara/ostiara/internal/notify"
	"github.com/ostiara/ostiara/internal/policy"
	"github.com/ostiara/ostiara/internal/recording"
	"github.com/ostiara/ostiara/internal/trace"
)

// Server is the broker's HTTP API.
type Server struct {
	store     *Store
	auth      Authenticator
	clientset kubernetes.Interface
	config    *rest.Config
	log       *slog.Logger
	audit     *audit.Log
	notifier  Notifier
	chat      *chat // nil: no chat approvals

	classifier       classify.Classifier // nil: none configured
	classifyTimeout  time.Duration
	classifyFailOpen bool // run a line when the classifier gives no answer, instead of asking

	recordings  *recording.Store // nil: sessions aren't recorded
	recordInput bool
	tracer      *trace.Tetragon            // nil: what shells run isn't recorded
	actions     *reloader[actions.Catalog] // nil: the built-in defaults
	policy      *reloader[policy.Policy]   // nil: one approval from anyone else

	self  string // this replica's name
	peers *Peers // nil: the only replica

	shipping    sync.Map        // recordings being shipped to the bucket now
	streams     atomic.Int64    // shells and port-forward connections open now
	traces      atomic.Int64    // shells whose commands are still coming in
	streamCtx   context.Context // cancelled when a drain runs out of time
	stopStreams context.CancelFunc
}

// WithClassifier sends lines the command rules allow in namespaces with classify on to c, which
// can ask for another approval. When it gives no answer within timeout, failOpen runs the line;
// otherwise it waits for an approver.
func (s *Server) WithClassifier(c classify.Classifier, timeout time.Duration, failOpen bool) *Server {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	s.classifier, s.classifyTimeout, s.classifyFailOpen = c, timeout, failOpen
	return s
}

// WithReplicas names this replica and the others, so a recording can be found wherever it is.
func (s *Server) WithReplicas(self string, peers *Peers) *Server {
	s.self = self
	s.peers = peers
	s.store.As(self)
	return s
}

// Drain waits for open shells and port-forward connections to end, up to timeout, then cuts the
// rest. Call it once the HTTP server has stopped accepting requests. It reports how many it cut.
func (s *Server) Drain(timeout time.Duration) int64 {
	deadline := time.Now().Add(timeout)
	for s.streams.Load()+s.traces.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	cut := s.streams.Load()
	s.stopStreams()
	for wait := time.Now().Add(5 * time.Second); s.streams.Load()+s.traces.Load() > 0 && time.Now().Before(wait); {
		time.Sleep(50 * time.Millisecond) // let the cut ones write their audit events
	}
	return cut
}

// Streams is how many shells and port-forward connections are open.
func (s *Server) Streams() int64 { return s.streams.Load() }

// WithPolicy applies the approval rules at path (empty: one approval from anyone but the
// requester). It's checked now and re-read whenever the file changes.
func (s *Server) WithPolicy(path string) (*Server, error) {
	r, err := newReloader(path, policy.Load, s.log.Warn)
	if err != nil {
		return s, err
	}
	s.policy = r
	return s, nil
}

func (s *Server) rule(namespace string) policy.Rule {
	if s.policy == nil {
		p, _ := policy.Load("")
		return p.For(namespace)
	}
	return s.policy.get().For(namespace)
}

// WithRecordings records every exec session's output, and its keystrokes too if input is set.
func (s *Server) WithRecordings(store recording.Store, input bool) *Server {
	s.recordings = &store
	s.recordInput = input
	return s
}

// Notifier tells the team's chat about requests and decisions. Notify must not block.
type Notifier interface {
	Notify(notify.Event)
}

// WithNotifier turns on chat notifications.
func (s *Server) WithNotifier(n Notifier) *Server {
	s.notifier = n
	return s
}

func (s *Server) announce(kind string, sess api.Session) {
	if s.notifier != nil {
		s.notifier.Notify(notify.Event{Kind: kind, Session: sess})
	}
}

func NewServer(store *Store, auth Authenticator, clientset kubernetes.Interface, config *rest.Config,
	log *slog.Logger, auditLog *audit.Log) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{store: store, auth: auth, clientset: clientset, config: config, log: log, audit: auditLog,
		streamCtx: ctx, stopStreams: cancel}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sessions", s.createSession)
	mux.HandleFunc("GET /v1/sessions", s.listSessions)
	mux.HandleFunc("GET /v1/sessions/{id}", s.getSession)
	mux.HandleFunc("POST /v1/sessions/{id}/approve", s.decide(true))
	mux.HandleFunc("POST /v1/sessions/{id}/deny", s.decide(false))
	mux.HandleFunc("GET /v1/sessions/{id}/attach", s.attach)
	mux.HandleFunc("GET /v1/sessions/{id}/forward", s.forward)
	mux.HandleFunc("GET /v1/sessions/{id}/recording", s.recording)
	mux.HandleFunc("GET /v1/actions", s.listActions)
	mux.HandleFunc("POST /v1/chat/link", s.linkChat)
	mux.HandleFunc("DELETE /v1/chat/link", s.unlinkChat)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	return mux
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireIdentity(w, r)
	if !ok {
		return
	}
	user := id.Name

	var req api.CreateSessionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Namespace == "" || req.Pod == "" {
		writeError(w, http.StatusBadRequest, "namespace and pod are required")
		return
	}
	req.Redact, req.Guarded, req.Parent, req.Flag = "", false, "", ""
	var action actions.Action
	if req.Action != "" {
		var err error
		if action, err = s.resolveAction(&req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := normalize(&req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	auto := action.Approval == actions.Auto
	rule := s.rule(req.Namespace)
	if req.Kind == api.KindExec && req.Action == "" && rule.Guarded() {
		deny, flag := checkInitial(rule, req.Command)
		if deny != "" {
			e := audit.Event{Kind: audit.CommandDenied, Actor: user, Requester: user, Namespace: req.Namespace,
				Pod: req.Pod, Command: req.Command, Reason: req.Reason, Rule: deny}
			s.record(e)
			writeError(w, http.StatusForbidden, "not allowed in "+req.Namespace+": "+deny)
			return
		}
		req.Guarded, req.TTY, req.Flag = true, false, flag
	}
	if !auto {
		if err := rule.CheckRequest(req.Reason); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if limit := rule.MaxWindowDuration(); time.Duration(req.WindowSeconds)*time.Second > limit {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("port-forwards in %s are limited to %s", req.Namespace, limit))
			return
		}
	}

	// Fail fast so nobody approves a request for a pod that doesn't exist.
	_, err := s.clientset.CoreV1().Pods(req.Namespace).Get(r.Context(), req.Pod, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		writeError(w, http.StatusNotFound, fmt.Sprintf("pod %s/%s not found", req.Namespace, req.Pod))
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "checking pod: "+err.Error())
		return
	}

	// An auto action skips the teammate, so the caller must at least be able to read pods there.
	if auto {
		allowed, err := s.mayUseNamespace(r.Context(), id, req.Namespace)
		if err != nil {
			s.log.Error("authorization check failed", "err", err)
			writeError(w, http.StatusBadGateway, "authorization unavailable")
			return
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "running "+req.Action+" without approval needs permission to get pods in "+req.Namespace)
			return
		}
	}

	approvals := rule.Approvals
	if auto {
		approvals = 1
	}
	sess, err := s.store.CreateWith(user, req, approvals)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	e := audit.ForSession(audit.Requested, sess)
	e.Actor = user
	s.record(e)
	if !auto {
		s.announce(notify.Requested, sess)
		writeJSON(w, http.StatusCreated, sess)
		return
	}
	if sess, err = s.store.Decide(sess.ID, AutoApprover, true); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	e = audit.ForSession(audit.Approved, sess)
	e.Actor = AutoApprover
	s.record(e)
	s.announce(notify.Approved, sess)
	writeJSON(w, http.StatusCreated, sess)
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	sessions, err := s.store.List(api.Status(r.URL.Query().Get("status")))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if sessions == nil {
		sessions = []api.Session{}
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireUser(w, r); !ok {
		return
	}
	sess, err := s.store.Get(r.PathValue("id"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

// decide returns the handler for /approve or /deny.
func (s *Server) decide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.requireIdentity(w, r)
		if !ok {
			return
		}
		sess, err := s.decideAs(id, r.PathValue("id"), approve, "")
		if err != nil {
			writeStoreError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sess)
	}
}

// decideAs records id's approval or denial, from the CLI or a chat button (via names which
// chat account clicked), under the namespace's approval rules.
func (s *Server) decideAs(id Identity, sessionID string, approve bool, via string) (api.Session, error) {
	user := id.Name
	current, err := s.store.Get(sessionID)
	if err != nil {
		return api.Session{}, err
	}
	rule := s.rule(current.Namespace)
	if via != "" && rule.NoChatApproval {
		s.recordRefusal(sessionID, user, via, policy.ErrNoChat)
		return api.Session{}, policy.ErrNoChat
	}
	if err := rule.CheckApprover(policy.Identity{Name: id.Name, Groups: id.Groups, Extra: id.Extra}, current.Requester); err != nil {
		s.recordRefusal(sessionID, user, via, err)
		return api.Session{}, err
	}
	sess, err := s.store.DecideWith(sessionID, user, approve, rule.SelfApproval)
	if err != nil {
		s.recordRefusal(sessionID, user, via, err)
		return api.Session{}, err
	}
	kind, announced := audit.Denied, notify.Denied
	switch {
	case approve && sess.Status == api.StatusPending:
		kind, announced = audit.ApprovalAdded, notify.ApprovalAdded
	case approve && sess.SelfApproved:
		kind, announced = audit.Approved, notify.SelfApproved
	case approve:
		kind, announced = audit.Approved, notify.Approved
	}
	e := audit.ForSession(kind, sess)
	e.Actor, e.Via = user, via
	s.record(e)
	s.announce(announced, sess)
	return sess, nil
}

// Only the CLI attaches, and it sends no Origin; browsers always do, so refuse them.
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
}

// --- helpers ---

// Port-forward approvals last DefaultWindow unless asked otherwise, and never more than MaxWindow.
const (
	DefaultWindow = 15 * time.Minute
	MaxWindow     = time.Hour
)

// normalize fills defaults and rejects requests that make no sense for their kind.
func normalize(req *api.CreateSessionRequest) error {
	switch req.Kind {
	case "", api.KindExec:
		req.Kind = api.KindExec
		if req.Port != 0 || req.WindowSeconds != 0 {
			return errors.New("port and window are only for port-forward sessions")
		}
		if len(req.Command) == 0 {
			req.Command = []string{"sh"}
		}
	case api.KindPortForward:
		if req.Port < 1 || req.Port > 65535 {
			return fmt.Errorf("port-forward needs a pod port between 1 and 65535, got %d", req.Port)
		}
		if len(req.Command) > 0 || req.TTY || req.Container != "" {
			return errors.New("command, tty and container are only for exec sessions")
		}
		window := time.Duration(req.WindowSeconds) * time.Second
		if window == 0 {
			window = DefaultWindow
		}
		if window < time.Minute || window > MaxWindow {
			return fmt.Errorf("port-forward window must be between 1m and %s", MaxWindow)
		}
		req.WindowSeconds = int(window / time.Second)
	default:
		return fmt.Errorf("unknown session kind %q (want exec or port-forward)", req.Kind)
	}
	return nil
}

// record writes an audit event; a failure is reported in the operational log.
func (s *Server) record(e audit.Event) error {
	err := s.audit.Record(e)
	if err != nil {
		s.log.Error("audit log write failed", "event", e.Kind, "session", e.Session, "err", err)
	}
	return err
}

// recordRefusal audits the attempts that matter for security: deciding your own
// session, or using someone else's.
func (s *Server) recordRefusal(id, user, via string, err error) {
	if errors.Is(err, ErrSelfApproval) || errors.Is(err, ErrNotRequester) ||
		errors.Is(err, policy.ErrSelf) || errors.Is(err, policy.ErrNotApprover) || errors.Is(err, ErrAlreadyVoted) ||
		errors.Is(err, policy.ErrNoChat) {
		s.record(audit.Event{Kind: audit.Refused, Session: id, Actor: user, Via: via, Error: err.Error()})
	}
}

func (s *Server) requireUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	id, ok := s.requireIdentity(w, r)
	return id.Name, ok
}

func (s *Server) requireIdentity(w http.ResponseWriter, r *http.Request) (Identity, bool) {
	id, err := s.auth.Authenticate(r)
	if errors.Is(err, ErrUnauthenticated) {
		writeError(w, http.StatusUnauthorized, err.Error())
		return Identity{}, false
	}
	if err != nil {
		s.log.Error("authentication failed", "err", err)
		writeError(w, http.StatusBadGateway, "authentication unavailable")
		return Identity{}, false
	}
	return id, true
}

func writeStoreError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, ErrSelfApproval), errors.Is(err, ErrNotRequester), errors.Is(err, policy.ErrSelf), errors.Is(err, policy.ErrNotApprover), errors.Is(err, policy.ErrNoChat):
		status = http.StatusForbidden
	case errors.Is(err, ErrNotPending), errors.Is(err, ErrNotAttachable), errors.Is(err, ErrWrongKind), errors.Is(err, ErrAlreadyVoted):
		status = http.StatusConflict
	}
	writeError(w, status, err.Error())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, api.ErrorResponse{Error: msg})
}

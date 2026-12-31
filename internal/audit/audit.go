// Package audit writes ostiara's security events as JSON lines and checks them against Kubernetes' own audit log.
package audit

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"sync"
	"time"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/recording"
)

// Stream tags every line so log collectors can route ostiara's audit events.
const Stream = "ostiara.audit"

// Event kinds.
const (
	Requested = "session.requested"
	Approved  = "session.approved"
	Denied    = "session.denied"
	Attached  = "session.attached"
	Ended     = "session.ended"
	Refused   = "session.refused" // e.g. self-approval or someone else's session

	ApprovalAdded = "session.approval_added" // one of several approvals a session needs

	ForwardOpened = "forward.opened" // one connection of an approved port-forward
	ForwardClosed = "forward.closed"

	RecordingViewed = "recording.viewed"
	RecordingStored = "recording.stored" // moved to the recordings bucket

	Protection = "protection.changed" // an enforced namespace, admission policy or break-glass changed
	AccessSeen = "access.direct"      // the Kubernetes audit log showed a way into a pod not through ostiara

	CommandAllowed  = "command.allowed"  // a line in a guarded shell matched no rule and ran
	CommandDenied   = "command.denied"   // …was stopped by a rule, an approver, or no answer in time
	CommandApproved = "command.approved" // …needed another approval, got it, and ran

	CommandRan    = "command.ran"            // a program a traced shell started, itself or through a script
	RanIncomplete = "command.ran_incomplete" // …some may be missing, and why

	ChatLinked   = "chat.linked"   // a chat account now approves as this Kubernetes user
	ChatUnlinked = "chat.unlinked" // …and no longer does
)

// Event is one line of the audit log.
type Event struct {
	Stream    string    `json:"stream"`
	Chain     string    `json:"chain,omitempty"` // one per broker run
	Seq       int64     `json:"seq,omitempty"`   // 1, 2, 3… within the chain
	Prev      string    `json:"prev,omitempty"`  // hash of the line before, empty for seq 1
	Time      time.Time `json:"time"`
	Kind      string    `json:"event"`
	Session   string    `json:"session"`
	Access    string    `json:"access,omitempty"` // exec or port-forward
	Action    string    `json:"action,omitempty"` // the predefined action, if one was used
	Actor     string    `json:"actor"`            // who did this: requester, approver, or the refused caller
	Via       string    `json:"via,omitempty"`    // the chat account it came from, e.g. "slack T1.U2 (alice)"
	Requester string    `json:"requester,omitempty"`
	Approver  string    `json:"approver,omitempty"`
	Approvers []string  `json:"approvers,omitempty"`
	Required  int       `json:"requiredApprovals,omitempty"`
	Self      bool      `json:"selfApproved,omitempty"`
	Namespace string    `json:"namespace,omitempty"`
	Pod       string    `json:"pod,omitempty"`
	Container string    `json:"container,omitempty"`
	Command   []string  `json:"command,omitempty"`
	Port      int       `json:"port,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	ExitCode  *int      `json:"exitCode,omitempty"`
	Duration  string    `json:"duration,omitempty"`
	Error     string    `json:"error,omitempty"`

	Recording *recording.Result `json:"recording,omitempty"` // session.ended: where it is and its sha256
	Stored    *recording.Stored `json:"stored,omitempty"`    // recording.stored: the bucket copy
	BytesIn   int64             `json:"bytesIn,omitempty"`   // forward.closed: client → pod
	BytesOut  int64             `json:"bytesOut,omitempty"`  // forward.closed: pod → client

	Object string `json:"object,omitempty"` // protection.changed: what changed, e.g. namespace payments
	Change string `json:"change,omitempty"` // protection.changed: how
	Tool   string `json:"tool,omitempty"`   // protection.changed: the field manager of the last write, when known

	AuditID string `json:"auditID,omitempty"` // access.direct: the Kubernetes audit event

	StartedAt *time.Time `json:"startedAt,omitempty"` // command.ran: when; Time is when it was logged
	Depth     int        `json:"depth,omitempty"`     // command.ran: 0 the shell, 1 what it started, and so on

	Rule string `json:"rule,omitempty"` // command.*: why a command rule flagged the line

	Classifier      string   `json:"classifier,omitempty"`      // command.*: which classifier looked at the line
	Score           *float64 `json:"score,omitempty"`           // command.*: its score, 0 routine to 1 dangerous
	Assessment      string   `json:"assessment,omitempty"`      // command.*: its reason
	ClassifierError string   `json:"classifierError,omitempty"` // command.*: why it gave no answer
}

// ForSession fills an event from a session; the caller sets Actor and any result fields.
func ForSession(kind string, s api.Session) Event {
	return Event{
		Kind:      kind,
		Session:   s.ID,
		Access:    string(s.Kind),
		Action:    s.Action,
		Requester: s.Requester,
		Approver:  s.Approver,
		Approvers: s.Approvers,
		Required:  s.RequiredApprovals,
		Self:      s.SelfApproved,
		Namespace: s.Namespace,
		Pod:       s.Pod,
		Container: s.Container,
		Command:   s.Command,
		Port:      s.Port,
		Reason:    s.Reason,
	}
}

// Log appends events to a writer, one JSON object per line, each chained to the one before
// by a hash (an HMAC when a key is set). A nil *Log discards.
type Log struct {
	mu    sync.Mutex
	w     io.Writer
	now   func() time.Time
	key   []byte
	chain string
	seq   int64
	prev  string
}

func New(w io.Writer) *Log {
	return &Log{w: w, now: time.Now, chain: newChainID()}
}

// WithKey signs every line with HMAC-SHA256, so whoever can only edit the stored log can't
// rewrite it undetected. Keep the key away from where the log is stored.
func (l *Log) WithKey(key []byte) *Log {
	l.key = key
	return l
}

// Record writes e, stamping the stream name, time and chain position.
func (l *Log) Record(e Event) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Stream = Stream
	if e.Time.IsZero() {
		e.Time = l.now().UTC()
	}
	l.seq++
	e.Chain, e.Seq, e.Prev = l.chain, l.seq, l.prev
	line, hash, err := seal(e, l.key)
	if err != nil {
		l.seq--
		return err
	}
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		l.seq--
		return err
	}
	l.prev = hash
	return nil
}

// Head returns the chain id, the last line's seq and its hash; seq 0 means nothing written yet.
func (l *Log) Head() (chain string, seq int64, hash string) {
	if l == nil {
		return "", 0, ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.chain, l.seq, l.prev
}

func newChainID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

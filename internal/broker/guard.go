package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/classify"
	"github.com/ostiara/ostiara/internal/notify"
	"github.com/ostiara/ostiara/internal/policy"
)

// CommandWait is how long a guarded shell waits for a flagged command to be approved.
var CommandWait = 10 * time.Minute

// maxLine caps a line held back while it's checked; longer input is refused.
const maxLine = 64 << 10

// guard checks each line typed into a guarded shell before the pod reads it. Every line counts,
// including lines typed into a program the shell started, such as psql.
type guard struct {
	s     *Server
	sess  api.Session
	user  string
	shell io.Writer // the pod's stdin
	say   io.Writer // ostiara's own messages, on stderr and in the recording
	buf   []byte
	poll  time.Duration
	seen  []string // earlier lines that ran, as context for the classifier

	stop     chan struct{} // closed when the user ends the shell, to stop waiting
	stopOnce sync.Once
}

func newGuard(s *Server, sess api.Session, user string, shell, say io.Writer) *guard {
	return &guard{s: s, sess: sess, user: user, shell: shell, say: say, poll: time.Second, stop: make(chan struct{})}
}

// giveUp stops waiting for an approval, when the user ends the shell.
func (g *guard) giveUp() { g.stopOnce.Do(func() { close(g.stop) }) }

// write takes input as it arrives and passes on each complete line that may run.
func (g *guard) write(ctx context.Context, data []byte) error {
	g.buf = append(g.buf, data...)
	for {
		i := bytes.IndexByte(g.buf, '\n')
		if i < 0 {
			if len(g.buf) > maxLine {
				g.buf = nil
				g.tell("🚫 ostiara: line longer than %d KiB dropped, not run", maxLine>>10)
			}
			return nil
		}
		line := append([]byte(nil), g.buf[:i+1]...)
		g.buf = g.buf[i+1:]
		if err := g.line(ctx, line); err != nil {
			return err
		}
	}
}

// close checks a last line that has no newline, as the shell would still run it.
func (g *guard) close(ctx context.Context) error {
	if len(g.buf) == 0 {
		return nil
	}
	line := append(g.buf, '\n')
	g.buf = nil
	return g.line(ctx, line)
}

func (g *guard) line(ctx context.Context, line []byte) error {
	text := strings.TrimRight(string(line), "\r\n")
	if strings.TrimSpace(text) == "" {
		_, err := g.shell.Write(line)
		return err
	}
	e := audit.ForSession(audit.CommandAllowed, g.sess)
	e.Actor, e.Command = g.user, []string{text}
	e.Approver, e.Approvers, e.Required = "", nil, 0 // only someone who decided this line
	pol := g.s.rule(g.sess.Namespace)
	rule := pol.CheckCommand(text)
	var why string
	switch {
	case rule != nil && rule.Action == policy.CommandDeny:
		e.Kind, e.Rule = audit.CommandDenied, rule.Reason
		g.s.record(e)
		g.tell("🚫 ostiara: not run here: %s", rule.Reason)
		return nil
	case rule != nil:
		e.Rule, why = rule.Reason, rule.Reason
	case pol.Classify:
		why = g.classify(ctx, text, &e)
	}
	switch {
	case why == "":
		if g.s.record(e) != nil {
			g.tell("🚫 ostiara: not run: the audit log is unavailable")
			return nil
		}
	default:
		approver, err := g.ask(ctx, text, why)
		e.Approver = approver
		if err != nil {
			e.Kind, e.Error = audit.CommandDenied, err.Error()
			g.s.record(e)
			g.tell("⛔ ostiara: not run: %v", err)
			return nil
		}
		e.Kind = audit.CommandApproved
		if g.s.record(e) != nil {
			g.tell("🚫 ostiara: not run: the audit log is unavailable")
			return nil
		}
		g.tell("✅ ostiara: %s approved it; running", approver)
	}
	g.remember(text)
	_, err := g.shell.Write(line)
	return err
}

// classify asks the classifier about a line the rules allowed. It returns why the line needs
// another approval, or "" to run it, and notes the answer on e.
func (g *guard) classify(ctx context.Context, text string, e *audit.Event) string {
	c := g.s.classifier
	if c == nil {
		e.ClassifierError = "no classifier is configured"
		return g.noAnswer()
	}
	e.Classifier = c.Name()
	cctx, cancel := context.WithTimeout(ctx, g.s.classifyTimeout)
	defer cancel()
	v, err := c.Classify(cctx, classify.Input{
		Command: text, Reason: g.sess.Reason, User: g.user,
		Namespace: g.sess.Namespace, Pod: g.sess.Pod, Container: g.sess.Container, History: g.seen,
	})
	if err != nil {
		e.ClassifierError = err.Error()
		g.s.log.Warn("classifier gave no answer", "session", g.sess.ID, "classifier", c.Name(), "err", err)
		return g.noAnswer()
	}
	e.Score, e.Assessment = &v.Score, v.Reason
	if !v.Risky {
		return ""
	}
	return "classifier: " + v.Reason
}

// noAnswer applies the fallback for a classifier that is missing, down or slow.
func (g *guard) noAnswer() string {
	if g.s.classifyFailOpen {
		return ""
	}
	return "the classifier couldn't check it"
}

// remember keeps the last few lines that ran, for context.
func (g *guard) remember(text string) {
	g.seen = append(g.seen, text)
	if len(g.seen) > classify.MaxHistory {
		g.seen = g.seen[len(g.seen)-classify.MaxHistory:]
	}
}

// ask holds a flagged line as its own session, so the usual approvers, rules, chat buttons and
// audit apply, and waits for a decision.
func (g *guard) ask(ctx context.Context, text, why string) (string, error) {
	child, err := g.s.store.CreateWith(g.user, api.CreateSessionRequest{
		Kind: api.KindCommand, Namespace: g.sess.Namespace, Pod: g.sess.Pod, Container: g.sess.Container,
		Command: []string{text}, Reason: g.sess.Reason, Parent: g.sess.ID, Flag: why,
	}, 1)
	if err != nil {
		return "", fmt.Errorf("couldn't ask for approval: %w", err)
	}
	e := audit.ForSession(audit.Requested, child)
	e.Actor = g.user
	g.s.record(e)
	g.s.announce(notify.Requested, child)
	g.tell("⏸️  ostiara: this needs another approval (%s). Waiting up to %s (Ctrl-D gives up); a teammate can run:\n     ostiara approve %s",
		why, CommandWait, child.ID)

	tick := time.NewTicker(g.poll)
	defer tick.Stop()
	deadline := time.After(CommandWait)
	for {
		select {
		case <-ctx.Done():
			g.withdraw(child.ID)
			return "", errors.New("the shell closed while waiting")
		case <-g.stop:
			g.withdraw(child.ID)
			return "", errors.New("you ended the shell while it waited")
		case <-deadline:
			g.withdraw(child.ID)
			return "", fmt.Errorf("no approval within %s", CommandWait)
		case <-tick.C:
		}
		cur, err := g.s.store.Get(child.ID)
		if err != nil {
			continue // the store is shared; ride out a blip
		}
		switch cur.Status {
		case api.StatusApproved, api.StatusUsed:
			g.s.store.update(child.ID, func(s *api.Session) error { s.Status = api.StatusUsed; return nil })
			return cur.Approver, nil
		case api.StatusDenied:
			return cur.Approver, fmt.Errorf("%s denied it", cur.Approver)
		case api.StatusExpired:
			return "", errors.New("the approval request expired")
		}
	}
}

// withdraw ends a request nobody answered, so a late click can't approve it.
func (g *guard) withdraw(id string) {
	g.s.store.update(id, func(s *api.Session) error {
		if s.Status == api.StatusPending {
			s.Status, s.DecidedAt = api.StatusExpired, g.s.store.now()
		}
		return nil
	})
}

func (g *guard) tell(format string, args ...any) {
	fmt.Fprintf(g.say, format+"\n", args...)
}

// checkInitial applies command rules to what a guarded session starts with, unless it's just a
// shell: deny refuses the request, approve flags it for the approver.
func checkInitial(rule policy.Rule, command []string) (deny, flag string) {
	if len(command) == 1 && isShell(command[0]) {
		return "", ""
	}
	c := rule.CheckCommand(strings.Join(command, " "))
	switch {
	case c == nil:
		return "", ""
	case c.Action == policy.CommandDeny:
		return c.Reason, ""
	default:
		return "", c.Reason
	}
}

func isShell(name string) bool {
	switch name[strings.LastIndex(name, "/")+1:] {
	case "sh", "bash", "ash", "dash", "zsh", "ksh":
		return true
	}
	return false
}

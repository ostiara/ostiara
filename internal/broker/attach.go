package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"k8s.io/client-go/tools/remotecommand"
	utilexec "k8s.io/client-go/util/exec"

	"github.com/ostiara/ostiara/internal/actions"
	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/kube"
	"github.com/ostiara/ostiara/internal/recording"
	"github.com/ostiara/ostiara/internal/wire"
)

// attach proxies an approved session: CLI ⇄ WebSocket ⇄ broker ⇄ exec ⇄ container.
func (s *Server) attach(w http.ResponseWriter, r *http.Request) {
	if !upgrader.CheckOrigin(r) {
		writeError(w, http.StatusForbidden, "attach is only for the ostiara CLI, not browsers")
		return // before Claim, so a refused attempt doesn't use up the approval
	}
	user, ok := s.requireUser(w, r)
	if !ok {
		return
	}
	if cur, err := s.store.Get(r.PathValue("id")); err == nil && cur.Action == "" && !cur.Guarded && s.rule(cur.Namespace).Guarded() {
		writeError(w, http.StatusConflict, "shells in "+cur.Namespace+" became guarded after this was approved: ask again")
		return // before Claim, so the approval isn't used up
	}
	sess, err := s.store.Claim(r.PathValue("id"), user)
	if err != nil {
		s.recordRefusal(r.PathValue("id"), user, "", err)
		writeStoreError(w, err)
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.log.Warn("websocket upgrade failed", "id", sess.ID, "err", err)
		return
	}
	conn := wire.New(ws)
	defer conn.Close()

	s.streams.Add(1)
	defer s.streams.Add(-1)

	// Cancelled when the CLI disconnects, or a broker shutdown runs out of time.
	ctx, cancel := context.WithCancel(s.streamCtx)
	defer cancel()

	// Recording starts before anything reaches the pod; without one, there's no session.
	var rec *recording.Recorder
	if s.recordings != nil {
		title := fmt.Sprintf("ostiara %s: %s on %s/%s", sess.ID, sess.Requester, sess.Namespace, sess.Pod)
		rec, err = s.recordings.Create(sess.ID, title, time.Now())
		if err != nil {
			s.log.Error("session recording unavailable", "id", sess.ID, "err", err)
			_ = conn.SendJSON(wire.ChanExit, wire.Exit{Code: 1, Error: "session recording unavailable; refusing an unrecorded session"})
			return
		}
	}

	stdinR, stdinW := io.Pipe()
	sizes := newSizeQueue()

	stdout, stderr := conn.Writer(wire.ChanStdout), conn.Writer(wire.ChanStderr)
	if rec != nil {
		stdout, stderr = recording.Tee(stdout, rec.Output), recording.Tee(stderr, rec.Output)
	}
	// Redact before recording and sending, so neither the screen nor the recording sees secrets.
	var redactors []*actions.LineRedactor
	if sess.Redact == actions.RedactEnv {
		out, errOut := actions.EnvRedactor(stdout), actions.EnvRedactor(stderr)
		redactors = append(redactors, out, errOut)
		stdout, stderr = out, errOut
	}
	var g *guard
	lines := make(chan []byte, 64)
	var once sync.Once
	closeLines := func() { once.Do(func() { close(lines) }) }
	if sess.Guarded {
		g = newGuard(s, sess, user, stdinW, stderr)
		go func() {
			defer stdinW.Close()
			for data := range lines {
				if g.write(ctx, data) != nil {
					cancel()
					return
				}
			}
			if g.close(ctx) != nil {
				cancel()
			}
		}()
	}

	// Read loop: route incoming messages by channel.
	go func() {
		defer cancel()
		defer sizes.close()
		defer closeLines()
		if g == nil {
			defer stdinW.Close()
		}
		for {
			channel, data, err := conn.Receive()
			if err != nil {
				return
			}
			switch channel {
			case wire.ChanStdin:
				if rec != nil && s.recordInput {
					rec.Input(data)
				}
				if g != nil {
					select {
					case lines <- append([]byte(nil), data...):
					case <-ctx.Done():
						return
					}
					continue
				}
				if _, err := stdinW.Write(data); err != nil {
					return
				}
			case wire.ChanStdinClose:
				if g != nil {
					g.giveUp()
					closeLines()
					continue
				}
				stdinW.Close()
			case wire.ChanResize:
				var sz wire.Resize
				if json.Unmarshal(data, &sz) == nil {
					sizes.push(remotecommand.TerminalSize{Width: sz.Width, Height: sz.Height})
					if rec != nil {
						rec.Resize(sz.Width, sz.Height)
					}
				}
			}
		}
	}()

	streams := kube.Streams{
		Stdin:  stdinR,
		Stdout: stdout,
	}
	if sess.TTY {
		streams.SizeQueue = sizes
	} else {
		streams.Stderr = stderr
	}

	attached := audit.ForSession(audit.Attached, sess)
	attached.Actor = user
	if err := s.record(attached); err != nil {
		_ = conn.SendJSON(wire.ChanExit, wire.Exit{Code: 1, Error: "audit log unavailable; refusing to open an unlogged session"})
		return
	}
	command, ended := s.traceShell(sess, user)
	start := time.Now()

	err = kube.Stream(ctx, s.clientset, s.config, kube.Target{
		Namespace: sess.Namespace,
		Pod:       sess.Pod,
		Container: sess.Container,
		Command:   command,
		TTY:       sess.TTY,
	}, streams)
	ended()

	for _, r := range redactors {
		r.Flush()
	}

	// Report the exit code back to the CLI.
	var exit wire.Exit
	var exitErr utilexec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		exit.Code = exitErr.ExitStatus()
	case s.streamCtx.Err() != nil:
		exit.Code = 1
		exit.Error = "the broker replica was shutting down and couldn't wait longer; ask for a new session"
	default:
		exit.Code = 1
		exit.Error = err.Error()
	}

	end := audit.ForSession(audit.Ended, sess)
	end.Actor = user
	end.ExitCode = &exit.Code
	end.Duration = time.Since(start).Round(time.Millisecond).String()
	end.Error = exit.Error
	if rec != nil {
		result, err := rec.Close()
		if err != nil {
			s.log.Error("session recording incomplete", "id", sess.ID, "err", err)
		}
		end.Recording = &result
	}
	s.record(end)
	if rec != nil && s.recordings.Bucket != nil {
		go s.ship(sess.ID)
	}
	_ = conn.SendJSON(wire.ChanExit, exit)
}

// sizeQueue hands terminal sizes to the exec stream, keeping only the newest.
type sizeQueue struct {
	mu     sync.Mutex
	ch     chan remotecommand.TerminalSize
	closed bool
}

func newSizeQueue() *sizeQueue {
	return &sizeQueue{ch: make(chan remotecommand.TerminalSize, 1)}
}

func (q *sizeQueue) push(size remotecommand.TerminalSize) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	select {
	case <-q.ch: // drop a stale size
	default:
	}
	q.ch <- size
}

func (q *sizeQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		close(q.ch)
	}
}

// Next implements remotecommand.TerminalSizeQueue.
func (q *sizeQueue) Next() *remotecommand.TerminalSize {
	size, ok := <-q.ch
	if !ok {
		return nil
	}
	return &size
}

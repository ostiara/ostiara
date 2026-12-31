package broker

import (
	"context"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/trace"
)

// WithTracing records what each shell actually runs in the audit log, from Tetragon's events.
func (s *Server) WithTracing(t *trace.Tetragon) *Server {
	s.tracer = t
	return s
}

// traceShell starts following a session. It returns the command to run in its place, and what
// to call once the shell has ended; late events are still recorded after that.
func (s *Server) traceShell(sess api.Session, user string) (command []string, ended func()) {
	if s.tracer == nil {
		return sess.Command, func() {}
	}
	record := func(e audit.Event) {
		e.Actor = user
		if err := s.record(e); err != nil {
			s.log.Error("a traced command isn't in the audit log", "id", sess.ID, "err", err)
		}
	}
	incomplete := func(why string) {
		e := audit.ForSession(audit.RanIncomplete, sess)
		e.Error = why
		record(e)
	}
	command, marker := trace.Mark(sess.Command)
	if marker == "" {
		if sess.Action == "" {
			incomplete("not started with a shell ostiara can trace, so only its own command is recorded")
		}
		return command, func() {}
	}
	done := make(chan struct{})
	s.traces.Add(1)
	go func() {
		defer s.traces.Add(-1)
		// Outlives the attach: only a broker that's stopping cuts it short.
		ctx, cancel := context.WithCancel(s.streamCtx)
		defer cancel()
		s.tracer.Follow(ctx, trace.Target{Namespace: sess.Namespace, Pod: sess.Pod, Container: sess.Container, Marker: marker}, done,
			func(c trace.Command) {
				e := audit.ForSession(audit.CommandRan, sess)
				e.Command, e.StartedAt, e.Depth = []string{c.Command}, &c.Started, c.Depth
				record(e)
			}, incomplete)
	}()
	return command, func() { close(done) }
}

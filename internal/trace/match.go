// Package trace works out what a shell actually ran from Tetragon's process events.
package trace

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	markPrefix = "ostiara-session="

	settle   = 35 * time.Second // Tetragon holds an event back up to 30s to complete it
	maxNodes = 50_000           // processes kept per shell
	maxRan   = 5_000            // commands recorded per shell
)

var markArg = regexp.MustCompile(markPrefix + `([A-Z2-7]{26})(?:\s|$)`)

// Target is the shell being traced.
type Target struct {
	Namespace string
	Pod       string
	Container string // empty: any
	Marker    string // on the shell's first process, see Mark
}

// Command is one program the shell started, itself or through others.
type Command struct {
	Started time.Time
	Command string
	Depth   int // 0: the shell itself, 1: what it started, and so on
}

type process struct {
	ExecID     string    `json:"exec_id"`
	ParentID   string    `json:"parent_exec_id"`
	PID        uint32    `json:"pid"`
	Binary     string    `json:"binary"`
	Arguments  string    `json:"arguments"`
	Flags      string    `json:"flags"`
	StartTime  time.Time `json:"start_time"`
	InInitTree bool      `json:"in_init_tree"`
	Pod        *struct {
		Namespace string                `json:"namespace"`
		Name      string                `json:"name"`
		Container struct{ Name string } `json:"container"`
	} `json:"pod"`
}

type processEvent struct {
	Process process  `json:"process"`
	Parent  *process `json:"parent"`
	Event   string   `json:"event"`
	Args    []struct {
		Uint *uint32 `json:"uint_arg"`
	} `json:"args"`
}

type tetragonEvent struct {
	Time       time.Time     `json:"time"`
	Exec       *processEvent `json:"process_exec"`
	Exit       *processEvent `json:"process_exit"`
	Tracepoint *processEvent `json:"process_tracepoint"`
}

type node struct {
	pid    uint32
	parent string
	start  time.Time
}

type fork struct {
	at     time.Time
	parent string // empty: the PID's process exited
}

type pendingExec struct {
	process
	seen time.Time
}

// matcher ties processes to one shell. Tetragon names a process's parent as of its start, so a
// command whose parent already exited looks like nobody's; the forks say who really started it.
type matcher struct {
	target  Target
	nodes   map[string]node
	forks   map[uint32][]fork
	owned   map[string]int    // exec ID → depth
	names   map[string]string // exec ID → command, for the shell's own
	started map[string]bool   // exec events already taken, since a reconnect repeats some
	pending []pendingExec

	root     bool // the shell's first process was seen
	ran      int
	children bool // it started something, so there must have been a fork
	sawFork  bool
	full     string // why it stopped taking events
}

func newMatcher(t Target) *matcher {
	return &matcher{target: t, nodes: map[string]node{}, forks: map[uint32][]fork{}, owned: map[string]int{},
		names: map[string]string{}, started: map[string]bool{}}
}

func (m *matcher) link(p *process) {
	if p == nil || p.ExecID == "" {
		return
	}
	if _, ok := m.nodes[p.ExecID]; !ok {
		m.nodes[p.ExecID] = node{p.PID, p.ParentID, p.StartTime}
	}
}

// add takes one line of Tetragon's export; other pods' lines are skipped.
func (m *matcher) add(line []byte, now time.Time) {
	if m.full != "" || !bytes.Contains(line, []byte(m.target.Pod)) {
		return
	}
	var e tetragonEvent
	if json.Unmarshal(line, &e) != nil {
		return
	}
	ev := e.Exec
	if ev == nil {
		ev = e.Exit
	}
	if ev == nil {
		ev = e.Tracepoint
	}
	if ev == nil {
		return
	}
	p := ev.Process
	if p.Pod == nil || p.Pod.Namespace != m.target.Namespace || p.Pod.Name != m.target.Pod || p.InInitTree {
		return
	}
	if len(m.nodes)+len(m.forks) > maxNodes {
		m.full = "too many processes ran in the pod"
		return
	}
	m.link(&p)
	m.link(ev.Parent)
	switch {
	case e.Exec != nil:
		if !m.started[p.ExecID] {
			m.started[p.ExecID] = true
			m.pending = append(m.pending, pendingExec{p, now})
		}
	case e.Exit != nil:
		m.forks[p.PID] = append(m.forks[p.PID], fork{at: e.Time}) // the PID is free for another process
	case ev.Event == "sched_process_fork" && len(ev.Args) == 2 && ev.Args[1].Uint != nil:
		m.sawFork = true
		child := *ev.Args[1].Uint
		m.forks[child] = append(m.forks[child], fork{e.Time, p.ExecID})
	}
}

// forkedBy is the process that forked pid, as of at.
func (m *matcher) forkedBy(pid uint32, at time.Time) string {
	var last fork
	for _, f := range m.forks[pid] {
		limit := at
		if f.parent != "" {
			limit = at.Add(time.Millisecond) // the fork's own timestamp can trail slightly
		}
		if !f.at.After(limit) && f.at.After(last.at) {
			last = f
		}
	}
	return last.parent
}

// depth says how far below the shell a process is, or false if it isn't the shell's.
func (m *matcher) depth(id string) (int, bool) {
	seen := map[string]bool{"": true}
	for next := []string{id}; len(next) > 0; {
		id, next = next[0], next[1:]
		if d, ok := m.owned[id]; ok {
			return d, true
		}
		n, ok := m.nodes[id]
		if !ok || seen[id] {
			continue
		}
		seen[id] = true
		if m.nodes[n.parent].pid != n.pid { // otherwise exec'd in place: the fork came before its parent
			next = append(next, m.forkedBy(n.pid, n.start))
		}
		next = append(next, n.parent)
	}
	return 0, false
}

func (m *matcher) isRoot(p process) bool {
	mark := markArg.FindStringSubmatch(p.Arguments)
	return !m.root && mark != nil && mark[1] == m.target.Marker &&
		(m.target.Container == "" || m.target.Container == p.Pod.Container.Name)
}

// collect returns the commands that can now be tied to the shell, oldest first. The rest wait
// for late events, and are given up as someone else's after settle.
func (m *matcher) collect(now time.Time) []Command {
	slices.SortStableFunc(m.pending, func(a, b pendingExec) int { return a.StartTime.Compare(b.StartTime) })
	var out []Command
	var wait []pendingExec
	for _, p := range m.pending {
		if m.isRoot(p.process) {
			m.root = true
			m.owned[p.ExecID] = -1 // the wrapper; the shell itself comes next
			continue
		}
		d, ok := m.depth(p.ExecID)
		if !ok {
			if now.Sub(p.seen) < settle {
				wait = append(wait, p)
			}
			continue
		}
		m.owned[p.ExecID] = d + 1
		m.children = m.children || d >= 0
		if m.ran++; m.ran > maxRan {
			m.full = "the shell started too many commands"
			break
		}
		command := strings.TrimSpace(p.Binary + " " + p.Arguments)
		if strings.Contains(p.Flags, "truncArgs") {
			command += " …"
		}
		m.names[p.ExecID] = command
		out = append(out, Command{Started: p.StartTime, Command: command, Depth: d + 1})
	}
	m.pending = wait
	return out
}

// running lists what the shell started that hasn't exited.
func (m *matcher) running() []string {
	last := map[uint32]string{}
	for id := range m.owned {
		n := m.nodes[id]
		if cur, ok := last[n.pid]; !ok || n.start.After(m.nodes[cur].start) {
			last[n.pid] = id
		}
	}
	var out []string
	for pid, id := range last {
		exited := slices.ContainsFunc(m.forks[pid], func(f fork) bool { return f.parent == "" && !f.at.Before(m.nodes[id].start) })
		if !exited {
			out = append(out, m.names[id])
		}
	}
	slices.Sort(out)
	return out
}

// gaps says what may be missing, once the shell has ended and late events are in.
func (m *matcher) gaps() []string {
	var out []string
	if m.full != "" {
		out = append(out, m.full+"; the rest isn't recorded")
	} else if !m.root {
		return []string{"the shell didn't show up in Tetragon's events, so nothing it ran is recorded"}
	}
	if still := m.running(); m.full == "" && len(still) > 0 {
		out = append(out, fmt.Sprintf("%d still running after the shell ended, or their exit was missed; what they start from now on isn't recorded: %s", len(still), strings.Join(still[:min(len(still), 5)], ", ")))
	}
	if m.children && !m.sawFork {
		out = append(out, "Tetragon isn't reporting forks (is its policy ostiara-forks installed?), so commands sent to the background may be missing")
	}
	return out
}

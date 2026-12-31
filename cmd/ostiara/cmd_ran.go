package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ostiara/ostiara/internal/audit"
)

// printable escapes control characters, so a logged command can't redraw the reader's terminal.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strconv.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
		}
	}
	return b.String()
}

// runAuditRan shows what was typed in each shell next to what it really ran.
func runAuditRan(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit ran", flag.ContinueOnError)
	session := fs.String("session", "", "only this session")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: ostiara audit ran [-session ID] FILE")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()

	type line struct {
		at   time.Time
		text string
	}
	type shell struct {
		title  string
		lines  []line
		gaps   []string
		traced bool
	}
	shells := map[string]*shell{}
	var order []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var e audit.Event
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Stream != audit.Stream || *session != "" && e.Session != *session {
			continue
		}
		sh := shells[e.Session]
		if sh == nil {
			sh = &shell{}
			shells[e.Session] = sh
			order = append(order, e.Session)
		}
		command := strings.Join(e.Command, " ")
		switch e.Kind {
		case audit.Attached:
			sh.title = fmt.Sprintf("%s on %s/%s  %q", e.Requester, e.Namespace, e.Pod, e.Reason)
		case audit.CommandAllowed, audit.CommandApproved:
			sh.lines = append(sh.lines, line{e.Time, "typed  " + command})
		case audit.CommandDenied:
			sh.lines = append(sh.lines, line{e.Time, "typed  " + command + "   (not run)"})
		case audit.CommandRan:
			sh.traced = true
			if e.StartedAt != nil {
				sh.lines = append(sh.lines, line{*e.StartedAt, "  ran  " + strings.Repeat("  ", e.Depth) + command})
			}
		case audit.RanIncomplete:
			sh.traced = true
			sh.gaps = append(sh.gaps, e.Error)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	found := false
	for _, id := range order {
		sh := shells[id]
		if !sh.traced {
			continue
		}
		found = true
		fmt.Fprintf(out, "session %s  %s\n", id, sh.title)
		slices.SortStableFunc(sh.lines, func(a, b line) int { return a.at.Compare(b.at) })
		for _, l := range sh.lines {
			fmt.Fprintf(out, "  %s  %s\n", l.at.UTC().Format("15:04:05.000"), printable(l.text))
		}
		for _, g := range sh.gaps {
			fmt.Fprintf(out, "  ⚠️  incomplete: %s\n", printable(g))
		}
	}
	if !found {
		return errors.New("no traced shells in this log; the broker records what shells run with -tetragon-namespace")
	}
	return nil
}

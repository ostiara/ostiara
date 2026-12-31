package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditRan(t *testing.T) {
	log := filepath.Join(t.TempDir(), "audit.log")
	lines := []string{
		`{"stream":"ostiara.audit","event":"session.attached","session":"s1","requester":"alice","namespace":"demo","pod":"web","reason":"INC-1","time":"2026-12-30T10:00:00Z"}`,
		`{"stream":"ostiara.audit","event":"command.allowed","session":"s1","command":["sh x.sh"],"time":"2026-12-30T10:00:01Z"}`,
		`{"stream":"ostiara.audit","event":"command.ran","session":"s1","command":["/bin/rm -rf /data \u001b[2J"],"depth":2,"startedAt":"2026-12-30T10:00:03Z","time":"2026-12-30T10:00:09Z"}`,
		`{"stream":"ostiara.audit","event":"command.ran","session":"s1","command":["/bin/sh x.sh"],"depth":1,"startedAt":"2026-12-30T10:00:02Z","time":"2026-12-30T10:00:09Z"}`,
		`{"stream":"ostiara.audit","event":"command.ran_incomplete","session":"s1","error":"1 still running","time":"2026-12-30T10:00:40Z"}`,
		`{"stream":"ostiara.audit","event":"session.attached","session":"s2","requester":"bob","time":"2026-12-30T10:00:00Z"}`,
	}
	if err := os.WriteFile(log, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runAuditRan([]string{log}, &out); err != nil {
		t.Fatal(err)
	}
	want := `session s1  alice on demo/web  "INC-1"
  10:00:01.000  typed  sh x.sh
  10:00:02.000    ran    /bin/sh x.sh
  10:00:03.000    ran      /bin/rm -rf /data \x1b[2J
  ⚠️  incomplete: 1 still running
`
	if out.String() != want {
		t.Fatalf("got\n%s\nwant\n%s", out.String(), want)
	}
	if err := runAuditRan([]string{"-session", "s2", log}, &out); err == nil {
		t.Fatal("an untraced session: want an error")
	}
}

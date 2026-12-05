package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func TestIntroEndsOnTheWordmark(t *testing.T) {
	var b strings.Builder
	playIntro(&b, introStyle{color: true, trueColor: true, sleep: func(time.Duration) {}}, "v1.2.3")
	out := b.String()
	if !strings.HasSuffix(out, "\x1b[?25h") {
		t.Fatal("the cursor must be shown again at the end")
	}
	lines := strings.Split(ansi.ReplaceAllString(out, ""), "\n")
	at := -1
	for i, l := range lines {
		if strings.Contains(l, tagline) {
			at = i
		}
	}
	if at < 8 || !strings.Contains(lines[at], "v1.2.3") {
		t.Fatalf("want the tagline with the version below the wordmark, got:\n%s", strings.Join(lines, "\n"))
	}
	for r, row := range introRows {
		want := introPad + strings.ReplaceAll(strings.ReplaceAll(row, "#", "█"), ".", " ")
		if got := strings.TrimPrefix(lines[at-7+r], "\r"); got != want {
			t.Fatalf("final wordmark row %d = %q, want %q", r, got, want)
		}
	}
}

func TestIntroWithoutColorIsOneFrame(t *testing.T) {
	var b strings.Builder
	playIntro(&b, introStyle{sleep: func(time.Duration) { t.Fatal("no animation without colour") }}, "")
	if strings.Contains(b.String(), "\x1b[38") || strings.Count(b.String(), "\x1b[6A") != 0 {
		t.Fatalf("NO_COLOR output should be plain and drawn once:\n%q", b.String())
	}
}

func TestIntroSkippedOffTerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if introWanted(f) {
		t.Fatal("a file isn't a terminal: no intro")
	}
}

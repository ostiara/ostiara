package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"golang.org/x/term"
)

const tagline = "the doorkeeper for your Kubernetes pods"

// glyphs is the wordmark's pixel font: '#' is filled.
var glyphs = map[rune][6]string{
	'o': {"......", ".####.", "##..##", "##..##", "##..##", ".####."},
	's': {"......", ".#####", "##....", ".####.", "....##", "#####."},
	't': {".##...", "#####.", ".##...", ".##...", ".##.##", "..###."},
	'i': {"##", "..", "##", "##", "##", "##"},
	'a': {"......", ".####.", "....##", ".#####", "##..##", ".#####"},
	'r': {"......", "##.##.", "###.##", "##....", "##....", "##...."},
}

type rgb struct{ r, g, b int }

var (
	gradFrom  = rgb{34, 211, 238}
	gradTo    = rgb{167, 139, 250}
	doorFill  = rgb{100, 116, 139}
	doorPlank = rgb{71, 85, 105}
	doorEdge  = rgb{203, 213, 225}
	handle    = rgb{251, 191, 36}
	dimText   = rgb{156, 163, 175}
	white     = rgb{255, 255, 255}
	introPad  = "  "
	introRows = wordmarkRows()
)

// wordmarkRows lays out "ostiara" in the pixel font, one string per row.
func wordmarkRows() []string {
	rows := make([]string, 6)
	for r := range rows {
		var parts []string
		for _, c := range "ostiara" {
			parts = append(parts, glyphs[c][r])
		}
		rows[r] = strings.Join(parts, ".")
	}
	return rows
}

// introStyle says how to draw: colours, and how to wait between frames.
type introStyle struct {
	color, trueColor bool
	sleep            func(time.Duration)
}

// introWanted is true only when a person is watching a terminal that can animate.
func introWanted(f *os.File) bool {
	if os.Getenv("OSTIARA_NO_INTRO") != "" || os.Getenv("CI") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	if runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == "" {
		return false
	}
	fd := int(f.Fd())
	if !term.IsTerminal(fd) {
		return false
	}
	w, _, err := term.GetSize(fd)
	return err == nil && w >= len(introRows[0])+len(introPad)
}

// showIntro plays the intro on stdout if someone is watching.
func showIntro(subtitle string) {
	if !introWanted(os.Stdout) {
		return
	}
	style := introStyle{
		color:     os.Getenv("NO_COLOR") == "",
		trueColor: strings.Contains(os.Getenv("COLORTERM"), "truecolor") || strings.Contains(os.Getenv("COLORTERM"), "24bit"),
		sleep:     time.Sleep,
	}
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt)
	defer signal.Stop(interrupted)
	go func() {
		if _, ok := <-interrupted; ok {
			fmt.Print("\x1b[0m\x1b[?25h\n")
			os.Exit(130)
		}
	}()
	playIntro(os.Stdout, style, subtitle)
}

// playIntro draws the doors opening on the wordmark, a light sweeping across it, then the tagline.
func playIntro(w io.Writer, s introStyle, subtitle string) {
	width := len(introRows[0])
	io.WriteString(w, "\x1b[?25l\n")
	defer io.WriteString(w, "\x1b[0m\x1b[?25h")
	all := func(int) bool { return true }
	if !s.color {
		s.sleep = func(time.Duration) {}
		frame(w, s, false, all, -100, 0, handle)
	} else {
		half := width/2 + 1
		doors := func(gap int, h rgb) {
			frame(w, s, true, func(x int) bool { return x >= width/2-gap && x < width/2+gap }, -100, gap, h)
		}
		frame(w, s, false, func(int) bool { return false }, -100, 0, handle)
		s.sleep(350 * time.Millisecond)
		doors(0, white)
		s.sleep(120 * time.Millisecond)
		const steps = 20
		for i := 1; i <= steps; i++ {
			t := 1 - float64(i)/steps
			doors(int(float64(half)*(1-t*t*t)+0.5), handle)
			s.sleep(35 * time.Millisecond)
		}
		s.sleep(80 * time.Millisecond)
		for light := -4; light <= width+4; light += 3 {
			frame(w, s, true, all, light, 0, handle)
			s.sleep(16 * time.Millisecond)
		}
		frame(w, s, true, all, -100, 0, handle)
	}

	io.WriteString(w, "\n"+introPad+s.paint(dimText, ""))
	for _, c := range tagline {
		io.WriteString(w, string(c))
		s.sleep(7 * time.Millisecond)
	}
	if subtitle != "" {
		io.WriteString(w, s.paint(doorEdge, "  ·  "+subtitle))
	}
	io.WriteString(w, s.reset()+"\n\n")
}

// frame draws the wordmark once, with cells outside open() covered by two doors that have slid gap columns apart.
func frame(w io.Writer, s introStyle, redraw bool, open func(int) bool, light, gap int, h rgb) {
	var b strings.Builder
	if redraw {
		fmt.Fprintf(&b, "\x1b[%dA", len(introRows))
	}
	width := len(introRows[0])
	for y, row := range introRows {
		b.WriteString("\r" + introPad)
		for x, px := range row {
			switch {
			case !open(x):
				left := x < width/2
				inner := width/2 - 1 - x // columns from the left door's inner edge
				if !left {
					inner = x - width/2
				}
				inner -= gap
				switch {
				case inner == 0:
					b.WriteString(s.paint(doorEdge, "█"))
				case inner == 2 && (y == 2 || y == 3):
					b.WriteString(s.paint(h, "█"))
				case inner%5 == 4:
					b.WriteString(s.paint(doorPlank, "▒"))
				default:
					b.WriteString(s.paint(doorFill, "█"))
				}
			case px == '#':
				c := mix(gradFrom, gradTo, float64(x)/float64(width-1))
				if d := abs(x - light); d < 4 {
					c = mix(c, white, 0.85*float64(4-d)/4)
				}
				b.WriteString(s.paint(c, "█"))
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString(s.reset() + "\x1b[K\n")
	}
	io.WriteString(w, b.String())
}

// paint colours text, in 24-bit colour where the terminal has it, else the 256-colour cube.
func (s introStyle) paint(c rgb, text string) string {
	switch {
	case !s.color:
		return text
	case s.trueColor:
		return fmt.Sprintf("\x1b[38;2;%d;%d;%dm%s", c.r, c.g, c.b, text)
	default:
		cube := func(v int) int { return (v*5 + 127) / 255 }
		return fmt.Sprintf("\x1b[38;5;%dm%s", 16+36*cube(c.r)+6*cube(c.g)+cube(c.b), text)
	}
}

func (s introStyle) reset() string {
	if !s.color {
		return ""
	}
	return "\x1b[0m"
}

func mix(a, b rgb, t float64) rgb {
	m := func(x, y int) int { return x + int(float64(y-x)*t+0.5) }
	return rgb{m(a.r, b.r), m(a.g, b.g), m(a.b, b.b)}
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

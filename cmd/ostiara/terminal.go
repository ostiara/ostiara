package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"

	"github.com/ostiara/ostiara/internal/wire"
)

// runTerminal wires this terminal to a live session and returns the exit code.
func runTerminal(ctx context.Context, conn *wire.Conn, tty bool) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if tty {
		fd := int(os.Stdin.Fd())
		oldState, err := term.MakeRaw(fd)
		if err != nil {
			return 1, fmt.Errorf("setting terminal to raw mode: %w", err)
		}
		defer term.Restore(fd, oldState)
		go forwardResizes(ctx, conn, fd)
	}
	go forwardStdin(conn)

	for {
		channel, data, err := conn.Receive()
		if err != nil {
			return 1, fmt.Errorf("lost connection to the broker: %w", err)
		}
		switch channel {
		case wire.ChanStdout:
			os.Stdout.Write(data)
		case wire.ChanStderr:
			os.Stderr.Write(data)
		case wire.ChanExit:
			var exit wire.Exit
			if err := json.Unmarshal(data, &exit); err != nil {
				return 1, fmt.Errorf("bad exit message: %w", err)
			}
			if exit.Error != "" {
				return 1, errors.New(exit.Error)
			}
			return exit.Code, nil
		}
	}
}

func forwardStdin(conn *wire.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := os.Stdin.Read(buf)
		if n > 0 {
			if conn.Send(wire.ChanStdin, buf[:n]) != nil {
				return
			}
		}
		if err != nil {
			_ = conn.Send(wire.ChanStdinClose, nil) // lets `sh` / `cat` see end of input
			return
		}
	}
}

// forwardResizes sends the window size now and whenever it changes.
func forwardResizes(ctx context.Context, conn *wire.Conn, fd int) {
	changed := resizeEvents(ctx)
	var last wire.Resize
	for {
		if width, height, err := term.GetSize(fd); err == nil {
			if size := (wire.Resize{Width: uint16(width), Height: uint16(height)}); size != last {
				_ = conn.SendJSON(wire.ChanResize, size)
				last = size
			}
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return
		}
	}
}

// runGuarded edits each line here and sends it whole, so the broker can check it before the
// pod sees it. There's no terminal in the pod: full-screen programs and tab completion don't work.
func runGuarded(ctx context.Context, conn *wire.Conn, prompt string) (int, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		return 1, fmt.Errorf("setting terminal to raw mode: %w", err)
	}
	defer term.Restore(fd, oldState)

	t := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{os.Stdin, os.Stdout}, prompt)
	t.AutoCompleteCallback = func(_ string, _ int, key rune) (string, int, bool) {
		if key == 3 { // Ctrl-C clears the line, as in a shell
			return "", 0, true
		}
		return "", 0, false
	}
	go func() {
		changed := resizeEvents(ctx)
		for {
			if width, height, err := term.GetSize(fd); err == nil {
				t.SetSize(width, height)
			}
			select {
			case <-changed:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		for {
			line, err := t.ReadLine()
			if err != nil { // Ctrl-D on an empty line ends the shell
				_ = conn.Send(wire.ChanStdinClose, nil)
				return
			}
			if conn.Send(wire.ChanStdin, []byte(line+"\n")) != nil {
				return
			}
		}
	}()

	for {
		channel, data, err := conn.Receive()
		if err != nil {
			return 1, fmt.Errorf("lost connection to the broker: %w", err)
		}
		switch channel {
		case wire.ChanStdout, wire.ChanStderr:
			t.Write(data)
		case wire.ChanExit:
			var exit wire.Exit
			if err := json.Unmarshal(data, &exit); err != nil {
				return 1, fmt.Errorf("bad exit message: %w", err)
			}
			t.SetPrompt("")
			t.Write([]byte("\n"))
			if exit.Error != "" {
				return 1, errors.New(exit.Error)
			}
			return exit.Code, nil
		}
	}
}

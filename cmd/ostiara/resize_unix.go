//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// resizeEvents fires on every SIGWINCH, which macOS and Linux send when the window changes size.
func resizeEvents(ctx context.Context) <-chan struct{} {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGWINCH)
	out := make(chan struct{}, 1)
	go func() {
		defer signal.Stop(sig)
		for {
			select {
			case <-sig:
				select {
				case out <- struct{}{}:
				default:
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

package audit

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"
)

// CheckpointPrefix starts the name of every checkpoint the broker publishes.
const CheckpointPrefix = "ostiara-ckpt-"

// checkpointName matches ostiara-ckpt-<chain>-<seq>-<hash>.
var checkpointName = regexp.MustCompile(`^` + CheckpointPrefix + `([0-9a-f]{12})-([1-9][0-9]*)-([0-9a-f]{64})$`)

// Checkpoint says that line seq of chain had this hash, as recorded outside the broker.
type Checkpoint struct {
	Chain string
	Seq   int64
	Hash  string
	Time  time.Time
}

// CheckpointName encodes a checkpoint as a Kubernetes object name (at most 253 characters).
func CheckpointName(chain string, seq int64, hash string) string {
	return fmt.Sprintf("%s%s-%d-%s", CheckpointPrefix, chain, seq, hash)
}

func parseCheckpoint(name string) (Checkpoint, bool) {
	m := checkpointName.FindStringSubmatch(name)
	if m == nil {
		return Checkpoint{}, false
	}
	seq, err := strconv.ParseInt(m[2], 10, 64)
	if err != nil {
		return Checkpoint{}, false
	}
	return Checkpoint{Chain: m[1], Seq: seq, Hash: m[3]}, true
}

// Checkpointer publishes the log's head whenever it has moved since the last publish.
type Checkpointer struct {
	Log     *Log
	Publish func(ctx context.Context, name string) error // e.g. a dry-run create the API server audits
	last    int64
}

// Once publishes the current head if new lines were written since the last success.
func (c *Checkpointer) Once(ctx context.Context) (published bool, err error) {
	chain, seq, hash := c.Log.Head()
	if seq == 0 || seq == c.last {
		return false, nil
	}
	if err := c.Publish(ctx, CheckpointName(chain, seq, hash)); err != nil {
		return false, err
	}
	c.last = seq
	return true, nil
}

// Run publishes every interval until ctx ends, then once more so a clean shutdown leaves no
// unanchored lines. Failures go to report and are retried on the next tick.
func (c *Checkpointer) Run(ctx context.Context, every time.Duration, report func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if _, err := c.Once(ctx); err != nil {
				report(err)
			}
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if _, err := c.Once(final); err != nil {
				report(err)
			}
			cancel()
			return
		}
	}
}

// Checkpoints reads the checkpoints the broker published from the Kubernetes API audit log:
// successful creates of ostiara-ckpt-* leases by brokerUser. Checkpoints anyone else made are ignored.
func Checkpoints(k8sLog io.Reader, brokerUser string) ([]Checkpoint, error) {
	var out []Checkpoint
	err := eachK8sEvent(k8sLog, func(e k8sEvent) {
		if e.Verb != "create" || e.ObjectRef == nil || e.ObjectRef.Resource != "leases" || e.User.Username != brokerUser {
			return
		}
		if e.ResponseStatus != nil && e.ResponseStatus.Code >= 300 {
			return
		}
		if cp, ok := parseCheckpoint(e.ObjectRef.Name); ok {
			cp.Time = e.RequestReceivedTimestamp
			out = append(out, cp)
		}
	})
	return out, err
}

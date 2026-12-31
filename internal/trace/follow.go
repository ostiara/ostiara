package trace

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Tetragon reads process events from the logs of the Tetragon pod on a node.
type Tetragon struct {
	Client    kubernetes.Interface
	Namespace string
	Selector  string
	Container string

	settle time.Duration // tests only
	retry  time.Duration
}

// Follow reports what a shell runs until it ended and its late events are in, or ctx is done.
// ran gets each command, and incomplete each reason why some may be missing.
func (t Tetragon) Follow(ctx context.Context, target Target, ended <-chan struct{}, ran func(Command), incomplete func(string)) {
	if t.settle == 0 {
		t.settle = settle
	}
	if t.retry == 0 {
		t.retry = 2 * time.Second
	}
	readCtx, stop := context.WithCancel(ctx)
	defer stop()
	lines := make(chan []byte, 256)
	problems := make(chan string, 16)
	go t.read(readCtx, target, lines, problems)

	m := newMatcher(target)
	collect := func() {
		for _, c := range m.collect(time.Now()) {
			ran(c)
		}
	}
	tick := time.NewTicker(t.retry)
	defer tick.Stop()
	var done <-chan time.Time
	for {
		select {
		case line := <-lines:
			m.add(line, time.Now())
			continue
		case problem := <-problems:
			incomplete(problem)
			continue
		case <-ended:
			ended = nil
			done = time.After(t.settle)
			continue
		case <-tick.C:
			collect()
			if m.full == "" {
				continue
			}
		case <-done:
		case <-ctx.Done():
			incomplete("the broker stopped before the shell's last events were in")
		}
		collect()
		for _, gap := range m.gaps() {
			incomplete(gap)
		}
		return
	}
}

// read sends the node's Tetragon events, reconnecting when the log stream breaks.
func (t Tetragon) read(ctx context.Context, target Target, lines chan<- []byte, problems chan<- string) {
	since := time.Now().Add(-2 * time.Second)
	var last, reported string
	for ctx.Err() == nil {
		name, err := t.podFor(ctx, target)
		if err == nil {
			if last != "" && last != name {
				select {
				case problems <- "Tetragon restarted on the pod's node, so some commands may be missing":
				case <-ctx.Done():
				}
			}
			last = name
			err = t.stream(ctx, name, &since, lines)
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil && err.Error() != reported {
			reported = err.Error()
			select {
			case problems <- "can't read Tetragon's events: " + reported:
			default:
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(t.retry):
		}
	}
}

func (t Tetragon) podFor(ctx context.Context, target Target) (string, error) {
	pod, err := t.Client.CoreV1().Pods(target.Namespace).Get(ctx, target.Pod, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	list, err := t.Client.CoreV1().Pods(t.Namespace).List(ctx, metav1.ListOptions{LabelSelector: t.Selector})
	if err != nil {
		return "", err
	}
	for _, p := range list.Items {
		if p.Spec.NodeName == pod.Spec.NodeName && p.DeletionTimestamp == nil {
			return p.Name, nil
		}
	}
	return "", fmt.Errorf("no Tetragon pod (%s in namespace %s) on node %s", t.Selector, t.Namespace, pod.Spec.NodeName)
}

// stream follows one pod's log; since moves forward so a reconnect picks up where it broke.
func (t Tetragon) stream(ctx context.Context, name string, since *time.Time, lines chan<- []byte) error {
	from := metav1.NewTime(*since)
	body, err := t.Client.CoreV1().Pods(t.Namespace).GetLogs(name, &corev1.PodLogOptions{
		Container: t.Container, Follow: true, SinceTime: &from,
	}).Stream(ctx)
	if err != nil {
		return err
	}
	defer body.Close()
	r := bufio.NewReaderSize(body, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			*since = time.Now().Add(-5 * time.Second)
			select {
			case lines <- line:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

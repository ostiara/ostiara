package main

import (
	"context"
	"log/slog"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"github.com/ostiara/ostiara/internal/audit"
	"github.com/ostiara/ostiara/internal/broker"
	"github.com/ostiara/ostiara/internal/kube"
	"github.com/ostiara/ostiara/internal/notify"
	"github.com/ostiara/ostiara/internal/protect"
)

// watchProtection reports changes to ostiara's protection from one replica at a time, chosen
// by a lease, so each change is posted once.
func watchProtection(ctx context.Context, logger *slog.Logger, clientset kubernetes.Interface, replica string,
	auditLog *audit.Log, notifier *notify.Dispatcher) {
	ns := kube.OwnNamespace("ostiara-system")
	if replica == "" {
		replica = "ostiara-broker"
	}
	report := func(c protect.Change) {
		logger.Warn("ostiara's protection changed", "object", c.Object, "change", c.What, "tool", c.Tool)
		if err := auditLog.Record(audit.Event{Kind: audit.Protection, Actor: broker.BrokerActor,
			Object: c.Object, Change: c.What, Tool: c.Tool}); err != nil {
			logger.Error("audit log write failed", "err", err)
		}
		if notifier != nil && ctx.Err() == nil { // the notifier closes after shutdown
			notifier.Notify(notify.Event{Kind: notify.Text, Text: "🚨 ostiara's protection changed: " + c.String() +
				". Who did it is in the Kubernetes audit log; ostiara audit check lists it."})
		}
	}
	w := &protect.Watcher{Client: clientset, Namespace: ns, Report: report, Log: logger}
	lock := &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Name: "ostiara-protection", Namespace: ns},
		Client:     clientset.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{Identity: replica},
	}
	for ctx.Err() == nil {
		leaderelection.RunOrDie(ctx, leaderelection.LeaderElectionConfig{
			Lock:            lock,
			LeaseDuration:   15 * time.Second,
			RenewDeadline:   10 * time.Second,
			RetryPeriod:     2 * time.Second,
			ReleaseOnCancel: true,
			Name:            "ostiara-protection",
			Callbacks: leaderelection.LeaderCallbacks{
				OnStartedLeading: func(ctx context.Context) {
					logger.Info("watching ostiara's protection for changes")
					if err := w.Run(ctx); err != nil {
						logger.Error("watching ostiara's protection", "err", err)
					}
				},
				OnStoppedLeading: func() {},
			},
		})
	}
}

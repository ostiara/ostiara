package kube

import (
	"context"
	"os"
	"strings"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// LeasePublisher returns a func that publishes a checkpoint as a dry-run Lease create in
// namespace: nothing is stored, but the API server's audit log records the name.
func LeasePublisher(clientset kubernetes.Interface, namespace string) func(ctx context.Context, name string) error {
	leases := clientset.CoordinationV1().Leases(namespace)
	return func(ctx context.Context, name string) error {
		lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
		_, err := leases.Create(ctx, lease, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		return err
	}
}

// OwnNamespace is the namespace this pod runs in, or fallback outside a cluster.
func OwnNamespace(fallback string) string {
	b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
	if ns := strings.TrimSpace(string(b)); err == nil && ns != "" {
		return ns
	}
	return fallback
}

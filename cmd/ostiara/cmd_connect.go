package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/ostiara/ostiara/internal/api"
	"github.com/ostiara/ostiara/internal/client"
	"github.com/ostiara/ostiara/internal/kube"
)

// runConnect finds the broker through your kubeconfig and saves how to reach it.
func runConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	namespace := fs.String("n", "ostiara-system", "namespace ostiara is installed in")
	url := fs.String("url", "", "broker URL, if you reach it some other way (e.g. https://ostiara.internal.example)")
	kubeconfig := fs.String("kubeconfig", "", "path to kubeconfig (default: $KUBECONFIG or ~/.kube/config)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	clientset, _, err := kube.NewClient(*kubeconfig)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg, hint, err := discover(ctx, clientset, *namespace, *url)
	if err != nil {
		return err
	}
	path, err := client.SaveConfig(cfg)
	if err != nil {
		return err
	}
	fmt.Printf("Saved %s: broker %s\n", path, cfg.Broker)
	if hint != "" {
		fmt.Println("   " + hint)
	}

	os.Unsetenv("OSTIARA_BROKER") // check what was just saved, not an override
	c, err := newClient()
	if err != nil {
		return err
	}
	if _, err := c.ListSessions(ctx, api.StatusPending); err != nil {
		fmt.Printf("⚠️  Can't reach the broker yet: %v\n", err)
		var cert *tls.CertificateVerificationError
		if !errors.As(err, &cert) {
			fmt.Printf("   An internal load balancer is only reachable from the cluster's network: connect through your VPN,\n"+
				"   or reach the broker another way and save that address, e.g.\n"+
				"     kubectl -n %s port-forward svc/ostiara-broker 8443:443   (needs port-forward rights there)\n"+
				"     ostiara connect -url https://127.0.0.1:8443\n", *namespace)
		}
		return nil
	}
	fmt.Println("✅ Connected. Try: ostiara actions -n <namespace>")
	return nil
}

// discover reads the public ostiara-connect ConfigMap and works out the broker's address.
func discover(ctx context.Context, cs kubernetes.Interface, ns, urlFlag string) (client.Config, string, error) {
	cm, err := cs.CoreV1().ConfigMaps(ns).Get(ctx, "ostiara-connect", metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return client.Config{}, "", fmt.Errorf("ostiara isn't installed in namespace %s (or it's an older version without ostiara-connect); try -n", ns)
	case apierrors.IsForbidden(err):
		return client.Config{}, "", errors.New("your kubeconfig login can't read ostiara-connect; check you're signed in to the right cluster")
	case err != nil:
		return client.Config{}, "", err
	}
	cfg := client.Config{CA: cm.Data["ca.crt"], ServerName: cm.Data["serverName"]}
	cfg.Broker = firstOf(urlFlag, cm.Data["url"])
	if cfg.Broker != "" {
		return cfg, "", nil
	}
	if cm.Data["serviceType"] == string(corev1.ServiceTypeLoadBalancer) {
		svc, err := cs.CoreV1().Services(ns).Get(ctx, "ostiara-broker", metav1.GetOptions{})
		if err != nil {
			return cfg, "", fmt.Errorf("reading the broker's load balancer: %w", err)
		}
		for _, in := range svc.Status.LoadBalancer.Ingress {
			if addr := firstOf(in.Hostname, in.IP); addr != "" && len(svc.Spec.Ports) > 0 {
				cfg.Broker = "https://" + net.JoinHostPort(addr, strconv.Itoa(int(svc.Spec.Ports[0].Port)))
				return cfg, "", nil
			}
		}
		return cfg, "", errors.New("the broker's load balancer has no address yet; try again in a minute")
	}
	cfg.Broker = "https://localhost:8443"
	return cfg, fmt.Sprintf("The broker isn't exposed outside the cluster. An admin can forward it for you:\n     kubectl -n %s port-forward svc/ostiara-broker 8443:443", ns), nil
}

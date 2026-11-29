package main

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func connectCM(data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "ostiara-connect", Namespace: "ostiara-system"}, Data: data}
}

func TestDiscover(t *testing.T) {
	ctx := context.Background()
	base := map[string]string{"ca.crt": "PEM", "serverName": "ostiara-broker.ostiara-system.svc"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}

	cfg, hint, err := discover(ctx, fake.NewClientset(connectCM(with("serviceType", "ClusterIP"))), "ostiara-system", "")
	if err != nil || cfg.Broker != "https://localhost:8443" || !strings.Contains(hint, "port-forward") || cfg.CA != "PEM" || cfg.ServerName == "" {
		t.Fatalf("ClusterIP: %+v %q %v", cfg, hint, err)
	}

	lb := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "ostiara-broker", Namespace: "ostiara-system"},
		Spec:   corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 443}}},
		Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{Ingress: []corev1.LoadBalancerIngress{{IP: "10.1.2.3"}}}}}
	cfg, _, err = discover(ctx, fake.NewClientset(connectCM(with("serviceType", "LoadBalancer")), lb), "ostiara-system", "")
	if err != nil || cfg.Broker != "https://10.1.2.3:443" {
		t.Fatalf("LoadBalancer: %+v %v", cfg, err)
	}

	pending := lb.DeepCopy()
	pending.Status = corev1.ServiceStatus{}
	if _, _, err := discover(ctx, fake.NewClientset(connectCM(with("serviceType", "LoadBalancer")), pending), "ostiara-system", ""); err == nil {
		t.Fatal("load balancer without an address yet: want an error")
	}

	cfg, _, _ = discover(ctx, fake.NewClientset(connectCM(with("url", "https://ostiara.example"))), "ostiara-system", "")
	if cfg.Broker != "https://ostiara.example" {
		t.Fatalf("url from the chart: %q", cfg.Broker)
	}
	cfg, _, _ = discover(ctx, fake.NewClientset(connectCM(base)), "ostiara-system", "https://mine.example")
	if cfg.Broker != "https://mine.example" {
		t.Fatalf("-url flag: %q", cfg.Broker)
	}
	if _, _, err := discover(ctx, fake.NewClientset(), "ostiara-system", ""); err == nil || !strings.Contains(err.Error(), "isn't installed") {
		t.Fatalf("not installed: %v", err)
	}
}

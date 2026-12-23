package protect

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// watch starts a watcher on cs and returns how to stop it.
func watch(t *testing.T, cs *fake.Clientset) (*reports, func()) {
	t.Helper()
	r := &reports{}
	w := &Watcher{Client: cs, Namespace: "ostiara-system", Report: r.add, Log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	return r, stop
}

func waitSaved(t *testing.T, cs *fake.Clientset, want string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		cm, err := cs.CoreV1().ConfigMaps("ostiara-system").Get(context.Background(), StateName, metav1.GetOptions{})
		if err == nil && strings.Contains(cm.Data[stateKey], want) {
			return
		}
	}
	t.Fatalf("state never contained %q", want)
}

func TestChangesWhileAwayAreReportedOnce(t *testing.T) {
	ctx := context.Background()
	guard := "ostiara-protect-enforce-label"
	objs := append(healthy(),
		&admissionv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: guard, Generation: 1}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "gone", Labels: map[string]string{EnforceLabel: "true"}}})
	cs := fake.NewClientset()
	bindings := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings()
	for _, o := range objs {
		create(t, cs, o)
	}
	_, stop := watch(t, cs)
	waitSaved(t, cs, "payments")
	stop()

	ns, _ := cs.CoreV1().Namespaces().Get(ctx, "payments", metav1.GetOptions{})
	delete(ns.Labels, EnforceLabel)
	cs.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{})
	cs.CoreV1().Namespaces().Delete(ctx, "gone", metav1.DeleteOptions{})
	bindings.Delete(ctx, guard, metav1.DeleteOptions{})
	b, _ := bindings.Get(ctx, BlockPolicy, metav1.GetOptions{})
	b.Generation = 2
	b.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Warn}
	bindings.Update(ctx, b, metav1.UpdateOptions{})
	cms := cs.CoreV1().ConfigMaps("ostiara-system")
	cms.Delete(ctx, ParamsName, metav1.DeleteOptions{})
	cms.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: ParamsName, Namespace: "ostiara-system", UID: "new"}}, metav1.CreateOptions{})

	r, stop := watch(t, cs)
	r.wait(t, "namespace payments: label ostiara.io/enforce removed while no broker was watching")
	r.wait(t, "admission binding "+guard+": deleted while no broker was watching")
	r.wait(t, "admission binding ostiara-block-direct-access: changed while no broker was watching: no longer denies anything")
	r.wait(t, "break-glass: changed while no broker was watching")
	waitSaved(t, cs, `"enforced":null`)
	stop()
	if n := r.count(); n != 4 {
		t.Fatalf("want 4 reports, got %q", r.got)
	}

	r, _ = watch(t, cs)
	time.Sleep(300 * time.Millisecond)
	if n := r.count(); n != 0 {
		t.Fatalf("reported again: %q", r.got)
	}
}

func TestLiveChangeIsSaved(t *testing.T) {
	ctx := context.Background()
	cs, _ := start(t, healthy()...)
	waitSaved(t, cs, "payments")
	cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "orders", Labels: map[string]string{EnforceLabel: "true"}}}, metav1.CreateOptions{})
	waitSaved(t, cs, `"enforced":["orders","payments"]`)

	// Recreated empty while a broker runs: filled in again.
	cms := cs.CoreV1().ConfigMaps("ostiara-system")
	cms.Delete(ctx, StateName, metav1.DeleteOptions{})
	cms.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: StateName, Namespace: "ostiara-system"}}, metav1.CreateOptions{})
	cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "scratch"}}, metav1.CreateOptions{})
	waitSaved(t, cs, `"enforced":["orders","payments"]`)
}

func TestMissingOrUnreadableState(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewClientset()
	r, stop := watch(t, cs)
	r.wait(t, "ConfigMap ostiara-protection-state: missing")
	stop()
	cs.CoreV1().ConfigMaps("ostiara-system").Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: StateName, Namespace: "ostiara-system"},
		Data: map[string]string{stateKey: "{"}}, metav1.CreateOptions{})
	r, _ = watch(t, cs)
	r.wait(t, "ConfigMap ostiara-protection-state: unreadable")
	waitSaved(t, cs, `"versions"`)
}

package protect

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

type reports struct {
	mu  sync.Mutex
	got []string
}

func (r *reports) add(c Change) { r.mu.Lock(); r.got = append(r.got, c.String()); r.mu.Unlock() }

// wait returns once a report contains want, or fails.
func (r *reports) wait(t *testing.T, want string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		r.mu.Lock()
		for _, g := range r.got {
			if strings.Contains(g, want) {
				r.mu.Unlock()
				return
			}
		}
		r.mu.Unlock()
	}
	t.Fatalf("no report containing %q; got %q", want, r.got)
}

func (r *reports) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.got) }

func start(t *testing.T, objs ...any) (*fake.Clientset, *reports) {
	t.Helper()
	cs := fake.NewClientset()
	ctx := context.Background()
	for _, o := range objs {
		var err error
		switch o := o.(type) {
		case *corev1.Namespace:
			_, err = cs.CoreV1().Namespaces().Create(ctx, o, metav1.CreateOptions{})
		case *corev1.ConfigMap:
			_, err = cs.CoreV1().ConfigMaps(o.Namespace).Create(ctx, o, metav1.CreateOptions{})
		case *admissionv1.ValidatingAdmissionPolicy:
			_, err = cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, o, metav1.CreateOptions{})
		case *admissionv1.ValidatingAdmissionPolicyBinding:
			_, err = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, o, metav1.CreateOptions{})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	r := &reports{}
	w := &Watcher{Client: cs, Namespace: "ostiara-system", Report: r.add, Log: slog.New(slog.DiscardHandler)}
	runCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go w.Run(runCtx)
	return cs, r
}

func healthy() []any {
	return []any{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "payments", Labels: map[string]string{EnforceLabel: "true"}}},
		&admissionv1.ValidatingAdmissionPolicy{ObjectMeta: metav1.ObjectMeta{Name: BlockPolicy, Generation: 1}},
		&admissionv1.ValidatingAdmissionPolicyBinding{ObjectMeta: metav1.ObjectMeta{Name: BlockPolicy, Generation: 1},
			Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny}}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: ParamsName, Namespace: "ostiara-system"}, Data: map[string]string{"exemptUsers": ""}},
	}
}

func TestHealthyStartReportsNothing(t *testing.T) {
	cs, r := start(t, healthy()...)
	ctx := context.Background()
	// An unrelated label change and a policy status update aren't reported.
	ns, _ := cs.CoreV1().Namespaces().Get(ctx, "payments", metav1.GetOptions{})
	ns.Labels["team"] = "pay"
	cs.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{})
	time.Sleep(300 * time.Millisecond)
	if n := r.count(); n != 0 {
		t.Fatalf("healthy cluster: %q", r.got)
	}
}

func TestMissingPolicyAndOpenBreakGlassAtStart(t *testing.T) {
	_, r := start(t,
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: ParamsName, Namespace: "ostiara-system"}, Data: map[string]string{"exemptUsers": "mallory", "exemptGroups": "ops"}})
	r.wait(t, "admission policy ostiara-block-direct-access: missing")
	r.wait(t, "admission binding ostiara-block-direct-access: missing")
	r.wait(t, "break-glass: open for user mallory, group ops")
}

func TestChangesAreReported(t *testing.T) {
	cs, r := start(t, healthy()...)
	ctx := context.Background()
	time.Sleep(200 * time.Millisecond) // let the watcher catch up first

	ns, _ := cs.CoreV1().Namespaces().Get(ctx, "payments", metav1.GetOptions{})
	delete(ns.Labels, EnforceLabel)
	cs.CoreV1().Namespaces().Update(ctx, ns, metav1.UpdateOptions{})
	r.wait(t, "namespace payments: label ostiara.io/enforce removed: direct exec is allowed there")

	b, _ := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, BlockPolicy, metav1.GetOptions{})
	b.Generation = 2
	b.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Warn}
	cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, b, metav1.UpdateOptions{})
	r.wait(t, "admission binding ostiara-block-direct-access: changed: no longer denies anything")

	cm, _ := cs.CoreV1().ConfigMaps("ostiara-system").Get(ctx, ParamsName, metav1.GetOptions{})
	cm.Data["exemptUsers"] = "mallory"
	cs.CoreV1().ConfigMaps("ostiara-system").Update(ctx, cm, metav1.UpdateOptions{})
	r.wait(t, "break-glass: open for user mallory")

	cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(ctx, BlockPolicy, metav1.DeleteOptions{})
	r.wait(t, "admission policy ostiara-block-direct-access: deleted")
}

func TestChangedBy(t *testing.T) {
	at := func(m string, s int) metav1.ManagedFieldsEntry {
		return metav1.ManagedFieldsEntry{Manager: m, Time: &metav1.Time{Time: time.Unix(int64(s), 0)}}
	}
	before := []metav1.ManagedFieldsEntry{at("helm", 10)}
	if got := changedBy(before, []metav1.ManagedFieldsEntry{at("helm", 10), at("kubectl-label", 20), {Manager: "no-time"}}); got != "kubectl-label" {
		t.Fatalf("got %q", got)
	}
	if got := changedBy(append(before, at("kubectl-label", 20)), before); got != "" {
		t.Fatalf("a write that dropped its own entry: got %q, want unknown", got)
	}
	if got := (Change{Object: "namespace a", What: "x", Tool: "helm"}).String(); got != "namespace a: x (with helm)" {
		t.Fatalf("got %q", got)
	}
}

func TestWhyAllowed(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "payments", Labels: map[string]string{EnforceLabel: "true"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "scratch"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: ParamsName, Namespace: "ostiara-system"}, Data: map[string]string{"exemptUsers": "alice"}},
	)
	for ns, want := range map[string]string{
		"payments": "Break-glass is open for user alice.",
		"scratch":  "scratch isn't enforced (no ostiara.io/enforce=true label), so nothing blocked it.",
		"gone":     "",
	} {
		if got := WhyAllowed(ctx, cs, "ostiara-system", ns); got != want {
			t.Errorf("%s: got %q, want %q", ns, got, want)
		}
	}
	cm, _ := cs.CoreV1().ConfigMaps("ostiara-system").Get(ctx, ParamsName, metav1.GetOptions{})
	cm.Data["exemptUsers"] = ""
	cs.CoreV1().ConfigMaps("ostiara-system").Update(ctx, cm, metav1.UpdateOptions{})
	if got := WhyAllowed(ctx, cs, "ostiara-system", "payments"); !strings.Contains(got, "break-glass is closed now") {
		t.Errorf("closed: %q", got)
	}
}

// Package protect watches the settings that make ostiara's protection work and reports any
// change to them at once: a cluster admin can switch them off, but not quietly.
package protect

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

const (
	EnforceLabel = "ostiara.io/enforce"          // namespaces where deploy/admission-policy.yaml applies
	Prefix       = "ostiara-"                    // ostiara's admission policies and bindings
	ParamsName   = "ostiara-admission"           // break-glass ConfigMap
	BlockPolicy  = "ostiara-block-direct-access" // the policy that must exist while enforcing
)

// Change is one thing that weakened, or may have weakened, the protection.
type Change struct {
	Object string // e.g. "namespace payments"
	What   string // e.g. "label ostiara.io/enforce removed"
	Tool   string // the field manager of the last write, e.g. kubectl-label or helm, when known
}

func (c Change) String() string {
	s := c.Object + ": " + c.What
	if c.Tool != "" {
		s += " (with " + c.Tool + ")"
	}
	return s
}

// Watcher reports changes to enforced namespaces' labels, ostiara's admission policies and
// bindings, and the break-glass ConfigMap.
type Watcher struct {
	Client    kubernetes.Interface
	Namespace string // where the break-glass ConfigMap is
	Report    func(Change)
	Log       *slog.Logger
}

// Run watches until ctx ends. Once caught up it also reports what's already wrong: a missing
// block policy or binding, break-glass left open, or anything changed since a broker last watched.
func (w *Watcher) Run(ctx context.Context) error {
	all := informers.NewSharedInformerFactory(w.Client, 10*time.Minute)
	own := informers.NewSharedInformerFactoryWithOptions(w.Client, 10*time.Minute, informers.WithNamespace(w.Namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) { o.FieldSelector = "metadata.name=" + ParamsName }))

	namespaces := all.Core().V1().Namespaces().Informer()
	policies := all.Admissionregistration().V1().ValidatingAdmissionPolicies().Informer()
	bindings := all.Admissionregistration().V1().ValidatingAdmissionPolicyBindings().Informer()
	params := own.Core().V1().ConfigMaps().Informer()

	changed := make(chan struct{}, 1)
	signal := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	kick := cache.ResourceEventHandlerFuncs{AddFunc: func(any) { signal() }, UpdateFunc: func(any, any) { signal() }, DeleteFunc: func(any) { signal() }}

	for _, h := range []struct {
		inf cache.SharedIndexInformer
		fn  cache.ResourceEventHandler
	}{
		{namespaces, cache.ResourceEventHandlerDetailedFuncs{UpdateFunc: w.namespaceChanged}},
		{policies, w.admissionHandler("policy")},
		{bindings, w.admissionHandler("binding")},
		{params, w.paramsHandler()},
	} {
		if _, err := h.inf.AddEventHandler(h.fn); err != nil {
			return err
		}
		if _, err := h.inf.AddEventHandler(kick); err != nil {
			return err
		}
	}
	all.Start(ctx.Done())
	own.Start(ctx.Done())
	for typ, ok := range all.WaitForCacheSync(ctx.Done()) {
		if !ok {
			return fmt.Errorf("watching %v didn't start", typ)
		}
	}
	own.WaitForCacheSync(ctx.Done())
	w.checkNow(policies, bindings, params)
	w.keepState(ctx, stores{namespaces.GetStore(), policies.GetStore(), bindings.GetStore(), params.GetStore(), w.Namespace}, changed)
	return nil
}

func (w *Watcher) checkNow(policies, bindings, params cache.SharedIndexInformer) {
	for _, s := range []struct {
		inf  cache.SharedIndexInformer
		kind string
	}{{policies, "policy"}, {bindings, "binding"}} {
		if _, ok, _ := s.inf.GetStore().GetByKey(BlockPolicy); !ok {
			w.Report(Change{Object: "admission " + s.kind + " " + BlockPolicy, What: "missing: direct exec isn't blocked"})
		}
	}
	obj, ok, _ := params.GetStore().GetByKey(w.Namespace + "/" + ParamsName)
	if !ok {
		return
	}
	if open := Exempt(obj.(*corev1.ConfigMap)); open != "" {
		w.Report(Change{Object: "break-glass", What: "open for " + open})
	}
}

func (w *Watcher) namespaceChanged(oldObj, newObj any) {
	old, cur := oldObj.(*corev1.Namespace), newObj.(*corev1.Namespace)
	if old.Labels[EnforceLabel] != "true" || cur.Labels[EnforceLabel] == "true" {
		return
	}
	what := "label " + EnforceLabel + " removed: direct exec is allowed there"
	if v, ok := cur.Labels[EnforceLabel]; ok {
		what = fmt.Sprintf("label %s set to %q: direct exec is allowed there", EnforceLabel, v)
	}
	w.Report(Change{Object: "namespace " + cur.Name, What: what, Tool: changedBy(old.ManagedFields, cur.ManagedFields)})
}

func (w *Watcher) admissionHandler(kind string) cache.ResourceEventHandler {
	return cache.ResourceEventHandlerDetailedFuncs{
		UpdateFunc: func(oldObj, newObj any) {
			old, cur := meta(oldObj), meta(newObj)
			if cur == nil || !strings.HasPrefix(cur.Name, Prefix) || old.Generation == cur.Generation {
				return // status only
			}
			w.Report(Change{Object: "admission " + kind + " " + cur.Name, What: "changed" + bindingMode(newObj), Tool: changedBy(old.ManagedFields, cur.ManagedFields)})
		},
		DeleteFunc: func(obj any) {
			if m := meta(obj); m != nil && strings.HasPrefix(m.Name, Prefix) {
				w.Report(Change{Object: "admission " + kind + " " + m.Name, What: "deleted"})
			}
		},
	}
}

func (w *Watcher) paramsHandler() cache.ResourceEventHandler {
	return cache.ResourceEventHandlerDetailedFuncs{
		UpdateFunc: func(oldObj, newObj any) {
			old, cur := oldObj.(*corev1.ConfigMap), newObj.(*corev1.ConfigMap)
			was, now := Exempt(old), Exempt(cur)
			switch {
			case was == now:
				return
			case now == "":
				w.Report(Change{Object: "break-glass", What: "closed", Tool: changedBy(old.ManagedFields, cur.ManagedFields)})
			default:
				w.Report(Change{Object: "break-glass", What: "open for " + now, Tool: changedBy(old.ManagedFields, cur.ManagedFields)})
			}
		},
		DeleteFunc: func(any) {
			w.Report(Change{Object: "break-glass ConfigMap " + ParamsName, What: "deleted: direct exec is refused for everyone until it's back"})
		},
	}
}

// Exempt describes who break-glass lets in, or "" if nobody.
func Exempt(cm *corev1.ConfigMap) string {
	var who []string
	for _, k := range []struct{ key, label string }{{"exemptUsers", "user"}, {"exemptGroups", "group"}} {
		var names []string
		for _, v := range strings.Split(cm.Data[k.key], ",") {
			if v = strings.TrimSpace(v); v != "" {
				names = append(names, k.label+" "+v)
			}
		}
		slices.Sort(names)
		who = append(who, names...)
	}
	return strings.Join(who, ", ")
}

func bindingMode(obj any) string {
	b, ok := obj.(*admissionv1.ValidatingAdmissionPolicyBinding)
	if !ok || slices.Contains(b.Spec.ValidationActions, admissionv1.Deny) {
		return ""
	}
	return ": no longer denies anything"
}

func meta(obj any) *metav1.ObjectMeta {
	if t, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = t.Obj
	}
	switch o := obj.(type) {
	case *admissionv1.ValidatingAdmissionPolicy:
		return &o.ObjectMeta
	case *admissionv1.ValidatingAdmissionPolicyBinding:
		return &o.ObjectMeta
	}
	return nil
}

// changedBy names the tool of this write, a hint until the audit log says who: the newest
// managed-fields entry that's new or newer than before. A write that only removes fields can
// drop its own entry; then it's unknown, rather than wrongly the last tool before it.
func changedBy(before, after []metav1.ManagedFieldsEntry) string {
	seen := map[string]bool{}
	for _, f := range before {
		if f.Time != nil {
			seen[f.Manager+"|"+string(f.Operation)+"|"+f.Time.UTC().String()] = true
		}
	}
	var best metav1.ManagedFieldsEntry
	for _, f := range after {
		if f.Time == nil || seen[f.Manager+"|"+string(f.Operation)+"|"+f.Time.UTC().String()] {
			continue
		}
		if best.Time == nil || f.Time.After(best.Time.Time) {
			best = f
		}
	}
	return best.Manager
}

package protect

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"
)

// StateName is the ConfigMap that keeps what the last watcher saw. Only the broker may write it.
const StateName = "ostiara-protection-state"

const (
	stateKey = "state"
	away     = " while no broker was watching"
)

// state is the protection as last seen, to notice what changed while no broker was watching.
type state struct {
	Enforced []string          `json:"enforced"` // namespaces with the enforce label
	Versions map[string]string `json:"versions"` // object, as in Change.Object -> its version
}

type stores struct {
	namespaces, policies, bindings, params cache.Store
	ownNS                                  string // where break-glass is
}

func (s stores) breakGlass() *corev1.ConfigMap {
	o, ok, _ := s.params.GetByKey(s.ownNS + "/" + ParamsName)
	if !ok {
		return nil
	}
	return o.(*corev1.ConfigMap)
}

func (s stores) state() state {
	st := state{Versions: map[string]string{}}
	for _, o := range s.namespaces.List() {
		if ns := o.(*corev1.Namespace); ns.Labels[EnforceLabel] == "true" {
			st.Enforced = append(st.Enforced, ns.Name)
		}
	}
	slices.Sort(st.Enforced)
	for kind, store := range map[string]cache.Store{"policy": s.policies, "binding": s.bindings} {
		for _, o := range store.List() {
			if m := meta(o); m != nil && strings.HasPrefix(m.Name, Prefix) {
				st.Versions["admission "+kind+" "+m.Name] = string(m.UID) + "/" + strconv.FormatInt(m.Generation, 10)
			}
		}
	}
	if cm := s.breakGlass(); cm != nil {
		st.Versions["break-glass"] = string(cm.UID) + "/" + cm.ResourceVersion
	}
	return st
}

// keepState compares the protection with the saved state once, then saves it after each change.
func (w *Watcher) keepState(ctx context.Context, s stores, changed <-chan struct{}) {
	compared := false
	for {
		if !compared {
			compared = w.compareSaved(ctx, s)
		}
		if compared { // saved again each time, in case someone emptied it
			b, _ := json.Marshal(s.state())
			if err := w.save(ctx, string(b)); err != nil && ctx.Err() == nil {
				w.Log.Warn("changes to ostiara's protection while no broker is watching may be missed: can't save its state", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed: // informers resync every 10 minutes, so a failure is retried too
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second): // the change is reported before it's saved
		}
	}
}

// compareSaved is false if the saved state couldn't be read: then it mustn't be overwritten yet.
func (w *Watcher) compareSaved(ctx context.Context, s stores) bool {
	cm, err := w.Client.CoreV1().ConfigMaps(w.Namespace).Get(ctx, StateName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		w.Report(Change{Object: "ConfigMap " + StateName, What: "missing: changes" + away + " can't be checked"})
		return true
	}
	if err != nil {
		if ctx.Err() == nil {
			w.Log.Warn("can't check for changes to ostiara's protection"+away, "err", err)
		}
		return false
	}
	raw := cm.Data[stateKey]
	if raw == "" {
		w.Log.Info("no earlier state of ostiara's protection to compare with: starting from now")
		return true
	}
	var before state
	if err := json.Unmarshal([]byte(raw), &before); err != nil {
		w.Report(Change{Object: "ConfigMap " + StateName, What: "unreadable: changes" + away + " can't be checked"})
		return true
	}
	w.compare(before, s)
	return true
}

func (w *Watcher) compare(before state, s stores) {
	for _, name := range before.Enforced {
		o, ok, _ := s.namespaces.GetByKey(name)
		if ok && o.(*corev1.Namespace).Labels[EnforceLabel] != "true" { // a deleted namespace has nothing to protect
			w.Report(Change{Object: "namespace " + name, What: "label " + EnforceLabel + " removed" + away + ": direct exec is allowed there"})
		}
	}
	now := s.state()
	for _, object := range slices.Sorted(maps.Keys(before.Versions)) {
		version, ok := now.Versions[object]
		switch {
		case version == before.Versions[object]:
		case !ok:
			if strings.HasSuffix(object, " "+BlockPolicy) {
				continue // checkNow reports it as missing
			}
			w.Report(Change{Object: object, What: "deleted" + away})
		default:
			if object == "break-glass" && Exempt(s.breakGlass()) != "" {
				continue // checkNow reports who it's open for
			}
			mode := ""
			if name, isBinding := strings.CutPrefix(object, "admission binding "); isBinding {
				b, _, _ := s.bindings.GetByKey(name)
				mode = bindingMode(b)
			}
			w.Report(Change{Object: object, What: "changed" + away + mode})
		}
	}
}

func (w *Watcher) save(ctx context.Context, raw string) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cms := w.Client.CoreV1().ConfigMaps(w.Namespace)
		cm, err := cms.Get(ctx, StateName, metav1.GetOptions{})
		if err != nil || cm.Data[stateKey] == raw {
			return err
		}
		cm = cm.DeepCopy()
		cm.Data = map[string]string{stateKey: raw}
		_, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
		return err
	})
}

package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/ostiara/ostiara/internal/api"
)

// SessionsResource is the CRD that holds sessions shared by broker replicas.
var SessionsResource = schema.GroupVersionResource{Group: RecordingsGroup, Version: "v1alpha1", Resource: "sessions"}

// KubeBackend keeps sessions as Session objects in one namespace, so any broker replica can
// serve any request and sessions survive restarts. Updates use resourceVersion, so two
// replicas can't both claim one approval.
type KubeBackend struct {
	client  dynamic.ResourceInterface
	timeout time.Duration
}

func NewKubeBackend(client dynamic.Interface, namespace string) *KubeBackend {
	return &KubeBackend{client: client.Resource(SessionsResource).Namespace(namespace), timeout: 10 * time.Second}
}

func (k *KubeBackend) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), k.timeout)
}

func (k *KubeBackend) Create(sess api.Session) error {
	obj, err := toObject(sess, "")
	if err != nil {
		return err
	}
	ctx, cancel := k.ctx()
	defer cancel()
	_, err = k.client.Create(ctx, obj, metav1.CreateOptions{})
	if apierrors.IsAlreadyExists(err) {
		return ErrIDTaken
	}
	return wrap("create", err)
}

func (k *KubeBackend) Load(id string) (api.Session, string, error) {
	ctx, cancel := k.ctx()
	defer cancel()
	obj, err := k.client.Get(ctx, id, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return api.Session{}, "", ErrNotFound
	}
	if err != nil {
		return api.Session{}, "", wrap("get", err)
	}
	sess, err := fromObject(obj)
	return sess, obj.GetResourceVersion(), err
}

func (k *KubeBackend) Save(sess api.Session, version string) error {
	obj, err := toObject(sess, version)
	if err != nil {
		return err
	}
	ctx, cancel := k.ctx()
	defer cancel()
	_, err = k.client.Update(ctx, obj, metav1.UpdateOptions{})
	switch {
	case apierrors.IsConflict(err):
		return ErrConflict
	case apierrors.IsNotFound(err):
		return ErrNotFound
	}
	return wrap("update", err)
}

func (k *KubeBackend) List() ([]api.Session, error) {
	ctx, cancel := k.ctx()
	defer cancel()
	list, err := k.client.List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, wrap("list", err)
	}
	out := make([]api.Session, 0, len(list.Items))
	for i := range list.Items {
		sess, err := fromObject(&list.Items[i])
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, nil
}

func (k *KubeBackend) Delete(id string) error {
	ctx, cancel := k.ctx()
	defer cancel()
	err := k.client.Delete(ctx, id, metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return wrap("delete", err)
}

func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s session: %w", op, err)
}

// redactKey keeps Redact, which the API never sends (json:"-"), but a session needs to run.
const redactKey = "redact"

// toObject stores the whole session in spec; the id is the object's name.
func toObject(sess api.Session, version string) (*unstructured.Unstructured, error) {
	raw, err := json.Marshal(sess)
	if err != nil {
		return nil, err
	}
	var spec map[string]any
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, err
	}
	if sess.Redact != "" {
		spec[redactKey] = sess.Redact
	}
	obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	obj.SetAPIVersion(SessionsResource.GroupVersion().String())
	obj.SetKind("Session")
	obj.SetName(sess.ID)
	obj.SetLabels(map[string]string{"app.kubernetes.io/managed-by": "ostiara"})
	obj.SetResourceVersion(version)
	return obj, nil
}

func fromObject(obj *unstructured.Unstructured) (api.Session, error) {
	raw, err := json.Marshal(obj.Object["spec"])
	if err != nil {
		return api.Session{}, err
	}
	var sess api.Session
	if err := json.Unmarshal(raw, &sess); err != nil {
		return api.Session{}, fmt.Errorf("session %s: %w", obj.GetName(), err)
	}
	if spec, ok := obj.Object["spec"].(map[string]any); ok {
		sess.Redact, _ = spec[redactKey].(string)
	}
	if sess.ID != obj.GetName() {
		return api.Session{}, fmt.Errorf("session %s: spec names %q", obj.GetName(), sess.ID)
	}
	return sess, nil
}

package audit

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// objLine builds a Kubernetes audit event for a non-pod object, with an optional request body.
func objLine(id, verb, resource, ns, name, body string, code int) string {
	if body == "" {
		body = "null"
	}
	return `{"kind":"Event","auditID":"` + id + `","stage":"ResponseComplete","verb":"` + verb + `","user":{"username":"admin"},` +
		`"objectRef":{"resource":"` + resource + `","namespace":"` + ns + `","name":"` + name + `"},` +
		`"responseStatus":{"code":` + strconv.Itoa(code) + `},"requestReceivedTimestamp":"2026-12-08T12:00:00Z","requestObject":` + body + `}`
}

func TestProtectionChanged(t *testing.T) {
	k8s := strings.Join([]string{
		objLine("label-removed", "patch", "namespaces", "", "payments", `{"metadata":{"labels":{"ostiara.io/enforce":null}}}`, 200),
		objLine("label-false", "patch", "namespaces", "", "orders", `{"metadata":{"labels":{"ostiara.io/enforce":"false"}}}`, 200),
		objLine("json-patch", "patch", "namespaces", "", "web", `[{"op":"remove","path":"/metadata/labels/ostiara.io~1enforce"}]`, 200),
		objLine("other-label", "patch", "namespaces", "", "payments", `{"metadata":{"labels":{"team":"pay"}}}`, 200),
		objLine("label-added", "patch", "namespaces", "", "payments", `{"metadata":{"labels":{"ostiara.io/enforce":"true"}}}`, 200),
		objLine("refused", "patch", "namespaces", "", "payments", `{"metadata":{"labels":{"ostiara.io/enforce":null}}}`, 403),
		objLine("policy-deleted", "delete", "validatingadmissionpolicies", "", "ostiara-block-direct-access", "", 200),
		objLine("binding-patched", "patch", "validatingadmissionpolicybindings", "", "ostiara-block-direct-access", "", 200),
		objLine("someone-elses", "delete", "validatingadmissionpolicies", "", "kyverno-x", "", 200),
		objLine("policy-created", "create", "validatingadmissionpolicies", "", "ostiara-block-direct-access", "", 201),
		objLine("break-glass", "patch", "configmaps", "ostiara-system", "ostiara-admission", "", 200),
		objLine("state-edited", "delete", "configmaps", "ostiara-system", "ostiara-protection-state", "", 200),
		strings.Replace(objLine("state-saved", "update", "configmaps", "ostiara-system", "ostiara-protection-state", "", 200), `"admin"`, `"`+broker+`"`, 1),
		objLine("other-cm", "patch", "configmaps", "ostiara-system", "ostiara-connect", "", 200),
	}, "\n")
	findings, err := Check(strings.NewReader(k8s), strings.NewReader(""), CheckOptions{BrokerUser: broker, Window: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Finding{}
	for _, f := range findings {
		if f.Kind != ProtectionChanged {
			t.Fatalf("unexpected %+v", f)
		}
		got[f.AuditID] = f
	}
	for _, id := range []string{"label-removed", "label-false", "json-patch", "policy-deleted", "binding-patched", "break-glass", "state-edited"} {
		if _, ok := got[id]; !ok {
			t.Errorf("missing %s", id)
		}
	}
	if len(got) != 7 {
		t.Errorf("want 7 findings, got %d: %v", len(got), got)
	}
	if f := got["label-removed"]; f.Target() != "namespaces/payments" || f.Subresource != "patch: removed label ostiara.io/enforce" || f.User != "admin" {
		t.Errorf("label-removed: %+v target %s", f, f.Target())
	}
	if f := got["break-glass"]; f.Target() != "ostiara-system/configmaps/ostiara-admission" {
		t.Errorf("break-glass target %s", f.Target())
	}
}

// As GKE logged them: a label removed with kubectl label, a policy deleted, break-glass patched (no body).
const gkeProtection = `[
 {"insertId":"p1","timestamp":"2026-12-08T16:55:00Z","protoPayload":{
   "methodName":"io.k8s.core.v1.namespaces.patch","resourceName":"core/v1/namespaces/payments",
   "authenticationInfo":{"principalEmail":"admin@example.com"},
   "request":{"@type":"k8s.io/Patch","metadata":{"labels":{"ostiara.io/enforce":null}}}}},
 {"insertId":"p2","timestamp":"2026-12-08T16:55:01Z","protoPayload":{
   "methodName":"io.k8s.admissionregistration.v1.validatingadmissionpolicies.delete",
   "resourceName":"admissionregistration.k8s.io/v1/validatingadmissionpolicies/ostiara-block-direct-access",
   "authenticationInfo":{"principalEmail":"admin@example.com"}}},
 {"insertId":"p3","timestamp":"2026-12-08T16:55:02Z","protoPayload":{
   "methodName":"io.k8s.admissionregistration.v1.validatingadmissionpolicies.status.patch",
   "resourceName":"admissionregistration.k8s.io/v1/validatingadmissionpolicies/ostiara-block-direct-access/status",
   "authenticationInfo":{"principalEmail":"system:serviceaccount:kube-system:validatingadmissionpolicy-status-controller"}}},
 {"insertId":"p4","timestamp":"2026-12-08T16:55:03Z","protoPayload":{
   "methodName":"io.k8s.core.v1.configmaps.patch","resourceName":"core/v1/namespaces/ostiara-system/configmaps/ostiara-admission",
   "authenticationInfo":{"principalEmail":"admin@example.com"},"request":null}}
]`

func TestProtectionChangedGKE(t *testing.T) {
	findings, err := Check(strings.NewReader(gkeProtection), strings.NewReader(""), CheckOptions{BrokerUser: broker, Window: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range findings {
		got = append(got, f.AuditID+" "+f.Target()+" "+f.Subresource)
	}
	want := []string{
		"p1 namespaces/payments patch: removed label ostiara.io/enforce",
		"p2 validatingadmissionpolicies/ostiara-block-direct-access delete",
		"p4 ostiara-system/configmaps/ostiara-admission patch",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

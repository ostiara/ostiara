package audit

import (
	"strings"
	"testing"
)

func withStage(line, stage string) string {
	return strings.Replace(line, `"stage":"ResponseStarted"`, `"stage":"`+stage+`"`, 1)
}

func TestLiveWebhookBatch(t *testing.T) {
	exec := k8sLine("e1", "alice", "exec", "demo", "web", t0, 101)
	items := []string{
		withStage(exec, "RequestReceived"),
		exec,
		withStage(exec, "ResponseComplete"),
		k8sLine("b1", broker, "exec", "demo", "web", t0, 101),
		k8sLine("r1", "mallory", "exec", "demo", "web", t0, 403),
		withStage(withVerb(k8sLine("d1", "bob", "ephemeralcontainers", "demo", "web", t0, 200), "patch"), "ResponseComplete"),
		withVerb(k8sLine("d2", "bob", "ephemeralcontainers", "demo", "web", t0, 200), "patch"), // not complete yet
		k8sLine("pf", "carol", "portforward", "demo", "db", t0, 101),
	}
	list := `{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[` + strings.Join(items, ",") + `]}`
	var got []string
	for _, f := range Live([]byte(list), broker) {
		got = append(got, f.Kind+" "+f.AuditID+" "+f.User+" "+f.Subresource+" "+f.Target())
	}
	want := []string{
		"direct-access e1 alice exec demo/web",
		"direct-access d1 bob debug demo/web",
		"direct-access pf carol portforward demo/db",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// One Cloud Logging entry per Pub/Sub message, as a GKE sink sends them.
func TestLiveGKE(t *testing.T) {
	entry := func(op string) string {
		return `{"insertId":"g1","timestamp":"2026-12-08T16:55:00Z",` + op + `"protoPayload":{
		  "methodName":"io.k8s.core.v1.pods.exec.create","resourceName":"core/v1/namespaces/demo/pods/web/exec",
		  "authenticationInfo":{"principalEmail":"admin@example.com"},"status":{"code":2}}}`
	}
	if got := Live([]byte(entry(`"operation":{"id":"g1","first":true},`)), broker); len(got) != 1 || got[0].User != "admin@example.com" || got[0].Target() != "demo/web" {
		t.Fatalf("stream start: %+v", got)
	}
	if got := Live([]byte(entry(`"operation":{"id":"g1","last":true},`)), broker); len(got) != 0 {
		t.Fatalf("stream end is the same exec: %+v", got)
	}
	if got := Live([]byte(entry("")), broker); len(got) != 1 {
		t.Fatalf("no operation: %+v", got)
	}
	debug := `{"insertId":"g2","timestamp":"2026-12-09T18:41:52Z","operation":{"id":"g2","first":true,"last":true},"protoPayload":{
	  "methodName":"io.k8s.core.v1.pods.ephemeralcontainers.patch","resourceName":"core/v1/namespaces/scratch/pods/box/ephemeralcontainers",
	  "authenticationInfo":{"principalEmail":"admin@example.com"},"status":{"code":0}}}`
	if got := Live([]byte(debug), broker); len(got) != 1 || got[0].Subresource != "debug" {
		t.Fatalf("kubectl debug, logged as one entry: %+v", got)
	}
}

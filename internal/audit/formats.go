package audit

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"time"
)

// eachK8sEvent reads a Kubernetes audit log in whichever form it was exported:
//   - audit.k8s.io/v1 events, one per line (kube-apiserver, kind, AKS Log Analytics exports)
//   - Google Cloud Audit Logs entries, as JSON lines or the array `gcloud logging read --format=json` prints (GKE)
//   - CloudWatch Logs exports, where each event's "message" holds the audit event as a string (EKS)
func eachK8sEvent(r io.Reader, fn func(k8sEvent)) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	for _, raw := range splitJSON(data) {
		if e, ok := decodeK8sEvent(raw); ok {
			fn(e)
		}
	}
	return nil
}

// splitJSON returns the JSON objects in data: a top-level array, a CloudWatch {"events": [...]},
// an EventList's {"items": [...]}, or one object per line.
func splitJSON(data []byte) []json.RawMessage {
	trimmed := bytes.TrimSpace(data)
	var list []json.RawMessage
	if bytes.HasPrefix(trimmed, []byte("[")) && json.Unmarshal(trimmed, &list) == nil {
		return list
	}
	var cw struct {
		Events []json.RawMessage `json:"events"`
		Items  []json.RawMessage `json:"items"` // an audit webhook's EventList
	}
	if bytes.HasPrefix(trimmed, []byte("{")) && json.Unmarshal(trimmed, &cw) == nil && len(cw.Events)+len(cw.Items) > 0 {
		return append(cw.Events, cw.Items...)
	}
	if bytes.HasPrefix(trimmed, []byte("{")) && json.Valid(trimmed) {
		return []json.RawMessage{trimmed} // one object, maybe spread over lines
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) > 0 {
			list = append(list, json.RawMessage(line))
		}
	}
	return list
}

func decodeK8sEvent(raw json.RawMessage) (k8sEvent, bool) {
	var probe struct {
		ProtoPayload json.RawMessage `json:"protoPayload"`
		Message      *string         `json:"message"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return k8sEvent{}, false
	}
	switch {
	case probe.ProtoPayload != nil:
		return fromGCP(raw)
	case probe.Message != nil:
		return decodeK8sEvent(json.RawMessage(*probe.Message))
	}
	var e k8sEvent
	if json.Unmarshal(raw, &e) != nil {
		return k8sEvent{}, false
	}
	return e, true
}

// gkeMethod matches e.g. io.k8s.core.v1.pods.exec.create; gkeResource core/v1/namespaces/demo/pods/web/exec.
// gkeLease matches a checkpoint: coordination.k8s.io/v1/namespaces/ostiara-system/leases/<name>.
var (
	gkeMethod   = regexp.MustCompile(`^io\.k8s\.core\.v1\.pods\.(exec|attach|portforward|ephemeralcontainers)\.([a-z]+)$`)
	gkeResource = regexp.MustCompile(`namespaces/([^/]+)/pods/([^/]+)/`)
	gkeLease    = regexp.MustCompile(`namespaces/([^/]+)/leases/([^/]+)$`)
	// gkeObject matches what protection-changed looks at, e.g. io.k8s.core.v1.namespaces.patch.
	gkeObject = regexp.MustCompile(`^io\.k8s\.(?:core|admissionregistration)\.v1\.(namespaces|configmaps|validatingadmissionpolicies|validatingadmissionpolicybindings)\.([a-z]+)$`)
	gkeInNS   = regexp.MustCompile(`namespaces/([^/]+)/[^/]+/([^/]+)$`)
)

func fromGCP(raw json.RawMessage) (k8sEvent, bool) {
	var entry struct {
		InsertID     string                      `json:"insertId"`
		Timestamp    time.Time                   `json:"timestamp"`
		Operation    *struct{ First, Last bool } `json:"operation"` // a stream's start and end entries
		ProtoPayload struct {
			MethodName         string `json:"methodName"`
			ResourceName       string `json:"resourceName"`
			AuthenticationInfo struct {
				PrincipalEmail string `json:"principalEmail"`
			} `json:"authenticationInfo"`
			Status *struct {
				Code int `json:"code"`
			} `json:"status"`
			Request json.RawMessage `json:"request"`
		} `json:"protoPayload"`
	}
	if json.Unmarshal(raw, &entry) != nil {
		return k8sEvent{}, false
	}
	p := entry.ProtoPayload
	e := k8sEvent{AuditID: entry.InsertID, RequestReceivedTimestamp: entry.Timestamp}
	switch o := entry.Operation; {
	case o == nil || o.First && o.Last: // one entry for the whole request
	case o.First:
		e.Stage = "ResponseStarted"
	case o.Last:
		e.Stage = "ResponseComplete"
	}
	e.User.Username = strings.TrimSpace(p.AuthenticationInfo.PrincipalEmail)
	if p.Status != nil && p.Status.Code != 0 {
		e.ResponseStatus = &struct{ Code int }{httpStatus(p.Status.Code)}
	}
	if p.MethodName == "io.k8s.coordination.v1.leases.create" {
		l := gkeLease.FindStringSubmatch(p.ResourceName)
		if l == nil {
			return k8sEvent{}, false
		}
		e.Verb = "create"
		e.ObjectRef = &struct{ Resource, Subresource, Namespace, Name string }{"leases", "", l[1], l[2]}
		return e, true
	}
	if o := gkeObject.FindStringSubmatch(p.MethodName); o != nil {
		e.Verb = o[2]
		e.RequestObject = p.Request
		ref := struct{ Resource, Subresource, Namespace, Name string }{Resource: o[1]}
		if n := gkeInNS.FindStringSubmatch(p.ResourceName); n != nil && o[1] == "configmaps" {
			ref.Namespace, ref.Name = n[1], n[2]
		} else {
			ref.Name = p.ResourceName[strings.LastIndex(p.ResourceName, "/")+1:]
		}
		e.ObjectRef = &ref
		return e, true
	}
	m := gkeMethod.FindStringSubmatch(p.MethodName)
	r := gkeResource.FindStringSubmatch(p.ResourceName + "/")
	if m == nil || r == nil {
		return k8sEvent{}, false
	}
	e.Verb = m[2]
	e.ObjectRef = &struct{ Resource, Subresource, Namespace, Name string }{"pods", m[1], r[1], r[2]}
	return e, true
}

// httpStatus maps a Cloud Audit Logs gRPC code to an HTTP status. Codes that mean the request
// was refused become 4xx; the rest become 500, because a stream that was opened can still end
// with one (GKE logs code 2 when a working port-forward is cut off).
func httpStatus(grpcCode int) int {
	switch grpcCode {
	case 3, 9: // invalid argument, failed precondition
		return 400
	case 16: // unauthenticated
		return 401
	case 7: // permission denied
		return 403
	case 5: // not found
		return 404
	case 6, 10: // already exists, aborted
		return 409
	case 8: // resource exhausted
		return 429
	}
	return 500
}

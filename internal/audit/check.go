package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"
)

// Finding kinds.
const (
	UnapprovedBrokerExec = "unapproved-broker-exec" // the broker's identity opened a shell or port-forward ostiara never approved
	DirectAccess         = "direct-access"          // someone other than the broker exec'd, attached, port-forwarded or debugged
	SelfApproved         = "self-approved"          // solo on-call: someone approved their own session; review it
	ProtectionChanged    = "protection-changed"     // an enforced namespace's label, an ostiara admission policy or break-glass changed
)

// Finding is one pod access or protection change in the Kubernetes audit log that needs a
// human to look at it. For a protection change, Pod is the object (e.g. namespaces/payments)
// and Subresource what was done to it.
type Finding struct {
	Kind        string
	Time        time.Time
	User        string
	Namespace   string
	Pod         string
	Subresource string
	AuditID     string
}

// CheckOptions tunes Check.
type CheckOptions struct {
	BrokerUser string        // the broker's Kubernetes username
	Window     time.Duration // how far apart an approved attach and its exec may be
}

// k8sEvent is the part of an audit.k8s.io/v1 Event that Check reads.
type k8sEvent struct {
	AuditID   string
	Stage     string // ResponseStarted, ResponseComplete…; empty when the log doesn't say
	Verb      string
	User      struct{ Username string }
	ObjectRef *struct {
		Resource, Subresource, Namespace, Name string
	}
	ResponseStatus           *struct{ Code int }
	RequestReceivedTimestamp time.Time
	RequestObject            json.RawMessage // present at audit level Request and above
}

// Target is where the finding happened: namespace/pod, or the object for a protection change.
func (f Finding) Target() string {
	if f.Namespace == "" {
		return f.Pod
	}
	return f.Namespace + "/" + f.Pod
}

// Check reads the Kubernetes API audit log (raw, GKE Cloud Audit Logs or EKS CloudWatch export)
// and ostiara's audit log, and reports every
// shell, attach, port-forward or debug container in a pod that no ostiara approval accounts for.
func Check(k8sLog, ostiaraLog io.Reader, opts CheckOptions) ([]Finding, error) {
	// "exec ns/pod" or "portforward ns/pod" -> times ostiara opened an approved connection.
	approved := map[string][]time.Time{}
	var selfApproved []Finding
	err := eachLine(ostiaraLog, func(line []byte) {
		var e Event
		if json.Unmarshal(line, &e) != nil || e.Stream != Stream {
			return
		}
		if e.Kind == Approved && e.Self {
			selfApproved = append(selfApproved, Finding{Kind: SelfApproved, Time: e.Time, User: e.Actor,
				Namespace: e.Namespace, Pod: e.Pod, Subresource: cmpOr(e.Action, e.Access), AuditID: e.Session})
		}
		switch e.Kind {
		case Attached:
			approved["exec "+e.Namespace+"/"+e.Pod] = append(approved["exec "+e.Namespace+"/"+e.Pod], e.Time)
		case ForwardOpened:
			approved["portforward "+e.Namespace+"/"+e.Pod] = append(approved["portforward "+e.Namespace+"/"+e.Pod], e.Time)
		}
	})
	if err != nil {
		return nil, err
	}

	seen := map[string]int{} // audit ID -> index in accesses
	var accesses []k8sEvent
	var changes []Finding
	changed := map[string]bool{}
	err = eachK8sEvent(k8sLog, func(e k8sEvent) {
		if f, ok := protectionChange(e, opts.BrokerUser); ok && !changed[e.AuditID] {
			changed[e.AuditID] = true
			changes = append(changes, f)
			return
		}
		if _, ok := podAccess(e); !ok {
			return
		}
		if i, ok := seen[e.AuditID]; ok {
			// The same request logged at another stage (GKE: start and end of a stream): keep the start.
			if e.RequestReceivedTimestamp.Before(accesses[i].RequestReceivedTimestamp) {
				accesses[i].RequestReceivedTimestamp = e.RequestReceivedTimestamp
			}
			return
		}
		seen[e.AuditID] = len(accesses)
		accesses = append(accesses, e)
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(accesses, func(a, b k8sEvent) int { return a.RequestReceivedTimestamp.Compare(b.RequestReceivedTimestamp) })

	var findings []Finding
	for _, a := range accesses {
		f, _ := podAccess(a)
		if a.User.Username != opts.BrokerUser {
			f.Kind = DirectAccess
			findings = append(findings, f)
			continue
		}
		if claim(approved, f.Subresource+" "+f.Namespace+"/"+f.Pod, f.Time, opts.Window) {
			continue
		}
		f.Kind = UnapprovedBrokerExec
		findings = append(findings, f)
	}
	slices.SortFunc(changes, func(a, b Finding) int { return a.Time.Compare(b.Time) })
	return append(append(findings, changes...), selfApproved...), nil
}

// podAccess recognises a way into a pod that was let through: an exec, attach, port-forward,
// or a debug container added. The finding's Kind is left for the caller.
func podAccess(e k8sEvent) (Finding, bool) {
	if e.ObjectRef == nil || e.ObjectRef.Resource != "pods" {
		return Finding{}, false
	}
	sub := e.ObjectRef.Subresource
	switch sub {
	case "exec", "attach", "portforward":
	case "ephemeralcontainers": // kubectl debug: adding one is a way in, reading them isn't
		if e.Verb != "update" && e.Verb != "patch" {
			return Finding{}, false
		}
		sub = "debug" // the broker never does this, so it's never approved
	default:
		return Finding{}, false
	}
	if e.ResponseStatus != nil && e.ResponseStatus.Code >= 400 && e.ResponseStatus.Code < 500 {
		return Finding{}, false // refused by the API server: nothing was opened
	}
	return Finding{Time: e.RequestReceivedTimestamp, User: e.User.Username, Namespace: e.ObjectRef.Namespace,
		Pod: e.ObjectRef.Name, Subresource: sub, AuditID: e.AuditID}, true
}

// protectionChange recognises a change that weakens ostiara's protection: the enforce label
// removed or changed on a namespace, an ostiara admission policy or binding changed or deleted,
// the break-glass ConfigMap changed, or the broker's saved state changed by anyone else. Seeing
// the label needs the request body, so namespaces must be logged at level Request
// (deploy/audit-policy.yaml; GKE logs it anyway).
func protectionChange(e k8sEvent, brokerUser string) (Finding, bool) {
	r := e.ObjectRef
	if r == nil || r.Subresource != "" || (e.Verb != "update" && e.Verb != "patch" && e.Verb != "delete") {
		return Finding{}, false
	}
	if e.ResponseStatus != nil && e.ResponseStatus.Code >= 400 {
		return Finding{}, false // refused: nothing changed
	}
	f := Finding{Kind: ProtectionChanged, Time: e.RequestReceivedTimestamp, User: e.User.Username,
		Namespace: r.Namespace, Pod: r.Resource + "/" + r.Name, Subresource: e.Verb, AuditID: e.AuditID}
	switch r.Resource {
	case "validatingadmissionpolicies", "validatingadmissionpolicybindings":
		return f, strings.HasPrefix(r.Name, "ostiara-")
	case "configmaps":
		return f, r.Name == "ostiara-admission" || r.Name == "ostiara-protection-state" && e.User.Username != brokerUser
	case "namespaces":
		if e.Verb == "delete" {
			return Finding{}, false
		}
		what, ok := enforceLabelChange(e.RequestObject)
		f.Subresource = e.Verb + ": " + what
		return f, ok
	}
	return Finding{}, false
}

// enforceLabelChange reads a namespace update or patch body for the ostiara.io/enforce label
// being removed or set to anything but "true". A full update that leaves the label out can't
// be told apart from one of a namespace that never had it, so it isn't reported.
func enforceLabelChange(body json.RawMessage) (string, bool) {
	const label = "ostiara.io/enforce"
	var ops []struct{ Op, Path string }
	if json.Unmarshal(body, &ops) == nil { // JSON patch
		for _, o := range ops {
			if o.Path == "/metadata/labels/ostiara.io~1enforce" && o.Op != "test" {
				return o.Op + " label " + label, true
			}
			if o.Path == "/metadata/labels" && o.Op == "remove" {
				return "remove all labels", true
			}
		}
		return "", false
	}
	var obj struct {
		Metadata struct {
			Labels map[string]*string `json:"labels"`
		} `json:"metadata"`
	}
	if json.Unmarshal(body, &obj) != nil {
		return "", false
	}
	v, present := obj.Metadata.Labels[label]
	switch {
	case !present:
		return "", false
	case v == nil:
		return "removed label " + label, true
	case *v != "true":
		return "set label " + label + "=" + *v, true
	}
	return "", false
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// claim uses up the approved attach closest to t, if one is within window.
func claim(attaches map[string][]time.Time, key string, t time.Time, window time.Duration) bool {
	best, bestGap := -1, window+1
	for i, at := range attaches[key] {
		gap := t.Sub(at)
		if gap < 0 {
			gap = -gap
		}
		if gap <= window && gap < bestGap {
			best, bestGap = i, gap
		}
	}
	if best < 0 {
		return false
	}
	attaches[key] = slices.Delete(attaches[key], best, best+1)
	return true
}

// eachLine calls fn for every non-empty line, allowing the long lines Kubernetes audit logs have.
func eachLine(r io.Reader, fn func([]byte)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		if line := sc.Bytes(); len(bytes.TrimSpace(line)) > 0 {
			fn(line)
		}
	}
	return sc.Err()
}

package audit

// Live returns the direct accesses in audit events as they arrive: an audit webhook's
// EventList, or a Cloud Logging entry from Pub/Sub. It matches as Check does, and reports each
// request once: a stream when it opens, anything else when it completes.
func Live(data []byte, brokerUser string) []Finding {
	var out []Finding
	for _, raw := range splitJSON(data) {
		e, ok := decodeK8sEvent(raw)
		if !ok || e.User.Username == brokerUser {
			continue
		}
		f, ok := podAccess(e)
		if !ok {
			continue
		}
		want := "ResponseComplete"
		if f.Subresource != "debug" {
			want = "ResponseStarted"
		}
		if e.Stage != "" && e.Stage != want {
			continue // the same request at another stage, or not yet allowed (RequestReceived)
		}
		f.Kind = DirectAccess
		out = append(out, f)
	}
	return out
}

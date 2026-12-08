# Audit and detection

ostiara keeps two records of every shell, and `ostiara audit check` compares them.

| Record | Written by | Tells you |
|---|---|---|
| ostiara audit log | the broker | who asked, who approved, which pod and command, exit code |
| Kubernetes API audit log | the API server | every exec, attach, port-forward and debug container actually opened, by anyone |

Kubernetes' record is the one an attacker can't edit through ostiara. If the broker's
token is stolen and used directly, the API server logs an exec that ostiara never approved.

## 1. The ostiara audit log

The broker writes one JSON object per line to stdout (or `-audit-log /path`), each tagged
`"stream":"ostiara.audit"`:

```json
{"stream":"ostiara.audit","time":"2026-11-28T12:03:40Z","event":"session.approved","session":"5d9ac7f9","actor":"bob","requester":"alice","approver":"bob","namespace":"demo","pod":"demo-pod","command":["sh"]}
```

Events: `session.requested`, `session.approved`, `session.denied`, `session.attached`,
`session.ended` (with `exitCode` and `duration`; sessions started with `ostiara run` also carry
`action`, and auto-approved ones show the approver `ostiara:auto`), `session.approval_added` (one of several
approvals a rule asks for; events carry `approvers` and `requiredApprovals`), and `session.refused` (someone tried to
approve their own session or use someone else's, or to view a recording without permission). Port-forward sessions add
`forward.opened` and `forward.closed` for every connection, with the `port` and, on close,
`bytesIn` and `bytesOut`. When sessions are recorded, `session.ended` carries
`recording: {file, bytes, sha256, truncated}`. With a recordings bucket, a `recording.stored`
event follows once it's uploaded, with `stored: {url, bytes, sha256}`. Every view of one is a
`recording.viewed` event. If the broker
can't write `session.attached` or `forward.opened`, it refuses to open the connection.

**Ship it off the pod.** A log line that only lives in the broker pod can be lost on restart
or rewritten by whoever controls the broker. Have your log collector (Fluent Bit, Vector,
the cloud provider's agent) forward lines with `stream=ostiara.audit` to storage the broker
can't modify, such as a separate account or a bucket with object lock.

Each broker replica writes its own lines: collect from all of them, and keep the log of a
replica that's gone. A session's events can come from different replicas, e.g. requested on
one and approved on another.

**Every line is chained.** Each event carries a `chain` id (one per broker run, so one per
replica), a `seq` number and the hash of the line before it (`prev`), and starts with its own
`hash`. That makes an edited, removed or reordered line visible:

```bash
ostiara audit verify ostiara-audit.log
# ✅ chain 3f9a1c2b7d0e: seq 1 to 214, intact
```

With a plain hash, anyone rewriting the log could recompute every hash, so for stronger
protection give the broker a key and it signs each line (HMAC-SHA256) instead. Keep the key
away from wherever the log is stored, and pass the same key to `verify`:

```bash
kubectl -n ostiara-system create secret generic ostiara-audit-key --from-literal=key="$(openssl rand -hex 32)"
kubectl -n ostiara-system rollout restart deploy/ostiara-broker
OSTIARA_AUDIT_KEY=... ostiara audit verify ostiara-audit.log
```

**Checkpoints anchor the log outside the broker.** A key protects against whoever can only
edit the stored log, but the broker holds the key, so whoever controls the broker could rewrite
lines it hasn't shipped yet, or cut off the end. So every minute (and when it shuts down), if
new lines were written, the broker publishes the log's head: a dry-run create of a Lease named
`ostiara-ckpt-<chain>-<seq>-<hash>`. Nothing is stored in the cluster, but the API server's
audit log records the name, and the broker can't change that log. Give `verify` that log too:

```bash
ostiara audit verify -k8s k8s-audit.log ostiara-audit.log
# ✅ chain 3f9a1c2b7d0e: seq 1 to 214, intact, checkpointed up to seq 210
```

It then also reports a line that doesn't match its checkpoint (the log was rewritten, even by
someone with the key), a log that ends before the last checkpoint, and a broker run that's
missing from the time the log covers. Runs from before or after that time, such as an earlier
broker pod, are only listed. Export the Kubernetes audit log first and the ostiara log second,
so every checkpoint is for a line the ostiara log already has. `-k8s` reads the same formats as `audit check` (kind, GKE, EKS). What it
can't catch: someone who controls the broker writing false lines from then on (`audit check`
compares those with what Kubernetes saw), and lines after the last checkpoint.

This needs `create` on leases in the broker's namespace (the chart and `deploy/broker.yaml`
grant only that), and your API audit policy must record those creates: see the lease rule in
`deploy/audit-policy.yaml`. GKE records them in its Admin Activity log out of the box (tested on
GKE 1.36); EKS records writes once audit logging is turned on. Change the interval with
`-audit-checkpoint-interval` (chart: `audit.checkpointInterval`); `0` turns checkpoints off.

## 2. The Kubernetes audit log

Enable API auditing with the rules in [`deploy/audit-policy.yaml`](../deploy/audit-policy.yaml).
They record every exec, attach, port-forward and debug container, and every change to Roles and bindings.

- **kind:** `hack/kind-up.sh` creates a cluster with these rules (`WORKERS=2` adds worker
  nodes); read the log with `docker exec kind-control-plane cat /var/log/kubernetes/audit.log`.
- **Self-managed:** pass `--audit-policy-file` and `--audit-log-path` to kube-apiserver.
- **EKS:** turn on the `audit` control-plane log type; events land in CloudWatch Logs.
- **GKE:** Admin Activity audit logs are always on; exec appears as `io.k8s.core.v1.pods.exec.create`.
- **AKS:** enable the `kube-audit` diagnostic setting.

## 3. Check them against each other

```bash
kubectl -n ostiara-system logs deploy/ostiara-broker > ostiara-audit.log
ostiara audit check -k8s /var/log/kubernetes/audit.log -ostiara ostiara-audit.log
```

`-k8s` takes the audit log as each platform exports it, and detects which it is:

```bash
# GKE: Cloud Audit Logs. This one export also holds the checkpoints for audit verify -k8s.
gcloud logging read 'resource.type="k8s_cluster" AND resource.labels.cluster_name="<cluster>" AND
  (protoPayload.methodName=~"io.k8s.core.v1.pods.(exec|attach|portforward|ephemeralcontainers)"
   OR protoPayload.resourceName:"ostiara-ckpt")' --freshness=1d --format=json > k8s-audit.json
# EKS: CloudWatch Logs
aws logs filter-log-events --log-group-name /aws/eks/<cluster>/cluster \
  --log-stream-name-prefix kube-apiserver-audit > k8s-audit.json
```

Export a window that reaches back to the start of the ostiara log (`--freshness` on GKE,
`--start-time` on EKS): checkpoints or accesses outside it are simply missing, and the log
then looks unanchored. Export the Kubernetes log first, then the ostiara log. GKE streams
(port-forwards, shells) are logged at their start and end under one ID; ostiara counts each once.
(The GKE format is tested on a live cluster; EKS against its documented shape.)
Add `-notify` to also post a one-line summary of the findings to the Slack or Teams webhooks in
`OSTIARA_SLACK_WEBHOOK_URL` / `OSTIARA_TEAMS_WEBHOOK_URL`, for example from a nightly job.

It reports two kinds of finding and exits with status 1 if there are any, so you can run it
from cron or CI and alert on failure:

- **`unapproved-broker-exec`**: the broker's identity opened a shell or port-forward with
  no matching `session.attached` or `forward.opened` for that pod within `-window`
  (default 10s). Treat it as a stolen broker token until proven otherwise.
- **`self-approved`**: someone approved their own session where a rule allows solo on-call.
  Nothing went wrong, but each one deserves a look afterwards.
- **`direct-access`**: someone other than the broker exec'd, attached, port-forwarded or added a
  debug container (`kubectl debug`, shown as `debug`).
  That is either break-glass (below) or someone who still has rights they shouldn't.

Limits: the check trusts ostiara's own log for the approvals, so a fully compromised broker
process could forge matching lines. It catches the more likely case of the broker's token
being used from somewhere else. Shipping both logs off the cluster as they're written keeps
the evidence intact.

## 4. Break-glass

If the broker is down during an incident, an admin can allow direct exec for a short time.
With the admission policy on, that takes two steps: RBAC for the exec right
([`deploy/break-glass.yaml`](../deploy/break-glass.yaml) defines the role; nothing binds it),
and an exemption so the policy lets that user through.

```bash
kubectl apply -f deploy/break-glass.yaml
kubectl create rolebinding ostiara-break-glass-<you> -n <namespace> \
  --clusterrole=ostiara-break-glass --user=<you>
kubectl -n ostiara-system patch configmap ostiara-admission --type merge \
  -p '{"data":{"exemptUsers":"<you>"}}'
# ...fix the incident...
kubectl -n ostiara-system patch configmap ostiara-admission --type merge \
  -p '{"data":{"exemptUsers":""}}'
kubectl delete rolebinding ostiara-break-glass-<you> -n <namespace>
```

Every step is visible: the audit policy records changes to the binding and to the
`ostiara-admission` ConfigMap, each exec shows up as `direct-access` in `ostiara audit check`,
and `ostiara doctor` warns while the exemption is open. Agree up front who may break the
glass, and review every use afterwards.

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
`recording.viewed` event. A `protection.changed` event records a change to ostiara's own
protection, with `object`, `change` and, when known, the `tool` that made it (section 5). With
Tetragon, `command.ran` and `command.ran_incomplete` record what a shell actually ran (section 7). If the broker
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
- **`protection-changed`**: someone took `ostiara.io/enforce` off a namespace or set it to
  anything but `true`, changed or deleted one of ostiara's admission policies or bindings
  (`ostiara-*`), changed the break-glass ConfigMap, or touched the broker's own
  `ostiara-protection-state`. An upgrade shows up here too; anything else deserves a look.
  Seeing the label needs the request body: the audit policy in `deploy/audit-policy.yaml` logs
  namespace changes at level `Request`, and GKE logs them anyway.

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
`ostiara-admission` ConfigMap, each exec shows up as `direct-access` in `ostiara audit check`
(and in chat at once, with section 6),
`ostiara doctor` warns while the exemption is open, and the broker posts to chat the moment it
opens and closes (section 5). Agree up front who may break the glass, and review every use
afterwards.

## 5. Changes to the protection itself

A cluster admin can always switch ostiara's protection off: nothing inside a cluster can stop
someone allowed to delete admission policies. ostiara makes sure it can't happen quietly.

- **The label can't simply be removed.** With `deploy/admission-policy.yaml`, nobody can take
  `ostiara.io/enforce=true` off a namespace or change it: the policy
  `ostiara-protect-enforce-label` refuses. To stop enforcing a namespace on purpose, delete
  that binding, change the label, and apply the file again. (The Helm chart picks namespaces
  by name in its binding, not by label, so there it's the binding that would change.)
- **Every change is posted to chat within seconds.** With `-watch-protection` (on in the chart
  whenever `enforce.enabled`, and in `deploy/broker.yaml`), one broker replica watches and posts a
  🚨 message and writes a `protection.changed` event when:
  - an enforced namespace loses its label, or it's set to anything else
  - an `ostiara-*` admission policy or binding is changed or deleted, including a binding
    switched from `Deny` to `Warn`
  - break-glass opens or closes, or its ConfigMap is deleted

  When it starts, and whenever another replica takes over, it also posts what's already wrong:
  the block policy or its binding missing, or break-glass left open. A watch can't say who made a
  change, only sometimes the tool (`kubectl-patch`, `helm`); the Kubernetes audit log says who,
  and `ostiara audit check` lists it as `protection-changed`.
- **Stopping the broker first doesn't hide a change.** The broker keeps what it last saw in ConfigMap
  `ostiara-protection-state`, which the admission policy lets only the broker write. When a broker
  starts watching, it posts what's different: a namespace that lost its label, or a policy, binding
  or break-glass changed or deleted `while no broker was watching`. It can't see a label that was
  removed and put back in the meantime; `ostiara audit check` can. The first start after an install
  or upgrade has nothing to compare with.
- **What still gets through.** An admin who deletes the broker, or its access to watch, before
  anything else stops the alerts until a broker is back. Deleting `ostiara-protection-state` too
  loses the comparison: the broker posts that it's missing, but can't tell if it was recreated
  empty. `ostiara audit check` lists that deletion too. So keep standing cluster-admin rights to a
  few people, grant them just in time where your cloud allows, and ship both audit logs off the
  cluster as they're written.

## 6. Alerts within seconds on direct access

`ostiara audit check` finds a direct exec when it runs. The broker can also post it to chat as
it happens, from the API server's own audit events: every exec, attach, port-forward or
`kubectl debug` that didn't go through ostiara, matched as `direct-access` is, posted once, with
the user, the pod and what let it through:

```text
🚨 Direct exec into payments/web by alice at 10:00:00 UTC, not through ostiara.
Break-glass is open for user alice. Kubernetes audit ID 51278ba5-….
```

Refused attempts aren't posted, nor is the broker's own access. Each alert is also an
`access.direct` event in the ostiara audit log. A `kubectl port-forward` to the broker itself is
direct access too, so reach it through its load balancer where alerts are on.

**Self-managed control planes (and kind): the API server's audit webhook.** About a second.

```bash
kubectl -n ostiara-system create secret generic ostiara-audit-webhook \
  --from-literal=token="$(openssl rand -hex 32)"
helm upgrade ostiara charts/ostiara --reuse-values \
  --set alerts.auditWebhookSecret=ostiara-audit-webhook \
  --set 'networkPolicy.allowCIDRs={<control plane addresses>}'
```

Without Helm, pass `-audit-webhook-token-file` to the broker with the Secret mounted. Then fill
in [`deploy/audit-webhook.yaml`](../deploy/audit-webhook.yaml) (the broker Service's cluster IP,
its CA and the token), put it on each control-plane node, and start kube-apiserver with
`--audit-webhook-config-file` and `--audit-webhook-batch-max-wait=1s`, alongside the audit
policy from section 2. Keep the policy's `ResponseStarted` stage: a shell is posted when it opens.

**GKE: a log sink to Pub/Sub.** 10 to 30 seconds in tests, the time Cloud Logging takes to route.

```bash
P=<project>; C=<cluster>; N=<project number>
gcloud pubsub topics create ostiara-audit --project $P
gcloud logging sinks create ostiara-audit pubsub.googleapis.com/projects/$P/topics/ostiara-audit --project $P \
  --log-filter='resource.type="k8s_cluster" AND resource.labels.cluster_name="'$C'" AND
    protoPayload.methodName=~"^io\.k8s\.core\.v1\.pods\.(exec|attach|portforward|ephemeralcontainers)\."'
gcloud pubsub topics add-iam-policy-binding ostiara-audit --project $P --role roles/pubsub.publisher \
  --member "$(gcloud logging sinks describe ostiara-audit --project $P --format='value(writerIdentity)')"
gcloud pubsub subscriptions create ostiara-audit --project $P --topic ostiara-audit
gcloud pubsub subscriptions add-iam-policy-binding ostiara-audit --project $P --role roles/pubsub.subscriber \
  --member principal://iam.googleapis.com/projects/$N/locations/global/workloadIdentityPools/$P.svc.id.goog/subject/ns/ostiara-system/sa/ostiara-broker
helm upgrade ostiara charts/ostiara --reuse-values \
  --set alerts.auditSubscription=gcppubsubv2://projects/$P/subscriptions/ostiara-audit
```

The broker reaches Pub/Sub with Workload Identity, as for the recordings bucket. Every replica
reads the one subscription, and each event goes to one of them. The filter passes only pod
access, a few KB per event, so this stays within Pub/Sub's free tier.

**EKS and AKS:** not yet. Their audit logs reach CloudWatch and Log Analytics, which have no
direct route to a queue the broker reads; run `ostiara audit check` on a schedule there.

Like the watch in section 5, this tells you after the fact rather than stopping anyone, and an
admin can switch it off: a deleted sink or a changed API server flag isn't a Kubernetes object
the broker can watch. `ostiara audit check` on the exported log still finds every access.

## 7. What a shell actually ran

The typed lines in the log don't show what a script did. With [Tetragon](https://tetragon.io)
in the cluster, the broker also records every program a shell started, however it was started:

```text
$ ostiara audit ran ostiara-audit.log
session cb5ce6ef  alice on demo/demo-pod  "INC-1 cleanup"
  20:08:33.795  typed  rm -rf /data   (not run)
  20:08:34.064  typed  sh /tmp/c.sh
  20:08:34.065    ran    /bin/sh /tmp/c.sh
  20:08:34.067    ran      /bin/rm -rf /data
```

Each is a `command.ran` event with the `command`, when it started (`startedAt`) and how deep
it was (`depth`: 0 is the shell). It only records; nothing is blocked. "Typed" lines appear for
[guarded shells](guarded-shell.md).

**Turn it on.** Install Tetragon (it runs privileged on every node, which is why this is
optional), then:

```bash
helm upgrade ostiara charts/ostiara --reuse-values \
  --set tetragon.enabled=true --set tetragon.namespace=kube-system
```

Without Helm, apply [`deploy/tetragon.yaml`](../deploy/tetragon.yaml) and pass
`-tetragon-namespace`. Either way the broker gets to list pods and read their logs in Tetragon's
namespace, and Tetragon gets one policy, `ostiara-forks`, in each served namespace. Keep Tetragon's
default JSON export (its `export-stdout` container), and check that its allow and deny lists let
your namespaces and `PROCESS_TRACEPOINT` events through. Tested with Tetragon 1.8 on kind.

**How commands are tied to a session.** The broker starts the shell through a small wrapper
that carries a random, one-time marker, so the Kubernetes audit log shows
`sh -c 'exec "$@"' ostiara-session=… sh`. While the shell is open, the broker follows the
events on that pod's node and keeps what descends from the marked process. Two people in one pod
stay apart, a copied marker is ignored, and going to the background or wiping the environment
doesn't lose the link.

**When something is missing, the log says so.** A `command.ran_incomplete` event gives the
reason: Tetragon unreachable or restarted, no fork events, a process left running after the
shell ended, more than 5000 commands, or a session that didn't start with a shell. The shell
itself still opens. Some gaps can't be seen from here:

- **Shell built-ins** (`echo x > file`, `cd`, `kill` in most shells) start no program. In a
  guarded shell the typed line is still logged.
- **Work handed to something else:** a file the app later runs, a cron job, or a request to
  another service isn't the shell's own process.
- **Arguments only:** what a program does inside, such as a Python script's own calls, isn't shown.

**Arguments can hold secrets.** Unlike the typed line, they're recorded after the shell fills in
variables: `mysql -p$PASS` is logged with the password. Tetragon's `redactionFilters` can mask
them before the broker reads them. Events reach the log a few seconds late, and up to 35 seconds
after the shell ends.

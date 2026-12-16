# Installing ostiara

Two steps: an admin installs the broker with Helm once per cluster, then each person runs
`ostiara connect` once. Kubernetes 1.30 or newer is needed for the admission policy.

## 0. Get the CLI

Every release has builds for macOS, Linux and Windows, on amd64 and arm64.

**macOS**
```bash
brew install ostiara/tap/ostiara
```

**Linux**
```bash
# Debian, Ubuntu
curl -sSLO https://github.com/ostiara/ostiara/releases/download/v0.2.1/ostiara_0.2.1_amd64.deb
sudo apt install ./ostiara_0.2.1_amd64.deb
# Fedora, RHEL, Amazon Linux
sudo dnf install https://github.com/ostiara/ostiara/releases/download/v0.2.1/ostiara-0.2.1-1.x86_64.rpm
# anything else
curl -sSL https://github.com/ostiara/ostiara/releases/download/v0.2.1/ostiara_0.2.1_linux_amd64.tar.gz | tar xz ostiara
sudo install ostiara /usr/local/bin/
```
On arm64, use `arm64` in the `.deb` and `.tar.gz` names and `aarch64` in the `.rpm` name.
`brew install ostiara/tap/ostiara` works on Linux too, if you use Homebrew there.

**Windows**: download `ostiara_<version>_windows_amd64.zip` from
[GitHub Releases](https://github.com/ostiara/ostiara/releases) and put `ostiara.exe` on your PATH.

**Anywhere with Go**
```bash
go install github.com/ostiara/ostiara/cmd/ostiara@latest
```

To check a download, verify the signed checksums, then the file against them:

```bash
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/ostiara/ostiara/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
shasum -a 256 --ignore-missing -c checksums.txt
```

## 1. Install the broker

```bash
helm install ostiara oci://ghcr.io/ostiara/charts/ostiara \
  --namespace ostiara-system --create-namespace \
  --set 'namespaces={payments,orders}' \
  --set 'developers.groups={dev-team}'
```

`namespaces` is the only required setting: the namespaces ostiara serves. There the broker may
exec and port-forward, and nobody else can (`enforce.mode=Warn` to see who would be blocked
first). `developers` gets the `ostiara-developer` role there: see pods and logs, no exec.
With `enforce.enabled`, the broker also watches that this stays so, and posts to chat the moment
anyone changes ostiara's admission policies or opens break-glass. For that it may list and watch
namespaces and admission policies cluster-wide, read-only
([docs/audit.md](audit.md#5-changes-to-the-protection-itself)).

| Platform | Add | Notes |
|---|---|---|
| kind | nothing | The broker stays inside the cluster; reach it with `kubectl port-forward`. `hack/kind-up.sh` makes a cluster with API auditing on. |
| GKE | `-f charts/ostiara/values-gke.yaml` | Internal load balancer in your VPC. Google IAM roles such as *Kubernetes Engine Developer* include exec: give developers *Kubernetes Engine Viewer* instead. NetworkPolicy needs Dataplane V2 or network policy enforcement on. |
| EKS | `-f charts/ostiara/values-eks.yaml` | Internal NLB; needs the AWS Load Balancer Controller. Access policies such as *AmazonEKSClusterAdminPolicy* include exec. NetworkPolicy needs the VPC CNI's network policy support on. |
| AKS | `--set service.type=LoadBalancer --set 'service.annotations.service\.beta\.kubernetes\.io/azure-load-balancer-internal=true'` | Disable local accounts; with Azure RBAC, give developers a role without exec. |

With a load balancer, the NetworkPolicy lets in private address ranges
(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`); set `networkPolicy.allowCIDRs` to narrow it.
Pods in unlabelled namespaces stay blocked on GKE Dataplane V2 (Cilium), which doesn't match pod
addresses against these ranges. Some other plugins (Calico, for one) do, so there, if your pod range
is private, list only the ranges your people connect from.
Every other setting (approval rules, actions, chat, recording, audit signing, your own TLS
certificate) is in [`charts/ostiara/values.yaml`](../charts/ostiara/values.yaml).

### More than one broker

The broker runs as `replicas: 2` by default, spread across nodes. Sessions are Session objects
(`kubectl -n ostiara-system get sessions`), so any replica answers any request and a restart
keeps pending approvals. Only the broker may change them: with `enforce.enabled`, an admission
policy refuses everyone else, cluster admins included, since editing a session could approve it.
Finished sessions are deleted after `sessions.retention` (7 days).

Each replica records the shells it runs onto its own disk (`recordings.size` each), and
`ostiara replay` asks the replica that holds the recording. While that replica is down, its
recordings can't be viewed.

On shutdown or upgrade, a replica stops taking requests and waits up to `drainSeconds` (5
minutes) for open shells and port-forwards to end before cutting them. Upgrades replace one
replica at a time, so an upgrade can take that long per replica. While a replica restarts,
`ostiara exec` keeps waiting for its approval.

### Recordings in object storage

Set `recordings.bucket` and each recording moves to the bucket when its shell ends. Any
replica can then replay it, it survives the cluster, and with a retention lock nobody can change
it, the broker included. The broker writes to its disk first, uploads, and deletes its copy once
the bucket has it. If an upload fails it tries again every minute, and each upload is a
`recording.stored` audit event with the object's sha256. It only ever adds and reads objects:
writing over an existing one is refused, so grant it no more than that.

The broker uses the cloud's own workload identity, so there are no keys to manage:

**GKE** (Workload Identity on; GCS)

```bash
gcloud storage buckets create gs://ostiara-recordings --location=us-central1 --uniform-bucket-level-access --retention-period=1y
for role in roles/storage.objectCreator roles/storage.objectViewer; do
  gcloud storage buckets add-iam-policy-binding gs://ostiara-recordings --role=$role \
    --member=principal://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/PROJECT_ID.svc.id.goog/subject/ns/ostiara-system/sa/ostiara-broker
done
```

```yaml
recordings:
  bucket: gs://ostiara-recordings
```

**EKS** (S3, with IRSA or EKS Pod Identity): create the bucket with Object Lock and a default
retention, and a role for `ostiara-system/ostiara-broker` allowing `s3:PutObject` and
`s3:GetObject` on `arn:aws:s3:::BUCKET/*`, and `s3:ListBucket` on `arn:aws:s3:::BUCKET`
(without it S3 reports a missing recording as "access denied" instead of "not found").

```yaml
recordings:
  bucket: s3://ostiara-recordings?region=eu-west-1
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/ostiara-recordings # IRSA only
```

**AKS** (Azure Blob, with workload identity): a storage container with a time-based
immutability policy, a managed identity federated with `ostiara-system/ostiara-broker`, and a
role on the container that can create and read blobs. The built-in *Storage Blob Data
Contributor* also deletes; immutability keeps the recordings anyway.

```yaml
recordings:
  bucket: azblob://ostiara-recordings?storage_account=ACCOUNT
serviceAccount:
  annotations:
    azure.workload.identity/client-id: CLIENT_ID
podLabels:
  azure.workload.identity/use: "true"
```

S3-compatible stores such as MinIO work too:
`s3://bucket?endpoint=https://minio.example:9000&use_path_style=true&region=us-east-1`.
The cloud drivers are in the container image only, not the CLI downloads, which stay a third the
size. At startup the broker checks it can reach the bucket and won't start if it can't.

Check nothing gets around it, as an admin:

```bash
ostiara doctor
```

## 2. Connect, once per person

```bash
ostiara connect          # reads how to reach the broker through your normal kubeconfig login
ostiara actions -n payments
ostiara exec -n payments api-7f9c
```

`connect` saves the broker's address, CA and certificate name to `~/.config/ostiara/config.json`.
On kind (or any `ClusterIP` install) the broker isn't exposed, so an admin forwards it first:
`kubectl -n ostiara-system port-forward svc/ostiara-broker 8443:443`.

### Reaching an internal load balancer

The GKE and EKS presets give the broker a private address in your VPC, so it's only reachable
from inside that network. `ostiara connect` saves that address, and from a laptop outside the
network it then says it can't reach the broker yet. People reach it the way they reach your other
internal services:

- **A VPN into the VPC**: your company VPN, Cloud VPN or AWS Client VPN, or Interconnect /
  Direct Connect from the office. Then `ostiara connect` just works.
- **An internal DNS name or ingress** in front of the broker. Save it with
  `ostiara connect -url https://ostiara.internal.example`, and add the name to the certificate
  with `--set 'tls.extraDNSNames={ostiara.internal.example}'`.
- **For a quick test without a VPN**, an admin can forward the broker and save that address. The
  certificate includes `127.0.0.1`, and developers have no port-forward rights in `ostiara-system`:

  ```bash
  kubectl -n ostiara-system port-forward svc/ostiara-broker 8443:443
  ostiara connect -url https://127.0.0.1:8443
  ```

On a GKE VM that signs in as its attached service account, give it the `userinfo-email` scope as
well as `cloud-platform`. Without it GKE knows the account only by its numeric ID, so RBAC and
approvers that name its email don't match.

Exposing the broker publicly works too (callers still need a Kubernetes login and TLS), but it
puts the broker in reach of everyone; keep it internal unless you have a reason not to.

`OSTIARA_BROKER`, `OSTIARA_CA` and `OSTIARA_TLS_SERVER_NAME` still override the saved values.

## Upgrading from 0.1, or a 0.2.0 installed before December 16

v0.2.0 was re-released on 2026-12-16 with more in it, and v0.2.1 is the same code. Coming from
v0.1.0, or from the first v0.2.0 build, the broker becomes a StatefulSet instead of a Deployment and keeps sessions in the
cluster:

```bash
helm upgrade ostiara oci://ghcr.io/ostiara/charts/ostiara -n ostiara-system --reuse-values
```

- Requests waiting for approval during this upgrade are lost, once: earlier builds kept them in memory.
  Ask people to request again.
- Recordings made before the upgrade stay on the `ostiara-recordings` disk, which the upgrade
  keeps, but `ostiara replay` no longer looks there. To watch one, copy it off and play the file:

  ```bash
  kubectl -n ostiara-system run old-recordings --image=busybox --restart=Never --overrides='{"spec":{"volumes":[{"name":"old","persistentVolumeClaim":{"claimName":"ostiara-recordings","readOnly":true}}],"containers":[{"name":"old-recordings","image":"busybox","command":["sleep","3600"],"volumeMounts":[{"name":"old","mountPath":"/old","readOnly":true}]}]}}'
  kubectl -n ostiara-system cp old-recordings:/old/recordings/SESSION_ID.cast SESSION_ID.cast
  ostiara replay SESSION_ID.cast
  kubectl -n ostiara-system delete pod old-recordings
  ```

  Delete the `ostiara-recordings` PVC once you no longer need them.
- With `deploy/broker.yaml` instead of the chart, delete the old Deployment first
  (`kubectl -n ostiara-system delete deployment ostiara-broker`), then apply `deploy/broker.yaml`
  and `deploy/admission-policy.yaml`.

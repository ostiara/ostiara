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
curl -sSLO https://github.com/ostiara/ostiara/releases/download/v0.1.0/ostiara_0.1.0_amd64.deb
sudo apt install ./ostiara_0.1.0_amd64.deb
# Fedora, RHEL, Amazon Linux
sudo dnf install https://github.com/ostiara/ostiara/releases/download/v0.1.0/ostiara-0.1.0-1.x86_64.rpm
# anything else
curl -sSL https://github.com/ostiara/ostiara/releases/download/v0.1.0/ostiara_0.1.0_linux_amd64.tar.gz | tar xz ostiara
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

| Platform | Add | Notes |
|---|---|---|
| kind | nothing | The broker stays inside the cluster; reach it with `kubectl port-forward`. `hack/kind-up.sh` makes a cluster with API auditing on. |
| GKE | `-f charts/ostiara/values-gke.yaml` | Internal load balancer in your VPC. Google IAM roles such as *Kubernetes Engine Developer* include exec: give developers *Kubernetes Engine Viewer* instead. NetworkPolicy needs Dataplane V2 or network policy enforcement on. |
| EKS | `-f charts/ostiara/values-eks.yaml` | Internal NLB; needs the AWS Load Balancer Controller. Access policies such as *AmazonEKSClusterAdminPolicy* include exec. NetworkPolicy needs the VPC CNI's network policy support on. |
| AKS | `--set service.type=LoadBalancer --set 'service.annotations.service\.beta\.kubernetes\.io/azure-load-balancer-internal=true'` | Disable local accounts; with Azure RBAC, give developers a role without exec. |

With a load balancer, the NetworkPolicy lets in private address ranges
(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`); set `networkPolicy.allowCIDRs` to narrow it.
Every other setting (approval rules, actions, chat, recording, audit signing, your own TLS
certificate) is in [`charts/ostiara/values.yaml`](../charts/ostiara/values.yaml).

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

`OSTIARA_BROKER`, `OSTIARA_CA` and `OSTIARA_TLS_SERVER_NAME` still override the saved values.

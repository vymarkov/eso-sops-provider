# Running the e2e on DevPod

The e2e (`test/e2e/run.sh`, `make test-e2e`) is a real-provider test on a disposable
k3d cluster. It:

1. builds the operator image and a fixture Git smart-HTTP server image and imports both into k3d;
2. installs External Secrets Operator (Helm) and the `eso-sops-provider` chart (`httpPlain=true`, e2e only);
3. serves a Git repo containing two age-encrypted `SopsSecret` files (`team-a/app-db`, `team-b/app-db`);
4. applies a `ClusterGitRepository` and an `AccessPolicy` that lets only `team-a/eso-reader` read `team-a/*`;
5. asserts `team-a/app-db` materializes as a Kubernetes Secret through ESO, and that cross-namespace
   reads (`team-a` -> `team-b/app-db`), an unauthorized client (`team-b`, no policy) and a bogus token
   are denied (no Secret, ExternalSecret `Ready=False`; HTTP 403/403/401).

The age private key in `test/e2e/fixtures/age-key.txt` is **test-only**; regenerate fixtures with
`test/e2e/fixtures/gen.sh` (needs `age-keygen`, `sops`).

## Prerequisites on the DevPod workspace

- A working Docker daemon (docker-in-docker feature, or the host socket mounted). `docker ps` must work.
- `k3d` >= 5.9, `kubectl`, `helm` >= 3.14 on `PATH`.
- Outbound internet: `charts.external-secrets.io`, `ghcr.io` (ESO image), Docker Hub (`rancher/k3s`,
  `curlimages/curl`), `alpine` package mirrors (git server image build), Go module proxy (image build).
- ~4 CPU / 8 GiB RAM free; no nested virtualization is required (k3d runs k3s in containers).

Devcontainer feature hints (`.devcontainer/devcontainer.json`):

```json
"features": {
  "ghcr.io/devcontainers/features/docker-in-docker:2": {},
  "ghcr.io/devcontainers/features/kubectl-helm-minikube:1": {"minikube": "none"}
}
```

Install k3d with `curl -fsSL https://raw.githubusercontent.com/k3d-io/k3d/main/install.sh | TAG=v5.9.0 bash`.

## Run

```bash
make test-e2e                                   # defaults: ESO 2.15.0, k3s v1.32.13-k3s1
ESO_VERSION=3.0.0 K3S_IMAGE=v1.34.13-k3s1 make test-e2e
E2E_KEEP=1 make test-e2e                        # keep/reuse cluster eso-sops-e2e for debugging
```

Expected duration: ~2 min locally with warm image caches; allow 15-30 min on a cold DevPod
(image pulls and the Go build dominate). Success ends with `E2E PASS (ESO <v>, k3s <tag>)`.
Without `E2E_KEEP=1` the cluster is deleted on exit.

## CI matrix

`.github/workflows/e2e.yaml` runs on PRs, pushes to `master`/`main` and manual dispatch, with
`fail-fast: false`:

| Axis | Values (verified to exist) |
| --- | --- |
| ESO chart/app | `2.14.0`, `2.15.0`, `3.0.0` |
| k3s image (K8s) | `v1.32.13-k3s1`, `v1.33.13-k3s1`, `v1.34.13-k3s1` |

Run locally: ESO 2.15.0 and 3.0.0 on k3s `v1.32.5-k3s1`; the remaining cells are exercised by CI.

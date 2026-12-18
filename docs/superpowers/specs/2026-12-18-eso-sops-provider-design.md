# eso-sops-provider — Design

**Status:** Draft — awaiting owner approval  
**Date:** 2026-12-18  
**Repo:** https://github.com/vymarkov/eso-sops-provider  
**License:** Apache-2.0  
**API group:** `eso-sops-provider.vymarkov.github.io`

## Intent

Build an open-source Kubernetes operator that acts as an [External Secrets Operator](https://external-secrets.io/) (ESO) webhook provider: it clones Git repositories over HTTPS, finds `SopsSecret` manifests, decrypts them with **age** keys held by the server, and serves the resulting key/value data to ESO. Homelab migration off `sops-secrets-operator` is **out of scope** for this project (separate ADR after v0.1).

## Why

- Keep encrypted secrets in Git (SOPS) while letting ESO own the Kubernetes `Secret` lifecycle.
- Fix the multi-tenant failure mode seen in an earlier spike: one client must not read another client's secrets.
- Ship a reusable public project, not a one-off homelab script.

## Goals

- Serve decrypted `SopsSecret` templates to ESO via the webhook provider API.
- Multi-client access control with path/namespace permissions (`AccessPolicy`).
- Multi-repo support (HTTPS + token only).
- Safe failure: serve last-good snapshot when Git or decrypt fails; `404` only when a template was intentionally removed.
- Observable: Prometheus metrics, structured logs, audit of every read (no secret values).
- Tested: unit (`-race`, including cross-client regression), envtest, e2e on k3d with real ESO across version matrix; e2e also runnable on DevPod.

## Non-goals

- Migrating k8s-homelab / replacing `sops-secrets-operator` in this repo.
- SSH Git credentials.
- KMS / GCP KMS / AWS KMS / PGP decryption in v0.1 (age only).
- Arbitrary SOPS YAML that is not a `SopsSecret` CR.
- Storing or forwarding plaintext secrets outside ESO's pull model.

## Anti-goals

- A server where any authenticated client can list or read all secrets (the spike vulnerability).
- Exposing the secrets API on the public internet together with Git webhooks.
- Returning HTTP 404 on transient Git/decrypt failure (ESO treats 404 as delete).

## Constraints

- ESO webhook auth: only headers from a Kubernetes Secret (or NTLM). No client certs; no automatic ServiceAccount token injection by ESO itself — TokenReview path uses a token the operator/docs tell the user to put in that Secret.
- First version: **age** only for SOPS.
- Stateless process; default **1 replica**.
- TLS on by default; HTTP only with an explicit flag.
- Git: HTTPS + token; no SSH keys in v0.1.

## Approaches considered

| | Approach | Trade-offs |
|---|---|---|
| **A (chosen)** | Kubebuilder + controller-runtime operator with CRDs | Standard K8s operator UX; envtest; more scaffolding |
| B | Single binary + ConfigMap/file config, no CRDs | Faster MVP; conflicts with chosen CRD/operator model |
| C | Operator SDK / Ansible operator | Same outcome as A; heavier toolchain for this size |

**Chosen: A.**

## Architecture

```
Git host(s) --HTTPS token--> [eso-sops-provider]
                                |  poll / webhook
                                |  decrypt age in-process
                                v
                         in-memory snapshot
                                ^
ESO ExternalSecret --webhook--> secrets API (cluster-internal Service, TLS)
Git host webhook -------------> webhook API (separate port/Service, may be public)
```

- **Secrets API** (ESO): never publicly exposed; NetworkPolicy / separate Service.
- **Webhook API** (Git hosts): separate port + Service so funnel/tunnel/Ingress can reach it without opening the secrets API.
- Controllers reconcile CRDs into runtime config (repos, clients/policies, age key refs).
- One process holds an atomic snapshot of decrypted secrets; poll and webhook coalesce into one refresh.

### Components (logical)

1. **Git sync** — go-git shallow single-branch clone/fetch; configurable poll (default 1m, min 10s); webhook-triggered refresh with signature verification.
2. **SopsSecret loader** — find `SopsSecret` YAML; decrypt with age via SOPS Go library (no `exec`); map templates to addresses `namespace/templateName`.
3. **AuthN** — TokenReview (default) for in-cluster SA tokens; bearer tokens (config stores hashes only) for out-of-cluster.
4. **AuthZ** — cluster-scoped `AccessPolicy`; namespaced `GitRepository` only serves its own namespace; cluster repo “own namespace” shortcut is **off** unless admin sets a flag on the repo.
5. **ESO webhook handler** — implement ESO webhook provider contract; optional force-sync annotation on matching `ExternalSecret` after successful refresh (**on by default**).
6. **Observability** — Prometheus metrics; JSON logs; audit events for each secret read (identity, address, allow/deny); CR status + Events.

## CRDs (API group `eso-sops-provider.vymarkov.github.io`)

Exact field schemas are left to the builder within these rules:

| Kind | Scope | Role |
|---|---|---|
| `ClusterGitRepository` | cluster | Admin-defined Git source; optional flag to allow TokenReview clients to read their own namespace without `AccessPolicy` (default **false**) |
| `GitRepository` | namespaced | Same sync for **that** namespace only |
| `AccessPolicy` | cluster | Who may read which `namespace/templateName` (and/or prefixes) from which repo |

Git credentials and age private keys live in Kubernetes `Secret`s referenced by the CRDs — never in CR plaintext.

## Secret addressing

ESO `remoteRef.key` = `namespace/templateName`, matching `SopsSecret.metadata.namespace` and `spec.secretTemplates[].name`.

### Template payload rules (builder must follow)

- Decode `data` from base64; merge with `stringData` (`stringData` wins, Kubernetes semantics).
- Ignore template `type`, labels, and annotations — ESO owns those on the resulting `Secret`.

## Failure behaviour

| Situation | Response |
|---|---|
| Git unreachable / decrypt error | Keep serving **last successful** snapshot |
| Template removed from Git after successful sync | HTTP **404** (ESO deletes) |
| AuthN/AuthZ failure | HTTP **401/403**, audit deny |

## Webhook signatures (v0.1)

- `X-Hub-Signature-256` (GitHub, Gitea)
- `X-Forgejo-Signature`, `X-Gitea-Signature`
- `X-Gitlab-Token` and Standard Webhooks (GitLab)

## Auth (defaults after Q14)

- **TokenReview** enabled by default (in-cluster).
- **Bearer** tokens supported (hashes in config/Secret) for external clients.
- **force-sync** of ExternalSecrets after refresh: **on** by default.
- TLS: **on** by default.

## Distribution

- GoReleaser: multi-arch images (amd64, arm64) to ghcr.io
- cosign signatures, SBOM
- Helm chart as OCI artifact
- CI: GitHub Actions

## Testing

- Unit tests with `-race`, including regression: client A cannot read client B's secrets.
- envtest for controllers/CRDs.
- e2e on k3d with real ESO; matrix: **ESO 2.14, 2.15, 3.0** and **three latest Kubernetes minors**.
- e2e runnable in CI and on DevPod.

## What's left to the builder

- Exact CRD OpenAPI schemas and status conditions.
- Concrete ESO webhook request/response JSON mapping (follow current ESO webhook provider docs for the matrix versions).
- Helm values shape and RBAC manifests.
- Metric names and label set (must not include secret values or raw tokens).
- Poll jitter / webhook debounce constants within the stated defaults.
- Choice of HTTP framework (stdlib vs chi/gin) behind the webhook handlers.

## Owner decisions (grilling Q1–Q25) — record

1. Full open-source project (not homelab-only).
2. Multi-client path permissions.
3. Server-held key set; access via permissions.
4. `SopsSecret` only.
5. Multi-repo; HTTPS token only (no SSH).
6→14. force-sync + TokenReview **on** by default once operator path chosen.
7. Last-good on failure.
8. Stateless; 1 replica default.
9. Address = `namespace/templateName`.
10. Bearer + TokenReview (TokenReview default after Q14).
11. TLS default.
12–13. CRD operator; cluster + namespaced repo kinds.
15. Apache-2.0.
16. Repo `vymarkov/eso-sops-provider`.
17. Full GH Actions release set.
18. Metrics + per-read audit.
19. DevPod + ESO/K8s version matrix.
20. Separate ports/Services for webhook vs secrets API.
21. age only in v0.1.
22. Project only; homelab ADR later.
23. Create public repo immediately.
24. API group `eso-sops-provider.vymarkov.github.io`.
25. Cluster repo “own namespace” access **off** unless admin flag.

## Calls made by the designer (correct if wrong)

- Framework: **kubebuilder + controller-runtime**.
- Git: **go-git**, shallow single-branch.
- Decrypt: **SOPS Go library in-process** (no CLI `exec`).
- Default poll **1m**, minimum **10s**; atomic snapshot swap; coalesce burst webhooks.
- Ignore template metadata beyond name/namespace/data as specified above.
- **SopsSecret API:** accept `isindir.github.com/v1alpha3` (and document converting older alphas). Other versions are a follow-up if needed.
- **Namespaced `GitRepository`:** both filter and enforce — index only templates whose `metadata.namespace` matches the CR namespace; API rejects other namespaces for that source.
- **Cold start (no successful snapshot yet):** secrets API returns **503** (not Ready); never 404. Probes / Helm docs must say ESO should wait for Ready.
- **Partial decrypt failure on refresh:** keep previous snapshot for that repo (all-or-nothing per repo). Operator status/Events list failing files.
- **Age keys:** one or more private keys in a referenced `Secret` (concatenated `keys.txt` style or multiple keys). Decrypt tries all held keys; optional `.sops.yaml` in the repo is used only as SOPS would for decrypt rules, not for writing.
- **Git discovery:** walk the tree for YAML that unmarshals as `SopsSecret`; optional `spec.path` / prefix on the repo CR to limit the walk.
- **Webhook routing:** shared webhook listener with per-repo path or id + signing secret referenced on the CR.
- **force-sync:** annotate ExternalSecrets that use this ClusterSecretStore/SecretStore **and** whose `remoteRef.key` is in the set of addresses that changed (or were refreshed from that repo). RBAC limited to namespaces the operator is configured to manage (default: all, documented).
- **Bearer clients:** entries in an operator `Secret` (or CR-referenced Secret): `clientID` + **hash** of token; `AccessPolicy` subjects reference `clientID`. Audit logs `clientID` / SA name, never the raw token.
- **AccessPolicy TokenReview subjects (B1):** ServiceAccount only — `system:serviceaccount:<ns>:<name>`, plus optional “all SAs in namespace” selector. No groups / arbitrary usernames in v0.1.
- **Duplicate address across sources (B2):** conflict — do **not** serve that `namespace/templateName`; status/Events on both repos; API returns an error (not a silent pick) until the conflict is resolved.
- **Repo CR deleted/disabled (B3):** configurable via `spec.removalPolicy` (operator-wide default allowed):
  - **`StopServing`** (default) — drop addresses from the snapshot immediately; subsequent reads return 404 so ESO deletes Secrets.
  - **`StopServingAfter`** — keep last-good until `spec.removalGracePeriod` elapses, then behave as `StopServing`.
  - **`Retain`** — keep serving last-good until an admin clears it; docs must warn this can leave zombie Secrets.

# eso-sops-provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship v0.1 of an ESO webhook provider that syncs `SopsSecret` (age) from Git and serves them with multi-client AuthZ.

**Architecture:** Kubebuilder operator (API group `eso-sops-provider.vymarkov.github.io`) reconciles repo/policy CRs into an in-memory atomic snapshot; separate HTTP listeners for ESO secrets API (TLS, cluster-internal) and Git webhooks (separate port).

**Tech Stack:** Go 1.23+, kubebuilder/controller-runtime, go-git, getsops/sops (age), Prometheus client, envtest, k3d e2e, GoReleaser, Helm OCI, GitHub Actions.

**Spec:** [docs/superpowers/specs/2026-12-18-eso-sops-provider-design.md](../specs/2026-12-18-eso-sops-provider-design.md)

## Global Constraints

- License Apache-2.0; public repo `vymarkov/eso-sops-provider`.
- API group `eso-sops-provider.vymarkov.github.io`; kinds `ClusterGitRepository`, `GitRepository`, `AccessPolicy`.
- Address = `namespace/templateName`; SopsSecret `isindir.github.com/v1alpha3` only in v0.1.
- Decrypt age in-process via SOPS Go library — no `exec`, no SSH Git, no non-SopsSecret YAML as secrets.
- Last-good on Git/decrypt failure; cold start → HTTP 503 (never 404); intentional remove → 404.
- Duplicate address across sources → conflict (do not serve); AuthZ subjects = ServiceAccount (+ optional all-SAs-in-ns) and bearer `clientID`.
- `removalPolicy`: `StopServing` (default) | `StopServingAfter` + `removalGracePeriod` | `Retain`.
- TokenReview + force-sync **on** by default; TLS **on** by default; separate secrets vs webhook ports/Services.
- Unit tests with `-race`; e2e matrix ESO 2.14/2.15/3.0 × three latest K8s minors (CI + DevPod).
- Metrics/logs/audit must never include secret values or raw tokens.

## Review Focus

1. **Cross-client read** — SA/bearer A must never receive B’s address even if both AuthN succeed → Task 5 regression test.
2. **404 vs 503** — missing template after successful sync is 404; no Ready snapshot is 503; Git down keeps last-good → Tasks 3–4, 6.
3. **Conflict address** — two repos publish same `ns/name` → error response, not silent pick → Task 3.
4. **Partial decrypt** — one bad file in a refresh must not replace that repo’s last-good → Task 4.
5. **Webhook signature reject** — invalid/missing signature must not refresh snapshot → Task 7.

## File map (created across tasks)

```
api/v1alpha1/          CRD types + zz_generated
internal/address/      Parse/validate namespace/templateName
internal/snapshot/     Atomic store, conflict detection, removalPolicy
internal/sopssecret/   YAML load, age decrypt, data/stringData merge
internal/gitrepo/      go-git shallow clone/fetch + path walk
internal/authn/        TokenReview + bearer hash verify
internal/authz/        AccessPolicy evaluation
internal/secretsapi/   ESO webhook HTTP handler
internal/githook/      Git host webhook HTTP handler
internal/forcesync/    Annotate ExternalSecrets after refresh
controllers/           Reconcile CRs → sync loop config
cmd/main.go            Entrypoint, dual listeners, TLS flags
config/                Kubebuilder RBAC, samples
charts/eso-sops-provider/
test/e2e/
.github/workflows/
```

---

### Task 1: Kubebuilder scaffold + CI smoke

**Files:**
- Create: `PROJECT`, `Makefile`, `go.mod`, `cmd/main.go` (stub), `Dockerfile`, `.github/workflows/ci.yaml`
- Create: `api/v1alpha1/groupversion_info.go` (group `eso-sops-provider.vymarkov.github.io`, version `v1alpha1`)

**Interfaces:**
- Produces: module path `github.com/vymarkov/eso-sops-provider`; `make test` runs `go test ./... -race`

- [ ] **Step 1:** Scaffold with kubebuilder (`domain vymarkov.github.io`, repo `eso-sops-provider`, multi-group off). Ensure API group string is exactly `eso-sops-provider.vymarkov.github.io`.
- [ ] **Step 2:** Add CI workflow: `go test ./... -race` on push/PR (ubuntu).
- [ ] **Step 3:** Run `make test` (or `go test ./... -race`) — Expected: PASS (empty packages ok).
- [ ] **Step 4:** Commit `chore: kubebuilder scaffold and race CI`

---

### Task 2: CRD types

**Files:**
- Create: `api/v1alpha1/clustergitrepository_types.go`
- Create: `api/v1alpha1/gitrepository_types.go`
- Create: `api/v1alpha1/accesspolicy_types.go`
- Create: `api/v1alpha1/*_test.go` (validation table tests via `+kubebuilder:validation` / webhook or unit helpers)
- Modify: generated manifests under `config/crd/`

**Interfaces:**
- Produces:
  - `RemovalPolicy` string enum: `StopServing` | `StopServingAfter` | `Retain`; default `StopServing`
  - `ClusterGitRepositorySpec`: `URL`, `Branch`, `Path` (optional), `GitTokenSecretRef`, `AgeKeySecretRef`, `PollInterval` (default 1m, min 10s), `Webhook` (path id + secret ref), `RemovalPolicy`, `RemovalGracePeriod`, `AllowOwnNamespace` bool (default false)
  - `GitRepositorySpec`: same fields minus `AllowOwnNamespace` (always own ns)
  - `AccessPolicySpec`: `Subjects` (`ServiceAccount` ref and/or `Namespace` for all-SAs, and/or `BearerClientID`), `AllowedAddresses` (exact `ns/name` and/or prefix), optional `RepositoryRefs`
- Status: `Ready`, `LastSyncTime`, `LastSyncError`, `ConflictAddresses []string`

- [ ] **Step 1:** Write failing tests that default `RemovalPolicy` is `StopServing` and reject unknown enum values (use generated DeepCopy + validation helper or CRD schema round-trip).
- [ ] **Step 2:** Implement types + markers; `make manifests generate`
- [ ] **Step 3:** Tests PASS; commit `feat(api): CRDs for repos and AccessPolicy`

---

### Task 3: Address + snapshot store

**Files:**
- Create: `internal/address/address.go`, `address_test.go`
- Create: `internal/snapshot/store.go`, `store_test.go`

**Interfaces:**
- Produces:
  - `address.Parse(s string) (Namespace, Name string, err error)` — requires exactly one `/`, non-empty parts
  - `snapshot.Store` with:
    - `ReplaceRepo(repoID string, secrets map[address.Address]map[string][]byte) error` — all-or-nothing for that repo; on empty map still clears repo contribution
    - `Get(addr address.Address) (data map[string][]byte, err error)` — errors: `ErrNotReady` (no successful global state yet), `ErrNotFound`, `ErrConflict`
    - `MarkReady()` after first successful sync of any repo
    - `RemoveRepo(repoID string, policy api.RemovalPolicy, grace time.Duration, now time.Time)` implementing StopServing / StopServingAfter / Retain
  - Conflict: if two repoIDs claim same address, `Get` returns `ErrConflict` and neither data is served

- [ ] **Step 1:** Failing tests:
  - `TestParseAddress`
  - `TestGetNotReadyIsErrNotReady`
  - `TestReplaceRepoThenGet`
  - `TestConflictTwoRepos`
  - `TestRemoveRepoStopServing`
  - `TestRemoveRepoRetain`
  - `TestRemoveRepoStopServingAfter`
- [ ] **Step 2:** Implement; `go test ./internal/address ./internal/snapshot -race` PASS
- [ ] **Step 3:** Commit `feat: atomic snapshot store with conflict and removalPolicy`

---

### Task 4: SopsSecret load + age decrypt

**Files:**
- Create: `internal/sopssecret/load.go`, `merge.go`, `load_test.go`
- Create: `internal/sopssecret/testdata/` (age key + encrypted fixture generated in test setup)

**Interfaces:**
- Consumes: age private keys as `[]byte` / identity list
- Produces:
  - `LoadDecrypted(yaml []byte, identities []age.Identity) (templates []Template, err error)`
  - `Template{ Namespace, Name string; Data map[string][]byte }` — only `isindir.github.com/v1alpha3` `SopsSecret`; merge `data` (b64) + `stringData` (`stringData` wins); ignore type/labels/annotations
  - `LoadTree(files map[string][]byte, identities …, namespaceFilter *string) (map[address.Address]map[string][]byte, err error)` — skip non-matching YAML; **if any decrypt fails, return error and empty map** (caller keeps last-good)

- [ ] **Step 1:** Failing tests for merge precedence, wrong apiVersion rejected, decrypt success, decrypt failure returns error without partial map, namespaceFilter drops other ns
- [ ] **Step 2:** Implement with SOPS Go API + age; tests PASS with `-race`
- [ ] **Step 3:** Commit `feat: decrypt SopsSecret v1alpha3 with age`

---

### Task 5: AuthN + AuthZ (cross-client regression)

**Files:**
- Create: `internal/authn/tokenreview.go`, `bearer.go`, `authn_test.go`
- Create: `internal/authz/policy.go`, `policy_test.go`

**Interfaces:**
- Produces:
  - `authn.Authenticator.Authenticate(ctx, rawToken string) (Principal, error)` — Principal is either `ServiceAccount{Namespace,Name}` or `BearerClient{ID}`
  - Bearer: constant-time compare against SHA-256 (or bcrypt) hashes from config; store never keeps raw tokens
  - `authz.Authorizer.Allow(principal Principal, addr address.Address, repoID string) bool`
  - AccessPolicy rules: SA exact, all SAs in namespace, bearer clientID; address exact or prefix; optional repo binding

- [ ] **Step 1:** Failing tests including **`TestClientACannotReadClientBSecret`** (AuthN both succeed; AuthZ denies cross read)
- [ ] **Step 2:** Implement; `go test ./internal/authn ./internal/authz -race` PASS
- [ ] **Step 3:** Commit `feat: TokenReview/bearer AuthN and AccessPolicy AuthZ`

---

### Task 6: ESO secrets HTTP API

**Files:**
- Create: `internal/secretsapi/handler.go`, `handler_test.go`
- Create: `internal/secretsapi/eso.go` (request/response types matching ESO webhook provider for matrix versions — pin one struct set, document version notes)

**Interfaces:**
- Consumes: `snapshot.Store`, `authn.Authenticator`, `authz.Authorizer`
- Produces: `http.Handler` on secrets port
  - Map store errors: `ErrNotReady`→503, `ErrNotFound`→404, `ErrConflict`→409, AuthN fail→401, AuthZ deny→403
  - Audit log fields: principal, address, allow/deny — **no values**
  - Prometheus counters: requests total by status; no secret labels

- [ ] **Step 1:** httptest tests for 503/404/409/401/403/200 paths + audit assertion (no data bytes in log buffer)
- [ ] **Step 2:** Implement with stdlib `net/http`; tests PASS
- [ ] **Step 3:** Commit `feat: ESO secrets webhook HTTP API`

---

### Task 7: Git sync + Git host webhooks

**Files:**
- Create: `internal/gitrepo/sync.go`, `sync_test.go` (httptest git or fixtures)
- Create: `internal/githook/handler.go`, `handler_test.go`

**Interfaces:**
- Produces:
  - `gitrepo.Syncer.Sync(ctx, spec) (files map[string][]byte, rev string, err error)` — HTTPS + token, shallow single-branch
  - `githook.Handler` — verify `X-Hub-Signature-256`, `X-Forgejo-Signature` / `X-Gitea-Signature`, `X-Gitlab-Token` / Standard Webhooks; on success enqueue debounce refresh (coalesce); invalid signature → 401 and **no** refresh

- [ ] **Step 1:** Tests: valid signature triggers refresh callback once when burst; invalid signature no callback
- [ ] **Step 2:** Implement; commit `feat: git sync and signed host webhooks`

---

### Task 8: Controllers + force-sync + main wiring

**Files:**
- Create: `controllers/clustergitrepository_controller.go`, `gitrepository_controller.go`, `accesspolicy_controller.go` (+ envtest)
- Create: `internal/forcesync/annotator.go`, `annotator_test.go`
- Modify: `cmd/main.go` — two listeners (secrets TLS default; webhook port); flags `--http-plain` to disable TLS (off by default)

**Interfaces:**
- Controllers watch CRs + referenced Secrets; drive sync loop into `snapshot.Store`; apply `removalPolicy` on delete
- force-sync: patch ExternalSecrets using this store whose `remoteRef.key` is in changed address set
- Cluster `AllowOwnNamespace=false` by default: TokenReview SA may read own ns from cluster repo **only** when flag true; else need AccessPolicy

- [ ] **Step 1:** envtest: create ClusterGitRepository → status Ready after fake sync; delete with StopServing clears addresses
- [ ] **Step 2:** Implement controllers + main; tests PASS
- [ ] **Step 3:** Commit `feat: controllers, force-sync, dual HTTP listeners`

---

### Task 9: Helm chart + samples + NetworkPolicy notes

**Files:**
- Create: `charts/eso-sops-provider/` (Deployment replicas default 1, two Services, RBAC for TokenReview + ExternalSecret patch, optional NetworkPolicy example)
- Create: `config/samples/` for each CRD
- Create: `docs/deploy.md` (TLS, separate webhook exposure, cold-start 503)

- [ ] **Step 1:** `helm lint charts/eso-sops-provider`
- [ ] **Step 2:** Commit `feat: Helm chart and samples`

---

### Task 10: e2e k3d + matrix CI + DevPod doc

**Files:**
- Create: `test/e2e/` (kind/k3d script, fixture Git repo with encrypted SopsSecret, ESO install, assert Secret materializes; assert cross-ns deny)
- Create: `.github/workflows/e2e.yaml` matrix ESO 2.14/2.15/3.0 × three K8s minors (or documented subset if GHA minutes force stagger — prefer full matrix)
- Create: `docs/devpod-e2e.md`

- [ ] **Step 1:** One local e2e path green on k3d
- [ ] **Step 2:** Wire CI + DevPod instructions
- [ ] **Step 3:** Commit `test: e2e with ESO on k3d`

---

### Task 11: GoReleaser + cosign + SBOM + OCI Helm

**Files:**
- Create: `.goreleaser.yaml`, `.github/workflows/release.yaml`
- Document ghcr image `ghcr.io/vymarkov/eso-sops-provider`

- [ ] **Step 1:** Tag `v0.1.0-rc.1` dry-run locally (`goreleaser release --snapshot`)
- [ ] **Step 2:** Commit `ci: release pipeline with cosign and SBOM`

---

## Spec coverage checklist

| Spec area | Task |
|---|---|
| CRDs + API group | 2 |
| Snapshot / conflict / removalPolicy | 3 |
| SopsSecret age decrypt | 4 |
| AuthN/AuthZ + cross-client | 5 |
| ESO secrets API + 503/404 | 6 |
| Git HTTPS + host webhooks | 7 |
| Controllers, force-sync, TLS dual port | 8 |
| Helm / samples | 9 |
| e2e matrix + DevPod | 10 |
| Release artifacts | 11 |
| Homelab migration | out of scope (no task) |

# Deploying eso-sops-provider

Install the Helm chart after creating the secrets API TLS material and (for production)
configuring network isolation for the ESO secrets listener. Enable the Git webhook
listener only when a Git host will push to it.

## Published artifacts (GHCR)

Release tags `v*` publish:

| Artifact | Location |
| --- | --- |
| Container image | `ghcr.io/vymarkov/eso-sops-provider:<git-tag>` (multi-arch `linux/amd64`, `linux/arm64`) |
| Helm chart (OCI) | `oci://ghcr.io/vymarkov/charts/eso-sops-provider` |

Image tags on GHCR include the `v` prefix (same string as the Git tag, e.g. `v0.1.0`).
Helm chart versions in OCI use semver **without** `v` (`helm install --version 0.1.0` for tag `v0.1.0`).

Pull the image:

```bash
docker pull ghcr.io/vymarkov/eso-sops-provider:v0.1.0
```

Install from the OCI chart registry (Helm 3.8+):

```bash
helm install eso-sops-provider oci://ghcr.io/vymarkov/charts/eso-sops-provider \
  --version 0.1.0 \
  --namespace eso-sops-provider-system --create-namespace
```

Released charts set `appVersion` to the Git tag (`v0.1.0`). The deployment template uses
`image.tag` when set, otherwise `Chart.AppVersion`, so the OCI install above pulls
`ghcr.io/vymarkov/eso-sops-provider:v0.1.0` with no extra `--set`. Override only when pinning
a different image: `--set image.tag=v0.1.0`.

### Cosign verification

Images and Helm charts are signed with [cosign](https://docs.sigstore.dev/cosign/) (keyless,
GitHub Actions OIDC). Verify a release image:

```bash
cosign verify ghcr.io/vymarkov/eso-sops-provider:v0.1.0 \
  --certificate-identity-regexp 'https://github.com/vymarkov/eso-sops-provider/.github/workflows/release.yaml@refs/tags/v0.1.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Verify the Helm chart OCI artifact:

```bash
cosign verify ghcr.io/vymarkov/charts/eso-sops-provider:0.1.0 \
  --certificate-identity-regexp 'https://github.com/vymarkov/eso-sops-provider/.github/workflows/release.yaml@refs/tags/v0.1.0' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Replace `v0.1.0` / `0.1.0` with the tag you installed. Checksums and SBOMs for Linux archives
are attached to the [GitHub Release](https://github.com/vymarkov/eso-sops-provider/releases).

CI only needs `GITHUB_TOKEN` with `packages: write` (workflow default for tagged releases).

## Helm install

CRDs ship under `charts/eso-sops-provider/crds/` and are applied on `helm install` / `helm upgrade`.

```bash
helm upgrade --install eso-sops-provider ./charts/eso-sops-provider \
  --namespace eso-sops-provider-system --create-namespace \
  --set image.tag=v0.1.0
```

Defaults: one replica, TLS secrets API on port 8443, Git webhook listener **off**
(`webhook.enabled: false`), `forceSync` enabled. Repositories poll Git until you
enable webhooks.

### Secrets API TLS

Production requires TLS (`httpPlain: false`, the default). Create a Kubernetes `Secret` with
`tls.crt` and `tls.key` before install (name defaults to `eso-sops-provider-secrets-api-tls`):

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout tls.key -out tls.crt -days 365 \
  -subj "/CN=eso-sops-provider-secrets-api"

kubectl create secret tls eso-sops-provider-secrets-api-tls \
  --cert=tls.crt --key=tls.key \
  -n eso-sops-provider-system
```

ESO must trust this certificate (install a CA-signed cert in production, or configure ESO
webhook `caBundle` / skip-verify only in development).

For local dev only, set `httpPlain: true` — tokens and secret values traverse the network in clear text.

### Secrets Service and optional Git webhook Service

| Service | Port | Purpose |
| --- | --- | --- |
| `<release>-secrets` | 8443 (TLS) | ESO webhook provider — **cluster-internal only** |
| `<release>-webhook` | 8080 (HTTP) | Git host push webhooks — created only when `webhook.enabled: true` |

Never expose the **secrets** Service on the public internet. With the default
`webhook.enabled: false`, the chart does not start the Git webhook listener, does not
expose container port 8080, and does not create the webhook Service.

To accept Git host push webhooks:

```bash
helm upgrade --install eso-sops-provider ./charts/eso-sops-provider \
  --namespace eso-sops-provider-system --create-namespace \
  --set image.tag=v0.1.0 \
  --set webhook.enabled=true
```

Git providers then need reachability to the **webhook** Service (or an Ingress that
targets it). The chart uses `ClusterIP`; choose Ingress, Gateway API, or `LoadBalancer`
for webhooks separately.

Example webhook URL path: `http://<webhook-host>/hooks/<pathID>` (see `WebhookSpec.pathID` on repository CRs).

## Readiness and cold start (503)

Until at least one repository sync succeeds, the in-memory snapshot is empty. The readiness
probe (`GET /readyz` on port 8081) fails and the **secrets API returns HTTP 503** for reads.
This is intentional — ESO must not treat missing templates as deletions (404).

Wait for:

1. `kubectl wait deployment -l app.kubernetes.io/name=eso-sops-provider -n <ns> --for=condition=Available`
2. Repository CR `status.ready: true`

Then point ESO `SecretStore` / `ClusterSecretStore` webhook URLs at the secrets Service.

## Repository and API rules

- **HTTPS only.** `spec.url` must start with `https://`. A `ClusterGitRepository` may use
  `http://` only with `allowInsecureHTTP: true` (the Git token then travels in clear text;
  meant for tests and trusted in-cluster Git servers). A namespaced `GitRepository` never can.
- **Encrypted files only.** A `SopsSecret` file without SOPS metadata is refused, not served,
  so a plaintext commit shows up as a sync error.
- **A broken file keeps its last good version.** If a file fails to decrypt or parse, the other
  files of the commit are still applied and the broken one keeps serving what it served before.
  The repository reports `status.ready: false` with the failed paths in `lastSyncError`. A file
  that never loaded successfully is simply not served.
- **No probing.** A client that may not read an address gets 403 whether the address exists or
  not; 404 and 409 are only returned to clients allowed to read that address.
- **Webhook signatures.** `X-Hub-Signature-256` (GitHub, Gitea), `X-Gitea-Signature` and
  `X-Forgejo-Signature` (hex HMAC-SHA256), `X-Gitlab-Token`, and Standard Webhooks
  (`webhook-id`, `webhook-timestamp` within 5 minutes, `webhook-signature: v1,<base64>`; a
  `whsec_` secret is base64-decoded), as sent by GitLab signing tokens.

## ESO SecretStore (webhook provider)

Use the cluster-internal secrets Service DNS name and TLS (or HTTP only when `httpPlain` is set).

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore            # or ClusterSecretStore
metadata:
  name: eso-sops-git
  namespace: team-a
spec:
  provider:
    webhook:
      # remoteRef.key is "namespace/name". ESO may URL-escape it (%2F), so normalise,
      # then split it into the two path segments the API expects.
      url: 'http://eso-sops-provider-secrets.eso-sops-provider-system.svc:8443/v1/secrets/{{ $parts := splitList "/" (.remoteRef.key | replace "%2F" "/") }}{{ index $parts 0 }}/{{ index $parts 1 }}'
      method: GET
      headers:
        Authorization: 'Bearer {{ print .auth.token }}'
      secrets:
        - name: auth
          secretRef:
            name: eso-reader-token   # must carry label external-secrets.io/type: webhook
            key: token
      result:
        jsonPath: "$.data"
```

Use `https://...` (and a CA ESO trusts) unless `httpPlain` is set. `remoteRef.key` on the
`ExternalSecret` is the full `namespace/templateName` (the SopsSecret template name). Use it with
`dataFrom: [{extract: {key: team-a/app-db}}]` to get every key of the template. This exact
configuration is exercised by `test/e2e/` (see `test/e2e/manifests/tenant-team-a.yaml`).

Put a Kubernetes ServiceAccount token (for TokenReview) or configured bearer value in the
referenced `Secret` header — ESO does not inject ServiceAccount tokens automatically.

## NetworkPolicy

Enable the chart example when your CNI supports policies:

```yaml
networkPolicy:
  enabled: true
```

Label namespaces that run ESO (or other secrets API clients) with
`eso-sops-provider.eso-access: allowed` (configurable via `networkPolicy.secretsFromNamespaceLabel`).
With `webhook.enabled: true`, tighten webhook ingress (`allowWebhookFromAnyNamespace: false`)
and add explicit rules for your Ingress controller namespace in a forked template if needed.
When the Git webhook is disabled, the NetworkPolicy does not open port 8080.

Recommended baseline:

- **Deny** ingress to the secrets port from the world; allow only labeled ESO/workload namespaces.
- **Allow** webhook port only from your Git webhook ingress path, and only when `webhook.enabled` is true.
- **Allow** egress to `443` (Git + Kubernetes API) and DNS.

See `charts/eso-sops-provider/templates/networkpolicy.yaml`.

## Samples

Example CRs (placeholders only):

- `config/samples/eso-sops-provider_v1alpha1_clustergitrepository.yaml`
- `config/samples/eso-sops-provider_v1alpha1_gitrepository.yaml`
- `config/samples/eso-sops-provider_v1alpha1_accesspolicy.yaml`

Create the referenced `Secret` objects before applying repository CRs.

## Operator flags (Helm-mapped)

| Flag | Helm value |
| --- | --- |
| `--secrets-addr` | `secretsService.port` |
| `--git-webhook-addr` | `webhookService.port` when `webhook.enabled`; otherwise `off` |
| `--secrets-cert-dir` | TLS volume when `httpPlain: false` |
| `--http-plain` | `httpPlain` |
| `--force-sync` | `forceSync` |
| `--secrets-namespace` | `secretsNamespace` or release namespace |
| `--leader-elect` | `leaderElection.enabled` |

High availability: **v0.1 supports `replicaCount: 1` only.** Do not run more than one
replica with `leaderElection.enabled: true`: only the leader runs the controllers, so
followers never sync, their `/readyz` never passes (the snapshot store stays empty) and
a rolling update stalls because the new pod cannot become Ready or take the lease while
the old pod holds it. Followers also add no HA, since failover is a cold start. Running
several replicas with leader election off works (each replica syncs its own snapshot) but
duplicates Git polls and force-sync patches and is not a tested configuration. Multi-replica
support is future work.

Notes: `removalPolicy: StopServingAfter` stops serving when the grace period ends, and
ESO only sees the resulting 404 on the ExternalSecret's next `refreshInterval`.
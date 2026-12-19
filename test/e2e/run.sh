#!/usr/bin/env bash
# Real-provider e2e on k3d: ESO + eso-sops-provider + fixture Git server.
#
# Env:
#   ESO_VERSION   external-secrets chart version   (default 2.15.0)
#   K3S_IMAGE     k3s tag for the cluster          (default v1.32.13-k3s1)
#   CLUSTER       k3d cluster name                 (default eso-sops-e2e)
#   E2E_KEEP=1    reuse existing cluster and do not delete it afterwards
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
E2E="$ROOT/test/e2e"
ESO_VERSION=${ESO_VERSION:-2.15.0}
K3S_IMAGE=${K3S_IMAGE:-v1.32.13-k3s1}
CLUSTER=${CLUSTER:-eso-sops-e2e}
PROVIDER_IMG=eso-sops-provider:e2e
GIT_IMG=eso-sops-e2e-gitserver:e2e
PNS=eso-sops-provider-system
CTX=k3d-$CLUSTER
K="kubectl --context $CTX"

log() { printf '\n==> %s\n' "$*"; }
fail() { echo "E2E FAIL: $*" >&2; dump; exit 1; }

dump() {
  $K get pods -A 2>&1 | tail -30 || true
  $K -n "$PNS" logs deploy/eso-sops-provider --tail=200 2>&1 | grep -v healthz | tail -40 || true
  $K get externalsecret -A 2>&1 || true
}

cleanup() {
  rc=$?
  if [ "${E2E_KEEP:-}" != 1 ]; then
    k3d cluster delete "$CLUSTER" >/dev/null 2>&1 || true
  fi
  if [ $rc -eq 0 ]; then echo "E2E PASS (ESO $ESO_VERSION, k3s $K3S_IMAGE)"; fi
}
trap cleanup EXIT

for t in docker k3d kubectl helm; do command -v $t >/dev/null || { echo "missing $t" >&2; exit 2; }; done

log "build images"
docker build -q -t "$PROVIDER_IMG" "$ROOT"
docker build -q -t "$GIT_IMG" -f "$E2E/gitserver/Dockerfile" "$E2E"

log "cluster $CLUSTER (k3s $K3S_IMAGE)"
if ! k3d cluster list "$CLUSTER" >/dev/null 2>&1; then
  k3d cluster create "$CLUSTER" --image "rancher/k3s:$K3S_IMAGE" --no-lb \
    --k3s-arg '--disable=traefik@server:*' --wait
fi
k3d image import -c "$CLUSTER" "$PROVIDER_IMG" "$GIT_IMG"

log "install ESO $ESO_VERSION"
helm repo add external-secrets https://charts.external-secrets.io >/dev/null 2>&1 || true
helm repo update external-secrets >/dev/null
helm --kube-context "$CTX" upgrade --install external-secrets external-secrets/external-secrets \
  --version "$ESO_VERSION" -n external-secrets --create-namespace --wait --timeout 5m

log "fixture git server"
$K apply -f "$E2E/manifests/gitserver.yaml"
$K -n e2e-git rollout status deploy/git-server --timeout=120s

log "provider secrets + chart (httpPlain, e2e only)"
$K create namespace "$PNS" --dry-run=client -o yaml | $K apply -f -
$K -n "$PNS" create secret generic e2e-git-token --from-literal=token=dummy --dry-run=client -o yaml | $K apply -f -
$K -n "$PNS" create secret generic e2e-age-key --from-file=keys.txt="$E2E/fixtures/age-key.txt" --dry-run=client -o yaml | $K apply -f -
helm --kube-context "$CTX" upgrade --install eso-sops-provider "$ROOT/charts/eso-sops-provider" \
  -n "$PNS" --set image.repository=eso-sops-provider --set image.tag=e2e \
  --set image.pullPolicy=Never --set httpPlain=true \
  || fail "chart install"
# No --wait: readiness stays false until the first repository sync, which needs the CRs below.
$K apply -f "$E2E/manifests/provider-config.yaml"
for i in $(seq 1 60); do
  [ "$($K get clustergitrepository e2e-repo -o jsonpath='{.status.ready}' 2>/dev/null)" = true ] && break
  sleep 3
done
[ "$($K get clustergitrepository e2e-repo -o jsonpath='{.status.ready}')" = true ] \
  || { $K get clustergitrepository e2e-repo -o yaml; fail "ClusterGitRepository not ready"; }
$K -n "$PNS" wait deploy/eso-sops-provider --for=condition=Available --timeout=120s

log "tenants (team-a allowed, team-b no policy)"
$K apply -f "$E2E/manifests/tenant-team-a.yaml" -f "$E2E/manifests/tenant-team-b.yaml"

secret_val() { $K -n "$1" get secret "$2" -o "jsonpath={.data.$3}" 2>/dev/null | base64 -d 2>/dev/null || true; }

log "assert: team-a/app-db materializes"
for i in $(seq 1 60); do
  [ "$(secret_val team-a own-db password)" = "s3cr3t-team-a" ] && break
  sleep 3
done
[ "$(secret_val team-a own-db password)" = "s3cr3t-team-a" ] || fail "team-a own-db password missing"
[ "$(secret_val team-a own-db username)" = "app-team-a" ] || fail "team-a own-db username wrong"
echo "ok: team-a/own-db = {username: app-team-a, password: s3cr3t-team-a}"

log "assert: cross-namespace + unauthorized client denied"
# Give ESO several reconciles on the denied ExternalSecrets before asserting absence.
for i in $(seq 1 20); do
  s=$($K -n team-a get externalsecret cross -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
  t=$($K -n team-b get externalsecret own -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)
  [ "$s" = False ] && [ "$t" = False ] && break
  sleep 3
done
$K -n team-a get secret cross-db >/dev/null 2>&1 && fail "team-a cross-db must not exist (team-a read team-b/app-db)"
$K -n team-b get secret own-db >/dev/null 2>&1 && fail "team-b own-db must not exist (no AccessPolicy)"
$K -n team-b get secret cross-db >/dev/null 2>&1 && fail "team-b cross-db must not exist"
[ "$s" = False ] || fail "team-a/cross ExternalSecret not in error state (Ready=$s)"
[ "$t" = False ] || fail "team-b/own ExternalSecret not in error state (Ready=$t)"
echo "ok: denied ExternalSecrets have no Secret and Ready=False"

log "assert: raw HTTP status codes"
TA=$($K -n team-a get secret eso-reader-token -o jsonpath='{.data.token}' | base64 -d)
$K -n "$PNS" delete pod curl --ignore-not-found --wait >/dev/null
http_code() { # token path
  $K -n "$PNS" run curl --rm -i --restart=Never --quiet --image=curlimages/curl:8.10.1 --command -- \
    curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $1" \
    "http://eso-sops-provider-secrets.$PNS.svc:8443/v1/secrets/$2" 2>/dev/null | tail -c 3
}
c=$(http_code "$TA" team-a/app-db); [ "$c" = 200 ] || fail "team-a token -> team-a/app-db expected 200, got $c"
c=$(http_code "$TA" team-b/app-db); [ "$c" = 403 ] || fail "team-a token -> team-b/app-db expected 403, got $c"
c=$(http_code "bogus" team-a/app-db); [ "$c" = 401 ] || fail "bogus token expected 401, got $c"
TB=$($K -n team-b get secret eso-reader-token -o jsonpath='{.data.token}' | base64 -d)
c=$(http_code "$TB" team-a/app-db); [ "$c" = 403 ] || fail "team-b token -> team-a/app-db expected 403, got $c"
echo "ok: 200 / 403 / 401 / 403"

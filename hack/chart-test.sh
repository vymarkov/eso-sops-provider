#!/usr/bin/env bash
# Render the Helm chart and assert Git webhook resources follow webhook.enabled.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHART="$ROOT/charts/eso-sops-provider"
fail() { echo "chart-test FAIL: $*" >&2; exit 1; }

command -v helm >/dev/null || fail "helm not on PATH"

render() {
  helm template eso-sops-provider "$CHART" --namespace eso-sops-provider-system "$@"
}

default_out=$(render)
enabled_out=$(render --set webhook.enabled=true)
np_off_out=$(render --set networkPolicy.enabled=true)
np_on_out=$(render --set networkPolicy.enabled=true --set webhook.enabled=true)

echo "$default_out" | grep -q 'kind: Service' || fail "default render missing Service"
echo "$default_out" | grep -q -- '-secrets' || fail "default render missing secrets Service"
echo "$default_out" | grep -Eq 'name: webhook$' && fail "default render created webhook Service"
echo "$default_out" | grep -q 'component: git-webhook' && fail "default render created git-webhook Service"
echo "$default_out" | grep -q 'containerPort: 8080' && fail "default render exposed container port 8080"
echo "$default_out" | grep -q -- '--git-webhook-addr=off' || fail "default render did not disable Git webhook listener"
echo "$default_out" | grep -q -- '--git-webhook-addr=:8080' && fail "default render still starts Git webhook on :8080"
echo "$default_out" | grep -q 'containerPort: 8443' || fail "default render lost secrets API port 8443"

echo "$enabled_out" | grep -q 'component: git-webhook' || fail "webhook.enabled=true missing git-webhook Service"
echo "$enabled_out" | grep -q 'containerPort: 8080' || fail "webhook.enabled=true missing container port 8080"
echo "$enabled_out" | grep -q -- '--git-webhook-addr=:8080' || fail "webhook.enabled=true did not start Git webhook on :8080"
echo "$enabled_out" | grep -q -- '--git-webhook-addr=off' && fail "webhook.enabled=true still passed disable addr"

echo "$np_off_out" | grep -q 'kind: NetworkPolicy' || fail "networkPolicy.enabled missing NetworkPolicy"
echo "$np_off_out" | grep -Eq 'port: 8080$' && fail "NetworkPolicy opened 8080 while webhook.enabled=false"
echo "$np_on_out" | grep -Eq 'port: 8080$' || fail "NetworkPolicy did not open 8080 when webhook.enabled=true"

echo "chart-test PASS"

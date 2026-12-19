#!/usr/bin/env bash
# Regenerates the TEST-ONLY age key and encrypted SopsSecret fixtures.
# Requires: age-keygen, sops. Output is committed; rerun only to rotate.
set -euo pipefail
cd "$(dirname "$0")"
rm -f age-key.txt repo/clusters/e2e/*.sops.yaml
mkdir -p repo/clusters/e2e
age-keygen -o age-key.txt 2>/dev/null
sed -i '1i # WARNING: TEST-ONLY age private key for e2e fixtures. Never use for real secrets.' age-key.txt
PUB=$(grep 'public key' age-key.txt | awk '{print $4}')
for ns in team-a team-b; do
  cat > "/tmp/e2e-$ns.yaml" <<YAML
apiVersion: isindir.github.com/v1alpha3
kind: SopsSecret
metadata:
  name: e2e-$ns
  namespace: $ns
spec:
  secretTemplates:
    - name: app-db
      stringData:
        password: s3cr3t-$ns
        username: app-$ns
YAML
  sops --encrypt --age "$PUB" --encrypted-regex '^(data|stringData)$' "/tmp/e2e-$ns.yaml" \
    > "repo/clusters/e2e/$ns.sops.yaml"
done

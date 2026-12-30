#!/usr/bin/env bash
set -euo pipefail
export COSIGN_PASSWORD=''
cosign generate-key-pair
jq -n --arg sha "$GITHUB_SHA" --arg repo "$GITHUB_REPOSITORY" --arg run "$GITHUB_RUN_ID" \
  '{buildDefinition:{buildType:"https://github.com/actions/runner",externalParameters:{repository:$repo,commit:$sha}},runDetails:{builder:{id:"https://github.com/actions/runner"},metadata:{invocationId:$run}}}' > provenance.json
for pair in provenance.json:slsaprovenance1 bench-v0.1.cdx.json:cyclonedx; do
  kind=${pair#*:}
  cosign attest-blob --yes --key cosign.key --tlog-upload=false --use-signing-config=false \
    --predicate "${pair%:*}" --type "$kind" --bundle "$kind.bundle" bench-v0.1.tar.gz
  cosign verify-blob-attestation --key cosign.pub --rekor-threshold=0 --type "$kind" \
    --bundle "$kind.bundle" bench-v0.1.tar.gz
done
sha256sum --check SHA256SUMS

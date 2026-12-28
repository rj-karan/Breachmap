# Bench v0.1 release

The [release workflow](../../.github/workflows/bench-release.yml) runs
only when the exact `bench-v0.1` tag is pushed. Merging the workflow
does not publish anything. Restrict tag creation and updates to trusted
maintainers. Before tagging, confirm that the intended commit is on
main, CI passed, the review checklist is complete and any published
results are verified. The workflow packages source code. Its signatures
do not certify the accuracy of benchmark labels or results.

A read-only job checks ancestry and runs the test suite. A separate
publish job archives tracked files and exports a CycloneDX 1.5 inventory
of the locked Python environment, including development dependencies.
Scanner containers are external tools and are excluded from that inventory.
Record their image identities separately when publishing measurements.

GitHub Actions uses its short-lived OIDC identity to sign two Sigstore
attestations. Build provenance covers the source archive and SBOM. The
SBOM attestation binds the inventory to that archive. The signatures
are distributed as bundles with the release assets. No long-lived
signing key belongs in the repository.

## Verify the downloads

In a fresh directory with GitHub CLI and sha256sum installed, run

```sh
repo=rj-karan/Breachmap
workflow="$repo/.github/workflows/bench-release.yml"
gh release download bench-v0.1 --repo "$repo"
sha256sum --check SHA256SUMS
for file in bench-v0.1.tar.gz bench-v0.1.cdx.json; do
  gh attestation verify "$file" --repo "$repo" --signer-workflow "$workflow" \
    --bundle provenance.sigstore.json
done
gh attestation verify bench-v0.1.tar.gz --repo "$repo" --signer-workflow "$workflow" \
  --bundle sbom.sigstore.json --predicate-type https://cyclonedx.org/bom
```

Check the signed workflow identity and source revision against the intended
release. A checksum alone only detects a difference from the supplied
checksum file. Stop if any verification fails.

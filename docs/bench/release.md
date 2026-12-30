# Bench v0.1 release

The [release workflow](../../.github/workflows/bench-release.yml) runs
on `bench-v0.1` and `bench-rc-*` tags. Merging the workflow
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

## Rehearse without publishing

A `bench-rc-*` tag on main runs the same tests, archive and SBOM steps.
A read-only job uses an ephemeral local cosign key to attest the archive
with SLSA provenance and the CycloneDX inventory, then verifies both.
It disables transparency log uploads and retains no key or artifacts.
This rehearses signature handling without requesting a production identity.
Production alone uses GitHub OIDC and publishes signed bundles.

Both paths inspect every file under `docs/bench/results/`, including hidden
and nested files. Marked examples, linked files and unreadable data fail.
Production also requires nonempty counts bound to their provenance digest.
Keep demonstrations in `docs/bench/examples/`. Review the source data
manually because no string check can identify unmarked fabricated numbers.

## Check production signatures with cosign 3

After downloading the release and checking both files with GitHub CLI as
above, verify the archive against each signed predicate.

```sh
identity=https://github.com/rj-karan/Breachmap/.github/workflows/bench-release.yml@refs/tags/bench-v0.1
issuer=https://token.actions.githubusercontent.com
cosign verify-blob-attestation --bundle provenance.sigstore.json --type slsaprovenance1 \
  --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" bench-v0.1.tar.gz
cosign verify-blob-attestation --bundle sbom.sigstore.json --type cyclonedx \
  --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" bench-v0.1.tar.gz
```

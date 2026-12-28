# ADR-0003: Separate offline benchmark inputs from maintainer labels

- Status: proposed
- Date: 2026-12-28

## Context

M1 checks 28 individual IAM decisions against the v1-oidc answer key.
Its seven paths and eight non-paths use ordered node and edge lists.
They lack per-edge source locations. A decision match alone cannot establish
that a tool reported a complete path.

The benchmark needs comparable inputs for six tools. The maintainer writes
the labels independently. A tool that reads a label, a twin directory name
or a precomputed finding from the lab would have information unavailable
from the configuration files alone.

## Decision

Keep the benchmark in `bench/` and leave M1 fixtures and their key intact.
Use 12 pairs across four families. Each case has a YAML manifest validated
against `bench/schema/scenario.schema.json` and an artifacts directory.

- Give each tool only the declared artifacts in a fresh, read-only directory
  with a neutral name. Preserve relative paths and original line numbers.
  Reject links, absolute paths and traversal outside the directory.
- Keep manifests, sibling cases, prior reports and the repository outside
  the tool's view. Never execute fixture workflows or apply infrastructure.
- Pin tool versions and prepare dependencies separately. Run with networking
  disabled, no credentials and no host configuration mounts. An offline
  clean checkout needs a preloaded image or a complete dependency bundle.
- Record tool version, input digest and run status. Stop on an unavailable
  offline mode or an ambiguous report format. Preserve the failure separately
  from successful runs with zero findings.
- Require a relative file and one-based line for each reported edge. Validate
  locations against the exact input bytes. Keep ordered paths distinct from
  individual findings. Do not synthesize paths from unrelated findings.
- Use the same input boundary for Breachmap. Its evaluator cannot consult
  benchmark labels or reuse stored scanner findings. EKS-only evidence
  remains Derived under [ADR-0002](0002-free-tier-lab.md).

The maintainer owns `answer_key` and `expected_fix` for both members of
every pair. During authoring each may be null with a TODO comment. An
explicitly reviewed empty path list is distinct from an unanswered case.
Validate unique IDs, twin relationships and evidence before scoring.
Block release if any case is incomplete or a required run is missing.

## Consequences

Contributors can validate structure before labels exist. Only the scoring
stage joins reports with labels. In-scope positive reports on safe twins
count as false positives. Publish finding and ordered-path metrics separately
by tool and family. Generate JSON and Markdown from the same counts.

The benchmark adds no live oracle or new IAM evaluation rule. Support for
a tool requires a reproducible offline run and a documented mapping from
its actual output. Missing support remains visible in release checks.

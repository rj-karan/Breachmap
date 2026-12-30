# Configuration review pairs

These offline controls test individual configuration choices. They do
not measure exploitability or effective authorization. Each pair differs
on one line. The IDs are neutral and artifact names are identical within
a pair. The control applies only in the context described below.

Review both files side by side. The flagged member has one proposed
diagnostic with the artifact path as source and a project check ID as
target. The other member has an empty draft and a comment explaining
why. The key format encodes a single finding as a one-step list.
Do not interpret that list as an observed multi-step path. Native scanner
IDs require a reviewed mapping before comparing these labels with reports.
No scanner output was used to choose the labels.

Run `uv run python -m bench.review bench/cases` to verify locations. Only
the maintainer can promote a key. Keep draft metrics off the leaderboard.

## Github Actions

[Format reference](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)

### BM-CI1 · line 10

This short formatting check has a ten-minute execution budget. Limit the job to five minutes.

### BM-CI2 · line 9

This reproducibility check requires a named OS release. A moving alias can change the runner generation. Select ubuntu-24.04 and review upgrades explicitly.

### BM-CI3 · line 5

Independent refs must never cancel each other in this workflow. Include github.ref in the concurrency group.

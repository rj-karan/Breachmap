# Breachmap Bench v0.1

Bench is under development. [ADR-0003](../docs/adr/0003-benchmark-design.md)
defines the offline evaluation protocol. The [M1 accuracy report](../docs/accuracy.md)
covers individual decisions and cannot establish Bench path accuracy.

## Release checklist

- Validate 12 reciprocal pairs in four families with distinct case IDs.
- Have a maintainer review both labels and fixes for every case. Record
  an empty list when review found no paths or no fixes.
- Verify that each of six pinned tools sees only declared artifact bytes
  and runs offline. Retain a version, digest and status for each of 144 runs.
- Reject missing runs, failures and reports with unverifiable evidence.
- Compare individual findings and complete ordered paths separately.
  Reconcile JSON and Markdown totals by family and tool before publication.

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

## Validate a corpus

Run from the repository root with the development dependencies installed.

```sh
uv run python -m bench.validate bench/cases
uv run python -m bench.validate bench/cases --complete
uv run python -m bench.validate > bench/schema/scenario.schema.json
```

Supply a corpus directory with one subdirectory per case. Each contains
`scenario.yaml` and an `artifacts/` directory. Paths are relative to that
directory. The validator prints a digest per case over declared files only.
The third command regenerates the [schema](schema/scenario.schema.json).

```yaml
id: example-a
twin: example-b
family: example
artifacts: [sample.txt]
answer_key: null  # TODO maintainer review
expected_fix: null  # TODO maintainer review
```

Each answer is a list of paths. A path is an ordered, nonempty list of
edges with source, target, kind, file and line. Fixes are a list of strings.
The complete check enforces corpus size and populated fields. It cannot
verify human review or tool runs. Use trusted, stationary local directories
for validation. No tool is launched by these commands.

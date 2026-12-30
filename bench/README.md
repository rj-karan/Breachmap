# Breachmap Bench v0.1

Bench is under development. [ADR-0003](../docs/adr/0003-benchmark-design.md)
defines the offline evaluation protocol. The [M1 accuracy report](../docs/accuracy.md)
covers individual decisions and cannot establish Bench path accuracy.

## Try a synthetic run

From the repository root, install development dependencies once with
`uv sync --all-groups`. Choose a new output directory for each demo.

```sh
uv run --offline python -m bench.demo /tmp/transit-demo
cd /tmp/transit-demo
cat results/counts.md
```

The demo writes 24 fictional transit cases, stages their route files and
simulates six reporting behaviors. It runs no external scanners. Inspect
`batch.json` to trace a result back to its input. In each family,
`demo-stops` finds every segment but reports no paths. Its finding F1 is
1 and its path F1 is 0. The duplicate reporter earns no extra credit.
These results exercise the pipeline and provide no evidence of real tool accuracy.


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
```

## Review a case

Keep labels outside the manifest and outside the artifacts directory.
Authors write only `answer_key.draft.yaml` beside `scenario.yaml`.

```yaml
status: unreviewed
answer_key: null
expected_fix: null
```

Each answer is a list of paths. A path is an ordered, nonempty list of
edges with source, target, kind, file and line. Fixes are a list of strings.
Use the relative artifact filename and a one-based line number on every edge.
Only the maintainer promotes a draft in a separate PR after checking the
evidence and fixes. Set `status: reviewed` and rename to `answer_key.yaml`.
An empty list records a reviewed absence. A null value blocks scoring.

The scorer never reads draft files. A missing or unreviewed final key
blocks the full batch, including verification. This prevents an unanswered
case from being counted as a true negative. Existing inline labels must be
moved out of the manifest and reviewed. The fictional transit demo simulates
completed reviews only for its own generated test data. The status field
cannot authenticate a reviewer. Use Git history to audit approvals.

Use trusted, stationary local directories
for validation. No tool is launched by these commands.

## Score normalized reports

Run `uv run python -m bench.score bench/cases batch.json results` with a
maintainer-assembled batch. Supply a JSON object containing `pins` (six tool
IDs mapped to exact version strings) and `reports` (one object per tool
and case). The maintainer supplies the pins independently of tool output.
Each report has the following shape.

```json
{
  "tool": "example",
  "version": "1.0.0",
  "case": "example-a",
  "digest": "<input digest from validation>",
  "status": "success",
  "findings": [],
  "paths": []
}
```

Findings use the edge schema. Paths use the answer key shape. Keep failed
attempts in the run log and exclude them from the batch. Missing successes,
wrong versions, stale digests and invalid evidence block scoring.
Use a fresh output directory to avoid confusing old results with new ones.

The scorer writes counts.json and counts.md. Each edge matches on source,
target, kind, file and line. Findings include individual edges reported in
paths. Only explicit ordered paths earn path credit. Repeated results count
once per case. Each tool and family gets separate true positive, false
positive and false negative totals for each metric. These are exact matches
against the reviewed labels. The scorer cannot establish tool provenance.

## Prepare a tool input directory

Use the staging context manager in a trusted runner after validation.

```python
from bench.stage import stage
from bench.validate import validate

hashes = validate(corpus_root)
with stage(case_folder, hashes[case_id]) as directory:
    print(directory)
```

Staging copies only declared bytes into a fresh tree and checks the digest
before yielding it. Duplicate YAML keys are rejected. The directory is
removed on exit. Owner-only read permissions support a same-UID reader.
Staging alone provides no process isolation. A runner must still mount the
tree read-only and isolate networking, credentials and the host filesystem.

## Interpret the metrics

Each row pools counts across cases before computing precision (TP divided
by predictions), recall (TP divided by expected results) and F1 (twice TP
divided by the sum of predictions and expected results). Each denominator
is checked independently. For example, a tool that makes no predictions
when a path exists has undefined precision and zero recall and F1.

JSON retains unrounded ratios and uses `null` for undefined values.
Markdown shows four decimal places and `N/A`. Compare tools within the
same family and result type.

## Verify saved results

Scoring now requires a new output directory. It writes `provenance.json`
alongside the two count files. From the repository root, replay the demo
without changing its results.

```sh
uv run --offline python -m bench.score --verify /tmp/transit-demo/cases \
    /tmp/transit-demo/batch.json /tmp/transit-demo/results
```

A zero exit status means all three files match a fresh computation.
Provenance records pins, run count, artifact digests and SHA-256 fingerprints
of the validated manifests, normalized batch and rendered outputs.
Object key order and whitespace in input JSON do not matter. Array order
does. Keep the original batch and reviewed corpus for verification.
This check detects changes relative to those inputs. It cannot authenticate
their origin or prove which tools ran.

## Retain failed attempts

Keep a chronological JSON Lines log for one fixed corpus and pin set.
Use the successful report shape above for each success. For failures,
retain the case, tool, version and digest, set status to `failed`, omit
findings and paths, and supply one reason from `timeout`, `offline-unavailable`,
`invalid-output` or `execution-error`. Keep credentials and raw logs out
of this file. Append retries as new lines. Start a new log when inputs or
versions change.

The demo includes an example log and a separate JSON map of version pins.
Run this command from the repository root to rebuild a batch.

```sh
uv run --offline python -m bench.attempts /tmp/transit-demo/cases \
    /tmp/transit-demo/pins.json /tmp/transit-demo/attempts.jsonl \
    /tmp/transit-demo/assembled.json
```

The last line per case and tool determines eligibility. A failed retry
blocks an earlier success. The command checks all 144 pairs and reports
earlier failure counts on success. It preserves the original log. The
new batch is sorted by case and tool, so its array order can differ from
a manually assembled batch.

### Check drafts before opening a review PR

Run `uv run --offline python -m bench.review bench/cases` after filling
in the drafts. The command accepts a single complete twin pair or a mix
of drafted and reviewed pairs. It prints a JSON checklist with the case,
twin, family, status, fix count and ordered evidence locations. It never
writes a key or changes a review status.

Check each location against the original artifact. A valid line number
shows that the line exists. The reviewer still needs to decide whether
the line supports the claimed step. For an empty path list, inspect the
twin difference and confirm that the omission is intentional.

Missing keys, conflicting draft and final files, null labels, mismatched
status, disconnected steps or invalid locations stop the command before
it prints any checklist. Passing this check does not unlock scoring.

## Import saved diagnostics

Run `uv run python -m bench.parse checkov report.sarif`. Select
`zizmor`, `checkov`, `trivy` or `actionscope` to enforce producer identity.
Use SARIF 2.1.0 output from [zizmor](https://docs.zizmor.sh/usage/),
[Checkov](https://www.checkov.io/8.Outputs/SARIF.html),
[Trivy](https://trivy.dev/latest/docs/configuration/reporting/) or
[ActionScope](https://github.com/r12habh/ActionScope/blob/main/docs/sarif.md).
No scanner runs during import.

Each finding uses the relative file as source, the rule ID as target,
`diagnostic` as kind and the reported start line as evidence. A diagnostic
only matches a label with that same identity. Never infer a resource edge
or path from a warning. The output is the findings array for a report.

### Other SARIF producers

Use `uv run python -m bench.parse sarif report.sarif` for any driver
following the [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)
physical location format. Rule and artifact indices refer to the current
run. Export self-contained results with relative URIs and start lines.
External references and logical-only locations cannot supply file evidence.

## Capture offline reports

Prepare images once on a connected machine with Docker. The Python
image uses a pinned base and exact tool releases. All Python image requirements are hash locked for Linux x86-64. Preserve the built
images for repeat runs. Refresh the lock files when changing tool versions.

```sh
for spec in zizmor:1.33.1 actionscope:0.5.0 checkov:3.4.20; do
  docker build --build-arg TOOL="${spec%:*}" -t "bench-$spec" bench/docker
done
docker pull aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
```

Run `uv run --offline python -m bench.runner ARTIFACTS NEW_OUTPUT`
with a local Linux Docker daemon. Use a staged directory containing only
declared inputs. Add `--tool zizmor` to select one producer. The runner
copies the supplied files to a neutral read-only mount, disables pulls
and networking, and gives each tool private temporary storage. Trivy
0.77.0 uses embedded checks. No fixture workflow or Terraform plan runs.

Check `runs.json` before importing raw SARIF. Each tool keeps stdout and
stderr separately, including failed runs. A missing image or invalid
report fails that tool and leaves the others scheduled. Raw reports can
include file excerpts. Keep them local and review before sharing.

## Scoring edge cases

An explicit empty SARIF results array is a valid zero. Empty files, failed
invocations and missing start lines are invalid outputs. Preserve these
as failed attempts. Exact duplicates count once within a case.

The optional batch field `path_line_tolerance` defaults to zero. Set it
to 1, 2 or 3 only to allow small line offsets in complete paths. Every
step must still match its file, order, source, target and kind. Each label
and each distinct reported path can be used once. Maximum matching prevents
an early ambiguous match from taking the only label another path can use.
Individual findings always require exact lines. The chosen tolerance is
recorded in provenance and applies to every tool in the batch.

## Render a verified score file

After verification, run `uv run --offline python -m bench.render results/counts.json`.
This replaces `docs/bench/results/results.md` and `docs/bench/results/index.html`.
Use `--output DIRECTORY` to preview elsewhere. The page has no external
assets or scripts. The renderer rejects conflicting ratios, duplicate rows
and invalid identifiers before writing either file.

The [checked-in table](../docs/bench/examples/results.md) illustrates the
fictional transit demo. Regenerate it with the demo's `results/counts.json`.
The `demo-` tool prefix is reserved for simulated results.

## Validate one scenario

From the checkout root, run `./validate-scenario PATH_TO_FOLDER` after
`uv sync --all-groups`. The command uses the same Pydantic model that
generates the manifest schema and accepts either a filled draft or a
reviewed key. It checks declared files and one-based evidence against
their exact bytes, then prints a JSON checklist. Invalid input exits
with status 2 and reports the first failing check on standard error.

This command works before the sibling case exists. Use `bench.review`
after both are present to check reciprocal twins and distinct inputs.

## Release

See the [signed release and verification guide](../docs/bench/release.md).

## Coverage and Pages

Optional manifest fields `layers` and `owasp_risks` accept lists of lowercase
identifiers and OWASP IDs such as `CICD-SEC-1` respectively. Run
`uv run python -m bench.coverage` to update [coverage](../docs/bench/coverage.md).
Missing annotations are reported explicitly. No corpus produces a zero row.

Place verified counts.json and provenance.json in docs/bench/results with
a run-date.txt containing the real UTC run date (YYYY-MM-DD). Generate
the standalone page with `uv run python -m bench.site`. Pages rebuilds
on main and deploys only docs/bench/site. Until scores exist the page
shows an empty table. Versions come from the provenance pins. Rankings
use pooled counts and keep path scores separate from findings.

### Refresh a tool lock

For each changed Python scanner, write its exact `name==version` to a
temporary requirements input. Run `uv pip compile --python-version 3.12
--python-platform x86_64-unknown-linux-gnu --generate-hashes --no-header
tool.in -o bench/docker/NAME.txt`. Check the diff, update PINS and build
the image before merging. The Dockerfile requires every transitive hash.
Trivy stays pinned by image digest.

The parser fuzz test exercises 500 generated report locations during CI.
Run `uv run pytest --no-cov tests/test_parser_fuzz.py` to replay it.

For coverage-guided fuzzing on Linux x86-64, sync the development group
and run `uv run --offline python -m fuzz.locations -runs=10000 -max_len=512 -seed=17`.
CI also supplies the checked-in URI seeds and writes new inputs to a
temporary directory. The harness treats rejected locations as expected
and checks that accepted paths remain relative with no traversal segments.

## Offline configuration controls

See [configuration pairs](../docs/bench/configuration-pairs.md) for each
control's assumptions and the evidence to review. The draft checks use
project IDs. No workflow, policy or infrastructure is applied.

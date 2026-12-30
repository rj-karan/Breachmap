# Accuracy

Measured, not claimed. Every number here is produced by a command in this
repo on the seeded lab. Update it in the same PR as any change to the
evaluator, the fixtures or the answer key.

## Answer-key reproduction (M1)

```
uv run breachmap check --fixture lab/fixtures/v1-oidc --answer-key lab/answer-keys/v1-oidc.json
```

| Fixture | Decisions | Reproduced | Date |
|---|---|---|---|
| `v1-oidc` | 28 | 28 (100%) | 2026-11-11 |

Reproduced means the evaluator returns the expected outcome **and** the
expected blocking reason. Twenty-six are allow/deny; one is `unknown` by
design (`aws:SourceIp` of a hosted runner); the reasons exercised are
`condition_mismatch`, `trust_mismatch`, `scp`, `permission_boundary`,
`explicit_deny`, `no_permission` and `resource_policy`.

## Mutation pass rate (M1 subset)

```
uv run breachmap mutate --fixture lab/fixtures/v1-oidc --answer-key lab/answer-keys/v1-oidc.json --mutations lab/mutations/v1-oidc.json
```

| Mutation set | Mutations | Passing | Rate | Target |
|---|---|---|---|---|
| `lab/mutations/v1-oidc.json` | 24 | 24 | 100% | ≥ 95% |

A mutation passes only when the set of decisions whose verdict changed is
exactly the set it declared. Three mutations declare no change and exist to
catch over-sensitivity.

These mutations act on the evaluator's decisions. M6 extends the set to
whole paths once the path engine exists, and generates mutations
automatically from the fixture.

## Adversarial corpus

```
uv run pytest tests/iam/test_adversarial.py
```

| Corpus | Cases | Passing |
|---|---|---|
| `tests/iam/adversarial/` | 18 | 18 |

Each case is one documented trap (NotAction, NotResource, over-broad ARNs,
NotIpAddress with an unknowable IP, PrincipalOrgID, boundaries, vacuous
ForAllValues, a missing SCP allow at a middle OU).

## Lab sources agree with the fixture

`make lab-plan` compares the offline Terraform plan with the fixture: all
14 lab-account trust policies match exactly, and 7 of 12 inline policies;
the other 5 reference ARNs that exist only after apply. The kind manifests
and the lab workflows are compared in the same test file.

## Not yet measured

| Metric | Milestone | Status |
|---|---|---|
| Edge agreement with the IAM policy simulator and Access Analyzer | M3 | needs the lab account |
| Path recall and precision | M4 | needs the path engine |
| Fix success | M5 | needs the fix verifier |

## M3 recorded comparisons

Lab agreement is unmeasured. The repository contains no independent oracle
recording. Run `uv run breachmap verify --lab` to read lab/comparisons.json,
or supply `--comparisons FILE --report run.md` for a standalone report.
The following illustrates the input format.

```json
{"cases":[{"case":"review-1","evidence":"record.json#1","evaluator":"deny",
"expected":["simulator"],"observed":{"simulator":"deny"}}]}
```

The caller supplies independent decisions and their provenance. Supported
check names are simulator, access-analyzer and subject-access-review.
Use an empty expected list for an unsupported check and set eks_only for
EKS-only records. Name missing policy inputs in unknowns. Missing results
remain possible unless a returned result already disagrees. A comparison
with unknown inputs stays possible.

Agreement counts verified cases divided by verified plus disputed cases.
A zero denominator fails, as does a score below 99%. The command writes each
disagreement once to tests/iam/disputed by content hash. Use --disputed DIR
for private data and redact evidence before committing regression inputs.
The metric applies only to the supplied cases and cannot certify lab coverage.

## M6 paired mutations

Run `uv run pytest tests/mutations -k paired --no-cov`. The seeded lab
passed 178 of 178 paired checks (100%). The existing single-edit run
passed 24 of 24. These are separate counts.

Pairs combine edits to distinct role, bucket or managed-policy records
with disjoint declared decision changes. The harness checks all baseline
decisions for undeclared changes. Pair m12 and m13 needs a joint
expectation for d15 because both alternative grants are removed together.
See the [AWS STS permissions reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html).
These tests measure fixture behavior, not external oracle agreement.

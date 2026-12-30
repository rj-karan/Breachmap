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


## Iam Policy

[Format reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html)

### BM-IAM1 · line 2

This project requires the current policy language version even when a document uses no policy variables. Set Version to 2012-10-17.

### BM-IAM2 · line 11

Statement IDs must be unique within an IAM policy. Give the second statement its own ID such as BlockDelete.

### BM-IAM3 · line 11

IAM statement IDs accept ASCII letters and digits. Use BlockDelete as the statement ID.

See the AWS [Sid rules](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_sid.html) and [Version guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_version.html). These are document checks only. The older version is a baseline exception, not an invalid date.


## Kubernetes Rbac

[Format reference](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)

### BM-RB1 · line 9

The display needs only the current bulletin. The archive is a separate object. Limit resourceNames to bulletin.

### BM-RB2 · line 10

The display reads a single snapshot and does not subscribe to updates. Keep only get in verbs.

### BM-RB3 · line 5

The bulletin belongs in the notices namespace. A same-named object in default is unrelated. Set the Role namespace to notices.

All Roles are unbound. These checks inspect the declared scope only. No subject is assigned permissions.


## Terraform

[Format reference](https://developer.hashicorp.com/terraform/language/block/variable)

### BM-TF1 · line 12

The private note requires display redaction. Sensitive values may still be stored in state. Set sensitive to true for private_note.

### BM-TF2 · line 4

A report label must be non-null. Nullability does not enforce a nonempty string. Set nullable to false for report_label.

### BM-TF3 · line 2

The display contract requires a declared string type. The any constraint delegates type selection. Declare report_label as string.

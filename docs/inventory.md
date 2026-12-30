# Local M2 inventory

Run `uv run --offline python -m breachmap.inventory PATH` after installing
the locked dependencies. For a small example, point it at
`tests/fixtures/inventory`. The command writes JSON to stdout. Keep this
output private since inline policy text and resource names can be sensitive.

The snapshot uses [typed IDs and directed evidence](design.md#the-graph-model).
Inventory adds structural relations CONTAINS, DECLARES, REFERENCES, USES,
BINDS and ANNOTATES. Each edge has a relative file, one-based line, detail,
UTC observation time, collector version, derived level and unit review cost.
The review template identifies the declaration to inspect. Confidence
applies to the presence of the declaration only. These relations cannot
establish effective privileges or runtime reachability.

- Workflow and job permissions remain separate. An omitted job scope is
  marked inherited. The id_token field records the requested setting.
  An action pin is immutable only for a full commit SHA or SHA-256 digest.
- Terraform resource addresses include the module directory. HCL expressions
  remain symbolic. Direct same-module references link to declarations.
  No provider, data source or external policy file is evaluated.
- Role bindings point to the declared role and subjects. Cluster roles
  have global IDs. Service account annotations retain the exact role ARN.
  Input is plain YAML, including document streams. Render templates first.

The reader skips links, VCS metadata and dependency directories. It never
starts Terraform, executes workflows or contacts GitHub, AWS or Kubernetes.

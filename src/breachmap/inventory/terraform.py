"""Read Terraform resource declarations without evaluating expressions."""

import re
from pathlib import Path
from typing import Any

from hcl2 import api as hcl2

from breachmap.inventory.model import Evidence, Inventory

KINDS = {
    "aws_iam_role": "IamRole",
    "aws_iam_policy": "Policy",
    "aws_iam_role_policy_attachment": "Attachment",
}


def address(file: Path, resource: str, name: str) -> str:
    """Resolve names only within the same Terraform module."""
    return f"{KINDS[resource]}:{file.parent / (resource + '.' + name)}"


def reference(file: Path, field: str, value: str) -> str:
    """Retain unresolved values as symbolic references."""
    resource = "aws_iam_role" if field == "role" else "aws_iam_policy"
    match = re.fullmatch(r"\$\{" + resource + r"\.([\w-]+)\.(?:name|arn|id)\}", value)
    if match:
        return address(file, resource, match[1])
    return f"{KINDS[resource]}:{value}"


def fields(
    graph: Inventory, file: Path, source: str, values: dict[str, Any], positions: dict[str, int]
) -> None:
    """Record locations for policy documents and attachment attributes."""
    for key in ("assume_role_policy", "policy", "role", "policy_arn"):
        if key not in values:
            continue
        evidence = Evidence(source=str(file), line=positions[key], detail=key)
        if key in {"policy", "assume_role_policy"}:
            target = graph.node(f"Policy:{source}/{key}", document=values[key])
            graph.link(source, target, "DECLARES", evidence)
        else:
            graph.link(source, reference(file, key, values[key]), "REFERENCES", evidence)


def terraform(graph: Inventory, file: Path, text: str) -> None:
    """Use HCL syntax locations so comments and heredocs cannot fake attributes."""
    tree: Any = hcl2.parses(text)
    blocks = {
        block.meta.line: block
        for block in tree.children[0].children
        if getattr(block, "data", None) == "block"
    }
    for resource in hcl2.loads(text, with_meta=True).get("resource", []):
        for kind, names in resource.items():
            if kind not in KINDS:
                continue
            for name, values in names.items():
                line = values["__start_line__"]
                body = blocks[line].children[-1]
                positions = {
                    str(attr.children[0].children[0]): attr.meta.line
                    for attr in body.children
                    if getattr(attr, "data", None) == "attribute"
                }
                source = graph.node(
                    address(file, kind, name), resource=kind, name=values.get("name", name)
                )
                graph.link(
                    "Repo:.", source, "CONTAINS", Evidence(source=str(file), line=line, detail=kind)
                )
                fields(graph, file, source, values, positions)

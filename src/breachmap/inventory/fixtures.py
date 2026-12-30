"""Import declarations from one offline lab without consulting an answer key."""

import json
from pathlib import Path
from typing import Any

import yaml

from breachmap.coverage import CoverageEntry
from breachmap.inventory.model import Evidence, Inventory
from breachmap.lab.fixtures import LabFixture

_SOURCES = ("github", "aws", "kubernetes")


def _folder(root: Path) -> Path:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("expected a local fixture directory")
    if any((root / f"{name}.json").exists() for name in _SOURCES):
        return root
    candidates = [
        p
        for p in root.iterdir()
        if not p.is_symlink()
        and p.is_dir()
        and any((p / f"{name}.json").exists() for name in _SOURCES)
    ]
    if len(candidates) != 1:
        raise ValueError("select exactly one fixture directory")
    return candidates[0]


def _locations(node: yaml.Node, pointer: str, lines: dict[str, int]) -> None:
    lines[pointer] = node.start_mark.line + 1
    if isinstance(node, yaml.SequenceNode):
        for index, item in enumerate(node.value):
            _locations(item, f"{pointer}/{index}", lines)
    elif isinstance(node, yaml.MappingNode):
        seen = set()
        for key, value in node.value:
            if key.value in seen:
                raise ValueError(f"duplicate JSON key at {pointer}")
            seen.add(key.value)
            field = key.value.replace("~", "~0").replace("/", "~1")
            _locations(value, f"{pointer}/{field}", lines)


def _read(folder: Path, graph: Inventory) -> tuple[LabFixture, dict[str, int]]:
    parts: dict[str, Any] = {}
    lines: dict[str, int] = {}
    for source in _SOURCES:
        file = folder / f"{source}.json"
        if file.is_symlink() or not file.is_file():
            raise ValueError(f"expected regular file {file}")
        text = file.read_text(encoding="utf-8")
        parts[source] = json.loads(text)
        try:
            tree = yaml.compose(text, Loader=yaml.BaseLoader)
        except yaml.YAMLError as exc:
            raise ValueError(f"cannot locate records in {file}") from exc
        if tree is None:
            raise ValueError(f"empty file {file}")
        _locations(tree, source, lines)
        graph.coverage.append(
            CoverageEntry.model_validate(
                {
                    "source": source,
                    "call": "fixture",
                    "target": f"{folder.name}/{file.name}",
                    "status": "ok",
                    "detail": "offline declarations only",
                }
            )
        )
    lab = LabFixture.model_validate({"name": folder.name, **parts})
    return lab, lines


def collect_fixtures(root: Path) -> Inventory:
    """Keep each object's declared values and the line where its JSON value starts."""
    folder = _folder(root)
    graph = Inventory()
    lab, lines = _read(folder, graph)
    top = graph.node(f"Fixture:{folder.name}")

    def add(parent: str, identity: str, path: str, data: object) -> str:
        if identity in graph.nodes:
            raise ValueError(f"duplicate declaration {identity}")
        source, _, pointer = path.partition("/")
        graph.node(identity, declaration=data)
        graph.link(
            parent,
            identity,
            "CONTAINS",
            Evidence(source=f"{folder.name}/{source}.json", line=lines[path], detail=f"/{pointer}"),
        )
        return identity

    for i, repo in enumerate(lab.github.repos):
        path = f"github/repos/{i}"
        owner = add(top, f"Repo:{repo.full_name}", path, repo.model_dump(exclude={"workflows"}))
        for j, workflow in enumerate(repo.workflows):
            add(
                owner,
                f"Workflow:{repo.full_name}/{workflow.path}",
                f"{path}/workflows/{j}",
                workflow.model_dump() | {"requests_oidc_token": workflow.requests_oidc_token},
            )

    aws = lab.aws.model_dump()
    org = aws["organization"]
    organization = add(
        top,
        f"Organization:{org['id']}",
        "aws/organization",
        {"id": org["id"], "root_id": org["root_id"]},
    )
    for field, kind in (("org_units", "OrgUnit"), ("accounts", "AwsAccount"), ("scps", "Policy")):
        for i, record in enumerate(org[field]):
            add(organization, f"{kind}:{record['id']}", f"aws/organization/{field}/{i}", record)
    for field, kind in (
        ("roles", "IamRole"),
        ("managed_policies", "Policy"),
        ("buckets", "S3Bucket"),
        ("secrets", "Secret"),
        ("kms_keys", "KmsKey"),
        ("oidc_providers", "OidcProvider"),
    ):
        for i, record in enumerate(aws[field]):
            key = record["name" if field == "buckets" else "arn"]
            add(top, f"{kind}:{key}", f"aws/{field}/{i}", record)
    for i, entry in enumerate(lab.aws.eks_access_entries):
        add(
            top,
            f"EksAccessEntry:{entry.cluster}/{entry.principal_arn}",
            f"aws/eks_access_entries/{i}",
            entry.model_dump(),
        )

    kube = lab.kubernetes
    cluster = add(top, f"Cluster:{kube.cluster}", "kubernetes/cluster", kube.cluster)
    for i, name in enumerate(kube.namespaces):
        add(cluster, f"Namespace:{kube.cluster}/{name}", f"kubernetes/namespaces/{i}", name)
    objects = kube.model_dump()
    for field, kind in (
        ("service_accounts", "ServiceAccount"),
        ("pods", "Pod"),
        ("roles", "Role"),
        ("bindings", "Binding"),
    ):
        for i, record in enumerate(objects[field]):
            namespace = record["namespace"]
            node_type = "ClusterRole" if kind == "Role" and namespace is None else kind
            add(
                cluster,
                f"{node_type}:{kube.cluster}/{namespace or ''}/{record['name']}",
                f"kubernetes/{field}/{i}",
                record,
            )
    return graph

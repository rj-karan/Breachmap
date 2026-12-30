"""Read GitHub Actions and Kubernetes YAML as plain data."""

import re
from pathlib import Path
from typing import Any

import yaml

from breachmap.inventory.model import Evidence, Inventory


class Mapping(dict[Any, Any]):
    """Retain the line of each mapping key."""

    lines: dict[str, int]


class Loader(yaml.BaseLoader):
    """Load scalars as text so that GitHub's on key stays a string."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> Mapping:
        """Keep source coordinates in multi-document streams."""
        data = Mapping(super().construct_mapping(node, deep=deep))
        data.lines = {key.value: key.start_mark.line + 1 for key, _ in node.value}
        if len(data) != len(node.value):
            raise ValueError("duplicate YAML key")
        return data


def proof(file: Path, data: Mapping, key: str) -> Evidence:
    """Locate a declared field."""
    return Evidence(source=str(file), line=data.lines[key], detail=key)


def action(graph: Inventory, file: Path, parent: str, step: Mapping) -> None:
    """Record action references exactly as authored."""
    if "ACTIONS_ID_TOKEN_REQUEST_" in step.get("run", ""):
        graph.nodes[parent].attributes["token_request_reference"] = True
        graph.link(parent, f"Permission:{parent}/id-token", "REFERENCES", proof(file, step, "run"))
    if "uses" not in step:
        return
    ref = step["uses"]
    name, _, pin = ref.rpartition("@")
    if not name:
        name, pin = ref, ""
    target = graph.node(
        "Action:" + ref,
        name=name,
        pin=pin or None,
        pinned=bool(
            re.fullmatch("[0-9a-fA-F]{40}", pin) or re.search("@sha256:[a-fA-F0-9]{64}$", ref)
        ),
    )
    graph.link(parent, target, "USES", proof(file, step, "uses"))


def permissions(graph: Inventory, file: Path, parent: str, data: Mapping) -> None:
    """Record explicit token settings, preserving omitted permissions."""
    if "permissions" not in data:
        return
    value = data["permissions"]
    graph.nodes[parent].attributes["permissions"] = value
    grant = value.get("id-token", "none") if isinstance(value, Mapping) else value
    graph.nodes[parent].attributes["id_token"] = grant
    location = (
        proof(file, value, "id-token")
        if isinstance(value, Mapping) and "id-token" in value
        else proof(file, data, "permissions")
    )
    graph.link(parent, f"Permission:{parent}/permissions", "DECLARES", location)


def workflow(graph: Inventory, file: Path, data: Mapping) -> None:
    """Inventory workflow and job scopes including reusable workflows."""
    if "on" not in data:
        return
    events = data["on"]
    triggers = [events] if isinstance(events, str) else list(events)
    owner = graph.node(f"Workflow:{file}", triggers=triggers, trigger_config=events)
    graph.link("Repo:.", owner, "CONTAINS", proof(file, data, "on"))
    for event in triggers:
        graph.link(
            owner,
            "Trigger:" + event,
            "DECLARES",
            proof(file, events, event) if isinstance(events, Mapping) else proof(file, data, "on"),
        )
    permissions(graph, file, owner, data)
    jobs = data.get("jobs", {})
    for name, job in jobs.items():
        identity = graph.node(f"Job:{file}#{name}", inherits_permissions="permissions" not in job)
        graph.link(owner, identity, "CONTAINS", proof(file, jobs, name))
        permissions(graph, file, identity, job)
        if "permissions" not in job and "permissions" in data:
            graph.nodes[identity].attributes["id_token"] = graph.nodes[owner].attributes["id_token"]
        action(graph, file, identity, job)
        for step in job.get("steps", []):
            action(graph, file, identity, step)


def identity(kind: str, name: str, namespace: str) -> str:
    """Keep cluster-scoped identities out of resource namespaces."""
    return f"{kind}:{name}" if kind == "ClusterRole" else f"{kind}:{namespace}/{name}"


def binding(graph: Inventory, file: Path, data: Mapping, namespace: str, name: str) -> None:
    """Record binding declarations without computing effective access."""
    owner = graph.node(f"Binding:{data['kind']}/{namespace}/{name}", kind=data["kind"])
    graph.link("Repo:.", owner, "CONTAINS", proof(file, data, "kind"))
    role = data["roleRef"]
    graph.link(
        owner,
        identity(role["kind"], role["name"], namespace),
        "REFERENCES",
        proof(file, role, "name"),
    )
    for item in data.get("subjects", []):
        if item["kind"] == "ServiceAccount":
            target = identity("ServiceAccount", item["name"], item.get("namespace", namespace))
        else:
            target = f"Subject:{item['kind']}/{item['name']}"
        graph.link(owner, target, "BINDS", proof(file, item, "name"))


def kubernetes(graph: Inventory, file: Path, data: Mapping) -> None:
    """Collect namespaced resources, rules and IRSA references."""
    kind = data.get("kind")
    if kind == "List":
        for item in data.get("items", []):
            kubernetes(graph, file, item)
        return
    if kind not in {"RoleBinding", "ClusterRoleBinding", "ServiceAccount", "Role", "ClusterRole"}:
        return
    meta = data["metadata"]
    ns = meta.get("namespace", "default") if not kind.startswith("Cluster") else "_cluster"
    if kind.endswith("Binding"):
        binding(graph, file, data, ns, meta["name"])
        return
    owner = graph.node(identity(kind, meta["name"], ns), rules=data.get("rules", []))
    graph.link("Repo:.", owner, "CONTAINS", proof(file, meta, "name"))
    annotations = meta.get("annotations", {})
    key = "eks.amazonaws.com/role-arn"
    if kind == "ServiceAccount" and key in annotations:
        graph.link(owner, "IamRole:" + annotations[key], "ANNOTATES", proof(file, annotations, key))


def documents(graph: Inventory, file: Path, text: str) -> None:
    """Distinguish workflow paths from manifest streams."""
    for data in yaml.load_all(text, Loader=Loader):
        if isinstance(data, Mapping):
            if file.parent == Path(".github/workflows"):
                workflow(graph, file, data)
            elif "apiVersion" in data:
                kubernetes(graph, file, data)

"""Inventory a local checkout without executing any configuration."""

from pathlib import Path

from breachmap.inventory.manifests import documents
from breachmap.inventory.model import Inventory
from breachmap.inventory.terraform import terraform


def collect(root: Path) -> Inventory:
    """Read only regular files, skipping generated trees and links."""
    if not root.is_dir() or root.is_symlink():
        raise ValueError("expected a local checkout")
    graph = Inventory()
    graph.node("Repo:.")
    for folder, dirs, files in root.walk(follow_symlinks=False):
        dirs[:] = sorted(
            d for d in dirs if d not in {".git", ".terraform", ".venv", "node_modules"}
        )
        for name in sorted(files):
            path = folder / name
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root)
            if path.suffix == ".tf":
                terraform(graph, relative, path.read_text())
            if path.suffix in {".yml", ".yaml"}:
                documents(graph, relative, path.read_text())
    return graph

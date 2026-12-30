"""Inventory a local checkout without executing any configuration."""

from pathlib import Path

from breachmap.coverage import CoverageEntry
from breachmap.inventory.manifests import documents
from breachmap.inventory.model import Inventory
from breachmap.inventory.terraform import terraform


def collect(root: Path) -> Inventory:
    """Read only regular files, skipping generated trees and links."""
    if not root.is_dir() or root.is_symlink():
        raise ValueError("expected a local checkout")
    graph = Inventory()
    graph.node("Repo:.")

    def failed(exc: OSError) -> None:
        graph.coverage.append(
            CoverageEntry(
                source="local",
                call="read",
                target=str(exc.filename or root),
                status="denied" if isinstance(exc, PermissionError) else "error",
                detail=str(exc.strerror or "read failed"),
            )
        )

    for folder, dirs, files in root.walk(follow_symlinks=False, on_error=failed):
        dirs[:] = sorted(
            d for d in dirs if d not in {".git", ".terraform", ".venv", "node_modules"}
        )
        for name in sorted(files):
            path = folder / name
            if path.suffix not in {".tf", ".yml", ".yaml"}:
                continue
            relative = path.relative_to(root)
            if path.is_symlink() or not path.is_file():
                graph.coverage.append(
                    CoverageEntry(
                        source="local",
                        call="read",
                        target=str(relative),
                        status="not_scanned",
                        detail="link or special file",
                    )
                )
                continue
            try:
                text = path.read_text()
            except OSError as exc:
                failed(exc)
                continue
            if path.suffix == ".tf":
                terraform(graph, relative, text)
                source = "terraform"
            else:
                before = len(graph.edges)
                documents(graph, relative, text)
                source = "github" if relative.parent == Path(".github/workflows") else "kubernetes"
                if before == len(graph.edges):
                    source = "local"
            graph.coverage.append(
                CoverageEntry.model_validate(
                    {"source": source, "call": "file", "target": str(relative), "status": "ok"}
                )
            )
    for name in ("github", "aws", "terraform", "kubernetes"):
        if not any(entry.source == name for entry in graph.coverage):
            graph.coverage.append(
                CoverageEntry.model_validate(
                    {"source": name, "call": "inventory", "target": ".", "status": "not_scanned"}
                )
            )
    return graph

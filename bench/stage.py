"""Prepare a temporary input tree for a read-only tool mount."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from bench.validate import digest, inputs, load_case


@contextmanager
def stage(folder: Path, expected_digest: str) -> Iterator[Path]:
    """Yield only declared artifact bytes from the validated snapshot."""
    files = inputs(load_case(folder), folder / "artifacts")
    if digest(files) != expected_digest:
        raise ValueError("input digest changed since validation")
    with TemporaryDirectory(prefix="inputs-") as directory:
        root = Path(directory)
        directories = {root}
        try:
            for name, data in files.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                parent = target.parent
                while parent != root:
                    directories.add(parent)
                    parent = parent.parent
                with target.open("xb") as stream:
                    stream.write(data)
                target.chmod(0o400)
            for path in directories:
                path.chmod(0o500)
            yield root
        finally:
            for path in directories:
                path.chmod(0o700)

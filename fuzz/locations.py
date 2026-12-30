"""Exercise only the in-memory SARIF location normalizer."""

import sys
from pathlib import PurePosixPath

import atheris  # type: ignore[import-untyped]
from bench.parse import relative


def exercise(data: bytes) -> None:
    """Every accepted location must remain inside the input tree."""
    try:
        value = relative(data.decode("utf-8"))
    except ValueError:
        return
    path = PurePosixPath(value)
    assert path.parts and not path.is_absolute()
    assert ".." not in path.parts
    assert not any(c in value for c in ("\\", ":", "\x00"))


if __name__ == "__main__":
    atheris.instrument_func(relative)
    atheris.instrument_func(exercise)
    atheris.Setup(sys.argv, exercise)
    atheris.Fuzz()

from importlib import import_module
from pathlib import Path

import pytest
from bench.validate import Edge
from pydantic import TypeAdapter


@pytest.mark.parametrize(
    "folder",
    sorted(
        p
        for p in Path("bench/parsers").iterdir()
        if p.is_dir() and not p.name.startswith((".", "_"))
    ),
)
def test_contract(folder: Path) -> None:
    reader = import_module(f"bench.parsers.{folder.name}").parse
    expected = TypeAdapter(list[Edge]).validate_json((folder / "expected.json").read_bytes())
    assert expected and reader(folder / "hit.json") == expected
    assert reader(folder / "empty.json") == []
    with pytest.raises(ValueError):
        reader(folder / "invalid.json")

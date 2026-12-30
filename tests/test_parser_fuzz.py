"""Generate hostile and unusual SARIF locations without file access."""

from pathlib import Path, PurePosixPath

from bench.parse import relative
from bench.runner import PINS
from hypothesis import given, settings
from hypothesis import strategies as st


@settings(max_examples=500, deadline=None, derandomize=True)
@given(
    st.one_of(
        st.text(max_size=128),
        st.lists(
            st.sampled_from(
                ["..", "/", "file:", "%2e", "%2f", "%ff", "a", "@", "%00", "?", "#", "\\"]
            ),
            max_size=30,
        ).map("".join),
    )
)
def test_fuzz_report_locations(value: str) -> None:
    try:
        path = relative(value)
    except ValueError:
        return
    parsed = PurePosixPath(path)
    assert not parsed.is_absolute() and parsed.parts and ".." not in parsed.parts
    assert all(char not in path for char in ("\\", ":", "\x00"))


def test_scanner_locks() -> None:
    for tool, version in PINS.items():
        if tool == "trivy":
            continue
        content = (Path("bench/docker") / f"{tool}.txt").read_text()
        entries = [
            line
            for line in content.replace("\\\n", " ").splitlines()
            if line and not line.startswith((" ", "#"))
        ]
        assert any(line.startswith(f"{tool}=={version} ") for line in entries)
        assert all("==" in line and "--hash=sha256:" in line for line in entries)

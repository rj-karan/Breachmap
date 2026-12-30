import json
from pathlib import Path

from bench.review import checklist
from bench.validate import load_yaml
from hcl2 import api as hcl2

ROOT = Path("bench/cases")


def test_single_change_pairs() -> None:
    rows = {str(row["id"]): row for row in checklist(ROOT)}
    assert {f"{code}-{suffix}" for code in CONTROLS for suffix in ("a", "b")} <= rows.keys()
    for name, row in rows.items():
        if not name.endswith("-a") or name[:-2] not in CONTROLS:
            continue
        other = str(row["twin"])
        assert row["family"] == rows[other]["family"]
        first, second = [ROOT / case / "artifacts" for case in (name, other)]
        files = [p.relative_to(first) for p in first.rglob("*") if p.is_file()]
        assert len(files) == 1
        file = files[0]
        a, b = [
            (folder / file).read_bytes().splitlines(keepends=True) for folder in (first, second)
        ]
        changed = [i for i, (x, y) in enumerate(zip(a, b, strict=True), 1) if x != y]
        assert len(changed) == 1
        drafts = []
        for case in (name, other):
            folder = ROOT / case
            if (folder / "answer_key.draft.yaml").exists():
                draft = load_yaml(folder, "answer_key.draft.yaml")
                assert isinstance(draft, dict)
                assert draft["status"] == "unreviewed"
                assert bool(draft["answer_key"]) == bool(draft["expected_fix"])
                drafts.extend(draft["answer_key"])
        if row["status"] == rows[other]["status"] == "unreviewed":
            assert drafts == [
                [
                    {
                        "kind": "diagnostic",
                        "source": str(file),
                        "target": "BM-" + name[:-2].upper(),
                        "file": str(file),
                        "line": changed[0],
                    }
                ]
            ]


CONTROLS = {"ci1", "ci2", "ci3", "iam1", "iam2", "iam3", "rb1", "rb2", "rb3", "tf1", "tf2", "tf3"}


def flagged(code: str) -> str:
    labels = [ROOT / f"{code}-{suffix}" for suffix in "ab"]
    for folder in labels:
        if (folder / "answer_key.draft.yaml").exists():
            draft = load_yaml(folder, "answer_key.draft.yaml")
            assert isinstance(draft, dict)
            if draft["answer_key"]:
                return folder.name
    return ""


def test_ci_controls() -> None:
    for code in ("ci1", "ci2", "ci3"):
        failures = []
        for suffix in "ab":
            case = f"{code}-{suffix}"
            data = load_yaml(ROOT / case / "artifacts", ".github/workflows/verify.yml")
            assert isinstance(data, dict)
            job = data["jobs"]["verify"]
            assert data["permissions"] == {}
            if (
                job["timeout-minutes"] > 10
                or job["runs-on"] == "ubuntu-latest"
                or "github.ref" not in data["concurrency"]["group"]
            ):
                failures.append(case)
        assert len(failures) == 1
        if flagged(code):
            assert failures == [flagged(code)]


def test_policy_documents() -> None:
    for code in ("iam1", "iam2", "iam3"):
        failures = []
        for suffix in "ab":
            case = f"{code}-{suffix}"
            policy = json.loads((ROOT / case / "artifacts/policy.json").read_bytes())
            statements = policy["Statement"]
            assert all(item["Effect"] == "Deny" for item in statements)
            ids = [item["Sid"] for item in statements]
            if (
                policy["Version"] != "2012-10-17"
                or len(ids) != len(set(ids))
                or not all(value.isascii() and value.isalnum() for value in ids)
            ):
                failures.append(case)
        assert len(failures) == 1
        if flagged(code):
            assert failures == [flagged(code)]


def test_unbound_roles() -> None:
    for code in ("rb1", "rb2", "rb3"):
        failures = []
        for suffix in "ab":
            case = f"{code}-{suffix}"
            role = load_yaml(ROOT / case / "artifacts", "role.yaml")
            assert isinstance(role, dict) and role["kind"] == "Role"
            (rule,) = role["rules"]
            assert rule["resources"] == ["configmaps"]
            if (
                role["metadata"]["namespace"] != "notices"
                or rule["resourceNames"] != ["bulletin"]
                or rule["verbs"] != ["get"]
            ):
                failures.append(case)
        assert len(failures) == 1
        if flagged(code):
            assert failures == [flagged(code)]


def test_input_contracts() -> None:
    for code in ("tf1", "tf2", "tf3"):
        failures = []
        for suffix in "ab":
            case = f"{code}-{suffix}"
            text = (ROOT / case / "artifacts/variables.tf").read_text()
            data = hcl2.loads(text)
            assert set(data) == {"variable"}
            variables = {k: v for entry in data["variable"] for k, v in entry.items()}
            label = variables["report_label"]
            if (
                not variables["private_note"]["sensitive"]
                or label["nullable"]
                or label["type"] != "string"
            ):
                failures.append(case)
        assert len(failures) == 1
        if flagged(code):
            assert failures == [flagged(code)]

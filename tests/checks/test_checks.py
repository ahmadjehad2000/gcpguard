import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from scenario import build

from gcpguard.checks.engine import CheckError, extract, load_checks, parse_check, run_check
from gcpguard.model import Status, worst

HERE = Path(__file__).parent
# Built here, so that no file in the repository looks as if it contained a key.
TEXT = (HERE / "cases.yaml").read_text(encoding="utf-8").replace("FAKE_API_KEY", "AIza" + "B" * 35)
CASES: dict[str, dict[str, Any]] = yaml.safe_load(TEXT)
CHECKS = load_checks()


def every_case() -> Iterator[Any]:
    for check, answers in CASES.items():
        for answer, cases in answers.items():
            for i, case in enumerate(cases if isinstance(cases, list) else [cases]):
                yield pytest.param(check, answer, case, id=f"{check}-{answer}-{i}")


@pytest.mark.parametrize(("name", "answer", "case"), list(every_case()))
def test_case(name: str, answer: str, case: dict[str, Any], tmp_path: Path) -> None:
    context = build(tmp_path, CHECKS[name], case)
    results = run_check(CHECKS[name], context)
    # The first asset is the one in question. Others belong to the scenario.
    subject = [r for r in results if r.resource.name.endswith("/r0")] or results
    assert worst(r.status for r in subject) is Status[answer.upper()], results


FACTS = re.compile(
    r"runs? as |is not set$|supported until|days old$|ends on|renews it|starts at|enforced (?:on|by)"
    r"|collects them$|no public address$"
)


@pytest.mark.parametrize(("name", "answer", "case"), list(every_case()))
def test_a_pass_never_describes_a_problem(
    name: str, answer: str, case: dict[str, Any], tmp_path: Path
) -> None:
    for result in run_check(CHECKS[name], build(tmp_path, CHECKS[name], case)):
        if result.status is Status.PASS and result.detail:
            assert FACTS.search(result.detail), result.detail


def test_every_check_has_all_three_answers() -> None:
    assert set(CASES) == set(CHECKS), set(CASES) ^ set(CHECKS)
    for name, answers in CASES.items():
        assert set(answers) == {"pass", "fail", "unknown"}, name


@pytest.mark.parametrize("name", CHECKS)
def test_unread_data_is_never_a_pass(name: str, tmp_path: Path) -> None:
    check = CHECKS[name]
    context = build(tmp_path, check, {"unread": list(check.types)})
    results = run_check(check, context)
    assert results and {r.status for r in results} == {Status.UNKNOWN}


def test_every_field_exists_in_googles_description() -> None:
    sys.path.insert(0, str(HERE.parent.parent / "tools"))
    from verify_schema import Schemas, problems

    schemas = Schemas()
    assert [p for check in CHECKS.values() for p in problems(check, schemas)] == []


def test_extract_reaches_into_lists_and_reports_what_is_missing() -> None:
    from gcpguard.checks.engine import MISSING

    data = {"a": [{"b": {"c": 1}}, {"b": {}}, {}]}
    assert list(extract(data, "a[].b.c")) == [1, MISSING, MISSING]
    assert list(extract(data, "x[].b")) == []
    assert list(extract({"a": []}, "a[].b")) == []
    assert list(extract(data, "x.b")) == [MISSING]


GOOD = {
    "id": "a.b", "tier": 1, "severity": "high", "type": "x/Y", "field": "f", "op": "is_true",
    "missing": "fail", "finding": "f", "reason": "r", "fix": "x",
}  # fmt: skip


@pytest.mark.parametrize(
    ("change", "words"),
    [
        ({"missing": None}, "missing field means"),
        ({"op": "sounds_like"}, "unknown operator"),
        ({"reason": ""}, "reason is required"),
        ({"colour": "red"}, "unknown keys"),
        ({"function": "f"}, "either a field or a function"),
        ({"verified": False}, "why it is not verified"),
    ],
)
def test_mistakes_in_the_catalogue_are_explained(change: dict[str, Any], words: str) -> None:
    parse_check(GOOD)
    with pytest.raises(CheckError, match=words):
        parse_check(GOOD | change)


def test_the_list_of_checks_in_the_documentation_is_current() -> None:
    root = HERE.parent.parent
    sys.path.insert(0, str(root / "tools"))
    from list_checks import text

    written = (root / "docs" / "checks.md").read_text(encoding="utf-8")
    assert written == text(), "run: uv run python tools/list_checks.py"

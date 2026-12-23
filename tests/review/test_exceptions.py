from datetime import date
from pathlib import Path

import pytest
from test_review_plan import fail

from gcpguard.model import Status
from gcpguard.review.exceptions import (
    ExceptionFile,
    FileMistake,
    RiskException,
    apply_exceptions,
)

TODAY = date(2027, 1, 10)
GOOD = """
exceptions:
  - check: redis.no_auth
    resource: "*/things/r"
    reason: Internal cache without personal data
    owner: ann@x.test
    expires: 2027-06-30
"""


def read(tmp_path: Path, text: str) -> list[RiskException]:
    path = tmp_path / "e.yaml"
    path.write_text(text, encoding="utf-8")
    return ExceptionFile(path).read(TODAY)


def test_an_accepted_failure_is_shown_as_accepted(tmp_path: Path) -> None:
    results = [fail("redis.no_auth", "r"), fail("redis.no_auth", "other")]
    done = apply_exceptions(results, read(tmp_path, GOOD), TODAY)
    assert [r.status for r in done.results] == [Status.EXCEPTED, Status.FAIL]
    assert "ann@x.test" in done.results[0].exception


def test_the_failure_returns_on_the_day_the_exception_ends(tmp_path: Path) -> None:
    rules = read(tmp_path, GOOD)
    results = [fail("redis.no_auth", "r")]
    assert apply_exceptions(results, rules, date(2027, 6, 29)).results[0].status is Status.EXCEPTED
    after = apply_exceptions(results, rules, date(2027, 6, 30))
    assert after.results[0].status is Status.FAIL
    assert after.expired == tuple(rules)


def test_an_exception_that_matches_nothing_is_reported(tmp_path: Path) -> None:
    done = apply_exceptions([], read(tmp_path, GOOD), TODAY)
    assert len(done.unused) == 1


@pytest.mark.parametrize(
    ("change", "line", "words"),
    [
        (("    reason: Internal cache without personal data\n", ""), 3, "reason"),
        (("    owner: ann@x.test\n", ""), 3, "owner"),
        (("    expires: 2027-06-30\n", ""), 3, "expires"),
        (("2027-06-30", "2029-06-30"), 7, "365 days"),
        (("2027-06-30", "soon"), 7, "date"),
        (("check: redis.no_auth", "check: redis.no_atuh"), 3, "redis.no_auth"),
        (("owner:", "ower:"), 6, "ower"),
        (("exceptions:", "exceptions: ["), 0, "YAML"),
    ],
)
def test_mistakes_name_the_line(
    tmp_path: Path, change: tuple[str, str], line: int, words: str
) -> None:
    with pytest.raises(FileMistake) as caught:
        read(tmp_path, GOOD.replace(*change))
    assert words in str(caught.value)
    if line:
        assert f"line {line}" in str(caught.value)


def test_adding_keeps_the_file_readable_and_the_old_entries(tmp_path: Path) -> None:
    file = ExceptionFile(tmp_path / "e.yaml")
    hostile = fail("redis.no_auth", 'x": "y\nexceptions: []')
    file.add(
        hostile,
        reason='He said "ok": #1',
        owner="ann@x.test",
        expires=date(2027, 3, 1),
        today=TODAY,
    )
    file.add(
        fail("redis.no_auth", "b"),
        reason="b",
        owner="b@x.test",
        expires=date(2027, 3, 1),
        today=TODAY,
    )
    rules = file.read(TODAY)
    assert len(rules) == 2 and rules[0].reason == 'He said "ok": #1'
    assert apply_exceptions([hostile], rules, TODAY).results[0].status is Status.EXCEPTED


def test_adding_refuses_an_endless_exception(tmp_path: Path) -> None:
    with pytest.raises(FileMistake, match="365"):
        ExceptionFile(tmp_path / "e.yaml").add(
            fail("redis.no_auth", "r"), reason="r", owner="o", expires=date(2028, 3, 1), today=TODAY
        )


def test_many_can_be_accepted_in_one_step(tmp_path: Path) -> None:
    file = ExceptionFile(tmp_path / "e.yaml")
    results = [fail("redis.no_auth", f"r{i}") for i in range(300)]
    file.add_many(
        [*results, results[0]], reason="Tests", owner="ann", expires=date(2027, 6, 1), today=TODAY
    )
    done = apply_exceptions([*results, fail("redis.no_auth", "new")], file.read(TODAY), TODAY)
    assert [r.status for r in done.results].count(Status.EXCEPTED) == 300
    assert done.results[-1].status is Status.FAIL, "only what was chosen is accepted"
    text = file.path.read_text(encoding="utf-8")
    assert "&id" not in text and "*id" not in text


@pytest.mark.parametrize(
    "name", ["a\x85b", "a\u2028b", "a\nb", " a ", "a: #b", "\u202eab", "مشروع"]
)
def test_a_name_with_odd_characters_is_really_accepted(tmp_path: Path, name: str) -> None:
    file = ExceptionFile(tmp_path / "e.yaml")
    result = fail("redis.no_auth", name)
    file.add(result, reason="x", owner="y", expires=date(2027, 6, 1), today=TODAY)
    done = apply_exceptions([result], file.read(TODAY), TODAY)
    assert done.results[0].status is Status.EXCEPTED


def test_accepting_many_is_all_or_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "e.yaml"
    path.write_text(GOOD, encoding="utf-8")
    results = [fail("redis.no_auth", "a"), fail("redis.no_auth", "b")]
    why = {"owner": "ann", "expires": date(2027, 6, 1), "today": TODAY}
    with pytest.raises(FileMistake):
        ExceptionFile(path).add_many(results, reason=" ", **why)  # type: ignore[arg-type]
    monkeypatch.setattr(ExceptionFile, "_replace", lambda *_: False)
    with pytest.raises(FileMistake):
        ExceptionFile(path).add_many(results, reason="x", **why)  # type: ignore[arg-type]
    assert path.read_text(encoding="utf-8") == GOOD


def test_a_broken_file_is_not_touched_when_many_are_accepted(tmp_path: Path) -> None:
    path = tmp_path / "e.yaml"
    path.write_text("exceptions: [", encoding="utf-8")
    with pytest.raises(FileMistake):
        ExceptionFile(path).add_many(
            [fail("redis.no_auth", "a")], reason="x", owner="y", expires=date(2027, 6, 1),
            today=TODAY,
        )  # fmt: skip
    assert path.read_text(encoding="utf-8") == "exceptions: ["

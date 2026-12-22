from gcpguard.model import Completeness, Evidence, Resource, Result, Source, decide
from gcpguard.review.diff import compare

FULL = (Evidence("u", Completeness.COMPLETE),)
GONE = (Evidence("u", Completeness.MISSING, "firewalls", "grant"),)


def result(
    violated: bool | None, evidence: tuple[Evidence, ...] = FULL, name: str = "a", part: str = ""
) -> Result:
    return decide("network.x", Resource(f"//x/{name}", "t"), violated, evidence, part=part)


def names(items: tuple[Result, ...]) -> list[str]:
    return [r.resource.short for r in items]


def test_new_and_fixed() -> None:
    found = compare(
        [result(True), result(False, name="b")], [result(False), result(True, name="b")]
    )
    assert (names(found.new), names(found.fixed), found.lost, found.back) == (["b"], ["a"], (), ())


def test_a_failure_that_cannot_be_read_any_more_is_lost_not_fixed() -> None:
    found = compare([result(True)], [result(False, GONE)])
    assert (names(found.lost), found.fixed) == (["a"], ())


def test_a_missing_resource_is_lost_when_the_listing_was_incomplete() -> None:
    rest = result(False, GONE, name="scope", part="rest|t")
    found = compare([result(True)], [result(False, name="b"), rest])
    assert (names(found.lost), found.fixed) == (["a"], ())


def test_a_missing_resource_is_fixed_when_everything_was_read() -> None:
    found = compare([result(True)], [result(False, name="b")])
    assert names(found.fixed) == ["a"]


def test_a_check_that_did_not_run_fixes_nothing() -> None:
    found = compare([result(True)], [])
    assert names(found.lost) == ["a"] and not found.fixed


def test_back_in_view() -> None:
    found = compare([result(False, GONE)], [result(True)])
    assert names(found.back) == ["a"] and names(found.new) == ["a"]
    found = compare([result(False, GONE)], [result(False)])
    assert names(found.back) == ["a"] and not found.new


def test_one_unclear_resource_does_not_hide_a_repair() -> None:
    unclear = result(None, FULL, name="c")
    found = compare([result(True)], [result(False, name="b"), unclear])
    assert names(found.fixed) == ["a"]


def prowler(
    check: str, project: str, violated: bool, evidence: tuple[Evidence, ...] = FULL
) -> Result:
    resource = Resource(f"r-{project}", "t", project)
    return decide(f"prowler.{check}", resource, violated, evidence, source=Source.PROWLER)


def test_prowler_failures_of_an_unread_project_are_lost() -> None:
    before = [prowler("x", "projects/1", True), prowler("x", "projects/2", True)]
    after = [prowler("incomplete", "projects/1", False, GONE), prowler("y", "projects/2", False)]
    found = compare(before, after)
    assert [r.resource.project for r in found.lost] == ["projects/1"]
    assert [r.resource.project for r in found.fixed] == ["projects/2"]

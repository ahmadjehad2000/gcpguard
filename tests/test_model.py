import itertools

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gcpguard.model import (
    Completeness,
    Evidence,
    Resource,
    Result,
    Status,
    UnprovenPass,
    accept,
    decide,
    exit_code,
    score,
    worst,
)

VM = Resource("//compute.googleapis.com/projects/p/zones/z/instances/vm", "compute/Instance", "p")
FULL = Evidence("u1", Completeness.COMPLETE)
PART = Evidence("u2", Completeness.PARTIAL, "3 of 9 pages", "run gcpguard scan --resume")
GONE = Evidence("u3", Completeness.MISSING, "firewall rules", "grant roles/cloudasset.viewer")

evidence_lists = st.lists(st.sampled_from([FULL, PART, GONE]), max_size=5)


@given(st.sampled_from([True, False, None]), evidence_lists, st.booleans())
def test_pass_exists_only_with_complete_evidence(
    violated: bool | None, evidence: list[Evidence], applicable: bool
) -> None:
    result = decide("c1", VM, violated, evidence, applicable=applicable)
    proven = bool(evidence) and all(e.completeness is Completeness.COMPLETE for e in evidence)
    if result.status in (Status.PASS, Status.NOT_APPLICABLE):
        assert proven
    if applicable and violated is True:
        assert result.status is Status.FAIL
    if applicable and violated is False:
        assert result.status is (Status.PASS if proven else Status.UNKNOWN)
    if result.status is Status.UNKNOWN:
        assert result.gaps
        assert all(gap.missing and gap.how_to_clear for gap in result.gaps)


@pytest.mark.parametrize("status", [Status.PASS, Status.NOT_APPLICABLE])
@pytest.mark.parametrize("evidence", [(), (PART,), (FULL, GONE)])
def test_a_result_cannot_be_built_as_an_unproven_pass(
    status: Status, evidence: tuple[Evidence, ...]
) -> None:
    with pytest.raises(UnprovenPass):
        Result("c1", VM, status, evidence)


def test_incomplete_evidence_must_say_what_is_missing_and_how_to_clear_it() -> None:
    with pytest.raises(ValueError, match="missing"):
        Evidence("u", Completeness.MISSING)


def test_worst_orders_fail_unknown_pass() -> None:
    F, U, P = Status.FAIL, Status.UNKNOWN, Status.PASS
    for order in itertools.permutations([F, U, P]):
        assert worst(order) is F
    assert worst([P, U]) is U
    assert worst([P, P]) is P


def make(**counts: int) -> list[Result]:
    out = []
    for name, number in counts.items():
        status = Status[name]
        base = {
            Status.PASS: decide("c", VM, False, [FULL]),
            Status.FAIL: decide("c", VM, True, [FULL]),
            Status.UNKNOWN: decide("c", VM, False, [GONE]),
            Status.NOT_APPLICABLE: decide("c", VM, None, [FULL], applicable=False),
            Status.EXCEPTED: accept(decide("c", VM, True, [FULL]), "ticket 1"),
        }[status]
        out += [base] * number
    return out


def test_score_rounds_down_and_never_counts_unknown_as_passed() -> None:
    result = score(make(PASS=9499, FAIL=300, UNKNOWN=201))
    assert (result.low, result.high) == (94, 97)


def test_score_reaches_100_only_when_everything_passed() -> None:
    assert score(make(PASS=99999, FAIL=1)).low == 99
    assert score(make(PASS=5, NOT_APPLICABLE=50)).low == 100


def test_accepted_risk_never_raises_the_score() -> None:
    before, after = score(make(PASS=8, FAIL=2)), score(make(PASS=8, FAIL=1, EXCEPTED=1))
    assert (before.low, before.high) == (after.low, after.high) == (80, 80)


def test_nothing_checked_is_not_a_perfect_score() -> None:
    assert (score([]).low, score([]).high, score([]).total) == (0, 0, 0)


@pytest.mark.parametrize(
    ("counts", "scan_complete", "code"),
    [
        ({"PASS": 3}, True, 0),
        ({"PASS": 3, "EXCEPTED": 1, "NOT_APPLICABLE": 1}, True, 0),
        ({"PASS": 3, "FAIL": 1, "UNKNOWN": 1}, False, 1),
        ({"PASS": 3, "UNKNOWN": 1}, True, 2),
        ({"PASS": 3}, False, 2),
        ({}, True, 2),
    ],
)
def test_exit_codes(counts: dict[str, int], scan_complete: bool, code: int) -> None:
    assert exit_code(make(**counts), scan_complete=scan_complete) == code


def test_only_a_failure_can_be_accepted() -> None:
    with pytest.raises(ValueError, match="FAIL"):
        accept(decide("c", VM, False, [GONE]), "ticket 1")


def test_key_is_stable_and_separates_findings_on_one_resource() -> None:
    one = decide("c", VM, True, [FULL], detail="port 22", part="22")
    same = decide("c", VM, True, [PART], detail="other words", part="22")
    other = decide("c", VM, True, [FULL], detail="port 3389", part="3389")
    assert one.key == same.key != other.key

import random
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from demo import ORG, demo_cloud
from errors_for_tests import http
from fakecloud import FakeCloud
from world import FakeClock, direct_call

from gcpguard.checks.engine import load_checks, types_to_read
from gcpguard.model import Completeness, Evidence, Resource, Status, accept, decide, score
from gcpguard.report import Report, Settings, evaluate, save_score
from gcpguard.review.exceptions import RiskException
from gcpguard.scan.session import scan
from gcpguard.store import Snapshot

FULL = (Evidence("u", Completeness.COMPLETE),)
NOW = datetime(2027, 1, 10, tzinfo=UTC)


async def snapshot(path: Path, cloud: FakeCloud) -> Snapshot:
    snap = Snapshot.create(path, scope=ORG)
    kinds = types_to_read(load_checks().values())
    await scan(snap, cloud, kinds, clock=FakeClock(), call=direct_call, rng=random.Random(1))
    return snap


async def test_the_report_of_the_demo_organization(tmp_path: Path) -> None:
    with await snapshot(tmp_path / "a.sqlite", demo_cloud()) as snap:
        report = evaluate(snap, now=NOW)
    assert report.scope_name == "example.test"
    assert "whole organization can be taken over" in report.verdict
    assert report.exit_code == 1
    assert report.score.low < report.score.high < 100
    assert {"apigee"} <= {row.service for row in report.coverage.rows if row.state == "not covered"}
    steps = {path.origin: (path.target, len(path.steps), path.sure) for path in report.paths}
    assert steps["user:contractor@outside.test"] == (ORG, 2, True)
    assert steps["user:night@example.test"][2] is False
    assert len(report.plan[0].closes) >= 2
    fails = report.having(Status.FAIL)
    assert sum(len(a.closes) for a in report.plan) == len(fails)
    assert any("DB_PASSWORD" in r.detail for r in fails)
    assert "not-a-real-value" not in repr(report)


async def test_unknown_answers_name_their_gap_once(tmp_path: Path) -> None:
    cloud = demo_cloud()

    def before(method: str, kind: str, scope: str, token: str) -> None:
        if "container.googleapis.com/Cluster" in kind or method.startswith(
            "projects.locations.clusters"
        ):
            raise http(403, "IAM_PERMISSION_DENIED")

    cloud.before = before
    with await snapshot(tmp_path / "a.sqlite", cloud) as snap:
        report = evaluate(snap, now=NOW)
    gaps = [gap for gap in report.gaps if "container.googleapis.com/Cluster" in gap.missing]
    assert gaps and all(gap.checks > 5 and gap.how_to_clear for gap in gaps)
    assert not report.complete


async def test_changes_between_two_scans(tmp_path: Path) -> None:
    with (
        await snapshot(tmp_path / "a.sqlite", demo_cloud()) as old,
        await snapshot(tmp_path / "b.sqlite", demo_cloud(fixed=True)) as new,
    ):
        save_score(old, evaluate(old, now=NOW))
        report = evaluate(new, now=NOW, previous=old)
    assert report.changes is not None
    fixed = {r.check_id for r in report.changes.fixed}
    assert "identity.takeover_path" in fixed and not report.changes.lost


async def test_an_accepted_risk_leaves_the_plan_but_not_the_report(tmp_path: Path) -> None:
    accepted = RiskException("redis.no_auth", "*", "cache", "ann", date(2027, 5, 1))
    with await snapshot(tmp_path / "a.sqlite", demo_cloud()) as snap:
        report = evaluate(snap, Settings(exceptions=(accepted,)), now=NOW)
    assert [r.check_id for r in report.having(Status.EXCEPTED)] == ["redis.no_auth"]
    assert not any(r.check_id == "redis.no_auth" for a in report.plan for r in a.closes)


@pytest.mark.parametrize("empty", [True])
def test_an_empty_snapshot_says_that_nothing_was_checked(tmp_path: Path, empty: bool) -> None:
    with Snapshot.create(tmp_path / "a.sqlite", scope=ORG) as snap:
        report = evaluate(snap, now=NOW)
    assert not report.complete and report.exit_code == 2
    assert "PASS" not in {r.status for r in report.results}


@pytest.mark.parametrize(
    ("status", "maybe", "words"),
    [
        (Status.FAIL, True, "There may be one way"),
        (Status.FAIL, False, "No takeover path was found"),
        (Status.EXCEPTED, False, "Accepted for now: 1 risk"),
        (Status.PASS, False, "Every check passed"),
    ],
)
def test_the_verdict_never_says_more_than_was_proven(
    status: Status, maybe: bool, words: str
) -> None:
    result = decide("x.y", Resource("//x/a", "t"), status is not Status.PASS, FULL)
    if status is Status.EXCEPTED:
        result = accept(result, "ok")
    stub = SimpleNamespace(
        score=score([result]), complete=True, by_severity=Counter(),
        paths=[SimpleNamespace(sure=False, reach="projects")] if maybe else [],
    )  # fmt: skip
    text = Report.verdict.fget(stub)  # type: ignore[attr-defined]
    assert words in text

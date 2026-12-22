from pathlib import Path

from gcpguard.checks.coverage import coverage
from gcpguard.checks.engine import Context, load_checks, run_checks
from gcpguard.store import Asset, Snapshot, Unit, UnitState

ORG = "organizations/1"
NAMES = Unit("*", "NAMES", ORG)


def snapshot(tmp_path: Path, *kinds: str) -> Snapshot:
    snap = Snapshot.create(tmp_path / "s.sqlite", scope=ORG)
    snap.add_units([NAMES])
    rows = [Asset(f"//{k}/{i}", k, "", (), {}) for i, k in enumerate(kinds)]
    snap.save_page(NAMES, rows, next_token="")
    for row in rows:
        unit = Unit(row.asset_type, "RESOURCE", ORG)
        snap.add_units([unit])
        snap.save_page(unit, [row], next_token="")
    return snap


def test_a_service_without_checks_never_looks_clean(tmp_path: Path) -> None:
    checks = list(load_checks().values())
    with snapshot(
        tmp_path, "apigee.googleapis.com/Instance", "redis.googleapis.com/Instance",
        "compute.googleapis.com/Firewall", "compute.googleapis.com/Route",
    ) as snap:  # fmt: skip
        results = run_checks(Context(snap), checks)
        found = {row.service: row for row in coverage(snap, checks, results).rows}
    assert found["apigee"].state == "not covered"
    assert found["redis"].state == "covered"
    assert found["compute"].state == "partly covered"
    assert found["compute"].uncovered == ("compute.googleapis.com/Route",)


def test_an_unread_list_of_services_is_a_gap(tmp_path: Path) -> None:
    with Snapshot.create(tmp_path / "s.sqlite", scope=ORG) as snap:
        snap.add_units([NAMES])
        snap.finish(NAMES, UnitState.FAILED, missing="the list", how_to_clear="x")
        assert coverage(snap, [], []).gaps[0].missing == "the list"

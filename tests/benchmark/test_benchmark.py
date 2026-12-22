import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "benchmark"))

import run as runner  # noqa: E402
from score import TOOLS, Case, Finding, clean_alarms, judge, read_cases, report  # noqa: E402

from gcpguard.checks.engine import load_checks  # noqa: E402
from gcpguard.export.data import IDENTITY_TITLES  # noqa: E402

NAMES = {
    "tag": "ab12cd", "bad": "gg-bad-ab12cd", "other": "gg-other-ab12cd", "clean": "gg-clean-ab12cd",
    "nbad": "111", "nother": "222", "nclean": "333", "group": "team@x.test",
}  # fmt: skip
TERRAFORM = {
    "tag": {"value": "ab12cd"}, "folder": {"value": "folders/9"},
    "projects": {"value": {k: NAMES[k] for k in ("bad", "other", "clean")}},
    "project_numbers": {"value": {"bad": "111", "other": "222", "clean": "333"}},
}  # fmt: skip


def test_the_benchmark_is_as_large_as_promised() -> None:
    cases = read_cases(NAMES)
    assert len({c.id for c in cases}) == len(cases)
    assert sum(c.expect == "fail" for c in cases) >= 30
    assert len({c.service for c in cases if c.expect == "fail"}) >= 12
    assert {c.expect for c in cases} == {"fail", "unknown", "pass"}


def test_every_case_is_in_the_terraform_files() -> None:
    text = "".join(
        p.read_text(encoding="utf-8") for p in (ROOT / "benchmark/terraform").glob("*.tf")
    )
    for case in read_cases(NAMES):
        if case.id not in ("IAM-09", "IAM-10", "NET-07", "KMS-02"):  # share a resource with another
            assert case.id in text, case.id


def test_the_named_checks_exist() -> None:
    known = {*load_checks(), *IDENTITY_TITLES, "identity.administrators"}
    for case in read_cases(NAMES):
        for check in case.checks["gcpguard"]:
            assert check in known or check.startswith("prowler."), (case.id, check)


def case(expect: str) -> Case:
    return Case("X", "s", "w", expect, ("thing",), dict.fromkeys(TOOLS, ("chk",)))


@pytest.mark.parametrize(
    ("expect", "statuses", "answer"),
    [
        ("fail", ["FAIL"], "found"),
        ("fail", ["PASS", "FAIL"], "found"),
        ("fail", ["UNKNOWN"], "said unknown"),
        ("fail", ["PASS"], "false pass"),
        ("fail", [], "missed"),
        ("unknown", ["UNKNOWN"], "right"),
        ("unknown", ["FAIL"], "overclaimed"),
        ("unknown", ["PASS"], "false pass"),
        ("pass", ["FAIL"], "false alarm"),
        ("pass", ["PASS"], "right"),
        ("pass", [], "right"),
    ],
)
def test_judging(expect: str, statuses: list[str], answer: str) -> None:
    findings = [Finding(s, "chk", "a thing") for s in statuses]
    findings += [Finding("FAIL", "other", "a thing"), Finding("FAIL", "chk", "something else")]
    findings = [f for f in findings if f.text != "something else"]
    assert judge(case(expect), "prowler", findings) == answer


def test_no_check_is_a_miss_for_problems_only() -> None:
    bare = Case("X", "s", "w", "fail", ("t",), dict.fromkeys(TOOLS, ()))
    assert judge(bare, "prowler", []) == "no check"


def test_failures_in_the_clean_project_are_counted() -> None:
    findings = [
        Finding("FAIL", "a", "//x/projects/gg-clean-ab12cd/y"), Finding("FAIL", "a", "projects/333"),
        Finding("PASS", "a", "projects/333"), Finding("FAIL", "a", "projects/3333"),
    ]  # fmt: skip
    assert len(clean_alarms(findings, NAMES)) == 2


def gcpguard_result(check: str, status: str, name: str) -> dict[str, Any]:
    return {"check": check, "status": status, "detail": "", "gaps": [], "resource": {"name": name}}


def write_samples(folder: Path) -> None:
    """Invented output, in the form of each tool. It says nothing about real results."""
    versions = {"date": "2027-01-01", "gcpguard": "0", "prowler": "0", "cloudfox": "0"}
    results = [
        gcpguard_result(
            "network.all_ports_open", "FAIL", "//c/projects/gg-bad-ab12cd/bench-allow-all"
        ),
        gcpguard_result("network.admin_ports_open", "PASS", "//c/bench-guarded-allow-ssh"),
        gcpguard_result("pubsub.push_without_identity", "UNKNOWN", "//p/bench-push"),
    ]
    prowler = [
        {"metadata": {"event_code": "compute_firewall_ssh_access"}, "status_code": "FAIL",
         "status_detail": "open", "resources": [{"uid": "bench-guarded-allow-ssh"}]},
        {"metadata": {"event_code": "kms_key_rotation_enabled"}, "status_code": "FAIL",
         "status_detail": "none", "resources": [{"uid": "bench-short"}]},
    ]  # fmt: skip
    (folder / "terraform.json").write_text(json.dumps(TERRAFORM), encoding="utf-8")
    (folder / "versions.json").write_text(json.dumps(versions), encoding="utf-8")
    data = {"results": results, "administrators": []}
    (folder / "gcpguard.json").write_text(json.dumps(data), encoding="utf-8")
    (folder / "prowler.ocsf.json").write_text(json.dumps(prowler), encoding="utf-8")
    (folder / "cloudfox").mkdir()
    (folder / "cloudfox" / "pubsub.csv").write_text("name\nbench-push\n", encoding="utf-8")


def test_the_report_shows_what_we_lose(tmp_path: Path) -> None:
    write_samples(tmp_path)
    text = report(tmp_path)
    assert re.search(r"\| gcpguard 0 \| 1 of \d+ \|", text)
    lost = text.split("## Cases that gcpguard loses")[1].split("## Every case")[0]
    assert "PS-01" in lost and "KMS-02" in lost and "NET-02" not in lost
    row = next(line for line in text.splitlines() if line.startswith("| NET-05"))
    assert "right" in row and "**false alarm**" in row


def test_the_runner_only_prints_unless_told_to_run(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                                   monkeypatch: pytest.MonkeyPatch) -> None:  # fmt: skip
    source = tmp_path / "tf.json"
    source.write_text(json.dumps(TERRAFORM), encoding="utf-8")

    def never(*_: object, **__: object) -> None:
        raise AssertionError("nothing may be started")

    monkeypatch.setattr(runner.subprocess, "run", never)
    monkeypatch.setattr(sys, "argv", ["run.py", str(source), str(tmp_path / "out")])
    assert runner.main() == 0
    shown = capsys.readouterr().out
    assert "prowler==5.55.0" in shown and "folders/9" in shown
    assert not (tmp_path / "out").exists()


def test_the_published_file_claims_nothing_before_a_real_run() -> None:
    text = (ROOT / "BENCHMARK.md").read_text(encoding="utf-8")
    if "Not run yet" in text:
        for word in ("best", "beats", "better than"):
            assert word not in text.lower()

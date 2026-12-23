import csv
import hashlib
import io
import json
import re
import shlex
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import pytest
from demo import ARABIC, HOSTILE, LONG, demo_cloud
from test_report import snapshot

from gcpguard.export import bundle
from gcpguard.export.bundle import folder_name, write_bundle
from gcpguard.export.data import to_csv, to_fixes, to_json
from gcpguard.export.junit import to_junit
from gcpguard.export.sarif import to_sarif
from gcpguard.model import Status
from gcpguard.report import Report, evaluate

NOW = datetime(2027, 1, 10, 9, 5, tzinfo=UTC)


@pytest.fixture(scope="module")
def report(tmp_path_factory: pytest.TempPathFactory) -> Report:
    import asyncio

    path = tmp_path_factory.mktemp("demo") / "a.sqlite"
    with asyncio.run(snapshot(path, demo_cloud())) as snap:
        return evaluate(snap, now=NOW)


def test_json_keeps_every_result_and_the_full_names(report: Report) -> None:
    data = json.loads(to_json(report))
    assert len(data["results"]) == len(report.results)
    names = " ".join(r["resource"]["name"] for r in data["results"])
    for name in (HOSTILE, ARABIC, LONG):
        assert name in names
    assert data["score"] == {
        "low": report.score.low,
        "high": report.score.high,
        "total": report.score.total,
    }
    unknown = [r for r in data["results"] if r["status"] == "UNKNOWN"]
    assert unknown and all(r["gaps"][0]["how_to_clear"] for r in unknown)


def test_csv_cells_cannot_become_formulas(report: Report) -> None:
    rows = list(csv.reader(io.StringIO(to_csv(report).removeprefix("\ufeff"))))
    assert len(rows) == len(report.results) + 1
    for row in rows[1:]:
        for cell in row:
            assert not re.match(r"^[=+\-@\t\r]", cell), cell
            assert "\n" not in cell


def test_csv_guards_every_dangerous_start() -> None:
    from gcpguard.export.data import cell

    for text in ("=1+1", "+1", "-1", "@SUM(A1)", "\t=1", " =1", "＝1"):
        assert cell(text)[0] == "'", text
    assert cell("normal") == "normal"


def test_sarif_follows_the_official_schema(report: Report) -> None:
    text = (Path(__file__).parent / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
    data = json.loads(to_sarif(report))
    jsonschema.validate(data, json.loads(text))
    run = data["runs"][0]
    levels = {r["ruleId"]: r for r in run["results"]}
    assert levels["network.all_ports_open"]["level"] == "error"
    known = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= known
    kinds = {r["kind"] for r in run["results"]}
    assert kinds >= {"fail", "open"}


def test_junit_counts_unknown_as_error_not_as_passed(report: Report) -> None:
    root = ET.fromstring(to_junit(report))  # noqa: S314 - our own output
    counts = report.score.counts
    assert int(root.attrib["failures"]) == counts[Status.FAIL]
    assert int(root.attrib["errors"]) == counts[Status.UNKNOWN]
    assert int(root.attrib["tests"]) == len(report.results)


def test_fixes_are_commands_and_comments_only(report: Report) -> None:
    for line in to_fixes(report).splitlines():
        assert line == "" or line.startswith(("#", "gcloud ", "kubectl ", "bq ", "firebase ")), line
        if line.startswith("gcloud"):
            shlex.split(line)


def test_a_careful_command_is_only_a_comment_in_the_fixes(report: Report) -> None:
    careful = [a for j in report.jobs if j.choose_first for a in j.actions if a.template]
    others = [a for j in report.jobs if not j.choose_first for a in j.actions if a.template]
    assert careful and others
    lines = to_fixes(report).splitlines()
    for action in (a for a in careful if "YOUR_" not in a.command("posix")):
        assert f"# {action.command('posix')}" in lines
        assert action.command("posix") not in lines
    for action in others:
        assert action.command("posix") in lines


def test_every_failure_is_in_one_job_of_the_data(report: Report) -> None:
    data = json.loads(to_json(report))
    closed = [key for job in data["jobs"] for key in job["closes"]]
    failed = [r["key"] for r in data["results"] if r["status"] == "FAIL"]
    assert sorted(closed) == sorted(failed)
    assert len(data["plan"]) >= len(data["jobs"])


def test_the_bundle_is_complete_and_its_checksums_are_right(report: Report, tmp_path: Path) -> None:
    saved = write_bundle(report, tmp_path / "reports", now=NOW)
    names = {f.name for f in saved.folder.iterdir()}
    assert names == {
        "report.pdf", "report.html", "results.json", "results.csv", "results.sarif",
        "results.junit.xml", "fixes.txt", "SHA256SUMS",
    }  # fmt: skip
    assert not saved.problems
    assert saved.folder.name == "2027-01-10-0905_example.test"
    for line in (saved.folder / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ")
        assert hashlib.sha256((saved.folder / name).read_bytes()).hexdigest() == digest
    assert [p.name for p in (tmp_path / "reports").iterdir()] == [saved.folder.name]


def test_an_existing_report_is_never_overwritten(report: Report, tmp_path: Path) -> None:
    first = write_bundle(report, tmp_path, now=NOW, pdf=False)
    second = write_bundle(report, tmp_path, now=NOW, pdf=False)
    assert first.folder != second.folder and second.folder.name.endswith("-2")


def test_a_broken_pdf_keeps_the_data_and_says_so(
    report: Report, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> bytes:
        raise RuntimeError("no fonts today")

    monkeypatch.setattr(bundle, "make_pdf", broken)
    saved = write_bundle(report, tmp_path, now=NOW)
    assert not (saved.folder / "report.pdf").exists()
    assert (saved.folder / "results.json").exists()
    assert any(
        "report.pdf" in problem and "no fonts today" in problem for problem in saved.problems
    )


def test_a_full_disk_keeps_what_was_written(
    report: Report, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = bundle._write

    def full(path: Path, data: bytes) -> None:
        if path.name in ("report.html", "results.sarif"):
            raise OSError(28, "No space left on device")
        real(path, data)

    monkeypatch.setattr(bundle, "_write", full)
    saved = write_bundle(report, tmp_path, now=NOW, pdf=False)
    assert (saved.folder / "results.json").exists()
    assert len(saved.problems) == 2


def test_a_locked_folder_is_tried_again_and_then_reported(
    report: Report, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def locked(self: Path, target: Path) -> Path:
        raise PermissionError(13, "in use")

    monkeypatch.setattr(bundle, "RENAME_WAIT", 0.0)
    monkeypatch.setattr(Path, "rename", locked)
    saved = write_bundle(report, tmp_path, now=NOW, pdf=False)
    assert (saved.folder / "results.json").exists()
    assert any("renamed" in problem for problem in saved.problems)


@pytest.mark.parametrize("scope", ["CON", "a/b\\c:d*?", "..", "مشروع", "x" * 300, ""])
def test_folder_names_work_on_every_system(scope: str, tmp_path: Path) -> None:
    name = folder_name(scope, NOW)
    assert re.fullmatch(r"2027-01-10-0905_[A-Za-z0-9._-]{1,60}", name) and not name.endswith(".")
    (tmp_path / name).mkdir()

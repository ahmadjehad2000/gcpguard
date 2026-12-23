"""The machine-readable files: JSON, CSV and the list of fix commands."""

import csv
import io
import json
import unicodedata
from typing import Any

import gcpguard
from gcpguard.checks.engine import load_checks
from gcpguard.identity.paths import Path as Takeover
from gcpguard.model import Result, Source, Status
from gcpguard.report import Report
from gcpguard.review.jobs import item_name
from gcpguard.safetext import clean

FORMAT = 1


def title(result: Result) -> str:
    """What is wrong, in words. Prowler's titles describe the good state, so its detail is used."""
    if check := load_checks().get(result.check_id):
        return check.finding
    if result.source is Source.IDENTITY:
        return IDENTITY_TITLES.get(result.check_id, result.check_id)
    if result.source is Source.RULE:
        return dict(result.values).get("rule", result.check_id)
    return result.detail or result.check_id


IDENTITY_TITLES = {
    "identity.takeover_path": "Someone can take over more than they were given",
    "identity.public_access": "Anyone on the internet has access",
    "identity.external_member": "Someone outside the organization has access",
    "identity.basic_role_above_project": "A basic role is given on a folder or the organization",
    "identity.whole_identity_pool": "Every identity of a workload pool has access",
    "identity.cross_project_impersonation": "An account can act as accounts of another project",
    "identity.deleted_member": "A deleted identity still has access",
}


def _result(result: Result) -> dict[str, Any]:
    check = load_checks().get(result.check_id)
    return {
        "key": result.key,
        "check": result.check_id,
        "status": result.status.value,
        "severity": result.severity.value,
        "source": result.source.value,
        "title": title(result),
        "detail": result.detail,
        "resource": {
            "name": result.resource.name,
            "type": result.resource.asset_type,
            "project": result.resource.project,
            "location": result.resource.location,
        },
        "part": result.part,
        "gaps": [{"missing": gap.missing, "how_to_clear": gap.how_to_clear} for gap in result.gaps],
        "other_answer": result.other_answer,
        "exception": result.exception,
        "cis": check.cis if check else "",
        "verified": check.verified if check else True,
    }


def path_steps(path: Takeover) -> list[dict[str, Any]]:
    return [
        {
            "who": step.actor,
            "does": step.text,
            "becomes": step.becomes,
            "permission": step.permission,
            "because": str(step.grant),
            "cut_here": i == path.cut,
            "doubt": step.doubt,
        }
        for i, step in enumerate(path.steps)
    ]


def to_dict(report: Report) -> dict[str, Any]:
    changes = report.changes
    return {
        "format": FORMAT,
        "tool": {"name": "gcpguard", "version": gcpguard.__version__},
        "scope": report.scope,
        "scope_name": report.scope_name,
        "label": report.settings.label,
        "started": report.started,
        "verdict": report.verdict,
        "proven": report.proven,
        "score": {"low": report.score.low, "high": report.score.high, "total": report.score.total},
        "counts": {status.value: number for status, number in report.score.counts.items()},
        "complete": report.complete,
        "exit_code": report.exit_code,
        "results": [_result(result) for result in report.results],
        "takeover_paths": [
            {
                "who": path.origin,
                "takes_over": path.what,
                "certain": path.sure,
                "doubt": path.doubt,
                "cut_closes": path.cut_closes,
                "steps": path_steps(path),
            }
            for path in report.paths
        ],
        "administrators": [
            {"member": a.member, "on": a.node, "role": a.role, "people": list(a.people),
             "condition": a.condition}
            for a in report.admins
        ],
        "plan": [
            {
                "title": action.title,
                "severity": action.severity.value,
                "closes": [result.key for result in action.closes],
                "bash": action.command("posix"),
                "powershell": action.command("powershell"),
                "warning": action.warning,
                "advice": action.advice,
            }
            for action in report.plan
        ],
        "jobs": [
            {
                "check": job.key,
                "title": job.title,
                "severity": job.severity.value,
                "choose_first": job.choose_first,
                "closes": [r.key for action in job.actions for r in action.closes],
                "accepted": [r.key for r in job.accepted],
                "fixed_since_last_scan": job.fixed,
            }
            for job in report.jobs
        ],
        "switched_off": list(report.switched_off),
        "made": dict(report.made),
        "coverage": [
            {"service": row.service, "state": row.state, "resources": row.resources,
             "checks": row.checks, "not_covered": list(row.uncovered)}
            for row in report.coverage.rows
        ],
        "could_not_see": [
            {"missing": gap.missing, "how_to_clear": gap.how_to_clear, "answers": gap.checks}
            for gap in report.gaps
        ],
        "changes": None
        if changes is None
        else {
            "since": report.previous,
            "new": [r.key for r in changes.new],
            "fixed": [_result(r) for r in changes.fixed],
            "lost_from_view": [_result(r) for r in changes.lost],
            "back_in_view": [r.key for r in changes.back],
        },
        "how_it_ran": {
            "units": report.units,
            "prowler": report.prowler,
            "verification": report.verified,
            "events": [
                {"at": at, "unit": unit, "kind": kind, "text": text}
                for at, unit, kind, text in report.events
            ],
        },
    }  # fmt: skip


def to_json(report: Report) -> str:
    # Broken halves of characters cannot be written as UTF-8, so they are made visible.
    text = json.dumps(to_dict(report), ensure_ascii=False, indent=1)
    return text.encode("utf-8", "backslashreplace").decode("utf-8") + "\n"


def cell(text: str) -> str:
    """Spreadsheets run cells that start like a formula, also after blanks or in wide letters."""
    shown = clean(text)
    start = unicodedata.normalize("NFKC", text).lstrip()[:1]
    return f"'{shown}" if start and start in "=+-@" else shown


COLUMNS = (
    "status", "severity", "check", "title", "detail", "resource", "type", "project", "location",
    "source", "missing", "how_to_clear", "other_answer", "exception", "cis",
)  # fmt: skip


def to_csv(report: Report) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(COLUMNS)
    for result in report.results:
        flat = _result(result)
        flat |= {k: flat["resource"][k] for k in ("type", "project", "location")}
        flat["resource"] = result.resource.name
        flat["missing"] = "; ".join(gap.missing for gap in result.gaps)
        flat["how_to_clear"] = "; ".join(dict.fromkeys(gap.how_to_clear for gap in result.gaps))
        writer.writerow([cell(str(flat[column])) for column in COLUMNS])
    # The mark at the start tells spreadsheets that this is UTF-8.
    return "\ufeff" + out.getvalue()


def to_fixes(report: Report) -> str:
    lines = [
        "# Fixes suggested by gcpguard. Nothing here was run.",
        "# Read each warning, replace every YOUR_... value, and test before production.",
        "# The commands are for bash and zsh. A different PowerShell form follows as a comment.",
        "# Where a change can stop something that works today, every command is a comment.",
        "",
    ]
    for number, job in enumerate(report.jobs, 1):
        lines.append(f"# {number}. {clean(job.summary)}")
        if job.warning:
            lines.append(f"#    Before you start: {clean(job.warning)}")
        if job.choose_first:
            lines.append("#    Choose first. Only take the # away where you are sure.")
        for action in job.actions:
            bash, power = action.command("posix"), action.command("powershell")
            if bash:
                lines.append(f"# {bash}" if job.choose_first else bash)
                if power != bash:
                    lines.append(f"# PowerShell: {power}")
            else:
                lines.append(f"#    {clean(item_name(action))}")
                if action.advice:
                    lines.append(f"#    {clean(action.advice)}")
        lines.append("")
    if not report.jobs:
        lines.append("# There is nothing to fix.")
    return "\n".join(lines) + "\n"


__all__ = ["Status", "cell", "path_steps", "title", "to_csv", "to_dict", "to_fixes", "to_json"]

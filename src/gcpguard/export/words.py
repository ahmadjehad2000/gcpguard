"""Texts that the PDF and the HTML report share."""

from gcpguard.export.data import title
from gcpguard.model import Result, Status
from gcpguard.report import Report

CONFIDENTIAL = "Confidential. This report shows how to take over the organization."
SCALE = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


def groups(results: list[Result]) -> list[tuple[str, str, list[Result]]]:
    """Failures by check, in report order: (check, title, results)."""
    found: dict[str, list[Result]] = {}
    for result in results:
        found.setdefault(result.check_id, []).append(result)
    return [(name, _group_title(rows), rows) for name, rows in found.items()]


def _group_title(rows: list[Result]) -> str:
    if len(rows) > 1 and rows[0].check_id.startswith("prowler."):
        # Each detail names one resource, so the check's own name stands for all of them.
        return "Prowler: " + rows[0].check_id.removeprefix("prowler.").replace("_", " ")
    return title(rows[0])


SWITCHED_OFF = (
    "These services are switched off. Their checks do not count, neither as safe nor as unknown. "
    "What may be left over from an earlier use was not seen."
)


def how_it_ran(report: Report) -> list[tuple[str, str]]:
    kinds: dict[str, int] = {}
    for _, _, kind, _ in report.events:
        kinds[kind] = kinds.get(kind, 0) + 1
    units = report.units
    read = units["complete"]
    total = sum(number for state, number in units.items() if state not in ("split", "off"))
    return [
        ("Started", report.started),
        ("Scope", f"{report.scope_name} ({report.scope})"),
        *report.made,
        ("Data sets read completely", f"{read} of {total}"),
        ("Read partly", str(units["partial"])),
        ("Refused or failed", str(units["failed"])),
        ("Blocked by a security policy", str(units["blocked"])),
        ("Switched off, so not asked", str(units["off"])),
        ("Read in smaller parts", str(units["split"])),
        *((f"Read from {way}", f"{number} data sets") for way, number in report.routes),
        ("Other route taken", f"{kinds.get('reroute', 0)} times"),
        ("Waits", f"{kinds.get('wait', 0)} times"),
        ("Grants compared with direct reads", report.verified),
        ("Prowler", report.prowler),
    ]


def coverage_words(report: Report) -> str:
    rows = report.coverage.rows
    bare = sum(row.state == "not covered" for row in rows)
    if not rows:
        return "The list of services could not be read."
    if not bare:
        return f"All {len(rows)} services that were found have at least one check."
    return f"{bare} of {len(rows)} services that were found have no check at all."


def not_covered(report: Report) -> list[str]:
    return [
        "Services marked “not covered” in the coverage table were found, but nothing checked them.",
        "gcpguard reads settings. It does not test applications, look inside machines or files, "
        "or watch what happens over time.",
        "Takeover paths have up to 4 steps and use the ways listed in the documentation. "
        "Changing existing functions, services or machines is not among them.",
        "Accounts of other projects are only followed inside the scanned scope.",
        *(f"{e.missing}. To clear it: {e.how_to_clear}" for e in report.coverage.gaps),
    ]


def first_steps(report: Report) -> list[str]:
    return [action.summary for action in report.plan[:3]]


__all__ = [
    "CONFIDENTIAL",
    "SCALE",
    "SWITCHED_OFF",
    "Status",
    "coverage_words",
    "first_steps",
    "groups",
    "how_it_ran",
    "not_covered",
]

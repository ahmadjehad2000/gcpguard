"""One HTML file that works offline: no scripts, no outside addresses, a strict policy."""

import base64
import hashlib
from functools import cache
from importlib import resources
from typing import Any

import jinja2
from markupsafe import Markup

from gcpguard import mark
from gcpguard.export.words import (
    CONFIDENTIAL,
    SCALE,
    SWITCHED_OFF,
    coverage_words,
    first_steps,
    groups,
    how_it_ran,
    not_covered,
)
from gcpguard.model import Status
from gcpguard.palette import SIGN, WORD
from gcpguard.report import Report
from gcpguard.review.jobs import item_name
from gcpguard.safetext import clean

NO_PATHS = {
    True: "No way to take over a project, a folder or the organization was found.",
    False: "No way was found, but not everything was read. See what we could not see.",
}


def _file(name: str) -> str:
    return resources.files("gcpguard.export").joinpath(name).read_text(encoding="utf-8")


@cache
def _template() -> jinja2.Template:
    environment = jinja2.Environment(
        autoescape=True, undefined=jinja2.StrictUndefined, trim_blocks=True, lstrip_blocks=True
    )
    environment.filters["clean"] = lambda text: clean(str(text))
    return environment.from_string(_file("report.html.j2"))


def bar_parts(report: Report) -> list[dict[str, Any]]:
    counts, total = report.score.counts, report.score.total
    parts, x = [], 0.0
    for status in (Status.PASS, Status.UNKNOWN, Status.EXCEPTED, Status.FAIL):
        width = 1000 * counts[status] / total if total else 0
        if width:
            parts.append({"x": f"{x:.2f}", "w": f"{width:.2f}", "css": status.value.lower()})
        x += width
    return parts


def paths_were_proven(report: Report) -> bool:
    found = [r for r in report.results if r.check_id == "identity.takeover_path"]
    return bool(found) and all(r.status is Status.PASS for r in found)


def to_html(report: Report) -> str:
    style = _file("report.css")
    digest = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode("ascii")
    policy = (
        f"default-src 'none'; style-src 'sha256-{digest}'; img-src data:; "
        "base-uri 'none'; form-action 'none'"
    )
    changes = report.changes
    return _template().render(
        r=report,
        # Our own file, whose hash the policy names. Nothing from Google Cloud is in it.
        style=Markup(style),  # noqa: S704
        policy=policy,
        mark=mark,
        bar=bar_parts(report),
        signs=SIGN,
        words=WORD,
        scale=SCALE,
        unknown=Status.UNKNOWN,
        first=first_steps(report),
        failures=groups(report.having(Status.FAIL)),
        accepted=report.having(Status.EXCEPTED),
        changes=[
            ("New failures", changes.new),
            ("Fixed", changes.fixed),
            ("Lost from view (not fixed)", changes.lost),
            ("Back in view", changes.back),
        ]
        if changes
        else [],
        how=how_it_ran(report),
        limits=not_covered(report),
        coverage_words=coverage_words(report),
        item_name=item_name,
        no_paths=NO_PATHS[paths_were_proven(report)],
        confidential=CONFIDENTIAL,
        switched_off=SWITCHED_OFF,
    )

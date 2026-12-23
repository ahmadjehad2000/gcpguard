"""Everything a report, the terminal and the data files show, calculated in one place."""

import json
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

from gcpguard import plain
from gcpguard.checks.coverage import Coverage, coverage
from gcpguard.checks.engine import Context, load_checks, run_checks
from gcpguard.identity.findings import Admin, IdentityFindings, find_identity_risks
from gcpguard.identity.paths import Path as Takeover
from gcpguard.identity.policy import Identity
from gcpguard.model import (
    Evidence,
    Result,
    Score,
    Severity,
    Source,
    Status,
    exit_code,
    score,
)
from gcpguard.prowler.importer import import_findings
from gcpguard.prowler.runner import CONTENT as PROWLER_CONTENT
from gcpguard.review.diff import Changes, compare
from gcpguard.review.exceptions import RiskException, apply_exceptions
from gcpguard.review.history import History
from gcpguard.review.jobs import Job, make_jobs
from gcpguard.review.plan import Action, make_plan
from gcpguard.review.rules import Rule, check_rules
from gcpguard.scan.hierarchy import Hierarchy
from gcpguard.store import FINAL, UNCHECKED, Snapshot, Unit, UnitState

SEVERITIES = tuple(Severity)


@dataclass(frozen=True, slots=True)
class Gap:
    """Something that could not be seen, and the answers that are missing because of it."""

    missing: str
    how_to_clear: str
    checks: int


@dataclass(frozen=True, slots=True)
class Settings:
    own_domains: tuple[str, ...] = ()
    rules: tuple[Rule, ...] = ()
    exceptions: tuple[RiskException, ...] = ()
    label: str = ""
    logo: Path | None = None


@dataclass(frozen=True, slots=True)
class Report:
    scope: str
    scope_name: str
    started: str
    results: tuple[Result, ...]
    score: Score
    complete: bool
    plan: tuple[Action, ...]
    jobs: tuple[Job, ...]
    paths: tuple[Takeover, ...]
    admins: tuple[Admin, ...]
    coverage: Coverage
    gaps: tuple[Gap, ...]
    units: dict[str, int]
    events: tuple[tuple[str, str, str, str], ...]
    verified: str
    prowler: str
    expired: tuple[RiskException, ...] = ()
    unused: tuple[RiskException, ...] = ()
    changes: Changes | None = None
    previous: str = ""
    trend: tuple[tuple[str, int, int], ...] = ()
    history: History | None = None
    settings: Settings = field(default_factory=Settings)
    made: tuple[tuple[str, str], ...] = ()  # how the person signed in and what they chose
    switched_off: tuple[str, ...] = ()  # services whose leftovers nobody could see
    names: tuple[tuple[str, str], ...] = ()  # what people call projects, folders and organizations
    routes: tuple[tuple[str, int], ...] = ()  # which way delivered how many data sets

    @property
    def exit_code(self) -> int:
        return exit_code(self.results, scan_complete=self.complete)

    def having(self, *statuses: Status) -> list[Result]:
        return [r for r in self.results if r.status in statuses]

    @property
    def by_severity(self) -> dict[Severity, int]:
        counts = Counter(r.severity for r in self.having(Status.FAIL))
        return {severity: counts[severity] for severity in SEVERITIES}

    @property
    def verdict(self) -> str:
        """One sentence that a person without security training understands."""
        fails, unknown = self.score.counts[Status.FAIL], self.score.counts[Status.UNKNOWN]
        sure = [path for path in self.paths if path.sure]
        if not self.score.total:
            return "Nothing was checked, so nothing can be said about this scope."
        if any(path.reach == "organizations" for path in sure):
            return f"The whole organization can be taken over in {_ways(len(sure))}."
        if sure:
            return f"Parts of this scope can be taken over in {_ways(len(sure))}."
        if worst := self.by_severity[Severity.CRITICAL]:
            return f"{_count(worst, 'critical problem')} should be fixed today."
        if self.paths:
            return f"There may be {_ways(len(self.paths))} to take over parts of this scope."
        if fails:
            return f"No takeover path was found, but {_count(fails, 'check')} failed."
        if unknown or not self.complete:
            return f"No failures were found, but {_count(unknown, 'answer')} could not be given."
        if accepted := self.score.counts[Status.EXCEPTED]:
            return f"Nothing else failed. Accepted for now: {_count(accepted, 'risk')}."
        return "Every check passed, and all the data it needed was read."

    @property
    def rule_warnings(self) -> tuple[str, ...]:
        """Own rules that match nothing, which is nearly always a spelling mistake."""
        return tuple(
            r.detail
            for r in self.results
            if r.source is Source.RULE and r.status is Status.NOT_APPLICABLE
        )

    @property
    def proven(self) -> str:
        """The proven-safe range in words. Unknown is never counted as safe."""
        low, high = self.score.low, self.score.high
        if low == high:
            return f"{low}% proven safe"
        return f"{low}% proven safe, up to {high}% if the unknowns clear"


def _count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def _ways(number: int) -> str:
    return "one way" if number == 1 else f"{number} ways"


def _order(result: Result) -> tuple[int, int, str, str, str]:
    status = (Status.FAIL, Status.UNKNOWN, Status.EXCEPTED, Status.PASS, Status.NOT_APPLICABLE)
    return (
        status.index(result.status),
        SEVERITIES.index(result.severity),
        result.check_id,
        result.resource.name,
        result.part,
    )


def _gaps(results: Sequence[Result]) -> tuple[Gap, ...]:
    """The same missing data is one gap, however many answers it takes away."""
    found: dict[tuple[str, str], int] = {}
    for result in results:
        if result.status is not Status.UNKNOWN:
            continue
        for item in {(gap.missing, gap.how_to_clear) for gap in result.gaps}:
            found[item] = found.get(item, 0) + 1
    ordered = sorted(found.items(), key=lambda pair: (-pair[1], pair[0]))
    return tuple(Gap(missing, how, number) for (missing, how), number in ordered)


def evaluate(
    snapshot: Snapshot,
    settings: Settings | None = None,
    *,
    now: datetime | None = None,
    previous: Snapshot | None = None,
    trend: Sequence[tuple[str, int, int]] = (),
    history: History | None = None,
) -> Report:
    """Judge what was read. This needs no network and can be repeated at any time."""
    settings = settings or Settings()
    now = now or datetime.now(UTC)
    raw, identity, risks = _answers(snapshot, settings, now)
    applied = apply_exceptions(raw, settings.exceptions, now.date())
    names = Hierarchy(snapshot).titles()
    results = tuple(sorted(_in_words(applied.results, names), key=_order))
    checks = list(load_checks().values())
    states = Counter(snapshot.state(unit) for unit in snapshot.units())
    unfinished = sum(
        number
        for state, number in states.items()
        if state not in (UnitState.COMPLETE, UnitState.SPLIT, UnitState.OFF)
    )
    prowler = [u for u in snapshot.units() if u.content == PROWLER_CONTENT]
    changes = None
    if previous is not None:
        before = apply_exceptions(
            _answers(previous, settings, now)[0], settings.exceptions, now.date()
        )
        changes = compare(before.results, results)
    scope = snapshot.get_meta("scope")
    plan = make_plan(results)
    return Report(
        scope=scope,
        scope_name=_scope_name(identity, scope),
        started=snapshot.get_meta("created"),
        results=results,
        score=score(results),
        complete=unfinished == 0 and bool(states) and not snapshot.get_meta(UNCHECKED),
        plan=tuple(plan),
        jobs=tuple(make_jobs(plan, results, changes)),
        paths=risks.paths,
        admins=risks.admins,
        coverage=_covered(coverage(snapshot, checks, results), names),
        gaps=_gaps(results),
        units={state.value: states[state] for state in UnitState},
        events=tuple(snapshot.events()),
        verified=snapshot.get_meta("verified", "not reached"),
        prowler=_prowler_state(snapshot, prowler),
        expired=applied.expired,
        unused=applied.unused,
        changes=changes,
        previous=previous.get_meta("created") if previous is not None else "",
        trend=tuple(trend)[-12:],
        history=history,
        settings=settings,
        made=tuple((words, value) for key, words in _MADE if (value := snapshot.get_meta(key))),
        switched_off=_switched_off(snapshot, names),
        routes=_routes(snapshot),
        names=tuple(sorted(names.items())),
    )


_MADE = (
    ("connection", "Connection"), ("signed_in", "Signed in as"),
    ("pays", "Project whose quota was used"), ("options", "Options"),
)  # fmt: skip


def _in_words(results: Iterable[Result], names: Mapping[str, str]) -> Iterator[Result]:
    """What is missing, with the names that people use."""
    known: dict[tuple[Evidence, ...], tuple[Evidence, ...]] = {}
    for result in results:
        if not result.gaps:
            yield result
            continue
        if result.evidence not in known:
            known[result.evidence] = tuple(
                e if e.complete else replace(e, missing=plain.gap(e.missing, names))
                for e in result.evidence
            )
        yield replace(result, evidence=known[result.evidence])


def _covered(found: Coverage, names: Mapping[str, str]) -> Coverage:
    gaps = tuple(replace(e, missing=plain.gap(e.missing, names)) for e in found.gaps)
    return replace(found, gaps=gaps)


def _switched_off(snapshot: Snapshot, names: Mapping[str, str]) -> tuple[str, ...]:
    """One line per service, with the projects where it is off."""
    where: dict[str, set[str]] = {}
    for unit in snapshot.units(UnitState.OFF):
        service, found, _ = snapshot.unit_evidence(unit).missing.partition(" is switched off in ")
        if found:
            name = plain.service_name(service.removesuffix(".googleapis.com"))
            where.setdefault(name, set()).add(plain.place_name(unit.scope, names))
    return tuple(
        f"{service}: off in {next(iter(places)) if len(places) == 1 else f'{len(places)} projects'}"
        for service, places in sorted(where.items())
    )


def _routes(snapshot: Snapshot) -> tuple[tuple[str, int], ...]:
    words = Counter(
        "Asset Inventory" if route == "inventory" else "the services themselves"
        for unit in snapshot.units(UnitState.COMPLETE, UnitState.PARTIAL)
        if (route := snapshot.route(unit)) and unit.content != PROWLER_CONTENT
    )
    return tuple(sorted(words.items()))


def _answers(
    snapshot: Snapshot, settings: Settings, now: datetime
) -> tuple[list[Result], Identity, IdentityFindings]:
    context = Context(snapshot, now=now, own_domains=settings.own_domains)
    identity = Identity(snapshot)
    scope = snapshot.get_meta("scope")
    risks = find_identity_risks(identity, scope, own_domains=settings.own_domains)
    raw = [
        *run_checks(context, load_checks().values()),
        *risks.results,
        *check_rules(settings.rules, identity, context),
        *import_findings(snapshot, identity),
    ]
    return raw, identity, risks


def _scope_name(identity: Identity, scope: str) -> str:
    if scope.startswith("projects/"):
        return identity.tree.project_id(scope) or scope
    if scope.startswith("organizations/"):
        found, _ = identity.organizations
        return next((str(a.data["displayName"]) for a in found if a.data.get("displayName")), scope)
    return scope


def _prowler_state(snapshot: Snapshot, units: Sequence[Unit]) -> str:
    if not units:
        return "not used: " + (snapshot.get_meta("no_prowler") or "it was not started")
    states = [snapshot.state(u) for u in units]
    done = sum(s is UnitState.COMPLETE for s in states)
    waiting = sum(s not in FINAL for s in states)
    text = f"{done} of {len(states)} projects complete"
    return f"{text}, {waiting} not started" if waiting else text


def save_score(snapshot: Snapshot, report: Report) -> None:
    """Keep the score with the scan, for the trend of the next ones."""
    counts = {status.value: number for status, number in report.score.counts.items()}
    data = {"low": report.score.low, "high": report.score.high, "counts": counts}
    snapshot.set_meta("score", json.dumps(data))


__all__ = ["Evidence", "Gap", "Report", "Settings", "evaluate", "save_score"]

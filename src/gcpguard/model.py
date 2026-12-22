"""Results. The one rule that matters: no PASS without complete evidence."""

import hashlib
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum


class Status(StrEnum):
    PASS = "PASS"  # noqa: S105 - a status, not a password
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    EXCEPTED = "EXCEPTED"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Source(StrEnum):
    NATIVE = "native"
    IDENTITY = "identity"
    RULE = "rule"
    PROWLER = "prowler"


class Completeness(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    MISSING = "missing"


class UnprovenPass(ValueError):
    """Something tried to report PASS without having read everything it needed."""


@dataclass(frozen=True, slots=True)
class Evidence:
    """One input a check needed, and how much of it was really read."""

    unit_id: str
    completeness: Completeness
    missing: str = ""
    how_to_clear: str = ""
    off: bool = False  # there is proof that nothing is active here, but leftovers were not seen

    def __post_init__(self) -> None:
        if not self.complete and not (self.missing and self.how_to_clear):
            raise ValueError("incomplete evidence must name what is missing and how to clear it")

    @property
    def complete(self) -> bool:
        return self.completeness is Completeness.COMPLETE


NO_EVIDENCE = Evidence(
    "none", Completeness.MISSING, "any data for this check", "run gcpguard scan --resume"
)


@dataclass(frozen=True, slots=True)
class Resource:
    name: str
    asset_type: str
    project: str = ""
    location: str = ""

    @property
    def short(self) -> str:
        parts = self.name.rstrip("/").rsplit("/", 2)
        if self.asset_type.startswith("cloudresourcemanager.googleapis.com/") and len(parts) == 3:
            return "/".join(parts[1:])  # a number alone says nothing
        return parts[-1] or self.name


@dataclass(frozen=True, slots=True)
class Result:
    check_id: str
    resource: Resource
    status: Status
    evidence: tuple[Evidence, ...]
    severity: Severity = Severity.MEDIUM
    source: Source = Source.NATIVE
    detail: str = ""
    part: str = ""  # separates several findings of one check on one resource
    other_answer: str = ""  # what another tool said when it disagrees
    exception: str = ""
    values: tuple[tuple[str, str], ...] = ()  # names for the fix command

    def __post_init__(self) -> None:
        proven = bool(self.evidence) and all(item.complete for item in self.evidence)
        if self.status in (Status.PASS, Status.NOT_APPLICABLE) and not proven:
            raise UnprovenPass(f"{self.check_id} on {self.resource.name}: evidence is incomplete")
        if self.status is Status.UNKNOWN and not self.gaps:
            raise ValueError("UNKNOWN must name what is missing")
        if self.status is Status.EXCEPTED and not self.exception:
            raise ValueError("EXCEPTED must name its exception")

    @property
    def gaps(self) -> tuple[Evidence, ...]:
        return tuple(item for item in self.evidence if not item.complete)

    @property
    def key(self) -> str:
        """Stable across scans, so that two scans can be compared."""
        text = "\0".join((self.source, self.check_id, self.resource.name, self.part))
        return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:24]


def decide(
    check_id: str,
    resource: Resource,
    violated: bool | None,
    evidence: Sequence[Evidence],
    *,
    applicable: bool = True,
    severity: Severity = Severity.MEDIUM,
    source: Source = Source.NATIVE,
    detail: str = "",
    part: str = "",
    values: tuple[tuple[str, str], ...] = (),
) -> Result:
    """Turn an observation into a result.

    A violation that was seen is a FAIL even when other data is missing. The
    absence of a violation is a PASS only when everything was read.
    """
    used = tuple(evidence) or (NO_EVIDENCE,)
    proven = all(item.complete for item in used)
    if applicable and violated is True:
        status = Status.FAIL
    elif not proven:
        status = Status.UNKNOWN
    elif not applicable:
        status = Status.NOT_APPLICABLE
    elif violated is False:
        status = Status.PASS
    else:
        status = Status.UNKNOWN
        used = (
            *used,
            Evidence(
                "value",
                Completeness.MISSING,
                detail or "a setting that Google did not report",
                "check this setting in the Google Cloud console",
            ),
        )
    return Result(check_id, resource, status, used, severity, source, detail, part, values=values)


def accept(result: Result, exception: str) -> Result:
    if result.status is not Status.FAIL:
        raise ValueError("only a FAIL can be accepted")
    return replace(result, status=Status.EXCEPTED, exception=exception)


_ORDER = (Status.FAIL, Status.UNKNOWN, Status.EXCEPTED, Status.PASS, Status.NOT_APPLICABLE)


def worst(statuses: Iterable[Status]) -> Status:
    return min(statuses, key=_ORDER.index)


@dataclass(frozen=True, slots=True)
class Score:
    low: int
    high: int
    total: int
    counts: dict[Status, int]


def score(results: Iterable[Result]) -> Score:
    """Percent proven safe, and the percent possible if every unknown cleared."""
    counts = Counter(result.status for result in results)
    total = sum(counts.values()) - counts[Status.NOT_APPLICABLE]
    low = high = 0
    if total:
        low = counts[Status.PASS] * 100 // total
        high = (counts[Status.PASS] + counts[Status.UNKNOWN]) * 100 // total
    return Score(low, high, total, {status: counts[status] for status in Status})


def exit_code(results: Iterable[Result], *, scan_complete: bool) -> int:
    """0 clean, 1 failures, 2 no failures but incomplete. 3 is reserved for tool errors."""
    counts = Counter(result.status for result in results)
    if counts[Status.FAIL]:
        return 1
    if not counts or counts[Status.UNKNOWN] or not scan_complete:
        return 2
    return 0

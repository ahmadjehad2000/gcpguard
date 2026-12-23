"""The action plan as jobs: one kind of work, for one resource or for fifty.

An action is one change. A job is all changes of the same kind, together with what was accepted
and what was fixed. It never says that something is done: only a scan can see that.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from gcpguard.checks.engine import Check, load_checks
from gcpguard.model import Result, Severity, Source, Status
from gcpguard.review.diff import Changes
from gcpguard.review.plan import Action

_ORDER = tuple(Severity)

# What to do about access. Taking access away is always a decision.
IDENTITY_JOBS = {
    "identity.takeover_path": "Cut the takeover paths",
    "identity.public_access": "Close public access",
    "identity.external_member": "Take access away from outsiders",
    "identity.basic_role_above_project": "Replace basic roles on folders and the organization",
    "identity.whole_identity_pool": "Name the identities of workload pools",
    "identity.cross_project_impersonation": "Stop accounts from acting across projects",
    "identity.deleted_member": "Remove deleted identities",
}


# Commands that only look, or that make something new and leave the old thing as it is.
_BY_HAND = re.compile(r" (?:create|describe|show|jobs run) |^bq show |^firebase deploy ")
_CUTS = re.compile(
    r" (?:delete|cancel|disable|enforce) | --(?:deactivate|disabled|remove-env-variables)\b"
    r"|remove-metadata| --[a-z-]*(?:no-public|public-access-prevention)"
)
_STOPS = re.compile(
    r"\b(?:lose|loses) |\bstops?\b|\bstopped\b|no longer|refused|(?<!that )\bfail\b"
    r"|need another way|may be blocked"
)


def by_hand(template: str) -> bool:
    """Whether no single command makes this change on the resource itself."""
    return not template or bool(_BY_HAND.search(template))


def cuts_off(check: Check) -> bool:
    """Whether the change can stop something that works today."""
    return not by_hand(check.fix) and bool(_CUTS.search(check.fix) or _STOPS.search(check.warning))


@dataclass(frozen=True, slots=True)
class Job:
    key: str  # the check that all of it is about
    title: str
    severity: Severity
    actions: tuple[Action, ...]
    accepted: tuple[Result, ...] = ()  # meant to be like this, until a date
    fixed: int = 0  # since the scan before, as far as it could be seen
    choose_first: bool = False
    reason: str = ""
    warning: str = ""

    @property
    def score(self) -> int:
        return sum(action.score for action in self.actions)

    @property
    def summary(self) -> str:
        """For reports, where nobody can choose."""
        number = len(self.actions)
        return self.title if number == 1 else f"{self.title} ({number:,} items)"

    @property
    def failures(self) -> int:
        return sum(len(action.closes) for action in self.actions)


def _title(result: Result) -> str:
    if check := load_checks().get(result.check_id):
        return check.job
    if result.source is Source.IDENTITY:
        return IDENTITY_JOBS.get(result.check_id, result.check_id)
    if result.source is Source.RULE:
        return f"Your rule: {dict(result.values).get('rule', result.check_id)}"
    words = result.check_id.removeprefix("prowler.").replace("_", " ")
    return f"Prowler: {words}"


def _choose_first(result: Result) -> bool:
    if check := load_checks().get(result.check_id):
        return check.choose_first
    # Somebody loses access. Only an identity that does not exist any more cannot miss it.
    return result.source is Source.IDENTITY and result.check_id != "identity.deleted_member"


def make_jobs(
    plan: Iterable[Action], results: Sequence[Result], changes: Changes | None = None
) -> list[Job]:
    """Every action is in exactly one job: that of the worst failure that it closes."""
    groups: dict[str, list[Action]] = {}
    for action in plan:
        groups.setdefault(_worst(action.closes).check_id, []).append(action)
    accepted: dict[str, list[Result]] = {}
    for result in results:
        if result.status is Status.EXCEPTED:
            accepted.setdefault(result.check_id, []).append(result)
    fixed: dict[str, int] = {}
    for result in changes.fixed if changes else ():
        fixed[result.check_id] = fixed.get(result.check_id, 0) + 1
    jobs = []
    for key, actions in groups.items():
        first = next(r for a in actions for r in a.closes if r.check_id == key)
        check = load_checks().get(key)
        warnings = dict.fromkeys(a.warning for a in actions if a.warning)
        jobs.append(
            Job(
                key, _title(first),
                min((a.severity for a in actions), key=_ORDER.index),
                tuple(actions), tuple(accepted.get(key, ())), fixed.get(key, 0),
                any(_choose_first(r) for a in actions for r in a.closes),
                check.reason if check else "", " ".join(warnings),
            )
        )  # fmt: skip
    return sorted(jobs, key=lambda job: (-job.score, job.title))


def _worst(results: Sequence[Result]) -> Result:
    return min(results, key=lambda r: _ORDER.index(r.severity))


def item_name(action: Action) -> str:
    """What tells this item apart from the others of its job."""
    result = _worst(action.closes)
    if result.source is Source.IDENTITY:
        values = dict(result.values)
        if node := values.get("grant_node"):
            place = re.sub(r"^//[^/]+/", "", node.removeprefix("sa:")).rsplit("/", 1)[-1]
            short = node if node.count("/") == 1 else place
            return f"{short}  {values.get('grant_role', '')} for {values.get('grant_member', '')}"
    variable = dict(result.values).get("your_variable", "")
    return f"{result.resource.short}  {variable}" if variable else result.resource.short


__all__ = ["Job", "by_hand", "cuts_off", "item_name", "make_jobs"]

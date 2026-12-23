"""Group failures by the one change that closes them, most useful change first."""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from gcpguard.checks.engine import fill, load_checks
from gcpguard.model import Result, Severity, Source, Status
from gcpguard.safetext import shorten

_WEIGHT = {Severity.CRITICAL: 100, Severity.HIGH: 30, Severity.MEDIUM: 8, Severity.LOW: 2}

# Ways to take one grant away. The key is the start of the resource name.
_REMOVE = "remove-iam-policy-binding"
_MEMBER = "--member={member} --role={role}"
_PLAIN = f"{_MEMBER} --condition=None"
_GRANTS: tuple[tuple[str, str], ...] = (
    (r"^projects/(?P<id>.+)$", f"gcloud projects {_REMOVE} {{id}} {_PLAIN}"),
    (r"^folders/(?P<id>.+)$", f"gcloud resource-manager folders {_REMOVE} {{id}} {_PLAIN}"),
    (r"^organizations/(?P<id>.+)$", f"gcloud organizations {_REMOVE} {{id}} {_PLAIN}"),
    (r"^sa:(?P<id>.+)$", f"gcloud iam service-accounts {_REMOVE} {{id}} {_PLAIN}"),
    (r"^//storage\.googleapis\.com/(?P<id>[^/]+)$",
     f"gcloud storage buckets {_REMOVE} gs://{{id}} {_MEMBER}"),
    (r"^//run\.googleapis\.com/projects/(?P<p>[^/]+)/locations/(?P<l>[^/]+)/services/(?P<id>[^/]+)$",
     f"gcloud run services {_REMOVE} {{id}} --region={{l}} --project={{p}} {_MEMBER}"),
    (r"^//cloudfunctions\.googleapis\.com/projects/(?P<p>[^/]+)/locations/(?P<l>[^/]+)"
     r"/functions/(?P<id>[^/]+)$",
     f"gcloud functions {_REMOVE} {{id}} --region={{l}} --project={{p}} {_MEMBER}"),
    (r"^//secretmanager\.googleapis\.com/projects/(?P<p>[^/]+)/secrets/(?P<id>[^/]+)$",
     f"gcloud secrets {_REMOVE} {{id}} --project={{p}} {_MEMBER}"),
    (r"^//pubsub\.googleapis\.com/projects/(?P<p>[^/]+)/topics/(?P<id>[^/]+)$",
     f"gcloud pubsub topics {_REMOVE} {{id}} --project={{p}} {_MEMBER}"),
    (r"^//pubsub\.googleapis\.com/projects/(?P<p>[^/]+)/subscriptions/(?P<id>[^/]+)$",
     f"gcloud pubsub subscriptions {_REMOVE} {{id}} --project={{p}} {_MEMBER}"),
    (r"^//cloudkms\.googleapis\.com/projects/(?P<p>[^/]+)/locations/(?P<l>[^/]+)"
     r"/keyRings/(?P<r>[^/]+)/cryptoKeys/(?P<id>[^/]+)$",
     f"gcloud kms keys {_REMOVE} {{id}} --keyring={{r}} --location={{l}} --project={{p}} "
     f"{_MEMBER}"),
    (r"^//artifactregistry\.googleapis\.com/projects/(?P<p>[^/]+)/locations/(?P<l>[^/]+)"
     r"/repositories/(?P<id>[^/]+)$",
     f"gcloud artifacts repositories {_REMOVE} {{id}} --location={{l}} --project={{p}} {_MEMBER}"),
)  # fmt: skip
_NO_CONDITIONS = r"gcloud (?:pubsub|functions) "
_GRANT_WARNING = "This identity loses the access at once. Ask who uses it before you remove it."


@dataclass(frozen=True, slots=True)
class Action:
    title: str
    severity: Severity
    closes: tuple[Result, ...]
    template: str  # empty when there is only advice
    values: tuple[tuple[str, str], ...]
    warning: str
    advice: str

    @property
    def summary(self) -> str:
        return f"{self.title} (closes {len(self.closes)})"

    @property
    def score(self) -> int:
        return sum(_WEIGHT[result.severity] for result in self.closes)

    def command(self, shell: str) -> str:
        """The command as text. gcpguard only ever shows or copies it."""
        return fill(self.template, dict(self.values), shell)


def _change(result: Result) -> tuple[str, str, dict[str, str], str, str]:
    """Title, command, its values, warning and advice for one failure."""
    values = dict(result.values)
    if result.source is Source.NATIVE:
        check = load_checks()[result.check_id]
        return check.finding, values.get("fix") or check.fix, values, check.warning, check.reason
    if result.source is Source.IDENTITY and values.get("grant_node"):
        return _remove_grant(values)
    return result.detail, "", values, "", values.get("advice", "")


def _remove_grant(values: Mapping[str, str]) -> tuple[str, str, dict[str, str], str, str]:
    node, role, member = values["grant_node"], values["grant_role"], values["grant_member"]
    where = node.removeprefix("sa:")
    title = f"Remove {role} from {member} on {where}"
    for pattern, template in _GRANTS:
        if match := re.match(pattern, node):
            warning = _GRANT_WARNING
            if values.get("grant_condition"):
                if re.match(_NO_CONDITIONS, template):
                    break  # these commands cannot name a grant that has a condition
                # Only this option removes a grant that has a condition.
                template = template.replace("--condition=None", "--all")
                template += "" if "--all" in template else " --all"
                warning += " It also removes grants of this role with other conditions."
            return (
                title,
                template,
                {**match.groupdict(), "member": member, "role": role},
                warning,
                "",
            )
    advice = f"Open the permissions of {where} and remove {member} from {role}."
    return title, "", {"where": where, "member": member, "role": role}, _GRANT_WARNING, advice


def make_plan(results: Iterable[Result]) -> list[Action]:
    groups: dict[tuple[str, ...], list[Result]] = {}
    changes: dict[tuple[str, ...], tuple[str, str, dict[str, str], str, str]] = {}
    for result in results:
        if result.status is not Status.FAIL:
            continue
        change = _change(result)
        title, template, values, _, advice = change
        if template:
            used = sorted(set(re.findall(r"\{(\w+)\}", template)))
            known = tuple(values.get(name.removeprefix("opt_"), "") for name in used)
            # Without any name in it, the same words can still mean different changes.
            key = (template, *known) if any(known) else (template, result.check_id, result.part)
            if any(name.startswith("your_") and not values.get(name) for name in used):
                key = (*key, result.part)  # one answer solves one problem, not its neighbour
        elif result.source is Source.IDENTITY:
            key = (title,)
        else:
            key = (title, advice, result.key)
        groups.setdefault(key, []).append(result)
        changes.setdefault(key, change)
    actions = []
    for key, closed in groups.items():
        title, template, values, warning, advice = changes[key]
        worst = min((r.severity for r in closed), key=list(_WEIGHT).index)
        if closed[0].source is Source.NATIVE:
            if len({r.check_id for r in closed}) > 1:
                title = f"{title}, and {len(closed) - 1} more"
            places = {r.resource.name: r.resource.short for r in closed}
            if len(places) == 1 and not closed[0].check_id.startswith("orgpolicy."):
                title = f"{title}: {shorten(next(iter(places.values())), 80)}"
        actions.append(
            Action(
                title,
                worst,
                tuple(closed),
                template,
                tuple(sorted(values.items())),
                warning,
                advice,
            )
        )
    return sorted(actions, key=lambda a: (-a.score, a.title))

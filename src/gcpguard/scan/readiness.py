"""What can this account read, before a scan starts? Nothing of it is kept."""

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Final

from gcpguard.scan.direct import Known
from gcpguard.scan.discover import Visible
from gcpguard.scan.errors import classify
from gcpguard.scan.google import Caller
from gcpguard.scan.table import CRM, DIRECT, GRANTS, IAM_POLICY, NAMES, Direct
from gcpguard.scan.units import NotHere

INVENTORY: Final = ("cloudasset.assets.listResource", "cloudasset.assets.listIamPolicy")
REVIEWER, VIEWER = "roles/iam.securityReviewer", "roles/viewer"
# Compared with Google's definition of the roles on 2026-12-23. Everything else is in REVIEWER.
_OTHER_ROLE: Final = {
    "binaryauthorization.policy.get": VIEWER,
    "bigquery.datasets.get": VIEWER,
    "bigtable.tables.get": VIEWER,
    "compute.firewallPolicies.get": VIEWER,
    "compute.projects.get": VIEWER,
    "dataflow.jobs.get": VIEWER,
    "firebaserules.rulesets.get": "roles/firebaserules.viewer",
    "iam.denypolicies.get": "roles/iam.denyReviewer",
}
_AT_ONCE = 100  # Google's limit for one question
_SAMPLE = 3  # projects that stand for an organization


def role_for(permission: str) -> str:
    return _OTHER_ROLE.get(permission, REVIEWER)


@dataclass(frozen=True, slots=True)
class Kind:
    """One kind of data, and whether it can be read."""

    data_type: str
    off: bool = False
    missing: tuple[str, ...] = ()

    @property
    def ready(self) -> bool:
        return not self.off and not self.missing


@dataclass(frozen=True, slots=True)
class Above:
    """A folder or the organization over the scope. Its settings count for the scope too."""

    node: str
    title: str  # its name, when this account may see it
    kinds: tuple[Kind, ...]

    @property
    def refused(self) -> tuple[Kind, ...]:
        return tuple(kind for kind in self.kinds if kind.missing)

    @property
    def roles(self) -> tuple[str, ...]:
        return roles_for(self.refused)


def roles_for(kinds: Iterable[Kind]) -> tuple[str, ...]:
    return tuple(sorted({role_for(p) for kind in kinds for p in kind.missing}))


@dataclass(frozen=True, slots=True)
class Readiness:
    scope: str
    inventory: bool  # everything in one listing, and nothing else is needed
    kinds: tuple[Kind, ...]
    looked_at: tuple[str, ...]  # the projects that were asked
    problem: str = ""
    above: tuple[Above, ...] = ()  # from the nearest folder up to the organization
    switch_on: tuple[str, ...] = ()  # services that are off in the project that pays
    pays: str = ""

    @property
    def refused(self) -> tuple[Kind, ...]:
        return tuple(kind for kind in self.kinds if kind.missing)

    @property
    def roles(self) -> tuple[str, ...]:
        """The roles that would give what is missing."""
        return roles_for(self.refused)

    @property
    def refused_above(self) -> int:
        return sum(len(level.refused) for level in self.above)

    @property
    def sentence(self) -> str:
        if self.problem:
            return self.problem
        if self.inventory:
            return "Everything can be read through Asset Inventory."
        ready = sum(kind.ready for kind in self.kinds)
        off = sum(kind.off for kind in self.kinds)
        parts = [f"{ready} of {len(self.kinds)} kinds of data can be read now"]
        if off:
            parts.append(f"{off} belong{'s' if off == 1 else ''} to services that are switched off")
        if number := len(self.refused):
            parts.append(f"{number} {'is' if number == 1 else 'are'} refused and will be unknown")
        return ", ".join(parts) + "."


def held(google: Caller, node: str, permissions: Iterable[str]) -> set[str]:
    """Which of these permissions does this account have here?"""
    wanted, found = sorted(set(permissions)), set()
    for start in range(0, len(wanted), _AT_ONCE):
        answer = google.call(
            CRM, f"{node.split('/', 1)[0]}.testIamPermissions", resource=node,
            body={"permissions": wanted[start : start + _AT_ONCE]},
        )  # fmt: skip
        found |= set(answer.get("permissions", ()))
    return found


def _needs(data_type: str, kind: str) -> tuple[Direct, tuple[str, ...]] | None:
    """The first way without Asset Inventory, and what it needs."""
    for spec in DIRECT:
        if spec.data_type == data_type and kind in spec.scopes and spec.content not in (NAMES,):
            return spec, (*spec.permission.split(), *_for_parents(spec))
    return None


# Google names a few permissions differently from the methods. An empty one is not needed.
_NAMED_SERVICE: Final = {"sqladmin": "cloudsql", "bigtableadmin": "bigtable"}
_NAMED_PERMISSION: Final = {
    "accesscontextmanager.accessPolicies.list": "accesscontextmanager.policies.list",
    "workstations.locations.list": "",
}


def _for_parents(spec: Direct) -> Iterator[str]:
    """What is needed to list the places and parents that are asked one by one."""
    for step in spec.over:
        service = (step.api or spec.api).split(".", 1)[0]
        resource = step.method.split(".")[-2]
        name = f"{_NAMED_SERVICE.get(service, service)}.{resource}.list"
        if name := _NAMED_PERMISSION.get(name, name):
            yield name


def _look(google: Caller, known: Known, project: str, types: Sequence[str]) -> dict[str, Kind]:
    needs = {t: way for t in types if (way := _needs(t, "projects"))}
    grants = {g.listing.permission for g in GRANTS}
    wanted = {p for _, permissions in needs.values() for p in permissions}
    have = held(google, project, wanted | grants)
    found: dict[str, Kind] = {}
    for data_type, (spec, permissions) in needs.items():
        try:
            known.must_be_on(spec.api.split(".", 1)[0], project)
        except NotHere:
            found[data_type] = Kind(data_type, off=True)
            continue
        found[data_type] = Kind(data_type, missing=tuple(p for p in permissions if p not in have))
    return found


def _together(one: Kind | None, other: Kind) -> Kind:
    """Refused in one project means that the answer for all of them is not complete."""
    if one is None or one.off:
        return other
    if other.off:
        return one
    return Kind(one.data_type, missing=tuple(sorted({*one.missing, *other.missing})))


def _inventory_answers(google: Caller, scope: str) -> bool:
    """The permission alone is not enough: the API can be off in the project that pays."""
    try:
        google.call("cloudasset.v1", "assets.list", parent=scope, pageSize=1)
    except Exception:
        return False
    return True


# What is set on a folder or an organization and counts for everything below it.
_COUNT_BELOW: Final = (
    ("*", IAM_POLICY),
    ("orgpolicy.googleapis.com/Policy", ""),
    ("iam.googleapis.com/PolicyV2", ""),
    ("iam.googleapis.com/PolicyBinding", ""),
    ("logging.googleapis.com/LogSink", ""),
)
_LEVELS = 12  # Google allows 10 folders above each other


def _look_above(google: Caller, scope: str) -> tuple[Above, ...]:
    """Asked before the scan, because a refusal up there surprises people later."""
    found: list[Above] = []
    node = scope
    while len(found) < _LEVELS and not node.startswith("organizations/"):
        try:
            kind = node.split("/", 1)[0]
            node = str(google.call(CRM, f"{kind}.get", name=node).get("parent", ""))
        except Exception:
            break  # what is further up cannot be seen by this account
        if not node:
            break
        needs = {t: way[1] for t, _ in _COUNT_BELOW if (way := _needs(t, node.split("/", 1)[0]))}
        try:
            have = held(google, node, {*INVENTORY, *(p for n in needs.values() for p in n)})
        except Exception:
            have = set()
        everything = have >= set(INVENTORY)
        kinds = tuple(
            Kind(t, missing=() if everything else tuple(p for p in needed if p not in have))
            for t, needed in needs.items()
        )
        found.append(Above(node, _title(google, node), kinds))
    return tuple(found)


def _title(google: Caller, node: str) -> str:
    try:
        return str(
            google.call(CRM, f"{node.split('/', 1)[0]}.get", name=node).get("displayName", "")
        )
    except Exception:
        return ""


def _off_where_it_is_paid(known: Known, pays: str, above: Sequence[Above]) -> tuple[str, ...]:
    """Services that a question about a folder or an organization needs in the paying project."""
    needed = {
        way[0].api.split(".", 1)[0]
        for level in above
        for kind in level.kinds
        if (way := _needs(kind.data_type, level.node.split("/", 1)[0]))
    }
    try:
        on = known.switched_on(f"projects/{pays}") if pays and needed else None
    except Exception:
        on = None
    if on is None:
        return ()
    return tuple(sorted(f"{n}.googleapis.com" for n in needed if f"{n}.googleapis.com" not in on))


def readiness(google: Caller, scope: str, types: Sequence[str], pays: str = "") -> Readiness:
    """Everything that this account can and cannot read, at the scope and above it."""
    found = _readiness(google, scope, types)
    above = () if found.problem else _look_above(google, scope)
    off = _off_where_it_is_paid(Known(google), pays, above)
    return replace(found, above=above, switch_on=off, pays=pays)


def _readiness(google: Caller, scope: str, types: Sequence[str]) -> Readiness:
    known, kind = Known(google), scope.split("/", 1)[0]
    try:
        inventory = held(google, scope, INVENTORY) == set(INVENTORY)
        if inventory and _inventory_answers(google, scope):
            return Readiness(scope, True, tuple(Kind(t) for t in types), ())
        projects = [scope]
        if kind != "projects":
            projects = Visible(google).projects_below(scope)[:_SAMPLE]
        found: dict[str, Kind] = {}
        for project in projects:
            for data_type, one in _look(google, known, project, types).items():
                found[data_type] = _together(found.get(data_type), one)
        if kind != "projects":
            above = [
                (t, n[1]) for t in types if (n := _needs(t, kind)) and n[0].content != IAM_POLICY
            ]
            have = held(google, scope, {p for _, needed in above for p in needed})
            for data_type, needed in above:
                own = Kind(data_type, missing=tuple(p for p in needed if p not in have))
                found[data_type] = _together(found.get(data_type), own)
    except Exception as error:
        return Readiness(scope, False, (), (), f"{scope} could not be asked: {classify(error)}")
    if not projects:
        return Readiness(scope, False, (), (), f"This account sees no project in {scope}.")
    return Readiness(scope, False, tuple(found[t] for t in types if t in found), tuple(projects))

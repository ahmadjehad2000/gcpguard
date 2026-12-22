"""Who can do what: grants, inheritance, groups, custom roles, conditions and deny policies."""

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from functools import cache, cached_property
from importlib import resources
from itertools import pairwise
from typing import Any
from urllib.parse import unquote

from gcpguard.identity.permissions import RELEVANT
from gcpguard.model import Completeness, Evidence
from gcpguard.scan.hierarchy import ANCESTRY, HIERARCHY, NODE, Hierarchy
from gcpguard.scan.routes import MEMBERS, ORGANIZATION, PREDEFINED, ROLE
from gcpguard.scan.table import IAM_POLICY
from gcpguard.store import Snapshot

CRM = "//cloudresourcemanager.googleapis.com/"
SERVICE_ACCOUNT = "iam.googleapis.com/ServiceAccount"
DENY_POLICY = "iam.googleapis.com/PolicyV2"
BOUNDARY = "iam.googleapis.com/PolicyBinding"
PUBLIC = ("allUsers", "allAuthenticatedUsers")
_CONTAINERS = ("projects/", "folders/", "organizations/")
_SA_PATH = re.compile(r"^//iam\.googleapis\.com/projects/[^/]+/serviceAccounts/([^/]+)$")
_AGENT = re.compile(r"^service-\d+@([a-z0-9-]+)\.iam\.gserviceaccount\.com$")
_OTHER_AGENT = re.compile(r"@(?:cloudservices|cloudbuild|system)\.gserviceaccount\.com$")
_POOL = re.compile(r"^principal(?:Set)?://(.+?/(?:workload|workforce)\w*Pools/[^/]+)/(.*)$")


class Verdict(StrEnum):
    ALLOWED = "allowed"
    DENIED = "denied"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Access:
    verdict: Verdict
    why: tuple[str, ...]
    gap: bool = False  # unknown only because data is missing somewhere, not because of a grant


@dataclass(frozen=True, slots=True)
class Grant:
    node: str  # projects/N, folders/N, organizations/N, sa:EMAIL or a full resource name
    role: str
    member: str
    condition: str = ""

    def __str__(self) -> str:
        return f"{self.member} has {self.role} on {self.node.removeprefix('sa:')}"


def normal(member: str) -> str:
    """Google compares email addresses without looking at upper and lower case."""
    kind, colon, name = member.partition(":")
    if colon and kind in ("user", "group", "serviceAccount", "domain"):
        return f"{kind}:{name.lower()}"
    return member


def is_service_agent(member: str) -> bool:
    """Accounts that Google itself runs. Nobody can sign in as one of them."""
    email = member.removeprefix("serviceAccount:")
    match = _AGENT.match(email)
    # Anybody may call an account service-123, so only Google's own projects count.
    return bool(match and match[1] in _agent_projects()) or bool(_OTHER_AGENT.search(email))


@cache
def _agent_projects() -> frozenset[str]:
    text = resources.files("gcpguard.identity").joinpath("service_agents.txt").read_text("utf-8")
    return frozenset(line for line in text.splitlines() if line and not line.startswith("#"))


def deny_name(permission: str) -> str:
    """iam.roles.update is written iam.googleapis.com/roles.update in deny policies."""
    service, _, rest = permission.partition(".")
    service = {"resourcemanager": "cloudresourcemanager"}.get(service, service)
    return f"{service}.googleapis.com/{rest}"


class Identity:
    """Everything the snapshot says about access, ready to be asked."""

    def __init__(self, snapshot: Snapshot) -> None:
        self._snap = snapshot
        self.tree = Hierarchy(snapshot)
        self.snapshot_scope = snapshot.get_meta("scope")
        self.organizations = snapshot.assets(NODE, ORGANIZATION)
        self.parents = dict(self.tree.parents())
        # A part of the hierarchy that was not seen can hide inherited grants.
        self.hierarchy_evidence = snapshot.evidence_of(HIERARCHY, ANCESTRY)
        self._numbers = {pid: number for number, pid in self.tree.projects().items() if pid}
        self._load_accounts()
        self._load_roles()
        self._load_groups()
        self._load_grants()
        self._load_denies()
        self._find_outside_accounts()
        found, self.boundary_evidence = snapshot.assets(BOUNDARY)
        self.boundaries = any(
            asset.data.get("policyKind", "PRINCIPAL_ACCESS_BOUNDARY") == "PRINCIPAL_ACCESS_BOUNDARY"
            for asset in found
        )
        self._ids: dict[str, tuple[frozenset[str], frozenset[str]]] = {}

    # --- loading

    def _load_accounts(self) -> None:
        assets, self.account_evidence = self._snap.assets(SERVICE_ACCOUNT)
        self.accounts: dict[str, str] = {}  # email -> project
        self.disabled: set[str] = set()
        self._account_names: dict[str, str] = {}
        for asset in assets:
            email = str(asset.data.get("email", "")).lower()
            if not email:
                continue
            project = asset.project or self.project(str(asset.data.get("projectId", "")))
            self.accounts[email] = project
            self._account_names[str(asset.data.get("uniqueId", email))] = email
            if asset.data.get("disabled") is True:
                self.disabled.add(email)
            if asset.project and asset.data.get("projectId"):
                self._numbers.setdefault(str(asset.data["projectId"]), asset.project)

    def project(self, name: str) -> str:
        """The numbered name of a project, whatever way it was written."""
        name = name.removeprefix("projects/")
        return self._numbers.get(name, f"projects/{name}") if name else ""

    def _add_account(self, member: str) -> None:
        """Accounts seen only in a grant still exist and can still be taken over."""
        email = member.removeprefix("serviceAccount:")
        if email in self.accounts or is_service_agent(member):
            return
        if match := re.match(r"^[^@]+@(.+)\.iam\.gserviceaccount\.com$", email):
            self.accounts[email] = self.project(match[1])
        elif match := re.match(r"^(\d+)-compute@developer\.gserviceaccount\.com$", email):
            self.accounts[email] = f"projects/{match[1]}"
        elif match := re.match(r"^(.+)@appspot\.gserviceaccount\.com$", email):
            self.accounts[email] = self.project(match[1])

    def _load_roles(self) -> None:
        self._roles: dict[str, frozenset[str] | None] = {}
        self.role_evidence: list[Evidence] = []
        for content in (PREDEFINED, "RESOURCE"):
            assets, evidence = self._snap.assets(ROLE, content)
            self.role_evidence += evidence
            for asset in assets:
                listed = asset.data.get("includedPermissions")
                name = str(asset.data.get("name") or asset.name.split(".com/", 1)[-1])
                if asset.data.get("deleted") or asset.data.get("stage") == "DISABLED":
                    listed = []
                self._roles[name] = None if listed is None else frozenset(listed)

    def permissions(self, role: str) -> frozenset[str] | None:
        """The permissions of a role, or None when nobody could read it."""
        if role in self._roles:
            return self._roles[role]
        parts = role.split("/")
        if parts[0] == "projects":  # by number in one place, by ID in another
            for name, found in self._roles.items():
                other = name.split("/")
                same = other[0] == "projects" and other[2:] == parts[2:]
                if same and self.project(other[1]) == self.project(parts[1]):
                    return found
        return None

    @property
    def known_roles(self) -> set[str]:
        return set(self._roles)

    def role_home(self, role: str) -> str:
        """The project or organization that defines a custom role, or nothing."""
        kind, _, rest = role.partition("/")
        if kind == "projects":
            return self.project(rest.split("/", 1)[0])
        return f"{kind}/{rest.split('/', 1)[0]}" if kind == "organizations" else ""

    def _load_groups(self) -> None:
        self.members: dict[str, frozenset[str]] = {}
        self.unreadable_groups: dict[str, str] = {}
        for unit in self._snap.units():
            if unit.content != MEMBERS:
                continue
            group = normal(unit.scope)
            evidence = self._snap.unit_evidence(unit)
            if not evidence.complete:
                self.unreadable_groups[group] = evidence.missing
            found = set()
            for asset in self._snap.unit_assets(unit):
                email = str(asset.data.get("preferredMemberKey", {}).get("id", "")).lower()
                shape = str(asset.data.get("type", "TYPE_UNSPECIFIED"))
                if not email or shape not in ("USER", "GROUP", "SERVICE_ACCOUNT"):
                    # For example a whole customer. Who that includes is not listed.
                    text = f"{unit.scope} has a member that Google does not describe ({shape})"
                    self.unreadable_groups.setdefault(group, text)
                    continue
                kind = {"GROUP": "group", "SERVICE_ACCOUNT": "serviceAccount"}.get(
                    str(asset.data.get("type")), "user"
                )
                if email.endswith(".gserviceaccount.com"):
                    kind = "serviceAccount"
                found.add(f"{kind}:{email}")
            self.members[group] = frozenset(found)
        self._inside: dict[str, set[str]] = defaultdict(set)
        for group, inside in self.members.items():
            for member in inside:
                self._inside[member].add(group)

    def _node(self, name: str) -> str:
        if name.startswith(CRM):
            node = name.removeprefix(CRM)
            return self.project(node) if node.startswith("projects/") else node
        if match := _SA_PATH.match(name):
            found = self._account_names.get(match[1], match[1].lower())
            return f"sa:{found}"
        return name

    def _load_grants(self) -> None:
        assets, self.grant_evidence = self._snap.assets("*", IAM_POLICY)
        self.on_node: dict[str, list[Grant]] = defaultdict(list)
        self.of_member: dict[str, list[Grant]] = defaultdict(list)
        seen: set[Grant] = set()
        for asset in assets:
            node = self._node(asset.name)
            above = [self.project(a) if a.startswith("projects/") else a for a in asset.ancestors]
            line = above if node.startswith(_CONTAINERS) else [node, *above]
            for child, parent in pairwise(line):
                if child != parent:
                    self.parents.setdefault(child, parent)
            for binding in asset.data.get("bindings", ()):
                condition = binding.get("condition") or {}
                text = str(condition.get("expression", "") or ("?" if condition else ""))
                for member in binding.get("members", ()):
                    grant = Grant(node, str(binding.get("role", "")), normal(str(member)), text)
                    if grant in seen:
                        continue
                    seen.add(grant)
                    self.on_node[node].append(grant)
                    self.of_member[grant.member].append(grant)
                    if grant.member.startswith("serviceAccount:"):
                        self._add_account(grant.member)
        for members in self.members.values():
            for member in members:
                if member.startswith("serviceAccount:"):
                    self._add_account(member)

        granted = {m for m in self.of_member if m.startswith("group:")}
        nested = {m for inside in self.members.values() for m in inside if m.startswith("group:")}
        for group in (granted | nested) - set(self.members):
            self.members[group] = frozenset()
            self.unreadable_groups[group] = f"the members of {group} were never read"

    def _find_outside_accounts(self) -> None:
        """Accounts with access here that live where this scan did not look.

        Who can act as them is unknown. In a complete scan of an organization such an account
        is simply a stranger, and is reported as one.
        """
        known = {*self.tree.projects(), self.snapshot_scope}
        whole = self.snapshot_scope.startswith("organizations/") and all(
            e.complete for e in self.hierarchy_evidence
        )
        self.outside = {} if whole else {
            email: home for email, home in self.accounts.items()
            if home not in known and home not in self.parents
            and f"serviceAccount:{email}" in self.of_member
        }  # fmt: skip

    @cached_property
    def outside_evidence(self) -> tuple[Evidence, ...]:
        if not self.outside:
            return ()
        names = ", ".join(sorted(self.outside)[:5])
        more = f" and {len(self.outside) - 5} more" if len(self.outside) > 5 else ""
        return (
            Evidence(
                "outside accounts",
                Completeness.MISSING,
                f"who can act as accounts of projects outside this scan: {names}{more}",
                "scan the organization instead of a part of it",
            ),
        )

    def _load_denies(self) -> None:
        assets, self.deny_evidence = self._snap.assets(DENY_POLICY)
        self.denies: dict[str, list[dict[str, Any] | None]] = defaultdict(list)
        for asset in assets:
            name = unquote(str(asset.data.get("name") or asset.name))
            match = re.search(
                r"cloudresourcemanager\.googleapis\.com/((?:\w+)/[^/]+)/denypol", name
            )
            if not match:
                continue
            node = self.project(match[1]) if match[1].startswith("projects/") else match[1]
            # Rules that are not shown must not be taken for rules that do not exist.
            shown: list[dict[str, Any]] = asset.data.get("rules") or [{}]
            rules = [rule.get("denyRule") for rule in shown]
            self.denies[node] += [rule or None for rule in rules]

    # --- hierarchy

    def chain(self, node: str) -> list[str]:
        """The node itself and everything it inherits from."""
        out = [node]
        if node.startswith("sa:"):
            project = self.accounts.get(node.removeprefix("sa:"), "")
            if not project:
                return out
            out.append(project)
        while (parent := self.parents.get(out[-1])) and parent not in out:
            out.append(parent)
        return out

    @cached_property
    def accounts_below(self) -> dict[str, list[str]]:
        below: dict[str, list[str]] = defaultdict(list)
        for email in sorted(set(self.accounts) - self.disabled):
            for node in self.chain(f"sa:{email}"):
                below[node].append(email)
        return below

    @cached_property
    def build_accounts(self) -> dict[str, str]:
        """The old Cloud Build accounts that have access somewhere, and their projects."""
        found = {}
        for member in self.of_member:
            email = member.removeprefix("serviceAccount:")
            if match := re.match(r"^(\d+)@cloudbuild\.gserviceaccount\.com$", email):
                found[email] = f"projects/{match[1]}"
        return found

    # --- identities

    def identities(self, principal: str) -> tuple[frozenset[str], frozenset[str]]:
        """Every member name that includes this principal, and those that perhaps do."""
        principal = normal(principal)
        if principal not in self._ids:
            self._ids[principal] = self._identities(principal)
        return self._ids[principal]

    def _identities(self, principal: str) -> tuple[frozenset[str], frozenset[str]]:
        sure = {principal, "allUsers"}
        if principal == "allUsers":
            return frozenset(sure), frozenset()
        sure.add("allAuthenticatedUsers")
        if principal == "allAuthenticatedUsers":
            return frozenset(sure), frozenset()
        todo = [principal]
        while todo:
            for group in self._inside.get(todo.pop(), ()):
                if group not in sure:
                    sure.add(group)
                    todo.append(group)
        kind, _, name = principal.partition(":")
        if kind == "user" and "@" in name:
            sure.add(f"domain:{name.rsplit('@', 1)[1]}")
        if kind in ("principal", "principalSet"):
            pool = re.match(
                r"^principal(?:Set)?://(.+?/(?:workload|workforce)\w*Pools/[^/]+)/", principal
            )
            if pool:
                sure.add(f"principalSet://{pool[1]}/*")
        if kind == "serviceAccount" and name in self.accounts:
            for node in self.chain(f"sa:{name}")[1:]:
                sure.add(
                    f"principalSet://cloudresourcemanager.googleapis.com/{node}/type/ServiceAccount"
                )
        sure |= self._convenience(sure)
        maybe = set()
        if kind in ("user", "group", "serviceAccount"):
            maybe = {g for g in self.unreadable_groups if g not in sure}
        elif pool := _POOL.match(principal):
            # Which attributes and groups a workload has is known only when it signs in.
            maybe = {
                m
                for m in self.of_member
                if m not in sure and (other := _POOL.match(m)) and _may_be(pool, other)
            }
        return frozenset(sure), frozenset(maybe)

    def _convenience(self, ids: Iterable[str]) -> set[str]:
        """projectOwner:P means everybody who holds roles/owner directly on project P."""
        found = set()
        for member in ids:
            for grant in self.of_member.get(member, ()):
                if grant.role in _BASIC and grant.node.startswith("projects/"):
                    names = {grant.node.removeprefix("projects/")}
                    names |= {pid for pid, n in self._numbers.items() if n == grant.node}
                    found |= {f"{_BASIC[grant.role]}:{name}" for name in names}
        return found

    # --- answers

    def access(self, principal: str, permission: str, node: str) -> Access:
        node = self._node(node) if node.startswith("//") else node
        sure, maybe = self.identities(principal)
        doubts: list[str] = []
        for place in self.chain(node):
            for grant in self.on_node.get(place, ()):
                if grant.member not in sure and grant.member not in maybe:
                    continue
                doubt = self.doubt(grant, permission)
                if doubt is None:
                    continue
                if grant.member in maybe:
                    why = self.unreadable_groups.get(
                        grant.member, f"whether {principal} belongs to it is known only at sign-in"
                    )
                    doubt = f"{grant.member}: {why}"
                if doubt:
                    doubts.append(doubt)
                    continue
                blocked, reason = self.denied(principal, permission, node)
                if blocked is Verdict.DENIED:
                    return Access(Verdict.DENIED, (reason,))
                if blocked is Verdict.UNKNOWN:
                    return Access(Verdict.UNKNOWN, (str(grant), reason))
                how = (
                    []
                    if grant.member == normal(principal)
                    else [f"{principal} is in {grant.member}"]
                )
                return Access(Verdict.ALLOWED, (*how, str(grant)))
        if doubts:
            return Access(Verdict.UNKNOWN, tuple(doubts))
        if not node.startswith(("organizations/", "projects/", "folders/")) and node not in (
            self.parents if not node.startswith("sa:") else self._placed_accounts()
        ):
            return Access(Verdict.UNKNOWN, (f"where {node} belongs is not known",), gap=True)
        evidence = (*self.grant_evidence, *self.hierarchy_evidence)
        gaps = [item.missing for item in evidence if not item.complete]
        if gaps:
            return Access(Verdict.UNKNOWN, tuple(gaps), gap=True)
        return Access(Verdict.DENIED, ("no grant includes this permission",))

    def _placed_accounts(self) -> set[str]:
        return {f"sa:{email}" for email, project in self.accounts.items() if project}

    def doubt(self, grant: Grant, permission: str) -> str | None:
        """None: does not grant it. Empty: grants it. Text: perhaps, and why."""
        permissions = self.permissions(grant.role)
        if permissions is None:
            return f"the role {grant.role} could not be read"
        if permission not in permissions:
            if permission not in RELEVANT and grant.role.startswith("roles/"):
                return f"whether {grant.role} includes {permission} is not stored"
            return None
        return f"{grant}, but only under a condition: {grant.condition}" if grant.condition else ""

    def denied(self, principal: str, permission: str, node: str) -> tuple[Verdict | None, str]:
        """None when nothing forbids it."""
        uncertain = ""
        for place in self.chain(node):
            for rule in self.denies.get(place, ()):
                where = f"a deny policy on {place}"
                if rule is None:
                    uncertain = uncertain or f"{where} did not show its rules"
                    continue
                if not self._names(rule.get("deniedPermissions"), permission):
                    continue
                if self._names(rule.get("exceptionPermissions"), permission):
                    continue
                excepted = self._any(rule.get("exceptionPrincipals"), principal)
                if excepted is True:
                    continue
                hit = self._any(rule.get("deniedPrincipals"), principal)
                if hit is False:
                    continue
                if rule.get("denialCondition"):
                    uncertain = uncertain or f"{where} may apply, under a condition"
                elif hit is None or excepted is None:
                    uncertain = uncertain or f"{where} may include {principal}"
                else:
                    return Verdict.DENIED, f"{where} forbids {permission}"
        if uncertain:
            return Verdict.UNKNOWN, uncertain
        if self.boundaries:
            return Verdict.UNKNOWN, "a principal access boundary may limit this access"
        return None, ""

    @staticmethod
    def _names(patterns: Iterable[str] | None, permission: str) -> bool:
        """A pattern may replace the resource, the action or both by a star."""
        service, _, rest = deny_name(permission).partition("/")
        resource, _, action = rest.rpartition(".")
        for pattern in patterns or ():
            its_service, _, its_rest = pattern.partition("/")
            its_resource, _, its_action = its_rest.rpartition(".")
            if (
                its_service == service
                and its_resource in ("*", resource)
                and its_action in ("*", action)
            ):
                return True
        return False

    def _any(self, listed: Iterable[str] | None, principal: str) -> bool | None:
        """Is the principal in this list of a deny rule? None means that we cannot know."""
        sure, maybe = self.identities(principal)
        answer: bool | None = False
        for entry in listed or ():
            member = _deny_member(entry)
            if member is None:
                answer = None
            elif member in sure:
                return True
            elif member in maybe or (member.startswith("group:") and member not in self.members):
                answer = None
            elif (mine := _POOL.match(normal(principal))) and (its := _POOL.match(member)):
                answer = None if _may_be(mine, its) else answer
        return answer

    def grants(self, principal: str) -> Iterator[Grant]:
        for member in sorted(self.identities(principal)[0]):
            yield from self.of_member.get(member, ())


def _may_be(mine: re.Match[str], other: re.Match[str]) -> bool:
    """Can an identity of a pool belong to this group or attribute of the same pool?"""
    return (
        mine[1] == other[1]
        and other[2].startswith(("attribute.", "group/"))
        and mine[2] != other[2]
    )


_BASIC = {
    "roles/owner": "projectOwner",
    "roles/editor": "projectEditor",
    "roles/viewer": "projectViewer",
}


def _deny_member(entry: str) -> str | None:
    """Translate a principal of a deny policy to the way that grants write it."""
    if entry.startswith("deleted:"):
        return entry
    if entry == "principalSet://goog/public:all":
        return "allUsers"
    for prefix, kind in (
        ("principal://goog/subject/", "user"),
        ("principalSet://goog/group/", "group"),
        ("principal://iam.googleapis.com/projects/-/serviceAccounts/", "serviceAccount"),
    ):
        if entry.startswith(prefix):
            return normal(f"{kind}:{entry.removeprefix(prefix)}")
    if "Pools/" in entry or entry.endswith("/type/ServiceAccount"):
        return entry
    if entry.endswith("/type/ServiceAgent"):
        return entry
    return None

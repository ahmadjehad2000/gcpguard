"""Turn what the identity engine knows into results."""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from gcpguard.identity.paths import KNOWN_ADMIN, Path, takeover_paths, tell
from gcpguard.identity.permissions import ACT_AS, IMPERSONATE, SA_SET_POLICY
from gcpguard.identity.policy import PUBLIC, Grant, Identity, is_service_agent
from gcpguard.model import (
    Completeness,
    Evidence,
    Resource,
    Result,
    Severity,
    Source,
    decide,
)
from gcpguard.scan.hierarchy import ORGANIZATION

_BASIC = (
    "roles/owner",
    "roles/editor",
    "roles/viewer",
    "roles/admin",
    "roles/writer",
    "roles/reader",
)
_NODES = ("projects/", "folders/", "organizations/")
_CRM = "//cloudresourcemanager.googleapis.com/"


@dataclass(frozen=True, slots=True)
class Admin:
    member: str
    node: str
    role: str
    people: tuple[str, ...]  # who that is, when the member is a group
    condition: str = ""


@dataclass(frozen=True, slots=True)
class IdentityFindings:
    results: tuple[Result, ...]
    paths: tuple[Path, ...]
    admins: tuple[Admin, ...]


@dataclass(frozen=True, slots=True)
class _Problem:
    node: str
    part: str
    detail: str
    severity: Severity
    doubt: str = ""
    grant: Grant | None = None  # the grant whose removal solves it


def _resource(identity: Identity, node: str) -> Resource:
    if node.startswith("sa:"):
        email = node.removeprefix("sa:")
        project = identity.accounts.get(email, "")
        return Resource(
            f"//iam.googleapis.com/{project}/serviceAccounts/{email}",
            "iam.googleapis.com/ServiceAccount",
            project,
        )
    if node.startswith(_NODES):
        kind = {"p": "Project", "f": "Folder", "o": "Organization"}[node[0]]
        project = node if node.startswith("projects/") else ""
        return Resource(_CRM + node, f"cloudresourcemanager.googleapis.com/{kind}", project)
    return Resource(node, node.removeprefix("//").split("/", 1)[0])


def _report(
    identity: Identity,
    scope: str,
    check: str,
    problems: Iterable[_Problem],
    evidence: Sequence[Evidence],
) -> list[Result]:
    """Every problem, and one result for the scope: a PASS, or what could not be ruled out."""
    out = []
    check = f"identity.{check}"
    for problem in problems:
        proof: tuple[Evidence, ...] = (Evidence("grants", Completeness.COMPLETE),)
        if problem.doubt:
            proof = (
                Evidence(
                    "grants",
                    Completeness.PARTIAL,
                    problem.doubt,
                    "read the condition or the unreadable part and decide by hand",
                ),
            )
        out.append(
            decide(
                check,
                _resource(identity, problem.node),
                None if problem.doubt else True,
                proof,
                severity=problem.severity,
                source=Source.IDENTITY,
                detail=problem.detail,
                part=problem.part,
                values=_grant_values(problem.grant),
            )
        )
    if not out or not all(item.complete for item in evidence):
        words = "there may be more, because not everything was read" if out else ""
        out.append(
            decide(
                check,
                _resource(identity, scope),
                False,
                evidence,
                severity=max((r.severity for r in out), key=_LEVELS.index, default=Severity.HIGH),
                source=Source.IDENTITY,
                detail=words,
                part="rest" if out else "",
            )
        )
    return out


_LEVELS = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _grant_values(grant: Grant | None) -> tuple[tuple[str, str], ...]:
    if grant is None:
        return ()
    return (
        ("grant_condition", grant.condition),
        ("grant_member", grant.member),
        ("grant_node", grant.node),
        ("grant_role", grant.role),
    )


def _path_problems(paths: Iterable[Path], note: str) -> list[_Problem]:
    return [
        _Problem(
            path.target,
            f"{path.origin}|{path.reach}",
            tell(path) + note,
            Severity.CRITICAL
            if path.origin in PUBLIC or path.reach == "organizations"
            else Severity.HIGH,
            path.doubt,
            path.steps[path.cut].grant,
        )
        for path in paths
    ]


def _unreadable_roles(identity: Identity) -> list[Evidence]:
    roles = {g.role for grants in identity.on_node.values() for g in grants}
    return [
        Evidence(
            role,
            Completeness.MISSING,
            f"the permissions of {role}",
            "grant roles/iam.roleViewer where this role is defined",
        )
        for role in sorted(roles)
        if identity.permissions(role) is None
    ]


def _all_grants(identity: Identity) -> list[Grant]:
    return [grant for node in sorted(identity.on_node) for grant in identity.on_node[node]]


def _public(identity: Identity) -> list[_Problem]:
    return [
        _Problem(g.node, f"{g.member}|{g.role}", f"{g}", Severity.HIGH, _doubt(g), g)
        for g in _all_grants(identity)
        if g.member in PUBLIC
    ]


def _doubt(grant: Grant) -> str:
    return f"{grant}, but only under a condition: {grant.condition}" if grant.condition else ""


def _basic(identity: Identity) -> list[_Problem]:
    return [
        _Problem(
            g.node,
            f"{g.member}|{g.role}",
            f"{g}, and on everything below it",
            Severity.HIGH,
            grant=g,
        )
        for g in _all_grants(identity)
        if g.role in _BASIC
        and g.node.startswith(("folders/", "organizations/"))
        # A viewer of the organization is worth knowing only when it is a basic role with power.
        and g.role not in ("roles/viewer", "roles/reader")
    ]


def _pools(identity: Identity) -> list[_Problem]:
    return [
        _Problem(
            g.node,
            f"{g.member}|{g.role}",
            f"every identity of the pool is included: {g}",
            Severity.HIGH,
            grant=g,
        )
        for g in _all_grants(identity)
        if g.member.startswith("principalSet://")
        and "Pools/" in g.member
        and g.member.endswith("/*")
    ]


def _deleted(identity: Identity) -> list[_Problem]:
    return [
        _Problem(
            g.node,
            f"{g.member}|{g.role}",
            f"a deleted identity still has access: {g}",
            Severity.LOW,
            grant=g,
        )
        for g in _all_grants(identity)
        if g.member.startswith("deleted:")
    ]


def _cross_project(identity: Identity) -> list[_Problem]:
    found = []
    wanted = {*IMPERSONATE, SA_SET_POLICY, ACT_AS}
    for grant in _all_grants(identity):
        email = grant.member.removeprefix("serviceAccount:")
        home = identity.accounts.get(email, "")
        if not home or email == grant.member or not grant.node.startswith(("sa:", "projects/")):
            continue
        there = next((n for n in identity.chain(grant.node) if n.startswith("projects/")), "")
        held = wanted & (identity.permissions(grant.role) or frozenset())
        if there and there != home and held and identity.accounts_below.get(grant.node):
            found.append(
                _Problem(
                    grant.node,
                    f"{grant.member}|{grant.role}",
                    f"an account of {home} can act as accounts of {there}: {grant}",
                    Severity.MEDIUM,
                    _doubt(grant),
                    grant,
                )
            )
    return found


def _external(identity: Identity, own: frozenset[str]) -> list[_Problem]:
    places: dict[str, list[Grant]] = {}
    for grant in _all_grants(identity):
        kind, _, name = grant.member.partition(":")
        if kind in ("user", "group") and "@" in name:
            outside = name.rsplit("@", 1)[1] not in own
        elif kind == "domain":
            outside = name not in own
        elif kind == "serviceAccount" and not is_service_agent(grant.member):
            home = identity.accounts.get(name, "")
            outside = (
                bool(home)
                and home not in identity.tree.projects()
                and not _is_scope(identity, home)
                and name not in identity.outside
            )
        else:
            continue
        if outside:
            places.setdefault(grant.member, []).append(grant)
    return [
        _Problem(
            grants[0].node,
            member,
            f"{member} is not part of {', '.join(sorted(own))} and has access in "
            f"{len({g.node for g in grants})} place(s), first: {grants[0]}",
            Severity.MEDIUM,
            grant=grants[0] if len(grants) == 1 else None,
        )
        for member, grants in places.items()
    ]


def _is_scope(identity: Identity, project: str) -> bool:
    return project in identity.parents or identity.snapshot_scope == project


def _own_domains(identity: Identity, extra: Iterable[str]) -> frozenset[str]:
    found, _ = identity.organizations
    names = {str(a.data.get("displayName", "")).lower() for a in found}
    return frozenset({*names, *(d.lower() for d in extra)} - {""})


def _admins(identity: Identity) -> tuple[Admin, ...]:
    out = []
    for grant in _all_grants(identity):
        if grant.role not in KNOWN_ADMIN or not grant.node.startswith(_NODES):
            continue
        people, todo, seen = set(), [grant.member], {grant.member}
        while todo:
            for member in identity.members.get(todo.pop(), ()):
                if member.startswith("group:"):
                    if member not in seen:
                        seen.add(member)
                        todo.append(member)
                else:
                    people.add(member)
        out.append(
            Admin(grant.member, grant.node, grant.role, tuple(sorted(people)), grant.condition)
        )
    return tuple(out)


def find_identity_risks(
    identity: Identity, scope: str, *, own_domains: Sequence[str] = ()
) -> IdentityFindings:
    paths = tuple(takeover_paths(identity))
    grants = (*identity.grant_evidence, *identity.hierarchy_evidence)
    groups = tuple(
        Evidence(group, Completeness.MISSING, why, "let the scanner see the members of this group")
        for group, why in sorted(identity.unreadable_groups.items())
    )
    everything = (
        *grants,
        *identity.role_evidence,
        *identity.account_evidence,
        *_unreadable_roles(identity),
        *groups,
        *identity.outside_evidence,
    )
    # These can only take access away. A path that was seen stays a failure, with a note.
    unread = [
        words
        for words, evidence in (
            ("deny policies", identity.deny_evidence),
            ("principal access boundaries", identity.boundary_evidence),
        )
        if not all(item.complete for item in evidence)
    ]
    note = (
        f". Not all {' and '.join(unread)} could be read, and one of them may block this"
        if unread
        else ""
    )
    own = _own_domains(identity, own_domains)
    domain_evidence = (
        grants
        if own
        else (
            *grants,
            Evidence(
                ORGANIZATION,
                Completeness.MISSING,
                "the organization's own domain",
                "name it with --own-domain example.com",
            ),
        )
    )
    checks: tuple[tuple[str, list[_Problem], Sequence[Evidence]], ...] = (
        ("takeover_path", _path_problems(paths, note), everything),
        ("public_access", _public(identity), grants),
        (
            "external_member",
            _external(identity, own) if own else [],
            (*domain_evidence, *identity.outside_evidence),
        ),
        ("basic_role_above_project", _basic(identity), grants),
        ("whole_identity_pool", _pools(identity), grants),
        (
            "cross_project_impersonation",
            _cross_project(identity),
            (
                *grants,
                *identity.role_evidence,
                *identity.account_evidence,
                *_unreadable_roles(identity),
                *identity.outside_evidence,
            ),
        ),
        ("deleted_member", _deleted(identity), grants),
    )
    results = [
        result
        for check, problems, evidence in checks
        for result in _report(identity, scope, check, problems, evidence)
    ]
    return IdentityFindings(tuple(results), paths, _admins(identity))

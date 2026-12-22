"""Say which permission is missing, and the exact command that grants it."""

import shlex
from collections.abc import Sequence
from dataclasses import dataclass

from gcpguard.scan.errors import classify
from gcpguard.scan.google import Caller

_ASSET = "roles/cloudasset.viewer"
_REVIEWER = "roles/iam.securityReviewer"
_DENY = "roles/iam.denyReviewer"

# Each role was checked against Google's own role definition on 2026-12-22.
# A permission is only asked about where Google accepts it.
NEEDED: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("cloudasset.assets.listResource", _ASSET, "list every resource",
     ("projects", "folders", "organizations")),
    ("cloudasset.assets.listIamPolicy", _ASSET, "list every access grant",
     ("projects", "folders", "organizations")),
    ("resourcemanager.projects.getIamPolicy", _REVIEWER, "check grants on a project",
     ("projects", "folders", "organizations")),
    ("resourcemanager.folders.getIamPolicy", _REVIEWER, "check grants on folders",
     ("folders", "organizations")),
    ("resourcemanager.organizations.getIamPolicy", _REVIEWER, "check the organization",
     ("organizations",)),
    ("resourcemanager.projects.list", _REVIEWER, "find projects", ("folders", "organizations")),
    ("resourcemanager.folders.list", _REVIEWER, "find folders", ("folders", "organizations")),
    ("iam.roles.list", _REVIEWER, "read custom roles", ("projects", "organizations")),
    ("iam.denypolicies.get", _DENY, "read deny policies", ("projects", "folders", "organizations")),
    ("storage.hmacKeys.list", _REVIEWER, "read storage HMAC keys", ("projects",)),
)  # fmt: skip

_POWER = (
    ("resourcemanager.projects.setIamPolicy", ("projects", "folders", "organizations")),
    ("resourcemanager.folders.setIamPolicy", ("folders", "organizations")),
    ("resourcemanager.organizations.setIamPolicy", ("organizations",)),
)


@dataclass(frozen=True, slots=True)
class Missing:
    permission: str
    purpose: str
    role: str
    command: str


@dataclass(frozen=True, slots=True)
class Diagnosis:
    scope: str
    granted: tuple[str, ...]
    missing: tuple[Missing, ...]
    can_change_iam: tuple[str, ...]
    problem: str = ""

    @property
    def healthy(self) -> bool:
        return not self.missing and not self.problem


def grant_command(scope: str, member: str, role: str) -> str:
    kind, number = scope.split("/", 1)
    group = {
        "projects": "projects",
        "folders": "resource-manager folders",
        "organizations": "organizations",
    }[kind]
    return (
        f"gcloud {group} add-iam-policy-binding {shlex.quote(number)} "
        f"--member={shlex.quote(member)} --role={shlex.quote(role)} --condition=None"
    )


def diagnose(google: Caller, scope: str, member: str) -> Diagnosis:
    kind = scope.split("/", 1)[0]
    wanted = [entry for entry in NEEDED if kind in entry[3]]
    power = [permission for permission, kinds in _POWER if kind in kinds]
    try:
        held = _held(google, scope, [entry[0] for entry in wanted] + power)
    except Exception as error:
        return Diagnosis(scope, (), (), (), f"{scope} could not be asked: {classify(error)}")
    missing = tuple(
        Missing(permission, purpose, role, grant_command(scope, member, role))
        for permission, role, purpose, _ in wanted
        if permission not in held
    )
    granted = tuple(entry[0] for entry in wanted if entry[0] in held)
    return Diagnosis(scope, granted, missing, tuple(p for p in power if p in held))


def _held(google: Caller, scope: str, permissions: Sequence[str]) -> set[str]:
    kind = scope.split("/", 1)[0]
    answer = google.call(
        "cloudresourcemanager.v3",
        f"{kind}.testIamPermissions",
        resource=scope,
        body={"permissions": list(permissions)},
    )
    return set(answer.get("permissions", ()))

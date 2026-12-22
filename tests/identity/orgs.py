"""Small organizations written the way a person would describe them."""

from pathlib import Path
from typing import Any

from gcpguard.identity.policy import Identity
from gcpguard.store import Asset, Snapshot, Unit, UnitState

ORG = "organizations/1"
ROLE = "iam.googleapis.com/Role"
DENY = "iam.googleapis.com/PolicyV2"
SA = "iam.googleapis.com/ServiceAccount"
GROUP = "cloudidentity.googleapis.com/Group"
CRM = "cloudresourcemanager.googleapis.com"
PREDEFINED = {
    "roles/owner": [
        "cloudbuild.builds.create", "cloudfunctions.functions.create", "compute.instances.create",
        "iam.roles.update", "iam.serviceAccountKeys.create", "iam.serviceAccounts.actAs",
        "iam.serviceAccounts.setIamPolicy", "resourcemanager.projects.setIamPolicy",
        "run.jobs.create", "run.jobs.run", "run.services.create",
    ],
    "roles/editor": [
        "cloudbuild.builds.create", "cloudfunctions.functions.create", "compute.instances.create",
        "iam.serviceAccountKeys.create", "iam.serviceAccounts.actAs", "run.jobs.create",
        "run.jobs.run", "run.services.create",
    ],
    "roles/viewer": [],
    "roles/resourcemanager.organizationAdmin": [
        "resourcemanager.organizations.setIamPolicy", "resourcemanager.folders.setIamPolicy",
        "resourcemanager.projects.setIamPolicy",
    ],
    "roles/resourcemanager.projectIamAdmin": ["resourcemanager.projects.setIamPolicy"],
    "roles/iam.serviceAccountTokenCreator": [
        "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob",
        "iam.serviceAccounts.signJwt", "iam.serviceAccounts.implicitDelegation",
    ],
    "roles/iam.serviceAccountUser": ["iam.serviceAccounts.actAs"],
    "roles/iam.workloadIdentityUser": ["iam.serviceAccounts.getAccessToken"],
    "roles/iam.roleAdmin": ["iam.roles.update"],
    "roles/compute.instanceAdmin.v1": ["compute.instances.create"],
    "roles/run.developer": ["run.services.create", "run.jobs.create"],
}  # fmt: skip


def sa(name: str, project: int) -> str:
    return f"serviceAccount:{name}@id-{project}.iam.gserviceaccount.com"


class Org:
    """projects/N has the ID id-N. Service accounts exist as soon as they are mentioned by sa()."""

    def __init__(self, folder: Path, parents: dict[str, str], scope: str = ORG) -> None:
        self.parents = parents
        folder.mkdir(exist_ok=True)
        self.snap = Snapshot.create(folder / "org.sqlite", scope=scope)
        self.ancestors: dict[str, tuple[str, ...]] = {}
        self.disabled_roles: set[str] = set()
        self.disabled_accounts: set[tuple[str, int]] = set()
        self.policies: dict[str, list[dict[str, Any]]] = {n: [] for n in (ORG, *parents)}
        self.accounts: set[tuple[str, int]] = set()
        self.custom: dict[str, list[str]] = {}
        self.deny: list[tuple[str, dict[str, Any]]] = []
        self.groups: dict[str, list[str] | None] = {}
        self.broken: list[tuple[str, str, str]] = []
        self.extra: list[Asset] = []

    def account(self, name: str, project: int) -> str:
        self.accounts.add((name, project))
        return sa(name, project)

    def grant(self, node: str, role: str, *members: str, condition: str = "") -> None:
        binding: dict[str, Any] = {"role": role, "members": list(members)}
        if condition:
            binding["condition"] = {"title": "c", "expression": condition}
        self.policies.setdefault(node, []).append(binding)

    def forbid(self, node: str, permissions: list[str], principals: list[str], **more: Any) -> None:
        rule = {"deniedPermissions": permissions, "deniedPrincipals": principals, **more}
        self.deny.append((node, rule))

    def unreadable(self, data_type: str, content: str, scope: str) -> None:
        self.broken.append((data_type, content, scope))

    def build(self) -> Identity:
        def save(unit: Unit, assets: list[Asset]) -> None:
            self.snap.add_units([unit])
            self.snap.save_page(unit, assets, next_token="")

        for kind, plural in (("Folder", "folders"), ("Project", "projects")):
            for parent in {ORG, *(p for p in self.parents if p.startswith("folders/"))}:
                rows = [
                    Asset(
                        n,
                        f"{CRM}/{kind}",
                        "",
                        (),
                        {"name": n, "projectId": f"id-{n.split('/')[1]}"},
                    )
                    for n, p in self.parents.items()
                    if p == parent and n.startswith(plural)
                ]
                save(Unit(f"{CRM}/{kind}", "HIERARCHY", parent), rows)
        policies = [
            Asset(
                node if node.startswith("//") else f"//{CRM}/{node}",
                "x",
                "",
                self.ancestors.get(node, ()),
                {"bindings": b},
            )
            for node, b in self.policies.items()
            if b
        ]
        save(Unit("*", "IAM_POLICY", ORG), policies)
        save(
            Unit(ROLE, "PREDEFINED", "google"),
            [
                Asset(n, ROLE, "", (), {"name": n, "includedPermissions": p})
                for n, p in PREDEFINED.items()
            ],
        )
        save(
            Unit(ROLE, "RESOURCE", ORG),
            [
                Asset(
                    f"//iam/{n}",
                    ROLE,
                    "",
                    (),
                    {
                        "name": n,
                        "includedPermissions": p,
                        "stage": "DISABLED" if n in self.disabled_roles else "GA",
                    },
                )
                for n, p in self.custom.items()
            ],
        )
        save(
            Unit(SA, "RESOURCE", ORG),
            [
                Asset(
                    f"//iam.googleapis.com/projects/id-{p}/serviceAccounts/9{i}",
                    SA, f"projects/{p}", (),
                    {"email": sa(n, p).split(":")[1], "uniqueId": f"9{i}", "projectId": f"id-{p}",
                     "disabled": (n, p) in self.disabled_accounts},
                )
                for i, (n, p) in enumerate(sorted(self.accounts))
            ],
        )  # fmt: skip
        save(
            Unit(DENY, "RESOURCE", ORG),
            [
                Asset(f"//iam/d{i}", DENY, "", (), {
                    "name": f"policies/{CRM}%2F{node.replace('/', '%2F')}/denypolicies/d{i}",
                    "rules": [{"denyRule": rule}],
                })
                for i, (node, rule) in enumerate(self.deny)
            ],
        )  # fmt: skip
        for email, members in self.groups.items():
            unit = Unit(GROUP, "MEMBERS", f"group:{email}")
            if members is None:
                self.snap.add_units([unit])
                self.snap.finish(unit, UnitState.FAILED, missing=email, how_to_clear="x")
                continue
            kinds = {"user": "USER", "group": "GROUP", "serviceAccount": "SERVICE_ACCOUNT"}
            save(unit, [
                Asset(f"m{i}", GROUP, "", (), {"type": kinds[m.split(":")[0]], "preferredMemberKey": {"id": m.partition(":")[2]}})  # noqa: E501
                for i, m in enumerate(members)
            ])  # fmt: skip
        for data_type, content, scope in self.broken:
            unit = Unit(data_type, content, scope)
            self.snap.add_units([unit])
            self.snap.finish(
                unit, UnitState.FAILED, missing=f"{scope} was refused", how_to_clear="x"
            )
        if self.extra:
            save(Unit(self.extra[0].asset_type, "RESOURCE", ORG), self.extra)
        return Identity(self.snap)

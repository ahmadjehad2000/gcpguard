"""Organization, folders and projects, walked with list calls that cannot hide a project."""

from collections.abc import Iterable

from gcpguard.scan.units import Split
from gcpguard.store import Snapshot, Unit

FOLDER = "cloudresourcemanager.googleapis.com/Folder"
PROJECT = "cloudresourcemanager.googleapis.com/Project"
HIERARCHY = "HIERARCHY"
ANCESTRY = "ANCESTRY"
ORGANIZATION = "ORGANIZATION"
NODE = "cloudresourcemanager.googleapis.com/Node"

# Only listings can be asked for in smaller scopes. Splitting a question would lose it.
_LISTINGS = frozenset({"RESOURCE", "IAM_POLICY", "NAMES", "ACCESS_POLICY"})

# Data that can be attached to a folder or an organization itself, not only to projects.
ABOVE_PROJECTS = frozenset(
    {
        "*",
        "cloudresourcemanager.googleapis.com/Organization",
        FOLDER,
        "compute.googleapis.com/FirewallPolicy",
        "iam.googleapis.com/PolicyBinding",
        "iam.googleapis.com/PolicyV2",
        "iam.googleapis.com/Role",
        "identity.accesscontextmanager.googleapis.com/AccessLevel",
        "identity.accesscontextmanager.googleapis.com/AccessPolicy",
        "identity.accesscontextmanager.googleapis.com/ServicePerimeter",
        "logging.googleapis.com/LogBucket",
        "logging.googleapis.com/LogSink",
        "orgpolicy.googleapis.com/CustomConstraint",
        "orgpolicy.googleapis.com/Policy",
    }
)


# These exist once per organization. Asking every project for them would make no sense.
ORGANIZATION_ONLY = frozenset(
    {
        "identity.accesscontextmanager.googleapis.com/AccessLevel",
        "identity.accesscontextmanager.googleapis.com/ServicePerimeter",
    }
)


def hierarchy_units(scope: str) -> list[Unit]:
    if scope.startswith("projects/"):
        return []
    return [Unit(kind, HIERARCHY, scope) for kind in (FOLDER, PROJECT)]


def self_scope(scope: str) -> str:
    """The settings attached to this node alone, without anything below it."""
    return f"{scope}#self"


class Hierarchy:
    def __init__(self, snapshot: Snapshot) -> None:
        self._snap = snapshot

    def expand(self, unit: Unit) -> Iterable[Unit]:
        if unit.content != HIERARCHY or unit.data_type != FOLDER:
            return []
        return [new for name in self._children(FOLDER, unit.scope) for new in hierarchy_units(name)]

    def _children(self, kind: str, parent: str) -> list[str]:
        return [
            str(asset.data["name"])
            for asset in self._snap.unit_assets(Unit(kind, HIERARCHY, parent))
        ]

    def parents(self) -> dict[str, str]:
        found: dict[str, str] = {}
        for unit in self._snap.units():
            if unit.content == HIERARCHY:
                for name in self._children(unit.data_type, unit.scope):
                    found[name] = unit.scope
            elif unit.content == ANCESTRY:
                for asset in self._snap.unit_assets(unit):
                    if asset.data.get("parent"):
                        found[unit.scope] = str(asset.data["parent"])
        return found

    def projects(self) -> dict[str, str]:
        """Project numbers and their IDs."""
        found, _ = self._snap.assets(PROJECT, HIERARCHY)
        above = [
            asset
            for unit in self._snap.units()
            if unit.content == ANCESTRY and unit.scope.startswith("projects/")
            for asset in self._snap.unit_assets(unit)
        ]
        return {str(a.data["name"]): str(a.data.get("projectId", "")) for a in (*found, *above)}

    def titles(self) -> dict[str, str]:
        """What people call these places: the ID of a project, the name of a folder, a domain."""
        found = self.projects()
        for unit in self._snap.units():
            if unit.content in (HIERARCHY, ANCESTRY, ORGANIZATION):
                for asset in self._snap.unit_assets(unit):
                    name = str(asset.data.get("name", ""))
                    if not name.startswith("projects/") and asset.data.get("displayName"):
                        found[name] = str(asset.data["displayName"])
        return {name: title for name, title in found.items() if title}

    def folders(self) -> list[str]:
        return [str(a.data["name"]) for a in self._snap.assets(FOLDER, HIERARCHY)[0]]

    def project_id(self, name: str) -> str:
        return self.projects().get(name, "")

    def ancestors(self, name: str) -> tuple[str, ...]:
        parents = self.parents()
        chain = [name]
        while chain[-1] in parents and parents[chain[-1]] not in chain:
            chain.append(parents[chain[-1]])
        return tuple(chain)

    def unlisted(self, projects: Iterable[str]) -> tuple[str, ...]:
        """Projects that exist in other data but that the walk never saw."""
        known = self.projects()
        return tuple(sorted({p for p in projects if p not in known}))

    def split(self, unit: Unit) -> Split | None:
        scope = unit.scope
        if unit.content not in _LISTINGS or "#" in scope or scope.startswith("projects/"):
            return None
        if unit.data_type in ORGANIZATION_ONLY:
            return Split((Unit(unit.data_type, unit.content, self_scope(scope)),))
        parts, gaps = [], []
        for kind, words in ((FOLDER, "folders"), (PROJECT, "projects")):
            level = Unit(kind, HIERARCHY, scope)
            try:
                complete = self._snap.state(level) == "complete"
            except KeyError:
                complete = False
            if not complete:
                gaps.append(f"{words} in {scope} could not be listed")
            parts += [
                Unit(unit.data_type, unit.content, name) for name in self._children(kind, scope)
            ]
        # Custom roles cannot live in a folder, and services are switched on in projects only.
        nothing_here = unit.content == "NAMES" or (
            unit.data_type == "iam.googleapis.com/Role" and scope.startswith("folders/")
        )
        if unit.data_type in ABOVE_PROJECTS and not nothing_here:
            parts.append(Unit(unit.data_type, unit.content, self_scope(scope)))
        return Split(tuple(parts), "; ".join(gaps))

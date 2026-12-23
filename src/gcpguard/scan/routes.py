"""Ways to read data: Asset Inventory first, then each service's own read API."""

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from gcpguard.identity.permissions import RELEVANT
from gcpguard.scan.direct import DirectRoute, Known, fingerprint, gaps_in, say_gaps
from gcpguard.scan.discover import SearchRoute
from gcpguard.scan.errors import ErrorKind, classify
from gcpguard.scan.google import Caller
from gcpguard.scan.hierarchy import ANCESTRY, ORGANIZATION, PROJECT
from gcpguard.scan.table import (
    ACCESS_POLICY,
    CRM,
    DIRECT,
    GRANTS,
    IAM_POLICY,
    NAMES,
    NOT_IN_INVENTORY,
    RESOURCE,
    V3,
)
from gcpguard.scan.units import ListChanged, NotHere, Page, Route
from gcpguard.store import Asset, Unit

MEMBERS, PREDEFINED = "MEMBERS", "PREDEFINED"
GROUP = "cloudidentity.googleapis.com/Group"
ROLE = "iam.googleapis.com/Role"


class InventoryRoute:
    """Cloud Asset Inventory: every project below a scope in one listing."""

    name = "inventory"
    api = "cloudasset"

    def __init__(self, google: Caller) -> None:
        self._google = google

    def weakness(self, unit: Unit) -> str:
        return ""

    def accepts(self, unit: Unit) -> bool:
        return (
            unit.content in (RESOURCE, IAM_POLICY, NAMES, ACCESS_POLICY)
            and "#" not in unit.scope
            and unit.data_type not in NOT_IN_INVENTORY
        )

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        params: dict[str, Any] = {"parent": unit.scope, "pageSize": 1000, "readTime": read_time}
        if unit.content != NAMES:
            params["contentType"] = unit.content
        if unit.data_type != "*":
            params["assetTypes"] = [unit.data_type]
        if token:
            params["pageToken"] = token
        answer = self._google.call("cloudasset.v1", "assets.list", **params)
        return Page(
            tuple(self._asset(raw) for raw in answer.get("assets", ())),
            str(answer.get("nextPageToken", "")),
        )

    @staticmethod
    def _asset(raw: dict[str, Any]) -> Asset:
        ancestors = tuple(raw.get("ancestors", ()))
        project = ancestors[0] if ancestors and ancestors[0].startswith("projects/") else ""
        resource = raw.get("resource", {})
        parts = ("iamPolicy", "accessLevel", "servicePerimeter", "accessPolicy")
        other: dict[str, Any] = next((raw[key] for key in parts if raw.get(key)), {})
        data = dict(resource.get("data", {})) if resource else dict(other)
        if resource.get("location"):
            data.setdefault("location", resource["location"])
        return Asset(str(raw["name"]), str(raw.get("assetType", "")), project, ancestors, data)


class ProjectIamRoute:
    """Without Asset Inventory: the policies of a project and of the resources in GRANTS."""

    name = "direct:projects.getIamPolicy"
    api = "cloudresourcemanager"
    AT_ONCE = 8

    def __init__(self, google: Caller, known: Known | None = None) -> None:
        self._google = google
        self._known = known = known or Known(google)
        self._readers = [(grants, DirectRoute(google, grants.listing, known)) for grants in GRANTS]
        self._lists: dict[str, tuple[list[tuple[str, int, str, str]], str]] = {}
        self._helpers: ThreadPoolExecutor | None = None

    def weakness(self, unit: Unit) -> str:
        words = ", ".join(grants.words for grants in GRANTS)
        return f"only policies of the project itself and of its {words} were read"

    def accepts(self, unit: Unit) -> bool:
        return (unit.data_type, unit.content) == ("*", IAM_POLICY) and unit.scope.startswith(
            "projects/"
        )

    def _places(self, project: str) -> tuple[list[tuple[str, int, str, str]], str]:
        """Every resource as (position, kind, asset name, name for the question), and the gaps."""
        if project in self._lists:
            return self._lists[project]
        found: list[tuple[str, int, str, str]] = []
        gaps: list[str] = []
        for number, (grants, reader) in enumerate(self._readers):
            unit = Unit(grants.listing.data_type, RESOURCE, project)
            wall = (unit.data_type, project)
            if wall in self._known.walls:
                gaps.append(f"policies of {grants.words} (blocked by a security policy)")
                continue
            token, seen = "", {""}
            while True:
                try:
                    page = reader.fetch(unit, token, "")
                except NotHere:
                    break  # the service is off, so there is no policy to read
                except Exception as error:
                    if classify(error).kind is ErrorKind.POLICY_BLOCK:
                        self._known.walls.add(wall)
                    self._refused(error)
                    gaps.append(f"policies of {grants.words} ({classify(error)})")
                    break
                for asset in page.assets:
                    name = str(asset.data["name"])
                    found.append((f"{number:02}:{name}", number, asset.name, name))
                if page.gap:
                    gaps.append(f"policies of {grants.words}: {page.gap}")
                token = page.next_token
                if token in seen:
                    break
                seen.add(token)
        self._lists[project] = sorted(found), "; ".join(gaps)
        return self._lists[project]

    @staticmethod
    def _refused(error: Exception) -> None:
        """Only a refusal of one part is a gap. Everything else is for the engine to handle."""
        if classify(error).kind not in (ErrorKind.DENIED, ErrorKind.API_OFF):
            raise error

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        if not token:
            policy = self._google.call(CRM, "projects.getIamPolicy", resource=unit.scope, body=V3)
            name = f"//cloudresourcemanager.googleapis.com/{unit.scope}"
            places, gap = self._places(unit.scope)
            found = (Asset(name, PROJECT, unit.scope, (unit.scope,), policy),)
            now = fingerprint([place[0] for place in places])
            return Page(found, f"{now}|{places[0][0]}" if places else "", gap)
        places, gap = self._places(unit.scope)
        now = fingerprint([place[0] for place in places])
        before, _, here = token.partition("|")
        if before != now:
            raise ListChanged
        left = [place for place in places if place[0] >= here]
        batch, following = left[: self.AT_ONCE], left[self.AT_ONCE : self.AT_ONCE + 1]
        assets, gaps = [], [gap]
        for (_, number, name, resource), policy in zip(batch, self._several(batch), strict=True):
            if isinstance(policy, Exception):
                if classify(policy).not_found:
                    continue  # it was deleted after the listing
                self._refused(policy)
                gaps.append(f"the policy of {resource} ({classify(policy)})")
            elif policy.get("bindings"):
                kind = GRANTS[number].listing.data_type
                assets.append(Asset(name, kind, unit.scope, (unit.scope,), policy))
        text = "; ".join(g for g in gaps if g)
        return Page(tuple(assets), f"{now}|{following[0][0]}" if following else "", text)

    def _several(self, batch: Sequence[tuple[str, int, str, str]]) -> list[Any]:
        def one(place: tuple[str, int, str, str]) -> dict[str, Any] | Exception:
            grants = GRANTS[place[1]]
            params: dict[str, Any] = {grants.resource: place[3], grants.version: 3}
            try:
                return self._google.call(grants.listing.api, grants.method, **params)
            except Exception as error:
                return error

        if len(batch) < 2:
            return [one(place) for place in batch]
        if self._helpers is None:
            self._helpers = ThreadPoolExecutor(self.AT_ONCE, "gcpguard-policies")
        return list(self._helpers.map(one, batch))


class AncestryRoute:
    """The parent of a node, so that a project scan still sees inherited access."""

    name = "parent"
    api = "cloudresourcemanager"

    def __init__(self, google: Caller) -> None:
        self._google = google

    def weakness(self, unit: Unit) -> str:
        return ""

    def accepts(self, unit: Unit) -> bool:
        return unit.content == ANCESTRY

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        kind = unit.scope.split("/", 1)[0]
        node = self._google.call(CRM, f"{kind}.get", name=unit.scope)
        data = {
            key: node[key]
            for key in ("name", "parent", "projectId", "displayName")
            if node.get(key)
        }
        return Page((Asset(unit.scope, unit.data_type, "", (), data),))


class OrganizationRoute:
    """The organization itself. Google sets its display name to the customer's main domain."""

    name = "organization"
    api = "cloudresourcemanager"

    def __init__(self, google: Caller) -> None:
        self._google = google

    def weakness(self, unit: Unit) -> str:
        return ""

    def accepts(self, unit: Unit) -> bool:
        return unit.content == ORGANIZATION

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        node = self._google.call(CRM, "organizations.get", name=unit.scope)
        return Page((Asset(unit.scope, unit.data_type, "", (), node),))


class GroupRoute:
    """Direct members of a Google group. Nested groups become units of their own."""

    name = "group members"
    api = "cloudidentity"

    def __init__(self, google: Caller) -> None:
        self._google = google

    def weakness(self, unit: Unit) -> str:
        return ""

    def accepts(self, unit: Unit) -> bool:
        return unit.content == MEMBERS

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        group, _, inner = token.partition("|")
        if not group:
            email = unit.scope.removeprefix("group:")
            group = str(
                self._google.call("cloudidentity.v1", "groups.lookup", groupKey_id=email)["name"]
            )
        more = {"pageToken": inner} if inner else {}
        answer = self._google.call(
            "cloudidentity.v1", "groups.memberships.list", parent=group, pageSize=500, view="FULL",
            **more,
        )  # fmt: skip
        members = tuple(
            Asset(str(raw["name"]), GROUP, "", (), raw) for raw in answer.get("memberships") or ()
        )
        following = str(answer.get("nextPageToken", ""))
        return Page(members, f"{group}|{following}" if following else "")


class PredefinedRoleRoute:
    """Google's own roles, reduced to the permissions that takeover paths are made of."""

    name = "predefined roles"
    api = "iam"

    def __init__(self, google: Caller) -> None:
        self._google = google

    def weakness(self, unit: Unit) -> str:
        return ""

    def accepts(self, unit: Unit) -> bool:
        return unit.content == PREDEFINED

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        more = {"pageToken": token} if token else {}
        answer = self._google.call("iam.v1", "roles.list", view="FULL", pageSize=300, **more)
        return Page(
            tuple(
                Asset(
                    str(raw["name"]),
                    ROLE,
                    "",
                    (),
                    {
                        "name": raw["name"],
                        "includedPermissions": sorted(
                            RELEVANT.intersection(raw.get("includedPermissions") or ())
                        ),
                    },
                )
                for raw in answer.get("roles") or ()
            ),
            str(answer.get("nextPageToken", "")),
        )


class ClusterRolesRoute:
    """Roles inside a Kubernetes cluster. Only Asset Inventory shows them without going inside."""

    name = "clusters without roles"
    api = "container"

    def __init__(self, google: Caller, known: Known) -> None:
        self._google = google
        self._known = known

    def weakness(self, unit: Unit) -> str:
        return ""

    def accepts(self, unit: Unit) -> bool:
        return (
            unit.data_type.startswith("rbac.authorization.k8s.io/")
            and unit.content == RESOURCE
            and unit.scope.startswith("projects/")
        )

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        self._known.must_be_on("container", unit.scope)
        parent = f"projects/{self._known.project_id(unit.scope)}/locations/-"
        answer = self._google.call(
            "container.v1", "projects.locations.clusters.list", parent=parent
        )
        if gap := say_gaps(gaps_in(answer)):
            return Page((), "", gap)
        if clusters := answer.get("clusters"):
            names = ", ".join(sorted(str(c.get("name")) for c in clusters)[:5])
            return Page((), "", f"roles inside the clusters {names}")
        return Page(())  # without a cluster there is no role inside one


class OrganizationOnlyRoute:
    """Service perimeters and access levels belong to the organization, not to a project."""

    name = "belongs to the organization"
    api = "accesscontextmanager"

    def weakness(self, unit: Unit) -> str:
        return ""

    def accepts(self, unit: Unit) -> bool:
        return unit.content == ACCESS_POLICY and not unit.scope.startswith("organizations/")

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        kind = unit.data_type.rsplit("/", 1)[-1]
        raise NotHere(
            f"{kind} belongs to the organization, so it is not part of {unit.scope}",
            "scan the organization to see it",
        )


def all_routes(google: Caller, known: Known | None = None) -> Sequence[Route]:
    known = known or Known(google)
    return [
        InventoryRoute(google),
        *(DirectRoute(google, spec, known) for spec in DIRECT),
        SearchRoute(google),
        ProjectIamRoute(google, known),
        ClusterRolesRoute(google, known),
        OrganizationOnlyRoute(),
        AncestryRoute(google),
        OrganizationRoute(google),
        GroupRoute(google),
        PredefinedRoleRoute(google),
    ]

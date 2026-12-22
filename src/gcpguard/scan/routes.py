"""Ways to read data: Asset Inventory first, then each service's own read API."""

from collections.abc import Sequence
from typing import Any

from gcpguard.identity.permissions import RELEVANT
from gcpguard.scan.direct import DirectRoute, Known, gaps_in, say_gaps
from gcpguard.scan.errors import ErrorKind, classify
from gcpguard.scan.google import Caller
from gcpguard.scan.hierarchy import ANCESTRY, PROJECT
from gcpguard.scan.table import (
    ACCESS_POLICY,
    CRM,
    DIRECT,
    IAM_POLICY,
    NAMES,
    NOT_IN_INVENTORY,
    RESOURCE,
    V3,
)
from gcpguard.scan.units import NotHere, Page, Route
from gcpguard.store import Asset, Unit

MEMBERS, PREDEFINED, ORGANIZATION = "MEMBERS", "PREDEFINED", "ORGANIZATION"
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
    """Without Asset Inventory: the policies of a project, its service accounts and its buckets."""

    name = "direct:projects.getIamPolicy"
    api = "cloudresourcemanager"

    def __init__(self, google: Caller) -> None:
        self._google = google
        self._lists: dict[str, tuple[list[tuple[str, str]], str]] = {}

    def weakness(self, unit: Unit) -> str:
        return "only policies of the project, its service accounts and its buckets were read"

    def accepts(self, unit: Unit) -> bool:
        return (unit.data_type, unit.content) == ("*", IAM_POLICY) and unit.scope.startswith(
            "projects/"
        )

    def _places(self, project: str) -> tuple[list[tuple[str, str]], str]:
        """Every account and bucket, as (sort name, resource), and what could not be listed."""
        if project in self._lists:
            return self._lists[project]
        found: list[tuple[str, str]] = []
        gaps = []
        for words, api, method, params, items, form in (
            ("service accounts", "iam.v1", "projects.serviceAccounts.list",
             {"name": project, "pageSize": 100}, "accounts", "a:{name}"),
            ("buckets", "storage.v1", "buckets.list",
             {"project": project.split("/", 1)[1], "maxResults": 500}, "items", "b:{name}"),
        ):  # fmt: skip
            token = ""
            seen = {""}
            while True:
                try:
                    more = {"pageToken": token} if token else {}
                    answer = self._google.call(api, method, **params, **more)
                except Exception as error:
                    self._refused(error)
                    gaps.append(f"policies of {words} ({classify(error)})")
                    break
                gaps += [say_gaps(g) for g in (gaps_in(answer),) if g]
                found += [
                    (form.format_map(raw), str(raw["name"])) for raw in answer.get(items) or ()
                ]
                token = str(answer.get("nextPageToken", ""))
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
        places, gap = self._places(unit.scope) if token else ([], "")
        if not token:
            policy = self._google.call(CRM, "projects.getIamPolicy", resource=unit.scope, body=V3)
            name = f"//cloudresourcemanager.googleapis.com/{unit.scope}"
            places, gap = self._places(unit.scope)
            found = (Asset(name, PROJECT, unit.scope, (unit.scope,), policy),)
            return Page(found, places[0][0] if places else "", gap)
        left = [place for place in places if place[0] >= token]
        if not left:
            return Page(())
        (key, resource), following = left[0], left[1][0] if len(left) > 1 else ""
        try:
            if key.startswith("a:"):
                name, kind = f"//iam.googleapis.com/{resource}", "iam.googleapis.com/ServiceAccount"
                policy = self._google.call(
                    "iam.v1", "projects.serviceAccounts.getIamPolicy", resource=resource,
                    options_requestedPolicyVersion=3,
                )  # fmt: skip
            else:
                name, kind = f"//storage.googleapis.com/{resource}", "storage.googleapis.com/Bucket"
                policy = self._google.call(
                    "storage.v1", "buckets.getIamPolicy", bucket=resource,
                    optionsRequestedPolicyVersion=3,
                )  # fmt: skip
        except Exception as error:
            if classify(error).not_found:
                return Page((), following)  # it was deleted after the listing
            self._refused(error)
            return Page((), following, f"the policy of {resource} ({classify(error)})")
        if not policy.get("bindings"):
            return Page((), following)
        return Page((Asset(name, kind, unit.scope, (unit.scope,), policy),), following)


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
        data = {key: node[key] for key in ("name", "parent", "projectId") if node.get(key)}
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
        answer = self._google.call(
            "container.v1", "projects.locations.clusters.list", parent=f"{unit.scope}/locations/-"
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


def all_routes(google: Caller) -> Sequence[Route]:
    known = Known(google)
    return [
        InventoryRoute(google),
        *(DirectRoute(google, spec, known) for spec in DIRECT),
        ProjectIamRoute(google),
        ClusterRolesRoute(google, known),
        OrganizationOnlyRoute(),
        AncestryRoute(google),
        OrganizationRoute(google),
        GroupRoute(google),
        PredefinedRoleRoute(google),
    ]

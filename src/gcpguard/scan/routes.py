"""Ways to read data: Asset Inventory first, then each service's own read API."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from gcpguard.scan.google import Caller
from gcpguard.scan.hierarchy import FOLDER, HIERARCHY, PROJECT
from gcpguard.scan.units import Page, Route
from gcpguard.store import Asset, Unit

RESOURCE, IAM_POLICY, NAMES = "RESOURCE", "IAM_POLICY", "NAMES"
_CRM = "cloudresourcemanager.v3"


class InventoryRoute:
    """Cloud Asset Inventory: every project below a scope in one listing."""

    name = "inventory"
    api = "cloudasset"
    weaker = ""

    def __init__(self, google: Caller) -> None:
        self._google = google

    def accepts(self, unit: Unit) -> bool:
        return (
            unit.content in (RESOURCE, IAM_POLICY, NAMES)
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
        data = dict(resource.get("data", {})) if resource else dict(raw.get("iamPolicy", {}))
        if resource.get("location"):
            data.setdefault("location", resource["location"])
        return Asset(str(raw["name"]), str(raw.get("assetType", "")), project, ancestors, data)


@dataclass(frozen=True, slots=True)
class Direct:
    """One data type in one service's own API."""

    data_type: str
    api: str
    method: str
    parent: str  # the parameter that names the scope
    form: str  # how the scope is written; {id} is the bare number
    items: str
    content: str = RESOURCE
    page_size: str = ""
    gap_fields: tuple[str, ...] = ()
    name: str = "{name}"
    primary: bool = False  # Asset Inventory does not have this data at all
    scopes: tuple[str, ...] = ("projects",)
    get: str = ""  # read each item again, because the listing leaves fields out
    extra: tuple[tuple[str, str], ...] = ()


def _compute(kind: str, collection: str, *, everywhere: bool) -> Direct:
    return Direct(
        f"compute.googleapis.com/{kind}",
        "compute.v1",
        f"{collection}.{'aggregatedList' if everywhere else 'list'}",
        "project",
        "{id}",
        "items",
        page_size="maxResults",
        gap_fields=("unreachables",) if everywhere and collection != "instanceTemplates" else (),
    )


_DENY_FORM = "policies/cloudresourcemanager.googleapis.com%2F{scope}/denypolicies"
_ANY = ("projects", "folders", "organizations")

DIRECT: tuple[Direct, ...] = (
    Direct(FOLDER, _CRM, "folders.list", "parent", "{scope}", "folders", HIERARCHY, "pageSize",
           primary=True, scopes=("folders", "organizations")),
    Direct(PROJECT, _CRM, "projects.list", "parent", "{scope}", "projects", HIERARCHY, "pageSize",
           primary=True, scopes=("folders", "organizations")),
    Direct("*", _CRM, "projects.getIamPolicy", "resource", "{scope}", "", IAM_POLICY),
    Direct("*", _CRM, "folders.getIamPolicy", "resource", "{scope}", "", IAM_POLICY,
           scopes=("folders",)),
    Direct("*", _CRM, "organizations.getIamPolicy", "resource", "{scope}", "", IAM_POLICY,
           scopes=("organizations",)),
    Direct("iam.googleapis.com/PolicyV2", "iam.v2", "policies.listPolicies", "parent", _DENY_FORM,
           "policies", page_size="pageSize", scopes=_ANY, get="policies.get",
           name="//iam.googleapis.com/{name}"),
    Direct("iam.googleapis.com/Role", "iam.v1", "projects.roles.list", "parent", "{scope}",
           "roles", page_size="pageSize", name="//iam.googleapis.com/{name}",
           extra=(("view", "FULL"),)),
    Direct("iam.googleapis.com/Role", "iam.v1", "organizations.roles.list", "parent", "{scope}",
           "roles", page_size="pageSize", name="//iam.googleapis.com/{name}",
           scopes=("organizations",), extra=(("view", "FULL"),)),
    Direct("iam.googleapis.com/ServiceAccount", "iam.v1", "projects.serviceAccounts.list", "name",
           "{scope}", "accounts", page_size="pageSize", name="//iam.googleapis.com/{name}"),
    Direct("storage.googleapis.com/HmacKey", "storage.v1", "projects.hmacKeys.list", "projectId",
           "{id}", "items", page_size="maxResults", primary=True,
           name="//storage.googleapis.com/projects/{projectId}/hmacKeys/{accessId}"),
    Direct("storage.googleapis.com/Bucket", "storage.v1", "buckets.list", "project", "{id}",
           "items", page_size="maxResults", gap_fields=("unreachable",),
           name="//storage.googleapis.com/{name}"),
    Direct("container.googleapis.com/Cluster", "container.v1", "projects.locations.clusters.list",
           "parent", "{scope}/locations/-", "clusters", gap_fields=("missingZones",)),
    Direct("sqladmin.googleapis.com/Instance", "sqladmin.v1", "instances.list", "project", "{id}",
           "items", page_size="maxResults",
           name="//cloudsql.googleapis.com/projects/{project}/instances/{name}"),
    Direct("cloudfunctions.googleapis.com/Function", "cloudfunctions.v2",
           "projects.locations.functions.list", "parent", "{scope}/locations/-", "functions",
           page_size="pageSize", gap_fields=("unreachable",),
           name="//cloudfunctions.googleapis.com/{name}"),
    Direct("secretmanager.googleapis.com/Secret", "secretmanager.v1", "projects.secrets.list",
           "parent", "{scope}", "secrets", page_size="pageSize",
           name="//secretmanager.googleapis.com/{name}"),
    Direct("pubsub.googleapis.com/Subscription", "pubsub.v1", "projects.subscriptions.list",
           "project", "{scope}", "subscriptions", page_size="pageSize",
           name="//pubsub.googleapis.com/{name}"),
    Direct("logging.googleapis.com/LogSink", "logging.v2", "sinks.list", "parent", "{scope}",
           "sinks", page_size="pageSize", scopes=_ANY,
           name="//logging.googleapis.com/{scope}/sinks/{name}"),
    Direct("dns.googleapis.com/ManagedZone", "dns.v1", "managedZones.list", "project", "{id}",
           "managedZones", page_size="maxResults",
           name="//dns.googleapis.com/{scope}/managedZones/{id}"),
    Direct("orgpolicy.googleapis.com/Policy", "orgpolicy.v2", "projects.policies.list", "parent",
           "{scope}", "policies", page_size="pageSize", name="//orgpolicy.googleapis.com/{name}"),
    Direct("orgpolicy.googleapis.com/Policy", "orgpolicy.v2", "folders.policies.list", "parent",
           "{scope}", "policies", page_size="pageSize", scopes=("folders",),
           name="//orgpolicy.googleapis.com/{name}"),
    Direct("orgpolicy.googleapis.com/Policy", "orgpolicy.v2", "organizations.policies.list",
           "parent", "{scope}", "policies", page_size="pageSize", scopes=("organizations",),
           name="//orgpolicy.googleapis.com/{name}"),
    _compute("Firewall", "firewalls", everywhere=False),
    _compute("Network", "networks", everywhere=False),
    _compute("Instance", "instances", everywhere=True),
    _compute("InstanceTemplate", "instanceTemplates", everywhere=True),
    _compute("Subnetwork", "subnetworks", everywhere=True),
    _compute("SslPolicy", "sslPolicies", everywhere=True),
    _compute("TargetHttpProxy", "targetHttpProxies", everywhere=True),
    _compute("TargetHttpsProxy", "targetHttpsProxies", everywhere=True),
    _compute("UrlMap", "urlMaps", everywhere=True),
    _compute("BackendService", "backendServices", everywhere=True),
    _compute("Router", "routers", everywhere=True),
    _compute("VpnTunnel", "vpnTunnels", everywhere=True),
)  # fmt: skip

NOT_IN_INVENTORY = frozenset(spec.data_type for spec in DIRECT if spec.primary) - {FOLDER, PROJECT}


class DirectRoute:
    def __init__(self, google: Caller, spec: Direct) -> None:
        self._google = google
        self._spec = spec
        self.name = f"direct:{spec.method}"
        self.api = spec.api.split(".", 1)[0]
        self.weaker = (
            ""
            if spec.primary
            else "only the project's own policy was read, not policies on single resources"
            if spec.content == IAM_POLICY
            else "read from the service itself, which may leave out resources"
        )

    def accepts(self, unit: Unit) -> bool:
        spec, scope = self._spec, unit.scope
        node = scope.removesuffix("#self")
        return (
            (unit.data_type, unit.content) == (spec.data_type, spec.content)
            and node.split("/", 1)[0] in spec.scopes
            and (scope.startswith("projects/") or scope.endswith("#self") or spec.primary)
        )

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        spec, scope = self._spec, unit.scope.removesuffix("#self")
        form = spec.form.format(
            id=scope.split("/", 1)[-1],
            scope=quote(scope, safe="") if spec.form is _DENY_FORM else scope,
        )
        params: dict[str, Any] = {spec.parent: form, **dict(spec.extra)}
        if spec.page_size:
            params[spec.page_size] = 500 if spec.api == "compute.v1" else 100
        if token:
            params["pageToken"] = token
        if spec.content == IAM_POLICY:
            params["body"] = {"options": {"requestedPolicyVersion": 3}}
        answer = self._google.call(spec.api, spec.method, **params)
        gaps = [str(gap) for field in spec.gap_fields for gap in answer.get(field) or ()]
        return Page(
            tuple(self._asset(scope, raw) for raw in self._items(answer, scope, gaps)),
            str(answer.get("nextPageToken", "")),
            f"did not answer: {', '.join(gaps)}" if gaps else "",
        )

    def _items(
        self, answer: dict[str, Any], scope: str, gaps: list[str]
    ) -> Iterator[dict[str, Any]]:
        spec = self._spec
        if not spec.items:
            yield {**answer, "name": scope}
            return
        found = answer.get(spec.items) or ()
        if isinstance(found, dict):  # Compute groups results by zone or region
            for place, group in found.items():
                for key, values in group.items():
                    if key != "warning":
                        yield from values
                    elif values.get("code") not in (None, "NO_RESULTS_ON_PAGE"):
                        gaps.append(str(place))
            return
        for raw in found:
            yield self._google.call(spec.api, spec.get, name=raw["name"]) if spec.get else raw

    def _asset(self, scope: str, raw: dict[str, Any]) -> Asset:
        spec = self._spec
        if spec.content == IAM_POLICY:
            name = f"//cloudresourcemanager.googleapis.com/{scope}"
        elif "selfLink" in raw and spec.api in ("compute.v1", "container.v1"):
            service = spec.data_type.split("/", 1)[0]
            name = f"//{service}/projects/" + str(raw["selfLink"]).split("/projects/", 1)[-1]
        else:
            name = spec.name.format_map({"projectId": "", "accessId": "", **raw, "scope": scope})
        data = {k: v for k, v in raw.items() if k != "name"} if not spec.items else raw
        project = scope if scope.startswith("projects/") else ""
        return Asset(name, spec.data_type, project, (scope,), data)


def all_routes(google: Caller) -> Sequence[Route]:
    return [InventoryRoute(google), *(DirectRoute(google, spec) for spec in DIRECT)]

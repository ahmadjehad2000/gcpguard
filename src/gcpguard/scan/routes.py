"""Ways to read data: Asset Inventory first, then each service's own read API."""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from gcpguard.identity.permissions import RELEVANT
from gcpguard.scan.errors import ErrorKind, classify
from gcpguard.scan.google import Caller
from gcpguard.scan.hierarchy import ANCESTRY, FOLDER, HIERARCHY, PROJECT
from gcpguard.scan.units import Page, Route
from gcpguard.store import Asset, Unit

RESOURCE, IAM_POLICY, NAMES = "RESOURCE", "IAM_POLICY", "NAMES"
ACCESS_POLICY = "ACCESS_POLICY"
MEMBERS, PREDEFINED, ORGANIZATION = "MEMBERS", "PREDEFINED", "ORGANIZATION"
GROUP = "cloudidentity.googleapis.com/Group"
ROLE = "iam.googleapis.com/Role"
_CRM = "cloudresourcemanager.v3"
_V3 = {"options": {"requestedPolicyVersion": 3}}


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
    fixed: tuple[tuple[str, str], ...] = ()  # like extra, but filled in like form
    over: str = ""  # first list these, then ask for each: "method|parameter|items|name"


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

# Google leaves "projects/" out of these names, so they are put together from the region.
_RUN_REGIONS = "run.v1:projects.locations.list|name|locations|{scope}/locations/{locationId}"

DIRECT: tuple[Direct, ...] = (
    Direct(FOLDER, _CRM, "folders.list", "parent", "{scope}", "folders", HIERARCHY, "pageSize",
           primary=True, scopes=("folders", "organizations")),
    Direct(PROJECT, _CRM, "projects.list", "parent", "{scope}", "projects", HIERARCHY, "pageSize",
           primary=True, scopes=("folders", "organizations")),
    Direct("*", _CRM, "folders.getIamPolicy", "resource", "{scope}", "", IAM_POLICY,
           scopes=("folders",)),
    Direct("*", _CRM, "organizations.getIamPolicy", "resource", "{scope}", "", IAM_POLICY,
           scopes=("organizations",)),
    Direct("*", "serviceusage.v1", "services.list", "parent", "{scope}", "services", NAMES,
           "pageSize", name="//{scope}/services/{name}", extra=(("filter", "state:ENABLED"),)),
    Direct("iam.googleapis.com/PolicyV2", "iam.v2", "policies.listPolicies", "parent", _DENY_FORM,
           "policies", page_size="pageSize", scopes=_ANY, get="policies.get",
           name="//iam.googleapis.com/{name}"),
    Direct("iam.googleapis.com/PolicyBinding", "iam.v3",
           "projects.locations.policyBindings.list", "parent",
           "{scope}/locations/global", "policyBindings", page_size="pageSize",
           scopes=("projects",), name="//iam.googleapis.com/{name}"),
    Direct("iam.googleapis.com/PolicyBinding", "iam.v3",
           "folders.locations.policyBindings.list", "parent",
           "{scope}/locations/global", "policyBindings", page_size="pageSize",
           scopes=("folders",), name="//iam.googleapis.com/{name}"),
    Direct("iam.googleapis.com/PolicyBinding", "iam.v3",
           "organizations.locations.policyBindings.list", "parent",
           "{scope}/locations/global", "policyBindings", page_size="pageSize",
           scopes=("organizations",), name="//iam.googleapis.com/{name}"),
    Direct("iam.googleapis.com/Role", "iam.v1", "projects.roles.list", "parent", "{scope}",
           "roles", page_size="pageSize", name="//iam.googleapis.com/{name}",
           extra=(("view", "FULL"),)),
    Direct("iam.googleapis.com/Role", "iam.v1", "organizations.roles.list", "parent", "{scope}",
           "roles", page_size="pageSize", name="//iam.googleapis.com/{name}",
           scopes=("organizations",), extra=(("view", "FULL"),)),
    Direct("iam.googleapis.com/ServiceAccount", "iam.v1", "projects.serviceAccounts.list", "name",
           "{scope}", "accounts", page_size="pageSize", name="//iam.googleapis.com/{name}"),
    Direct("iam.googleapis.com/ServiceAccountKey", "iam.v1", "projects.serviceAccounts.keys.list",
           "name", "{over}", "keys", name="//iam.googleapis.com/{name}",
           over="projects.serviceAccounts.list|name|accounts"),
    Direct("run.googleapis.com/Service", "run.v2", "projects.locations.services.list", "parent",
           "{over}", "services", page_size="pageSize", gap_fields=("unreachable",),
           name="//run.googleapis.com/{name}",
           over=_RUN_REGIONS),
    Direct("run.googleapis.com/Job", "run.v2", "projects.locations.jobs.list", "parent",
           "{over}", "jobs", page_size="pageSize", name="//run.googleapis.com/{name}",
 over=_RUN_REGIONS),
    Direct("sqladmin.googleapis.com/User", "sqladmin.v1", "users.list", "instance", "{over}",
           "items", name="//cloudsql.googleapis.com/projects/{project}/instances/{instance}"
           "/users/{name}@{host}", primary=True, over="instances.list|project|items",
           fixed=(("project", "{id}"),)),
    Direct("storage.googleapis.com/HmacKey", "storage.v1", "projects.hmacKeys.list", "projectId",
           "{id}", "items", page_size="maxResults", primary=True,
           name="//storage.googleapis.com/projects/{projectId}/hmacKeys/{accessId}"),
    Direct("storage.googleapis.com/Bucket", "storage.v1", "buckets.list", "project", "{id}",
           "items", page_size="maxResults", gap_fields=("unreachable",),
           name="//storage.googleapis.com/{name}"),
    Direct("container.googleapis.com/Cluster", "container.v1", "projects.locations.clusters.list",
           "parent", "{scope}/locations/-", "clusters", gap_fields=("missingZones",)),
    Direct("sqladmin.googleapis.com/Instance", "sqladmin.v1", "instances.list", "project", "{id}",
           "items", page_size="maxResults", gap_fields=("warnings",),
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


def _gaps(answer: dict[str, Any], fields: Sequence[str]) -> list[str]:
    """Google can answer "OK" and still say that some places did not reply."""
    found = []
    for name in fields:
        for gap in answer.get(name) or ():
            text = gap if isinstance(gap, str) else gap.get("region") or gap.get("code") or gap
            found.append(str(text))
    return found


def _say(gaps: Sequence[str]) -> str:
    return f"did not answer: {', '.join(sorted(set(gaps)))}" if gaps else ""


class DirectRoute:
    def __init__(self, google: Caller, spec: Direct) -> None:
        self._google = google
        self._spec = spec
        self.name = f"direct:{spec.method}"
        self.api = spec.api.split(".", 1)[0]
        self._parents: dict[str, tuple[list[str], str]] = {}

    def weakness(self, unit: Unit) -> str:
        if self._spec.primary or unit.scope.endswith("#self"):
            return ""  # exactly the data that was asked for
        if self._spec.content == NAMES:
            return "only the switched-on services are known, not the resources in them"
        if self._spec.content == IAM_POLICY:
            return "policies on single resources were not read"
        return "read from the service itself, which may leave out resources"

    def accepts(self, unit: Unit) -> bool:
        spec, scope = self._spec, unit.scope
        node = scope.removesuffix("#self")
        return (
            (unit.data_type, unit.content) == (spec.data_type, spec.content)
            and node.split("/", 1)[0] in spec.scopes
            and (scope.startswith("projects/") or scope.endswith("#self") or spec.primary)
        )

    def _list_parents(self, scope: str) -> tuple[list[str], str]:
        """The things to ask about one by one, for example every Cloud Run region."""
        if scope not in self._parents:
            method, parameter, items, *form = self._spec.over.split("|")
            api, _, method = method.rpartition(":")
            found: list[str] = []
            gaps: list[str] = []
            seen = {""}
            token = ""
            while True:
                more = {"pageToken": token} if token else {}
                owner = scope.split("/", 1)[-1] if parameter == "project" else scope
                size = "maxResults" if parameter == "project" else "pageSize"
                answer = self._google.call(
                    api or self._spec.api, method, **{parameter: owner, size: 100}, **more
                )
                how = form[0] if form else "{name}"
                found += [how.format_map({**r, "scope": scope}) for r in answer.get(items) or ()]
                gaps += _gaps(answer, ("unreachable", "warnings"))
                token = str(answer.get("nextPageToken", ""))
                if not token:
                    break
                if token in seen:
                    raise RuntimeError(f"{method}: repeated page position")
                seen.add(token)
            self._parents[scope] = sorted(found), _say(gaps)
        return self._parents[scope]

    def _fetch_nested(self, unit: Unit, token: str, read_time: str) -> Page:
        """The position is "parent|token", so a resume continues with the right parent."""
        parents, gap = self._list_parents(unit.scope)
        here, _, inner = token.partition("|")
        left = [name for name in parents if name >= here]
        if not left:
            return Page((), "", gap)
        if left[0] != here:
            inner = ""  # that parent is gone; start with the next one
        page = self._fetch_one(unit.scope, left[0], inner)
        if page.next_token:
            following = f"{left[0]}|{page.next_token}"
        else:
            following = f"{left[1]}|" if len(left) > 1 else ""
        return Page(page.assets, following, "; ".join(g for g in (gap, page.gap) if g))

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        if self._spec.over:
            return self._fetch_nested(unit, token, read_time)
        return self._fetch_one(unit.scope.removesuffix("#self"), "", token)

    def _fetch_one(self, scope: str, over: str, token: str) -> Page:
        spec = self._spec
        form = spec.form.format(
            id=scope.split("/", 1)[-1],
            over=over,
            scope=quote(scope, safe="") if spec.form is _DENY_FORM else scope,
        )
        fixed = {key: value.format(id=scope.split("/", 1)[-1]) for key, value in spec.fixed}
        params: dict[str, Any] = {spec.parent: form, **dict(spec.extra), **fixed}
        if spec.page_size:
            params[spec.page_size] = 500 if spec.api == "compute.v1" else 100
        if token:
            params["pageToken"] = token
        if spec.content == IAM_POLICY:
            params["body"] = _V3
        answer = self._google.call(spec.api, spec.method, **params)
        gaps = _gaps(answer, spec.gap_fields)
        return Page(
            tuple(self._asset(scope, raw) for raw in self._items(answer, scope, gaps)),
            str(answer.get("nextPageToken", "")),
            _say(gaps),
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
            name = spec.name.format_map(
                {"projectId": "", "accessId": "", "host": "", **raw, "scope": scope}
            )
        data = {k: v for k, v in raw.items() if k != "name"} if not spec.items else raw
        project = scope if scope.startswith("projects/") else ""
        kind = spec.data_type
        if spec.content == NAMES:
            kind, data = f"{raw.get('config', {}).get('name', '')}/(enabled API)", {}
        return Asset(name, kind, project, (scope,), data)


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
                gaps += [_say(g) for g in (_gaps(answer, ("unreachable",)),) if g]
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
            policy = self._google.call(_CRM, "projects.getIamPolicy", resource=unit.scope, body=_V3)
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
        node = self._google.call(_CRM, f"{kind}.get", name=unit.scope)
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
        node = self._google.call(_CRM, "organizations.get", name=unit.scope)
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


def all_routes(google: Caller) -> Sequence[Route]:
    return [
        InventoryRoute(google),
        *(DirectRoute(google, spec) for spec in DIRECT),
        ProjectIamRoute(google),
        AncestryRoute(google),
        OrganizationRoute(google),
        GroupRoute(google),
        PredefinedRoleRoute(google),
    ]

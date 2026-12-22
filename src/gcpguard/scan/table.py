"""Every way to read data without Asset Inventory, as one table.

`complete` says why a listing shows everything there is in a project. It is only set when
Google's description of the method supports it. Without it the data stays partial, and a check
can never say PASS about resources that may be missing.
"""

from dataclasses import dataclass
from typing import Final

from gcpguard.scan.hierarchy import FOLDER, HIERARCHY, PROJECT

RESOURCE, IAM_POLICY, NAMES = "RESOURCE", "IAM_POLICY", "NAMES"
ACCESS_POLICY = "ACCESS_POLICY"
CRM = "cloudresourcemanager.v3"
V3 = {"options": {"requestedPolicyVersion": 3}}


@dataclass(frozen=True, slots=True)
class Step:
    """First list these, then ask for each. Steps can follow each other."""

    method: str
    parent: str  # the parameter that names the owner
    items: str
    form: str = "{name}"  # how one item is named in the next question
    api: str = ""  # when the list comes from another service
    value: str = "{above}"  # {pid} is the project ID
    size: str = "pageSize"
    plus: tuple[str, ...] = ()  # places that the list leaves out
    never: str = ""  # a place in the list that this resource cannot be in


@dataclass(frozen=True, slots=True)
class Detail:
    """Read each item again, because the listing leaves fields out."""

    method: str
    params: tuple[tuple[str, str], ...] = (("name", "{name}"),)


@dataclass(frozen=True, slots=True)
class Direct:
    """One data type in one service's own API."""

    data_type: str
    api: str
    method: str
    parent: str  # the parameter that names the scope
    form: str  # how the scope is written; {pid} is the bare project ID
    items: str  # empty when the answer is the one item itself
    content: str = RESOURCE
    page_size: str = ""
    gap_fields: tuple[str, ...] = ()
    name: str = "{name}"
    primary: bool = False  # Asset Inventory does not have this data at all
    scopes: tuple[str, ...] = ("projects",)
    get: Detail | None = None
    get_regional: Detail | None = None  # for items that live in a region
    extra: tuple[tuple[str, str], ...] = ()
    fixed: tuple[tuple[str, str], ...] = ()  # like extra, but filled in like form
    over: tuple[Step, ...] = ()
    complete: str = ""  # why nothing can be missing
    regional: bool = False  # ask the service's own address in every region
    sees_only: str = ""  # Google leaves out what the account lacks this permission for
    permission: str = ""  # what the scanner needs for it, separated by blanks


# Reasons for `complete`, in the words of Google's descriptions.
_GLOBAL = "one list for the whole project, wherever the resource lives"
_EVERYWHERE = "the location - means all locations, and places that do not answer are named"
_AGGREGATED = "an aggregated list covers every region and zone, and names those that do not answer"
_EACH = "asked in every location that the service itself lists for this project"
_NODE = "one list of what is set on this very node"
_PARENTS = "asked for every parent, and the list of parents is complete"
_SINGLE = "there is exactly one of these in a project"

_ANY = ("projects", "folders", "organizations")
_LOCATION = "{scope}/locations/{locationId}"
_LOCATIONS = Step("projects.locations.list", "name", "locations", _LOCATION)
_BUILD_LOCATIONS = Step(
    "projects.locations.list", "name", "locations", _LOCATION, api="cloudbuild.v2",
    plus=("{scope}/locations/global",),
)  # fmt: skip


_POOL_LOCATIONS = Step(
    "projects.locations.list", "name", "locations", _LOCATION, api="cloudbuild.v2",
    never="{scope}/locations/global",
)  # fmt: skip


def _regions(form: str) -> Step:
    return Step(
        "regions.list", "project", "items", form, api="compute.v1", value="{pid}",
        size="maxResults",
    )  # fmt: skip


def _compute(kind: str, collection: str, *, everywhere: bool = True) -> Direct:
    return Direct(
        f"compute.googleapis.com/{kind}",
        "compute.v1",
        f"{collection}.{'aggregatedList' if everywhere else 'list'}",
        "project",
        "{pid}",
        "items",
        page_size="maxResults",
        gap_fields=("unreachables",) if everywhere and collection != "instanceTemplates" else (),
        complete=_AGGREGATED if everywhere else _GLOBAL,
        permission=f"compute.{collection}.list",
    )


def _located(
    data_type: str, api: str, items: str, *, wildcard: bool = False, reports: bool = True,
    method: str = "", over: tuple[Step, ...] = (_LOCATIONS,), complete: str = "",
    permission: str = "",
) -> Direct:  # fmt: skip
    """A resource below projects/p/locations/l, the most common shape."""
    service = data_type.split("/", 1)[0]
    return Direct(
        data_type, api, method or f"projects.locations.{items}.list", "parent",
        "{scope}/locations/-" if wildcard else "{over}", items, page_size="pageSize",
        gap_fields=("unreachable",) if reports else (), name=f"//{service}/{{name}}",
        over=() if wildcard else over,
        complete=complete or (_EVERYWHERE if wildcard else _EACH),
        permission=permission or f"{service.split('.', 1)[0]}.{items}.list",
    )  # fmt: skip


_DENY_FORM: Final = "policies/cloudresourcemanager.googleapis.com%2F{quoted}/denypolicies"
_IAM_NAME = "//iam.googleapis.com/{name}"
# Google leaves "projects/" out of Cloud Run's names, so they are put together from the region.
_RUN_REGIONS = (Step("projects.locations.list", "name", "locations", _LOCATION, api="run.v1"),)
_ACCESS = Step("accessPolicies.list", "parent", "accessPolicies")


def _bindings(kind: str) -> Direct:
    return Direct(
        "iam.googleapis.com/PolicyBinding", "iam.v3", f"{kind}.locations.policyBindings.list",
        "parent", "{scope}/locations/global", "policyBindings", page_size="pageSize",
        scopes=(kind,), name=_IAM_NAME, permission="iam.policybindings.list",
        complete=_NODE,  # Google keeps a binding at the node closest to its target
    )  # fmt: skip


def _per_node(data_type: str, api: str, kind: str, path: str, items: str, **more: str) -> Direct:
    return Direct(
        data_type, api, f"{kind}.{path}.list", "parent", "{scope}" + more.get("place", ""), items,
        page_size="pageSize", scopes=(kind,), name=f"//{data_type.split('/', 1)[0]}/{{name}}",
        complete=_NODE, permission=more["permission"],
    )  # fmt: skip


DIRECT: tuple[Direct, ...] = (
    Direct(FOLDER, CRM, "folders.list", "parent", "{scope}", "folders", HIERARCHY, "pageSize",
           primary=True, scopes=("folders", "organizations"),
           permission="resourcemanager.folders.list"),
    Direct(PROJECT, CRM, "projects.list", "parent", "{scope}", "projects", HIERARCHY, "pageSize",
           primary=True, scopes=("folders", "organizations"),
           permission="resourcemanager.projects.list"),
    Direct("*", CRM, "folders.getIamPolicy", "resource", "{scope}", "", IAM_POLICY,
           scopes=("folders",), permission="resourcemanager.folders.getIamPolicy"),
    Direct("*", CRM, "organizations.getIamPolicy", "resource", "{scope}", "", IAM_POLICY,
           scopes=("organizations",), permission="resourcemanager.organizations.getIamPolicy"),
    Direct("*", "serviceusage.v1", "services.list", "parent", "{scope}", "services", NAMES,
           "pageSize", name="//{scope}/services/{name}", extra=(("filter", "state:ENABLED"),),
           permission="serviceusage.services.list"),
    # --- access
    Direct("iam.googleapis.com/PolicyV2", "iam.v2", "policies.listPolicies", "parent", _DENY_FORM,
           "policies", page_size="pageSize", scopes=_ANY, get=Detail("policies.get"),
           name=_IAM_NAME, complete=_NODE, permission="iam.denypolicies.list iam.denypolicies.get"),
    *(_bindings(kind) for kind in _ANY),
    *(Direct("iam.googleapis.com/Role", "iam.v1", f"{kind}.roles.list", "parent", "{scope}",
             "roles", page_size="pageSize", name=_IAM_NAME, scopes=(kind,),
             extra=(("view", "FULL"),), complete=_NODE, permission="iam.roles.list")
      for kind in ("projects", "organizations")),
    Direct("iam.googleapis.com/ServiceAccount", "iam.v1", "projects.serviceAccounts.list", "name",
           "{scope}", "accounts", page_size="pageSize", name=_IAM_NAME, complete=_GLOBAL,
           permission="iam.serviceAccounts.list"),
    Direct("iam.googleapis.com/ServiceAccountKey", "iam.v1", "projects.serviceAccounts.keys.list",
           "name", "{over}", "keys", name=_IAM_NAME, complete=_PARENTS,
           over=(Step("projects.serviceAccounts.list", "name", "accounts"),),
           permission="iam.serviceAccountKeys.list"),
    *(_per_node("orgpolicy.googleapis.com/Policy", "orgpolicy.v2", kind, "policies", "policies",
                permission="orgpolicy.policies.list") for kind in _ANY),
    *(Direct(f"identity.accesscontextmanager.googleapis.com/{kind}", "accesscontextmanager.v1",
             f"accessPolicies.{items}.list", "parent", "{over}", items, ACCESS_POLICY, "pageSize",
             name="//accesscontextmanager.googleapis.com/{name}", scopes=("organizations",),
             over=(_ACCESS,), complete=_PARENTS,
             permission=f"accesscontextmanager.{items}.list")
      for kind, items in (("AccessLevel", "accessLevels"),
                          ("ServicePerimeter", "servicePerimeters"))),
    # --- containers and code
    Direct("container.googleapis.com/Cluster", "container.v1", "projects.locations.clusters.list",
           "parent", "{scope}/locations/-", "clusters", gap_fields=("missingZones",),
           complete=_EVERYWHERE, permission="container.clusters.list"),
    _located("run.googleapis.com/Service", "run.v2", "services", over=_RUN_REGIONS),
    _located("run.googleapis.com/Job", "run.v2", "jobs", over=_RUN_REGIONS, reports=False),
    _located("cloudfunctions.googleapis.com/Function", "cloudfunctions.v2", "functions",
             wildcard=True),
    Direct("cloudbuild.googleapis.com/BuildTrigger", "cloudbuild.v1",
           "projects.locations.triggers.list", "parent", "{over}", "triggers",
           page_size="pageSize", name="//cloudbuild.googleapis.com/{over}/triggers/{id}",
           fixed=(("projectId", "{pid}"),), over=(_BUILD_LOCATIONS,),
           permission="cloudbuild.builds.list"),
    Direct("cloudbuild.googleapis.com/WorkerPool", "cloudbuild.v1",
           "projects.locations.workerPools.list", "parent", "{over}", "workerPools",
           page_size="pageSize", name="//cloudbuild.googleapis.com/{name}",
           over=(_POOL_LOCATIONS,), permission="cloudbuild.workerpools.list"),
    _located("artifactregistry.googleapis.com/Repository", "artifactregistry.v1", "repositories",
             reports=False),
    Direct("binaryauthorization.googleapis.com/Policy", "binaryauthorization.v1",
           "projects.getPolicy", "name", "{scope}/policy", "", complete=_SINGLE,
           name="//binaryauthorization.googleapis.com/{name}",
           permission="binaryauthorization.policy.get"),
    Direct("appengine.googleapis.com/Version", "appengine.v1", "apps.services.versions.list",
           "servicesId", "{over}", "versions", page_size="pageSize", extra=(("view", "FULL"),),
           name="//appengine.googleapis.com/{name}", fixed=(("appsId", "{pid}"),),
           over=(Step("apps.services.list", "appsId", "services", "{id}", value="{pid}"),),
           complete=_PARENTS, permission="appengine.versions.list"),
    _located("cloudscheduler.googleapis.com/Job", "cloudscheduler.v1", "jobs", reports=False),
    # --- data
    Direct("storage.googleapis.com/Bucket", "storage.v1", "buckets.list", "project", "{pid}",
           "items", page_size="maxResults", gap_fields=("unreachable",),
           name="//storage.googleapis.com/{name}", complete=_GLOBAL,
           permission="storage.buckets.list"),
    Direct("storage.googleapis.com/HmacKey", "storage.v1", "projects.hmacKeys.list", "projectId",
           "{pid}", "items", page_size="maxResults", primary=True,
           name="//storage.googleapis.com/projects/{projectId}/hmacKeys/{accessId}",
           permission="storage.hmacKeys.list"),
    Direct("sqladmin.googleapis.com/Instance", "sqladmin.v1", "instances.list", "project",
           "{pid}", "items", page_size="maxResults", gap_fields=("warnings",),
           name="//cloudsql.googleapis.com/projects/{project}/instances/{name}",
           complete=_GLOBAL, permission="cloudsql.instances.list"),
    Direct("sqladmin.googleapis.com/User", "sqladmin.v1", "users.list", "instance", "{over}",
           "items", name="//cloudsql.googleapis.com/projects/{project}/instances/{instance}"
           "/users/{name}@{host}", primary=True, fixed=(("project", "{pid}"),),
           over=(Step("instances.list", "project", "items", value="{pid}",
                      size="maxResults"),), permission="cloudsql.users.list"),
    Direct("bigquery.googleapis.com/Dataset", "bigquery.v2", "datasets.list", "projectId",
           "{pid}", "datasets", page_size="maxResults", gap_fields=("unreachable",),
           extra=(("all", "true"),),
           name="//bigquery.googleapis.com/projects/{datasetReference[projectId]}"
           "/datasets/{datasetReference[datasetId]}",
           get=Detail("datasets.get", (("projectId", "{datasetReference[projectId]}"),
                                       ("datasetId", "{datasetReference[datasetId]}"))),
           complete=_GLOBAL, sees_only="bigquery.datasets.get",
           permission="bigquery.datasets.get"),
    Direct("bigtableadmin.googleapis.com/Table", "bigtableadmin.v2",
           "projects.instances.tables.list", "parent", "{over}", "tables", page_size="pageSize",
           name="//bigtable.googleapis.com/{name}", complete=_PARENTS,
           over=(Step("projects.instances.list", "parent", "instances", size="",
                      value="projects/{pid}"),),
           get=Detail("projects.instances.tables.get", (("name", "{name}"), ("view", "=FULL"))),
           permission="bigtable.tables.list bigtable.tables.get"),
    Direct("spanner.googleapis.com/Instance", "spanner.v1", "projects.instances.list", "parent",
           "{scope}", "instances", page_size="pageSize", gap_fields=("unreachable",),
           name="//spanner.googleapis.com/{name}", complete=_GLOBAL,
           permission="spanner.instances.list"),
    Direct("spanner.googleapis.com/Database", "spanner.v1", "projects.instances.databases.list",
           "parent", "{over}", "databases", page_size="pageSize",
           name="//spanner.googleapis.com/{name}", complete=_PARENTS,
           over=(Step("projects.instances.list", "parent", "instances"),),
           permission="spanner.databases.list"),
    Direct("firestore.googleapis.com/Database", "firestore.v1", "projects.databases.list",
           "parent", "{scope}", "databases", gap_fields=("unreachable",),
           name="//firestore.googleapis.com/{name}", complete=_GLOBAL,
           permission="datastore.databases.list"),
    Direct("firebaserules.googleapis.com/Release", "firebaserules.v1", "projects.releases.list",
           "name", "{scope}", "releases", page_size="pageSize",
           name="//firebaserules.googleapis.com/{name}", complete=_GLOBAL,
           permission="firebaserules.releases.list"),
    # Old rules stay in the list for ever. Only those in use matter, and releases name them.
    Direct("firebaserules.googleapis.com/Ruleset", "firebaserules.v1", "projects.rulesets.get",
           "name", "{over}", "", name="//firebaserules.googleapis.com/{name}",
           over=(Step("projects.releases.list", "name", "releases", "{rulesetName}"),),
           complete=_PARENTS, permission="firebaserules.rulesets.get"),
    _located("alloydb.googleapis.com/Cluster", "alloydb.v1", "clusters", wildcard=True),
    Direct("alloydb.googleapis.com/Instance", "alloydb.v1",
           "projects.locations.clusters.instances.list", "parent",
           "{scope}/locations/-/clusters/-", "instances", page_size="pageSize",
           gap_fields=("unreachable",), name="//alloydb.googleapis.com/{name}",
           complete=_EVERYWHERE, permission="alloydb.instances.list"),
    _located("redis.googleapis.com/Instance", "redis.v1", "instances", wildcard=True),
    _located("redis.googleapis.com/Cluster", "redis.v1", "clusters", wildcard=True),
    _located("memorystore.googleapis.com/Instance", "memorystore.v1", "instances", wildcard=True),
    _located("file.googleapis.com/Instance", "file.v1", "instances", wildcard=True),
    _located("looker.googleapis.com/Instance", "looker.v1", "instances"),
    Direct("dataproc.googleapis.com/Cluster", "dataproc.v1", "projects.regions.clusters.list",
           "region", "{over}", "clusters", page_size="pageSize", fixed=(("projectId", "{pid}"),),
           name="//dataproc.googleapis.com/projects/{projectId}/regions/{over}/clusters"
           "/{clusterName}", over=(_regions("{name}"),), permission="dataproc.clusters.list"),
    Direct("dataflow.googleapis.com/Job", "dataflow.v1b3", "projects.jobs.aggregated",
           "projectId", "{pid}", "jobs", page_size="pageSize", gap_fields=("failedLocation",),
           extra=(("filter", "ACTIVE"),),  # ended jobs are not judged
           name="//dataflow.googleapis.com/projects/{projectId}/locations/{location}/jobs/{id}",
           get=Detail("projects.locations.jobs.get", (
               ("projectId", "{projectId}"), ("location", "{location}"), ("jobId", "{id}"),
               ("view", "=JOB_VIEW_ALL"))),
           complete=_AGGREGATED, permission="dataflow.jobs.list dataflow.jobs.get"),
    Direct("composer.googleapis.com/Environment", "composer.v1",
           "projects.locations.environments.list", "parent", "{over}", "environments",
           page_size="pageSize", name="//composer.googleapis.com/{name}",
           over=(_regions("{scope}/locations/{name}"),), permission="composer.environments.list"),
    # --- secrets, keys and certificates
    Direct("secretmanager.googleapis.com/Secret", "secretmanager.v1", "projects.secrets.list",
           "parent", "{scope}", "secrets", page_size="pageSize",
           name="//secretmanager.googleapis.com/{name}", permission="secretmanager.secrets.list"),
    Direct("cloudkms.googleapis.com/CryptoKey", "cloudkms.v1",
           "projects.locations.keyRings.cryptoKeys.list", "parent", "{over}", "cryptoKeys",
           page_size="pageSize", name="//cloudkms.googleapis.com/{name}", complete=_PARENTS,
           over=(_LOCATIONS, Step("projects.locations.keyRings.list", "parent", "keyRings")),
           permission="cloudkms.cryptoKeys.list"),
    _located("certificatemanager.googleapis.com/Certificate", "certificatemanager.v1",
             "certificates", permission="certificatemanager.certs.list"),
    _located("privateca.googleapis.com/CaPool", "privateca.v1", "caPools"),
    # --- messages, names and logs
    Direct("pubsub.googleapis.com/Subscription", "pubsub.v1", "projects.subscriptions.list",
           "project", "{scope}", "subscriptions", page_size="pageSize", complete=_GLOBAL,
           name="//pubsub.googleapis.com/{name}", permission="pubsub.subscriptions.list"),
    Direct("dns.googleapis.com/ManagedZone", "dns.v1", "managedZones.list", "project", "{pid}",
           "managedZones", page_size="maxResults", complete=_GLOBAL,
           name="//dns.googleapis.com/{scope}/managedZones/{id}",
           permission="dns.managedZones.list"),
    Direct("dns.googleapis.com/ResourceRecordSet", "dns.v1", "resourceRecordSets.list",
           "managedZone", "{over}", "rrsets", page_size="maxResults",
           name="//dns.googleapis.com/{scope}/managedZones/{over}/rrsets/{name}/{type}",
           fixed=(("project", "{pid}"),), complete=_PARENTS,
           over=(Step("managedZones.list", "project", "managedZones", value="{pid}",
                      size="maxResults"),), permission="dns.resourceRecordSets.list"),
    Direct("logging.googleapis.com/LogSink", "logging.v2", "sinks.list", "parent", "{scope}",
           "sinks", page_size="pageSize", scopes=_ANY, complete=_NODE,
           name="//logging.googleapis.com/{scope}/sinks/{name}", permission="logging.sinks.list"),
    *(_per_node("logging.googleapis.com/LogBucket", "logging.v2", kind, "locations.buckets",
                "buckets", place="/locations/-", permission="logging.buckets.list")
      for kind in _ANY),
    # --- tools for people
    _located("notebooks.googleapis.com/Instance", "notebooks.v2", "instances"),
    Direct("workstations.googleapis.com/WorkstationConfig", "workstations.v1",
           "projects.locations.workstationClusters.workstationConfigs.list", "parent", "{over}",
           "workstationConfigs", page_size="pageSize", gap_fields=("unreachable",),
           name="//workstations.googleapis.com/{name}", complete=_PARENTS,
           over=(_LOCATIONS, Step("projects.locations.workstationClusters.list", "parent",
                                  "workstationClusters")),
           permission="workstations.workstationConfigs.list"),
    *(Direct(f"aiplatform.googleapis.com/{kind}", "aiplatform.v1",
             f"projects.locations.{items}.list", "parent", "{scope}/locations/{over}", items,
             page_size="pageSize", name="//aiplatform.googleapis.com/{name}", regional=True,
             permission=f"aiplatform.{items}.list")
      for kind, items in (("CustomJob", "customJobs"),
                          ("NotebookRuntimeTemplate", "notebookRuntimeTemplates"))),
    # --- Compute Engine
    Direct("compute.googleapis.com/Project", "compute.v1", "projects.get", "project", "{pid}",
           "", complete=_SINGLE, permission="compute.projects.get"),
    _compute("Firewall", "firewalls", everywhere=False),
    _compute("Network", "networks", everywhere=False),
    _compute("Instance", "instances"),
    _compute("InstanceTemplate", "instanceTemplates"),
    _compute("Subnetwork", "subnetworks"),
    _compute("SslPolicy", "sslPolicies"),
    _compute("SslCertificate", "sslCertificates"),
    _compute("TargetHttpProxy", "targetHttpProxies"),
    _compute("TargetHttpsProxy", "targetHttpsProxies"),
    _compute("UrlMap", "urlMaps"),
    _compute("BackendService", "backendServices"),
    _compute("Router", "routers"),
    _compute("VpnTunnel", "vpnTunnels"),
    _compute("PacketMirroring", "packetMirrorings"),
    Direct("compute.googleapis.com/FirewallPolicy", "compute.v1",
           "networkFirewallPolicies.aggregatedList", "project", "{pid}", "items",
           page_size="maxResults", gap_fields=("unreachables",),
           get=Detail("networkFirewallPolicies.get", (
               ("project", "{pid}"), ("firewallPolicy", "{name}"))),
           get_regional=Detail("regionNetworkFirewallPolicies.get", (
               ("project", "{pid}"), ("region", "{region_name}"),
               ("firewallPolicy", "{name}"))),
           complete=_AGGREGATED,
           permission="compute.firewallPolicies.list compute.firewallPolicies.get"),
    Direct("compute.googleapis.com/FirewallPolicy", "compute.v1", "firewallPolicies.list",
           "parentId", "{scope}", "items", page_size="maxResults",
           scopes=("folders", "organizations"),
           get=Detail("firewallPolicies.get", (("firewallPolicy", "{name}"),)),
           complete=_NODE, permission="compute.firewallPolicies.list compute.firewallPolicies.get"),
)  # fmt: skip

NOT_IN_INVENTORY = frozenset(spec.data_type for spec in DIRECT if spec.primary) - {FOLDER, PROJECT}


@dataclass(frozen=True, slots=True)
class Grants:
    """A kind of resource whose own access policy is read, one by one."""

    words: str
    listing: Direct
    method: str
    resource: str = "resource"
    version: str = "options_requestedPolicyVersion"


def _listing(data_type: str) -> Direct:
    return next(s for s in DIRECT if s.data_type == data_type and "projects" in s.scopes)


_TOPICS = Direct(
    "pubsub.googleapis.com/Topic", "pubsub.v1", "projects.topics.list", "project", "{scope}",
    "topics", page_size="pageSize", name="//pubsub.googleapis.com/{name}", complete=_GLOBAL,
    permission="pubsub.topics.list",
)  # fmt: skip
_KEY_RINGS = Direct(
    "cloudkms.googleapis.com/KeyRing", "cloudkms.v1", "projects.locations.keyRings.list",
    "parent", "{over}", "keyRings", page_size="pageSize", complete=_EACH,
    name="//cloudkms.googleapis.com/{name}", over=(_LOCATIONS,),
    permission="cloudkms.keyRings.list",
)  # fmt: skip

GRANTS: tuple[Grants, ...] = (
    Grants("service accounts", _listing("iam.googleapis.com/ServiceAccount"),
           "projects.serviceAccounts.getIamPolicy"),
    Grants("buckets", _listing("storage.googleapis.com/Bucket"), "buckets.getIamPolicy", "bucket",
           "optionsRequestedPolicyVersion"),
    Grants("Cloud Run services", _listing("run.googleapis.com/Service"),
           "projects.locations.services.getIamPolicy"),
    Grants("functions", _listing("cloudfunctions.googleapis.com/Function"),
           "projects.locations.functions.getIamPolicy"),
    Grants("secrets", _listing("secretmanager.googleapis.com/Secret"),
           "projects.secrets.getIamPolicy"),
    Grants("topics", _TOPICS, "projects.topics.getIamPolicy"),
    Grants("subscriptions", _listing("pubsub.googleapis.com/Subscription"),
           "projects.subscriptions.getIamPolicy"),
    Grants("key rings", _KEY_RINGS, "projects.locations.keyRings.getIamPolicy"),
    Grants("keys", _listing("cloudkms.googleapis.com/CryptoKey"),
           "projects.locations.keyRings.cryptoKeys.getIamPolicy"),
    Grants("repositories", _listing("artifactregistry.googleapis.com/Repository"),
           "projects.locations.repositories.getIamPolicy"),
)  # fmt: skip

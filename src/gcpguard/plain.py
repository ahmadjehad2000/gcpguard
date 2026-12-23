"""Google's internal names in words that a person knows. The technical ones stay in the log."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

DATA: dict[str, str] = {
    "aiplatform.googleapis.com/CustomJob": "Vertex AI training jobs",
    "aiplatform.googleapis.com/NotebookRuntimeTemplate": "Colab notebook templates",
    "alloydb.googleapis.com/Cluster": "AlloyDB clusters",
    "alloydb.googleapis.com/Instance": "AlloyDB instances",
    "appengine.googleapis.com/Version": "App Engine versions",
    "artifactregistry.googleapis.com/Repository": "Artifact Registry repositories",
    "bigquery.googleapis.com/Dataset": "BigQuery datasets",
    "bigtableadmin.googleapis.com/Table": "Bigtable tables",
    "binaryauthorization.googleapis.com/Policy": "Policy for container images",
    "certificatemanager.googleapis.com/Certificate": "Certificate Manager certificates",
    "cloudbuild.googleapis.com/BuildTrigger": "Cloud Build triggers",
    "cloudbuild.googleapis.com/WorkerPool": "Cloud Build workers",
    "cloudfunctions.googleapis.com/Function": "Cloud Functions",
    "cloudkms.googleapis.com/CryptoKey": "Encryption keys",
    "cloudresourcemanager.googleapis.com/Folder": "List of folders",
    "cloudresourcemanager.googleapis.com/Node": "Place in the organization",
    "cloudresourcemanager.googleapis.com/Project": "List of projects",
    "cloudscheduler.googleapis.com/Job": "Scheduled jobs",
    "composer.googleapis.com/Environment": "Composer environments",
    "compute.googleapis.com/BackendService": "Load balancer backends",
    "compute.googleapis.com/Firewall": "Firewall rules",
    "compute.googleapis.com/FirewallPolicy": "Firewall policies",
    "compute.googleapis.com/Instance": "Virtual machines",
    "compute.googleapis.com/InstanceTemplate": "Templates for virtual machines",
    "compute.googleapis.com/Network": "VPC networks",
    "compute.googleapis.com/PacketMirroring": "Copies of network traffic",
    "compute.googleapis.com/Project": "Compute Engine project settings",
    "compute.googleapis.com/Router": "Cloud routers and NAT",
    "compute.googleapis.com/SslCertificate": "Load balancer certificates",
    "compute.googleapis.com/SslPolicy": "Load balancer encryption rules",
    "compute.googleapis.com/Subnetwork": "Subnetworks",
    "compute.googleapis.com/TargetHttpProxy": "Load balancers for HTTP",
    "compute.googleapis.com/TargetHttpsProxy": "Load balancers for HTTPS",
    "compute.googleapis.com/UrlMap": "Load balancer routes",
    "compute.googleapis.com/VpnTunnel": "VPN tunnels",
    "container.googleapis.com/Cluster": "Kubernetes clusters",
    "dataflow.googleapis.com/Job": "Dataflow jobs",
    "dataproc.googleapis.com/Cluster": "Dataproc clusters",
    "dns.googleapis.com/ManagedZone": "DNS zones",
    "dns.googleapis.com/ResourceRecordSet": "DNS records",
    "file.googleapis.com/Instance": "Filestore file shares",
    "firebaserules.googleapis.com/Release": "Active Firebase rules",
    "firebaserules.googleapis.com/Ruleset": "Text of the Firebase rules",
    "firestore.googleapis.com/Database": "Firestore databases",
    "iam.googleapis.com/PolicyBinding": "Limits on what people can reach",
    "iam.googleapis.com/PolicyV2": "Deny rules for access",
    "iam.googleapis.com/Role": "Custom roles",
    "iam.googleapis.com/ServiceAccount": "Service accounts",
    "iam.googleapis.com/ServiceAccountKey": "Service account keys",
    "identity.accesscontextmanager.googleapis.com/AccessLevel": "Access levels",
    "identity.accesscontextmanager.googleapis.com/ServicePerimeter": "Service perimeters",
    "logging.googleapis.com/LogBucket": "Log storage",
    "logging.googleapis.com/LogSink": "Log exports",
    "looker.googleapis.com/Instance": "Looker instances",
    "memorystore.googleapis.com/Instance": "Valkey instances",
    "notebooks.googleapis.com/Instance": "Workbench notebooks",
    "orgpolicy.googleapis.com/Policy": "Organization policies",
    "privateca.googleapis.com/CaPool": "Private certificate authorities",
    "pubsub.googleapis.com/Subscription": "Pub/Sub subscriptions",
    "rbac.authorization.k8s.io/ClusterRoleBinding": "Kubernetes roles for whole clusters",
    "rbac.authorization.k8s.io/RoleBinding": "Kubernetes roles",
    "redis.googleapis.com/Cluster": "Redis clusters",
    "redis.googleapis.com/Instance": "Redis instances",
    "run.googleapis.com/Job": "Cloud Run jobs",
    "run.googleapis.com/Service": "Cloud Run services",
    "secretmanager.googleapis.com/Secret": "Secrets in Secret Manager",
    "spanner.googleapis.com/Database": "Spanner databases",
    "spanner.googleapis.com/Instance": "Spanner instances",
    "sqladmin.googleapis.com/Instance": "Cloud SQL databases",
    "sqladmin.googleapis.com/User": "Cloud SQL users",
    "storage.googleapis.com/Bucket": "Storage buckets",
    "storage.googleapis.com/HmacKey": "Storage access keys",
    "workstations.googleapis.com/WorkstationConfig": "Cloud Workstations",
}
# The same kind of data can be asked for in different ways. These say more than its type.
_CONTENT = {
    "IAM_POLICY": "Who has access",
    "NAMES": "Which services and resources exist",
    "MEMBERS": "Members of a group",
    "PREDEFINED": "Google's own roles",
    "ORGANIZATION": "About the organization",
}
ROLES = {
    "roles/cloudasset.viewer": "Cloud Asset Viewer",
    "roles/firebaserules.viewer": "Firebase Rules Viewer",
    "roles/iam.denyReviewer": "Deny Reviewer",
    "roles/iam.securityReviewer": "Security Reviewer",
    "roles/viewer": "Viewer",
}
# Starts of the texts that scan/errors.py makes.
_REASONS = {
    "permission denied": "your account may not read this",
    "API not available": "the service is switched off",
    "blocked by a security policy": "a security policy blocks it",
    "rate limit": "Google asked for a pause",
    "temporary": "Google did not answer",
    "sign-in expired": "the sign-in has ended",
}
_WHERE = re.compile(
    r"^(\S+) in ((?:projects|folders|organizations)/\S+|group:\S+|google): (.+)$", re.S
)
_OFF = re.compile(r"^(\S+)\.googleapis\.com is switched off in (\S+?), (.+)$", re.S)
_REROUTE = re.compile(r"^(inventory|direct:\S+|\S+): (.+); next: (.+)$", re.S)


def data_name(data_type: str, content: str = "") -> str:
    if content in _CONTENT:
        return _CONTENT[content]
    if data_type == "*":
        return _CONTENT["IAM_POLICY"]
    return DATA.get(data_type, data_type)


def place_name(scope: str, names: Mapping[str, str]) -> str:
    """A project by its ID, and an organization by its domain, as far as they are known."""
    node = scope.removesuffix("#self").removesuffix("#hidden")
    if node == "google":
        return "Google"
    kind, _, name = node.partition("/")
    if node.startswith("group:"):
        return node.removeprefix("group:")
    known = names.get(node, "")
    if kind == "projects":
        return known or f"project {name}"
    return f"the {kind.removesuffix('s')} {known or name}" if name else node


def reason(text: str) -> str:
    """Why something was refused. The code in brackets is for the log."""
    for start, words in _REASONS.items():
        if text.startswith(start):
            return "billing is off there" if "BILLING_DISABLED" in text else words
    return text


def gap(text: str, names: Mapping[str, str]) -> str:
    """What is missing, as it is stored with a scan, in words."""
    if match := _WHERE.match(text):
        return f"{data_name(match[1])} in {place_name(match[2], names)}: {reason(match[3])}"
    if match := _OFF.match(text):
        return (
            f"{service_name(match[1])} is switched off in {place_name(match[2], names)}, {match[3]}"
        )
    return text


_SERVICES = {
    "aiplatform": "Vertex AI", "alloydb": "AlloyDB", "appengine": "App Engine",
    "artifactregistry": "Artifact Registry", "bigquery": "BigQuery", "bigtableadmin": "Bigtable",
    "binaryauthorization": "Binary Authorization", "certificatemanager": "Certificate Manager",
    "cloudbuild": "Cloud Build", "cloudfunctions": "Cloud Functions", "cloudkms": "Cloud KMS",
    "cloudscheduler": "Cloud Scheduler", "composer": "Composer", "compute": "Compute Engine",
    "container": "Kubernetes Engine", "dataflow": "Dataflow", "dataproc": "Dataproc",
    "dns": "Cloud DNS", "file": "Filestore", "firebaserules": "Firebase rules",
    "firestore": "Firestore", "looker": "Looker", "memorystore": "Memorystore",
    "notebooks": "Workbench", "privateca": "Certificate Authority Service", "pubsub": "Pub/Sub",
    "redis": "Memorystore for Redis", "run": "Cloud Run", "secretmanager": "Secret Manager",
    "spanner": "Spanner", "sqladmin": "Cloud SQL", "workstations": "Cloud Workstations",
}  # fmt: skip


def service_name(api: str) -> str:
    return _SERVICES.get(api, f"{api}.googleapis.com")


# --- what happens during a scan

CLOSED, OTHER_WAY, REFUSED, OFF, WALL, PAUSE, NOTE = (
    "closed", "other way", "refused", "off", "wall", "pause", "note",
)  # fmt: skip


@dataclass(slots=True)
class Cause:
    """One reason, with everything that it touched."""

    kind: str
    scope: str
    why: str
    data: dict[str, None] = field(default_factory=dict)
    times: int = 0

    @property
    def words(self) -> str:
        return {REFUSED: "Not readable", OFF: "Service switched off", WALL: "Blocked",
                OTHER_WAY: "Read another way"}.get(self.kind, "")  # fmt: skip

    def title(self, names: Mapping[str, str]) -> str:
        where = place_name(self.scope, names) if self.scope else ""
        if self.kind == CLOSED:
            return f"Asset Inventory is closed in {where}, so each service is asked itself"
        if self.kind == PAUSE:
            return f"Short pause, {self.times} times" if self.times > 1 else "Short pause"
        if self.kind == NOTE:
            return self.why
        if len(self.data) == 1:
            return f"{self.words}: {next(iter(self.data))} in {where}"
        return f"{self.words} in {where} ({len(self.data)})"

    @property
    def meaning(self) -> str:
        """What it means for the result, and whether anybody has to do something."""
        return {
            CLOSED: "Nothing is lost and nothing has to be done. It only takes a little longer.",
            OTHER_WAY: "Nothing has to be done. The data came from another service.",
            REFUSED: "Your account has no right to read this. The answers will be unknown, never "
                     "passed. The access check before a scan has a text for your admin.",
            OFF: "The service is off, there or in the project that pays for the requests. The "
                 "answers will be unknown. An admin can switch it on, gcpguard never does.",
            WALL: "gcpguard does not try to go around a security policy. Ask its owner.",
            PAUSE: "Google limits how fast anybody may ask. gcpguard waits and goes on by itself.",
            NOTE: "",
        }[self.kind]  # fmt: skip


class Story:
    """Turns the events of a scan into one line for each cause."""

    def __init__(self) -> None:
        self.names: dict[str, str] = {}
        self._found: dict[tuple[str, str, str], Cause] = {}

    def causes(self) -> list[Cause]:
        """What needs a person comes first."""
        order = (WALL, REFUSED, OFF, OTHER_WAY, CLOSED, PAUSE, NOTE)
        return sorted(self._found.values(), key=lambda cause: order.index(cause.kind))

    def hear(self, unit: str, kind: str, text: str) -> Cause | None:
        """Returns the cause when nobody has heard of it before."""
        data_type, content, scope = [*unit.split("|", 2), "", ""][:3]
        if kind == "reroute":
            match = _REROUTE.match(text)
            if not match or match[3] == "smaller scopes":
                return None  # the end of this way is told by another event
            what, why = (CLOSED, "") if match[1] == "inventory" else (OTHER_WAY, reason(match[2]))
        elif kind == "failed":
            denied = text.startswith("permission denied")
            what = OFF if text.startswith("API not available") else REFUSED
            why = "" if denied or what == OFF else reason(text)
        elif kind == "blocked":
            what, why = WALL, ""
        elif kind == "wait":
            what, why, scope = PAUSE, "", ""
        elif kind in ("verified", "not verified"):
            what, scope = NOTE, ""
            why = "Checked: a sample of the access rights was read a second time"
            why = why if kind == "verified" else f"The second look at access did not match: {text}"
        elif kind == "restart":
            what, scope, why = (
                NOTE,
                "",
                "Something changed during the scan, so one part was read again",
            )
        else:
            return None
        where = scope.removesuffix("#self")
        new = (what, where, why) not in self._found
        cause = self._found.setdefault((what, where, why), Cause(what, where, why))
        cause.times += 1
        if data_type:
            cause.data[data_name(data_type, content)] = None
        return cause if new else None


def unit_name(unit: str, names: Mapping[str, str]) -> str:
    data_type, content, scope = [*unit.split("|", 2), "", ""][:3]
    return f"{data_name(data_type, content)} in {place_name(scope, names)}" if scope else unit


__all__ = ["DATA", "ROLES", "Cause", "Story", "data_name", "gap", "place_name", "reason",
           "service_name", "unit_name"]  # fmt: skip

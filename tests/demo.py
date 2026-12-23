"""An invented organization with a problem of every kind, for tests, screenshots and samples."""

from typing import Any

from fakecloud import FakeCloud

ORG = "organizations/100200300"
HOSTILE = "[@click=app.quit]x[/] =cmd|' /C calc'!A0 <script>alert(1)</script>"
ARABIC = "مشروع-الإنتاج"
LONG = "very-long-name-" * 60


class DemoCloud(FakeCloud):
    def _answer(self, method: str, scope: str, kind: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "organizations.get":
            return {"name": scope, "displayName": "example.test"}
        return super()._answer(method, scope, kind, params)


def bind(role: str, *members: str, condition: str = "") -> dict[str, Any]:
    made: dict[str, Any] = {"role": role, "members": list(members)}
    if condition:
        made["condition"] = {"title": "limited", "expression": condition}
    return made


SERVICES = ("cart", "checkout", "login", "mail", "prices", "search", "stock", "tax", "website")


def _busy(cloud: DemoCloud, project: str, *, earlier: bool) -> None:
    """Many resources with the same few problems, as in most real projects."""
    for number in range(1, 16):
        place = f"projects/id-503/regions/europe-west{number}/subnetworks/net-{number:02}"
        cloud.add("compute.googleapis.com/Subnetwork", project, place, purpose="PRIVATE",
                  privateIpGoogleAccess=number > 12 and not earlier)  # fmt: skip
    for name in SERVICES:
        env = [] if name == "website" else [{"name": "API_KEY", "value": "not-a-real-value"}]
        cloud.add("run.googleapis.com/Service", project,
                  f"projects/id-503/locations/europe-west1/services/{name}",
                  ingress="INGRESS_TRAFFIC_ALL",
                  template={"serviceAccount": "api@id-503.iam.gserviceaccount.com",
                            "containers": [{"env": env}]})  # fmt: skip


def demo_cloud(*, hostile: bool = True, fixed: bool = False, busy: bool = False) -> DemoCloud:
    web, data, clean = "projects/501", "projects/502", "projects/503"
    cloud = DemoCloud(
        {
            ORG: "",
            "folders/11": ORG,
            "folders/12": ORG,
            web: "folders/11",
            data: "folders/11",
            clean: "folders/12",
        },
        page=200,
    )
    build = "serviceAccount:build@id-501.iam.gserviceaccount.com"
    deploy = "serviceAccount:deploy@id-502.iam.gserviceaccount.com"
    cloud.policies = {
        ORG: {"bindings": [
            bind("roles/resourcemanager.organizationAdmin", "user:lead@example.test", deploy),
            bind("roles/viewer", "group:everyone@example.test"),
        ]},
        "folders/11": {"bindings": [bind("roles/viewer", "group:audit@example.test")]},
        "folders/12": {"bindings": [bind("roles/owner", "group:platform@example.test")]},
        web: {"bindings": [
            bind("roles/iam.serviceAccountTokenCreator", "user:contractor@outside.test"),
            bind("roles/editor", build),
        ]},
        data: {"bindings": [
            bind("roles/iam.serviceAccountTokenCreator", build),
            bind("roles/iam.serviceAccountTokenCreator", "user:night@example.test", condition="request.time.getHours() < 6"),
        ]},
        clean: {"bindings": [bind("roles/viewer", "group:audit@example.test")]},
    }  # fmt: skip
    if fixed:
        cloud.policies[data]["bindings"] = cloud.policies[data]["bindings"][1:]
    cloud.groups = {
        "platform@example.test": [_person("mia"), _person("noah")],
        "audit@example.test": [_person("zoe")],
        "everyone@example.test": [_person("mia"), _person("noah"), _person("zoe")],
    }
    token = ["iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.implicitDelegation"]
    sets = [f"resourcemanager.{k}.setIamPolicy" for k in ("projects", "folders", "organizations")]
    cloud.roles = [
        {"name": "roles/owner", "includedPermissions": [sets[0], "iam.serviceAccountKeys.create"]},
        {"name": "roles/editor", "includedPermissions": ["iam.serviceAccounts.actAs"]},
        {"name": "roles/viewer", "includedPermissions": []},
        {"name": "roles/iam.serviceAccountTokenCreator", "includedPermissions": token},
        {"name": "roles/resourcemanager.organizationAdmin", "includedPermissions": sets},
    ]
    for project, name in ((web, "build"), (data, "deploy")):
        number = project.split("/")[1]
        email = f"{name}@id-{number}.iam.gserviceaccount.com"
        cloud.add("iam.googleapis.com/ServiceAccount", project,
                  f"projects/id-{number}/serviceAccounts/{email}", email=email, projectId=f"id-{number}")  # fmt: skip
    names = ["allow-all", *([HOSTILE, ARABIC, LONG] if hostile else [])]
    for name in names:
        cloud.add("compute.googleapis.com/Firewall", web, f"projects/id-501/global/firewalls/{name}",
                  network="n", sourceRanges=["0.0.0.0/0"], allowed=[{"IPProtocol": "all"}])  # fmt: skip
    cloud.add("container.googleapis.com/Cluster", web, "projects/id-501/locations/europe-west1/clusters/shop",
              nodePools=[{"name": "main", "config": {"serviceAccount": "default"}}])  # fmt: skip
    cloud.add("storage.googleapis.com/Bucket", data, "customer-exports", iamConfiguration={})
    cloud.add("storage.googleapis.com/Bucket", clean, "kept-private",
              iamConfiguration={"publicAccessPrevention": "enforced"})  # fmt: skip
    cloud.add("run.googleapis.com/Service", web, "projects/id-501/locations/europe-west1/services/shop-api",
              ingress="INGRESS_TRAFFIC_ALL", template={"serviceAccount": "api@id-501.iam.gserviceaccount.com",
              "containers": [{"env": [{"name": "DB_PASSWORD", "value": "not-a-real-value"}]}]})  # fmt: skip
    cloud.add(
        "redis.googleapis.com/Instance",
        data,
        "projects/id-502/locations/europe-west1/instances/cache",
    )
    if busy:
        _busy(cloud, clean, earlier=fixed)
    cloud.add("apigee.googleapis.com/Instance", data, "organizations/id-502/instances/eu")
    return cloud


def _person(name: str) -> dict[str, Any]:
    return {
        "name": f"m-{name}",
        "type": "USER",
        "preferredMemberKey": {"id": f"{name}@example.test"},
    }

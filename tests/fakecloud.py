"""A small, complete Google Cloud in memory. It can also misbehave on purpose."""

import random
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

FIREWALL = "compute.googleapis.com/Firewall"
BUCKET = "storage.googleapis.com/Bucket"
TYPE_OF_METHOD = {
    "firewalls.list": FIREWALL,
    "buckets.list": BUCKET,
    "buckets.getIamPolicy": "bucket policy",
    "projects.serviceAccounts.getIamPolicy": "account policy",
    "policies.listPolicies": "iam.googleapis.com/PolicyV2",
    "projects.roles.list": "iam.googleapis.com/Role",
    "organizations.roles.list": "iam.googleapis.com/Role",
    "projects.serviceAccounts.list": "iam.googleapis.com/ServiceAccount",
}


@dataclass
class FakeCloud:
    parents: dict[str, str]  # node -> parent; the organization has none
    assets: list[dict[str, Any]] = field(default_factory=list)
    policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    groups: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    roles: list[dict[str, Any]] = field(default_factory=list)
    page: int = 2
    before: Callable[[str, str, str, str], None] = lambda *_: None
    after: Callable[[dict[str, Any]], dict[str, Any]] = lambda answer: answer
    calls: list[tuple[str, str, str]] = field(default_factory=list)
    refused: set[str] = field(default_factory=set)  # permissions that the account does not have

    def chain(self, node: str) -> list[str]:
        out = [node]
        while self.parents.get(out[-1]):
            out.append(self.parents[out[-1]])
        return out

    def add(self, asset_type: str, project: str, name: str, **data: Any) -> None:
        service = asset_type.split("/", 1)[0]
        self.assets.append(
            {
                "name": f"//{service}/{name}",
                "assetType": asset_type,
                "ancestors": self.chain(project),
                "resource": {"data": {"name": name, **data}},
            }
        )

    def under(self, scope: str, kind: str) -> list[dict[str, Any]]:
        return [a for a in self.assets if scope in a["ancestors"] and kind in ("*", a["assetType"])]

    def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
        kinds = params.get("assetTypes") or ["*"]
        scope = str(
            params.get("parent") or params.get("resource") or params.get("name")
            or params.get("projectId") or params.get("project") or params.get("groupKey_id")
            or params.get("bucket") or ""
        )  # fmt: skip
        kind = kinds[0] if method == "assets.list" else TYPE_OF_METHOD.get(method, method)
        if params.get("contentType") == "IAM_POLICY" or (
            method.endswith("getIamPolicy") and method not in TYPE_OF_METHOD
        ):
            kind = "IAM"
        # A project can be named by its number or by its ID, as at Google.
        scope = re.sub(r"^(?:projects/)?(?:id-)?(\d+)(?=/|$)", r"projects/\1", scope)
        self.calls.append((method, kind, scope))
        self.before(method, kind, scope, str(params.get("pageToken", "")))
        return self.after(self._answer(method, scope, kinds[0], params))

    def _pages(self, key: str, items: list[Any], params: dict[str, Any]) -> dict[str, Any]:
        start = int(str(params.get("pageToken") or "p0")[1:])
        answer: dict[str, Any] = {}
        if items[start : start + self.page]:
            answer[key] = items[start : start + self.page]
        if start + self.page < len(items):
            answer["nextPageToken"] = f"p{start + self.page}"
        return answer

    def _answer(self, method: str, scope: str, kind: str, params: dict[str, Any]) -> dict[str, Any]:
        content = params.get("contentType", "")
        if method == "assets.list":
            if content == "IAM_POLICY":
                found = [
                    {
                        "name": f"//cloudresourcemanager.googleapis.com/{node}",
                        "assetType": "cloudresourcemanager.googleapis.com/Node",
                        "ancestors": self.chain(node),
                        "iamPolicy": policy,
                    }
                    for node, policy in sorted(self.policies.items())
                    if scope in self.chain(node)
                ]
            else:
                found = self.under(scope, kind)
                if not content:
                    found = [{k: v for k, v in a.items() if k != "resource"} for a in found]
            return self._pages("assets", found, params)
        if method in ("projects.list", "folders.list"):
            want = method.split(".")[0]
            children = [
                {"name": n, "projectId": f"id-{n.split('/')[1]}"}
                for n, p in sorted(self.parents.items())
                if p == scope and n.startswith(want)
            ]
            return self._pages(want, children, params)
        if method.endswith(".testIamPermissions"):
            asked = params["body"]["permissions"]
            return {"permissions": [p for p in asked if p not in self.refused]}
        if method.endswith(".search"):
            want = method.split(".")[0]
            found = [
                {"name": n, "parent": p, "displayName": f"name {n}"}
                | ({"projectId": f"id-{n.split('/')[1]}"} if want == "projects" else {})
                for n, p in sorted(self.parents.items())
                if n.startswith(want)
            ]
            return self._pages(want, found, params)
        if method in ("projects.get", "folders.get"):
            return {"name": scope, "parent": self.parents[scope]} | (
                {"projectId": f"id-{scope.split('/')[1]}"} if scope.startswith("projects") else {}
            )
        if method == "organizations.get":
            return {"name": scope, "displayName": "x.test"}
        if method.endswith(".getIamPolicy"):
            return self.policies.get(scope, {})
        if method == "groups.lookup":
            return {"name": f"groups/{scope}"}
        if method == "groups.memberships.list":
            return self._pages("memberships", self.groups[scope.removeprefix("groups/")], params)
        if method == "roles.list":
            return self._pages("roles", self.roles, params)
        key = {"firewalls.list": "items", "buckets.list": "items"}.get(method)
        if key is None:
            return {}
        items = [
            {**a["resource"]["data"], "selfLink": f"x/{a['resource']['data']['name']}"}
            if method == "firewalls.list"
            else a["resource"]["data"]
            for a in self.under(scope, TYPE_OF_METHOD[method])
        ]
        return self._pages(key, items, params)


def random_cloud(rng: random.Random) -> FakeCloud:
    parents = {"organizations/1": ""}
    for n in range(rng.randint(0, 3)):
        parents[f"folders/{n + 1}"] = rng.choice([p for p in parents if p[0] in "of"])
    for n in range(rng.randint(1, 6)):
        parents[f"projects/{n + 1}"] = rng.choice([p for p in parents if p[0] in "of"])
    cloud = FakeCloud(parents, page=rng.randint(1, 4))
    for project in [p for p in parents if p.startswith("projects")]:
        for n in range(rng.randint(0, 4)):
            number = project.split("/")[1]
            cloud.add(FIREWALL, project, f"projects/{number}/global/firewalls/f{n}",
                      open=rng.random() < 0.15)  # fmt: skip
            cloud.add(BUCKET, project, f"b{number}-{n}", open=rng.random() < 0.15)
    for node in parents:
        members = rng.sample(["user:a@x.test", "user:b@x.test", "group:g@x.test"], 2)
        cloud.policies[node] = {"bindings": [{"role": "roles/viewer", "members": members}]}
    cloud.groups["g@x.test"] = [
        {"name": f"groups/g/memberships/{n}", "preferredMemberKey": {"id": f"{n}@x.test"},
         "type": "USER"} for n in range(3)
    ]  # fmt: skip
    cloud.roles = [
        {"name": f"roles/r{n}", "includedPermissions": ["storage.objects.get"]} for n in range(3)
    ]
    everything = ["resourcemanager.projects.setIamPolicy"]
    cloud.roles.append({"name": "roles/viewer", "includedPermissions": everything})
    return cloud

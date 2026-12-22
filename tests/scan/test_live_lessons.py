"""What the first scan of a real project taught us."""

from typing import Any

from errors_for_tests import http
from test_routes import FakeGoogle

from gcpguard.scan.routes import DIRECT, DirectRoute, ProjectIamRoute
from gcpguard.store import Unit


def test_cloud_run_regions_come_without_the_word_projects() -> None:
    for spec in DIRECT:
        if spec.data_type != "run.googleapis.com/Service":
            continue
        locations = [{"name": "my-app/locations/eu", "locationId": "eu"}]
        google = FakeGoogle(
            {
                ("projects.locations.list", "projects/7"): {"locations": locations},
                ("projects.locations.services.list", "projects/7/locations/eu"): {
                    "services": [{"name": "projects/7/locations/eu/services/s"}]
                },
            }
        )
        page = DirectRoute(google, spec).fetch(
            Unit(spec.data_type, "RESOURCE", "projects/7"), "", ""
        )
        assert [a.name for a in page.assets] == [
            "//run.googleapis.com/projects/7/locations/eu/services/s"
        ]


def policy(member: str) -> dict[str, Any]:
    return {"bindings": [{"role": "roles/viewer", "members": [member]}]}


IAM = Unit("*", "IAM_POLICY", "projects/7")


def read_all(google: FakeGoogle) -> tuple[dict[str, str], list[str]]:
    route, token, found, gaps = ProjectIamRoute(google), "", {}, []
    for _ in range(20):
        page = route.fetch(IAM, token, "")
        found |= {a.name: a.data["bindings"][0]["members"][0] for a in page.assets}
        gaps.append(page.gap)
        token = page.next_token
        if not token:
            return found, [g for g in gaps if g]
    raise AssertionError("never ends")


def cloud(**changes: Any) -> FakeGoogle:
    account = {"name": "projects/id-7/serviceAccounts/a@x", "email": "a@x", "uniqueId": "1"}
    return FakeGoogle(
        {
            ("services.list", "projects/7"): {
                "services": [{"name": "projects/7/services/compute.googleapis.com"}]
            },
            ("projects.getIamPolicy", "projects/7"): policy("user:ann@x"),
            ("projects.serviceAccounts.list", "projects/7"): {"accounts": [account]},
            ("projects.serviceAccounts.getIamPolicy", account["name"]): policy("user:bob@x"),
            ("buckets.list", "7"): {"items": [{"name": "open"}, {"name": "shut"}]},
            ("buckets.getIamPolicy", "open"): policy("allUsers"),
            ("buckets.getIamPolicy", "shut"): {},
        }
        | changes
    )


def test_policies_of_accounts_and_buckets_are_read_without_asset_inventory() -> None:
    found, gaps = read_all(cloud())
    assert found == {
        "//cloudresourcemanager.googleapis.com/projects/7": "user:ann@x",
        "//iam.googleapis.com/projects/id-7/serviceAccounts/a@x": "user:bob@x",
        "//storage.googleapis.com/open": "allUsers",
    }
    assert not gaps


def test_one_refused_bucket_is_a_gap_and_the_others_are_read() -> None:
    google = cloud()
    google.answers["buckets.getIamPolicy", "open"] = http(403, "IAM_PERMISSION_DENIED")
    found, gaps = read_all(google)
    assert len(found) == 2 and "open" in gaps[0]


def test_a_refused_bucket_listing_is_a_gap_too() -> None:
    google = cloud()
    google.answers["buckets.list", "7"] = http(403, "IAM_PERMISSION_DENIED")
    found, gaps = read_all(google)
    assert len(found) == 2 and "buckets" in gaps[0]

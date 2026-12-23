"""Reading without Asset Inventory."""

import json
from pathlib import Path
from typing import Any

import pytest
from errors_for_tests import http
from test_routes import FakeGoogle
from world import FakeClock, direct_call

from gcpguard.checks.engine import Context, load_checks, run_check, types_to_read
from gcpguard.model import Status
from gcpguard.scan.direct import ALWAYS_THERE, DirectRoute, Known
from gcpguard.scan.engine import Engine
from gcpguard.scan.errors import classify
from gcpguard.scan.google import GoogleCaller, places_of
from gcpguard.scan.hierarchy import Hierarchy
from gcpguard.scan.routes import all_routes
from gcpguard.scan.session import ACCESS_POLICY_TYPES, INHERITED
from gcpguard.scan.table import DIRECT, Direct
from gcpguard.scan.units import NotHere, Page
from gcpguard.store import Snapshot, Unit, UnitState

P = "projects/7"
REDIS = "redis.googleapis.com/Instance"
REDIS_LIST = ("projects.locations.instances.list", f"{P}/locations/-")


def spec_of(kind: str, scope: str = "projects") -> Direct:
    return next(s for s in DIRECT if s.data_type == kind and scope in s.scopes)


def on(*services: str) -> dict[tuple[str, str], Any]:
    names = [{"name": f"projects/7/services/{s}.googleapis.com"} for s in services]
    return {("services.list", P): {"services": names}}


def read(google: FakeGoogle, kind: str, scope: str = P) -> tuple[list[Any], list[str]]:
    route = DirectRoute(google, spec_of(kind, scope.split("/")[0]))
    unit, token, found, gaps = Unit(kind, "RESOURCE", scope), "", [], []
    for _ in range(50):
        page: Page = route.fetch(unit, token, "")
        found += page.assets
        gaps += [page.gap] if page.gap else []
        token = page.next_token
        if not token:
            return found, gaps
    raise AssertionError("never ends")


# --- the table


@pytest.mark.parametrize("kind", types_to_read(load_checks().values()))
def test_every_type_has_a_way_without_asset_inventory(kind: str) -> None:
    content = "ACCESS_POLICY" if kind in ACCESS_POLICY_TYPES else "RESOURCE"
    routes = [r for r in all_routes(FakeGoogle({})) if r.name != "inventory"]
    assert any(r.accepts(Unit(kind, content, P)) for r in routes), kind


@pytest.mark.parametrize("spec", DIRECT, ids=lambda s: f"{s.data_type}-{s.method}")
def test_only_parameters_from_googles_description_are_sent(spec: Direct) -> None:
    caller = GoogleCaller(credentials=None)

    def known(api: str, method: str) -> dict[str, Any]:
        caller.check(api, method)
        found: dict[str, Any] = caller._method(api, method).get("parameters", {})
        return found

    main = known(spec.api, spec.method)
    sent = {spec.parent, *dict(spec.extra), *dict(spec.fixed)} | {spec.page_size} - {""}
    if spec.content != "IAM_POLICY":
        assert sent <= set(main), sent - set(main)
    required = {k for k, v in main.items() if v.get("required")}
    assert required <= sent
    for name, value in spec.extra:
        assert value in main[name].get("enum", [value])
    for step in spec.over:
        params = known(step.api or spec.api, step.method)
        assert {step.parent, step.size} - {""} <= set(params), step
        assert {k for k, v in params.items() if v.get("required")} <= {step.parent}
        assert step.items in caller.response_fields(step.api or spec.api, step.method)
    for detail in (spec.get, spec.get_regional):
        if detail:
            params = known(spec.api, detail.method)
            assert {k for k, _ in detail.params} <= set(params)
            assert {k for k, v in params.items() if v.get("required")} <= dict(detail.params).keys()
            for name, value in detail.params:
                if value.startswith("="):
                    assert value[1:] in params[name]["enum"]
    assert spec.permission


@pytest.mark.parametrize("spec", [s for s in DIRECT if s.complete], ids=lambda s: s.data_type)
def test_complete_is_only_claimed_with_a_reason_from_the_method(spec: Direct) -> None:
    """Somebody who reads location by location must take the list from the service itself."""
    text = GoogleCaller(credentials=None)._method(spec.api, spec.method)
    schema = GoogleCaller(credentials=None).response_fields(spec.api, spec.method)
    if "/locations/-" in spec.form and not spec.scopes[0].startswith(("folders", "organizations")):
        words = json.dumps(text)
        told = "all" in words and ("-" in words or "wildcard" in words)
        reports = set(spec.gap_fields) & set(schema)
        assert told and (reports or spec.api == "logging.v2"), spec.data_type
    for step in spec.over:
        assert step.api in ("", "run.v1"), "a borrowed list of places proves nothing"
    assert not spec.regional


def test_regions_come_from_googles_own_list_of_addresses() -> None:
    assert {"europe-west1", "us-central1"} <= set(places_of("aiplatform.v1"))


# --- reading


def test_all_locations_in_one_question() -> None:
    items = [{"name": f"{P}/locations/eu/instances/a", "authEnabled": False}]
    google = FakeGoogle(on("redis") | {REDIS_LIST: {"instances": items, "unreachable": ["us"]}})
    found, gaps = read(google, REDIS)
    assert found[0].name == "//redis.googleapis.com/projects/7/locations/eu/instances/a"
    assert gaps == ["did not answer: us"]


def test_keys_are_found_through_locations_and_key_rings() -> None:
    ring, key = (
        f"{P}/locations/eu/keyRings/r",
        {"name": f"{P}/locations/eu/keyRings/r/cryptoKeys/k"},
    )
    google = FakeGoogle(
        on("cloudkms")
        | {
            ("projects.locations.list", P): {
                "locations": [{"locationId": "eu"}, {"locationId": "us"}]
            },
            ("projects.locations.keyRings.list", f"{P}/locations/eu"): {
                "keyRings": [{"name": ring}]
            },
            ("projects.locations.keyRings.list", f"{P}/locations/us"): {},
            ("projects.locations.keyRings.cryptoKeys.list", ring): {"cryptoKeys": [key]},
        }
    )
    found, gaps = read(google, "cloudkms.googleapis.com/CryptoKey")
    assert [a.data["name"] for a in found] == [key["name"]] and not gaps


def test_one_location_that_refuses_is_a_gap_and_not_the_end() -> None:
    places = {"locations": [{"locationId": x} for x in ("a", "b", "c")]}
    jobs = "projects.locations.jobs.list"
    google = FakeGoogle(
        on("cloudscheduler")
        | {
            ("projects.locations.list", P): places,
            (jobs, f"{P}/locations/a"): {"jobs": [{"name": "one"}]},
            (jobs, f"{P}/locations/b"): http(403, "IAM_PERMISSION_DENIED"),
            (jobs, f"{P}/locations/c"): {"jobs": [{"name": "three"}]},
        }
    )
    found, gaps = read(google, "cloudscheduler.googleapis.com/Job")
    assert [a.data["name"] for a in found] == ["one", "three"]
    assert len(gaps) == 1 and "/locations/b" in gaps[0]


def test_details_are_read_when_the_list_is_short_and_deleted_items_are_skipped() -> None:
    refs = [{"datasetReference": {"projectId": "p", "datasetId": d}} for d in ("a", "gone")]
    google = FakeGoogle(
        {
            ("projects.get", P): {"projectId": "p"},
            ("datasets.list", "p"): {"datasets": refs},
            ("datasets.get", "p"): [{"access": [{"role": "OWNER"}]}, http(404)],
            ("projects.testIamPermissions", P): {"permissions": ["bigquery.datasets.get"]},
        }
    )
    found, _ = read(google, "bigquery.googleapis.com/Dataset")
    assert [a.name for a in found] == ["//bigquery.googleapis.com/projects/p/datasets/a"]
    assert found[0].data["access"] == [{"role": "OWNER"}]


def test_a_regional_policy_is_read_in_its_region() -> None:
    link = "https://www.googleapis.com/compute/v1/projects/p/regions/eu/firewallPolicies/r"
    one = {"name": "r", "region": "https://x/regions/eu", "selfLink": link}
    two = {"name": "g", "selfLink": link.replace("regions/eu", "global").replace("/r", "/g")}
    google = FakeGoogle(
        on("compute")
        | {
            ("networkFirewallPolicies.aggregatedList", "7"): {
                "items": {
                    "regions/eu": {"firewallPolicies": [one]},
                    "global": {"firewallPolicies": [two]},
                }
            },
            ("regionNetworkFirewallPolicies.get", "7"): {"rules": [1]},
            ("networkFirewallPolicies.get", "7"): {"rules": [2]},
        }
    )
    found, _ = read(google, "compute.googleapis.com/FirewallPolicy")
    assert [a.data["rules"] for a in found] == [[1], [2]]
    asked = {m: p for m, _, p in google.calls}
    assert asked["regionNetworkFirewallPolicies.get"]["region"] == "eu"


def test_rules_in_use_are_found_through_their_release() -> None:
    release = {"name": f"{P}/releases/cloud.firestore", "rulesetName": f"{P}/rulesets/r"}
    google = FakeGoogle(
        {
            ("projects.releases.list", P): {"releases": [release, {**release, "name": "other"}]},
            ("projects.rulesets.get", f"{P}/rulesets/r"): {"name": f"{P}/rulesets/r", "source": {}},
        }
    )
    found, _ = read(google, "firebaserules.googleapis.com/Ruleset")
    assert [a.name for a in found] == [f"//firebaserules.googleapis.com/{P}/rulesets/r"]


def test_the_organizations_policies_have_a_readable_name() -> None:
    link = "https://www.googleapis.com/compute/v1/locations/global/firewallPolicies/55"
    google = FakeGoogle(
        {
            ("firewallPolicies.list", ""): {"items": [{"name": "55", "selfLink": link}]},
            ("firewallPolicies.get", ""): {"rules": []},
        }
    )
    found, _ = read(google, "compute.googleapis.com/FirewallPolicy", "organizations/1#self")
    assert found[0].name == "//compute.googleapis.com/locations/global/firewallPolicies/55"
    assert google.calls[0][2]["parentId"] == "organizations/1"


# --- switched off


def test_a_switched_off_service_is_not_asked() -> None:
    google = FakeGoogle(on("compute"))
    with pytest.raises(NotHere, match="switched off in projects/7"):
        read(google, REDIS)
    assert [m for m, *_ in google.calls] == ["services.list"]


@pytest.mark.parametrize("services", [{}, {("services.list", P): {}}])
def test_without_the_list_of_services_nothing_is_called_switched_off(services: Any) -> None:
    google = FakeGoogle(services | {REDIS_LIST: http(403, "SERVICE_DISABLED")})
    with pytest.raises(type(http(403))):
        read(google, REDIS)


def test_services_that_keep_data_without_being_on_are_always_asked() -> None:
    known = Known(FakeGoogle(on("compute")))
    for api in ALWAYS_THERE:
        known.must_be_on(api, P)


def test_the_scanned_project_pays_when_the_other_one_has_the_api_off() -> None:
    google = FakeGoogle(
        on("redis")
        | {
            ("projects.get", P): {"projectId": "shop"},
            (REDIS_LIST[0], "projects/shop/locations/-"): [
                http(403, "SERVICE_DISABLED"),
                {"instances": [{"name": "a"}]},
            ],
        }
    )
    found, _ = read(google, REDIS)
    assert len(found) == 1 and google.calls[-1][2]["gcp_payer"] == "shop"


def test_a_security_policy_is_never_tried_with_another_payer() -> None:
    google = FakeGoogle(on("redis") | {REDIS_LIST: http(403, "SECURITY_POLICY_VIOLATED")})
    with pytest.raises(type(http(403))):
        read(google, REDIS)
    assert [m for m, *_ in google.calls].count(REDIS_LIST[0]) == 1


# --- from the scan to the answer


async def scan_one(tmp_path: Path, google: FakeGoogle, kind: str) -> tuple[Snapshot, UnitState]:
    snap = Snapshot.create(tmp_path / "s.sqlite", scope=P)
    unit = Unit(kind, "ACCESS_POLICY" if kind in ACCESS_POLICY_TYPES else "RESOURCE", P)
    snap.add_units([unit])
    google.answers.setdefault(("assets.list", P), http(403, "IAM_PERMISSION_DENIED"))
    tree = Hierarchy(snap)
    await Engine(
        snap, all_routes(google), split=tree.split, clock=FakeClock(), call=direct_call
    ).run()
    return snap, snap.state(unit)


async def test_an_empty_complete_listing_proves_that_there_is_nothing(tmp_path: Path) -> None:
    snap, state = await scan_one(tmp_path, FakeGoogle(on("redis") | {REDIS_LIST: {}}), REDIS)
    with snap:
        [result] = run_check(load_checks()["redis.no_auth"], Context(snap))
    assert (state, result.status) == (UnitState.COMPLETE, Status.NOT_APPLICABLE)


async def test_switched_off_is_not_applicable_with_a_note(tmp_path: Path) -> None:
    snap, state = await scan_one(tmp_path, FakeGoogle(on("compute")), REDIS)
    with snap:
        [result] = run_check(load_checks()["redis.no_auth"], Context(snap))
        _, evidence = snap.assets(REDIS)
    assert (state, result.status) == (UnitState.OFF, Status.NOT_APPLICABLE)
    assert "switched off" in result.detail and "was not seen" in result.detail
    assert not evidence[0].complete, "other checks that need this data must stay unknown"


async def test_a_partly_answered_listing_stays_unknown(tmp_path: Path) -> None:
    google = FakeGoogle(on("redis") | {REDIS_LIST: {"unreachable": ["us"]}})
    snap, state = await scan_one(tmp_path, google, REDIS)
    with snap:
        [result] = run_check(load_checks()["redis.no_auth"], Context(snap))
    assert (state, result.status) == (UnitState.PARTIAL, Status.UNKNOWN)


CLUSTERS = ("projects.locations.clusters.list", f"{P}/locations/-")
ROLES = "rbac.authorization.k8s.io/ClusterRoleBinding"


@pytest.mark.parametrize(
    ("answers", "state"),
    [
        (on("container") | {CLUSTERS: {}}, UnitState.COMPLETE),
        (on("container") | {CLUSTERS: {"clusters": [{"name": "shop"}]}}, UnitState.PARTIAL),
        (on("container") | {CLUSTERS: {"missingZones": ["a"]}}, UnitState.PARTIAL),
        (on("compute"), UnitState.OFF),
    ],
)
async def test_roles_inside_a_cluster_are_only_absent_without_a_cluster(
    tmp_path: Path, answers: Any, state: UnitState
) -> None:
    snap, found = await scan_one(tmp_path, FakeGoogle(answers), ROLES)
    snap.close()
    assert found is state


async def test_a_perimeter_is_not_a_question_for_a_project(tmp_path: Path) -> None:
    kind = "identity.accesscontextmanager.googleapis.com/ServicePerimeter"
    snap, state = await scan_one(tmp_path, FakeGoogle({}), kind)
    with snap:
        results = run_check(load_checks()["vpcsc.nothing_protected"], Context(snap))
    assert state is UnitState.OFF
    assert [r.status for r in results] == [Status.NOT_APPLICABLE]
    assert "belongs to the organization" in results[0].detail


def test_inherited_settings_can_all_be_read_on_folders_and_organizations() -> None:
    routes = [r for r in all_routes(FakeGoogle({})) if r.name != "inventory"]
    for kind, content in INHERITED:
        for node in ("folders/2#self", "organizations/1#self"):
            if (kind, node) == ("iam.googleapis.com/Role", "folders/2#self"):
                continue
            assert any(r.accepts(Unit(kind, content, node)) for r in routes), (kind, node)


def many_places(answers: dict[str, Any]) -> FakeGoogle:
    places = {"locations": [{"locationId": f"l{n:02}"} for n in range(20)]}
    jobs = "projects.locations.jobs.list"
    listing = {
        (jobs, f"{P}/locations/l{n:02}"): {"jobs": [{"name": f"j{n:02}"}]} for n in range(20)
    }
    listing |= {(jobs, f"{P}/locations/{name}"): answer for name, answer in answers.items()}
    return FakeGoogle(on("cloudscheduler") | {("projects.locations.list", P): places} | listing)


def test_many_places_are_asked_together_and_in_order() -> None:
    more = [{"jobs": [{"name": "j05"}], "nextPageToken": "t"}, {"jobs": [{"name": "j05b"}]}]
    found, gaps = read(many_places({"l05": more}), "cloudscheduler.googleapis.com/Job")
    names = [a.data["name"] for a in found]
    assert names == sorted({*(f"j{n:02}" for n in range(20)), "j05b"}) and not gaps


def test_trouble_in_one_place_stops_the_page_so_that_it_is_tried_again() -> None:
    google = many_places({"l05": http(503)})
    with pytest.raises(type(http(503))):
        read(google, "cloudscheduler.googleapis.com/Job")


@pytest.mark.parametrize(
    ("services", "off"),
    [(("compute",), True), (("firestore",), False), (("firebasestorage",), False)],
)
def test_firebase_rules_matter_while_something_uses_them(services: Any, off: bool) -> None:
    google = FakeGoogle(on(*services) | {("projects.releases.list", P): {}})
    if off:
        with pytest.raises(NotHere):
            read(google, "firebaserules.googleapis.com/Release")
    else:
        assert read(google, "firebaserules.googleapis.com/Release") == ([], [])


def test_services_are_asked_with_the_project_id() -> None:
    """Some services answer "permission denied" to a project number, whatever the rights are."""
    ring = "projects/shop/locations/eu/keyRings/r"
    google = FakeGoogle(
        on("cloudkms")
        | {
            ("projects.get", P): {"projectId": "shop"},
            ("projects.locations.list", "projects/shop"): {"locations": [{"locationId": "eu"}]},
            ("projects.locations.keyRings.list", "projects/shop/locations/eu"): {
                "keyRings": [{"name": ring}]
            },
            ("projects.locations.keyRings.cryptoKeys.list", ring): {
                "cryptoKeys": [{"name": f"{ring}/cryptoKeys/k"}]
            },
        }
    )
    found, gaps = read(google, "cloudkms.googleapis.com/CryptoKey")
    assert [a.name for a in found] == [f"//cloudkms.googleapis.com/{ring}/cryptoKeys/k"]
    assert found[0].project == P, "the tree of the scan names projects by number"
    assert not gaps


def test_policies_keep_the_number_that_google_uses_in_their_names() -> None:
    google = FakeGoogle(
        {
            ("projects.get", P): {"projectId": "shop"},
            ("projects.policies.list", P): {"policies": [{"name": f"{P}/policies/iam.x"}]},
        }
    )
    found, _ = read(google, "orgpolicy.googleapis.com/Policy")
    assert found[0].name == f"//orgpolicy.googleapis.com/{P}/policies/iam.x"


def test_a_blocked_project_is_never_asked_a_second_time() -> None:
    google = FakeGoogle({("projects.get", P): http(403, "SECURITY_POLICY_VIOLATED")})
    known = Known(google)
    for _ in range(3):
        with pytest.raises(type(http(403))):
            known.project_id(P)
    assert len(google.calls) == 1
    known.learn({P: "shop"})
    assert known.project_id(P) == "shop"


def _policies_of_the_organization(second: Any) -> tuple[FakeGoogle, DirectRoute, Unit]:
    """The API is off in the project that pays first, and on in the scanned one."""
    org = "organizations/1"
    google = FakeGoogle(
        on("orgpolicy")
        | {
            ("projects.get", P): {"projectId": "shop"},
            ("organizations.policies.list", org): [http(403, "SERVICE_DISABLED"), second],
        }
    )
    known = Known(google)
    known.payers.append(P)
    kind = "orgpolicy.googleapis.com/Policy"
    spec = next(s for s in DIRECT if s.data_type == kind and "organizations" in s.scopes)
    return google, DirectRoute(google, spec, known), Unit(kind, "RESOURCE", f"{org}#self")


def test_a_scanned_project_can_pay_for_a_question_about_the_organization() -> None:
    google, route, unit = _policies_of_the_organization({"policies": []})
    route.fetch(unit, "", "")
    assert google.calls[-1][2]["gcp_payer"] == "shop"


def test_the_real_refusal_is_told_when_the_service_did_answer() -> None:
    _, route, unit = _policies_of_the_organization(http(403, "IAM_PERMISSION_DENIED"))
    with pytest.raises(type(http(403))) as caught:
        route.fetch(unit, "", "")
    assert classify(caught.value).reason == "IAM_PERMISSION_DENIED"


def test_a_project_that_may_not_pay_changes_nothing_about_the_reason() -> None:
    _, route, unit = _policies_of_the_organization(http(403, "USER_PROJECT_DENIED"))
    with pytest.raises(type(http(403))) as caught:
        route.fetch(unit, "", "")
    assert classify(caught.value).reason == "SERVICE_DISABLED"

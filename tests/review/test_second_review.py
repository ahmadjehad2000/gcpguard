"""Mistakes that the second independent review found. Each one stays fixed."""

import json
import shlex
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from errors_for_tests import http
from orgs import ORG, Org
from scenario import World, build
from test_live_lessons import cloud, read_all
from test_review_plan import fail

from gcpguard.checks.coverage import coverage
from gcpguard.checks.engine import fix_command, load_checks, names_in, quote, run_check
from gcpguard.identity.findings import find_identity_risks
from gcpguard.library import Library
from gcpguard.model import Completeness, Evidence, Resource, Result, Status, decide, worst
from gcpguard.redact import redact
from gcpguard.review.diff import compare
from gcpguard.review.exceptions import ExceptionFile
from gcpguard.review.history import iam_changes
from gcpguard.review.lines import FileMistake
from gcpguard.review.plan import make_plan
from gcpguard.review.rules import read_rules
from gcpguard.safetext import clean
from gcpguard.store import Snapshot, Unit, UnitState

CHECKS = load_checks()
F, U, P, N = Status.FAIL, Status.UNKNOWN, Status.PASS, Status.NOT_APPLICABLE
FULL = (Evidence("u", Completeness.COMPLETE),)
FIREWALL = "compute.googleapis.com/Firewall"
POLICY = "orgpolicy.googleapis.com/Policy"


def answer(tmp_path: Path, name: str, data: dict[str, Any], /, **more: Any) -> Status:
    results = run_check(CHECKS[name], build(tmp_path, CHECKS[name], {"data": data, **more}))
    mine = [r for r in results if r.resource.name.endswith("/r0")] or results
    return worst(r.status for r in mine)


def stop(sources: list[str]) -> dict[str, Any]:
    data = {
        "network": "n",
        "name": "stop",
        "priority": 100,
        "sourceRanges": sources,
        "denied": [{"IPProtocol": "all"}],
    }
    return {"type": FIREWALL, "data": data}


SSH = {
    "network": "n",
    "name": "ssh",
    "sourceRanges": ["0.0.0.0/0"],
    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
}


# --- no PASS without proof


@pytest.mark.parametrize(
    ("sources", "want"),
    [
        (["::/0"], F),
        (["0.0.0.0/1"], F),
        (["0.0.0.0/0"], P),
        (["0.0.0.0/1", "128.0.0.0/1"], P),
        (["10.0.0.0/8"], F),
    ],
)
def test_a_deny_must_cover_what_the_allow_opens(
    tmp_path: Path, sources: list[str], want: Status
) -> None:
    assert answer(tmp_path, "network.admin_ports_open", SSH, **{"with": [stop(sources)]}) is want


RULES = "firebaserules.googleapis.com/Release"


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("allow read, write: if request.time < timestamp.date(2027, 3, 1);", F),
        ("allow read, write: if request.time < timestamp.date(2020, 3, 1);", P),
        ("allow read: if(true);", F),
        ("allow read: if true || request.auth != null;", F),
        ("allow read: if 1 == 1;", U),
        ('match /a { allow read: if resource.url == "https://a.test"; } allow write: if true;', F),
        ("allow read: if request.auth != null;", P),
        ("allow read: if false;", P),
        ("function mine() { return request.auth.uid == 'a'; } allow read: if mine();", P),
        ("allow read: if mystery();", U),
    ],
)
def test_firebase_conditions(tmp_path: Path, text: str, want: Status) -> None:
    data = {"name": "projects/p/rulesets/r", "source": {"files": [{"content": text}]}}
    release = {"type": RULES, "data": {"rulesetName": "projects/p/rulesets/r"}}
    assert answer(tmp_path, "firebase.open_rules", data, **{"with": [release]}) is want


@pytest.mark.parametrize(
    ("filter_text", "exclusions", "want"),
    [
        ("", [], P),
        ('logName:"cloudaudit.googleapis.com"', [], P),
        ('protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"', [], U),
        ('logName:"cloudaudit.googleapis.com" AND resource.type="bigquery_resource"', [], U),
        ('logName:"cloudaudit.googleapis.com" AND severity>=ERROR', [], U),
        ("", [{"name": "x", "filter": 'logName:"cloudaudit.googleapis.com"'}], U),
        ("severity>=ERROR", [], F),
    ],
)
def test_only_clear_filters_prove_that_audit_logs_are_kept(
    tmp_path: Path, filter_text: str, exclusions: list[dict[str, str]], want: Status
) -> None:
    data = {
        "name": "audit",
        "includeChildren": True,
        "filter": filter_text,
        "exclusions": exclusions,
    }
    name = f"//logging.googleapis.com/{ORG}/sinks/audit"
    assert answer(tmp_path, "logging.no_org_sink", data, name=name) is want


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("severity<WARNING", U),
        ('resource.type="gcs_bucket"', U),
        ('logName="projects/p/logs/requests"', P),
        ('log_id("requests")', P),
        ("", F),
    ],
)
def test_exclusions_that_may_drop_audit_logs(tmp_path: Path, text: str, want: Status) -> None:
    data = {"exclusions": [{"name": "x", "filter": text}]}
    assert answer(tmp_path, "logging.audit_excluded", data) is want


@pytest.mark.parametrize(
    ("name", "secret"),
    [
        ("SECRET_KEY", True), ("AWS_SECRET_ACCESS_KEY", True), ("ENCRYPTION_KEY", True),
        ("DB_PASSWORD_PROD", True), ("dbPassword", True), ("STRIPE_API_KEY", True),
        ("TOKEN_URL", False), ("SECRET_NAME", False), ("PASSWORD_FILE", False), ("KEY_ID", False),
        ("MAX_TOKENS", False), ("MONKEY", False), ("COLOR", False),
    ],
)  # fmt: skip
def test_names_of_secrets_in_variables(name: str, secret: bool) -> None:
    assert bool(redact({"env": [{"name": name, "value": "some-value"}]}).hits) is secret


def org_policy(node: str, name: str, rules: list[dict[str, Any]]) -> dict[str, Any]:
    return {"type": POLICY, "data": {"name": f"{node}/policies/{name}", "spec": {"rules": rules}}}


KEYS = "iam.disableServiceAccountKeyCreation"


def test_an_enforced_policy_with_an_incomplete_listing_is_not_all(tmp_path: Path) -> None:
    check = CHECKS["orgpolicy.key_creation"]
    world = World(tmp_path)
    first = org_policy(ORG, KEYS, [{"enforce": True}])
    world.add(POLICY, first["data"], "//orgpolicy.googleapis.com/x")
    context = world.context([check])
    world.snap.finish(
        Unit(POLICY, "RESOURCE", ORG), UnitState.PARTIAL, missing="projects/3", how_to_clear="x"
    )
    states = {r.status for r in run_check(check, context)}
    assert U in states and P not in states


def test_a_conditional_exemption_below_is_mentioned(tmp_path: Path) -> None:
    check = CHECKS["orgpolicy.key_creation"]
    world = World(tmp_path)
    world.add(POLICY, org_policy(ORG, KEYS, [{"enforce": True}])["data"], "//o/1")
    rules = [{"enforce": False, "condition": {"expression": "x"}}, {"enforce": True}]
    world.add(POLICY, org_policy("projects/3", KEYS, rules)["data"], "//o/2")
    states = [r.status for r in run_check(check, world.context([check]))]
    assert sorted(states) == sorted([P, U])


@pytest.mark.parametrize(
    ("check", "values", "want"),
    [
        ("orgpolicy.run_ingress", {"allowedValues": ["all"]}, F),
        ("orgpolicy.run_ingress", {"allowedValues": ["is:internal"]}, P),
        ("orgpolicy.tls_versions", {"deniedValues": ["TLS_VERSION_1"]}, F),
        ("orgpolicy.tls_versions", {"deniedValues": ["TLS_VERSION_1", "TLS_VERSION_1_1"]}, P),
        ("orgpolicy.locations", {"deniedValues": ["in:asia-locations"]}, U),
        ("orgpolicy.locations", {"allowedValues": ["in:eu-locations"]}, P),
        ("orgpolicy.external_ips", {"deniedValues": ["projects/p/zones/z/instances/i"]}, U),
    ],
)
def test_the_values_of_a_list_policy_matter(
    tmp_path: Path, check: str, values: dict[str, list[str]], want: Status
) -> None:
    world = World(tmp_path)
    name = CHECKS[check].args["constraints"][-1]
    world.add(POLICY, org_policy(ORG, name, [{"values": values}])["data"], "//o/1")
    assert worst(r.status for r in run_check(CHECKS[check], world.context([CHECKS[check]]))) is want


def finding(
    check: str, status: bool | None, part: str = "", *, applicable: bool = True, name: str = "a"
) -> Result:
    return decide(
        check, Resource(f"//x/{name}", "t"), status, FULL, part=part, applicable=applicable
    )


def test_a_wider_rule_is_not_a_fixed_rule() -> None:
    before = [finding("network.database_ports_open", True)]
    after = [
        finding("network.database_ports_open", False, applicable=False),
        finding("network.all_ports_open", True),
    ]
    assert compare(before, after).fixed == ()
    assert len(compare(before, after[:1]).fixed) == 1


def test_an_accepted_risk_is_not_new() -> None:
    from gcpguard.model import accept

    risk = finding("redis.no_auth", True)
    assert compare([], [accept(risk, "ok")]).new == ()
    assert len(compare([accept(risk, "ok")], [risk]).new) == 1


def test_a_share_is_not_fixed_when_the_own_domain_is_unknown(tmp_path: Path) -> None:
    check = CHECKS["bigquery.outside_sharing"]
    data = {"access": [{"role": "READER", "userByEmail": "bob@other.test"}]}
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    old = run_check(check, build(tmp_path / "a", check, {"data": data}))
    new = run_check(check, build(tmp_path / "b", check, {"data": data, "domain": False}))
    found = compare(old, new)
    assert (len(found.fixed), len(found.lost)) == (0, 1)


@pytest.mark.parametrize(
    ("check", "data", "want"),
    [
        (
            "certificates.certificate_ends",
            {"managed": {"state": "FAILED"}, "expireTime": "2026-01-01T00:00:00Z"},
            F,
        ),
        (
            "certificates.certificate_ends",
            {"managed": {"state": "ACTIVE"}, "expireTime": "2027-01-20T00:00:00Z"},
            P,
        ),
        (
            "certificates.certificate_ends",
            {"managed": {"state": "ACTIVE"}, "expireTime": "2026-12-20T00:00:00Z"},
            F,
        ),
        (
            "balancing.certificate_ends",
            {"type": "MANAGED", "managed": {"status": "PROVISIONING_FAILED_PERMANENTLY"}},
            F,
        ),
        (
            "vpcsc.access_level_open",
            {"basic": {"conditions": [{"negate": True, "ipSubnetworks": ["203.0.113.0/24"]}]}},
            F,
        ),
        ("gke.client_certificate", {"masterAuth": {"clientCertificate": "LS0t"}}, F),
        ("iam.uploaded_key", {"keyOrigin": "USER_PROVIDED", "disabled": True}, N),
        ("gke.no_binary_authorization", {"binaryAuthorization": {"enabled": True}}, P),
        ("dataproc.public_ip", {"virtualClusterConfig": {"x": "y"}}, N),
        ("dataproc.default_account", {"virtualClusterConfig": {"x": "y"}}, N),
        ("gke.node_metadata_exposed", {"name": "no pools"}, N),
        ("vertex.notebook_default_account", {"serviceAccount": "n@p.iam.gserviceaccount.com"}, P),
        ("gke.auto_upgrade_off", {"nodePools": []}, N),
    ],
)
def test_single_rules(tmp_path: Path, check: str, data: dict[str, Any], want: Status) -> None:
    assert answer(tmp_path, check, data) is want


def test_a_workload_of_another_project_is_not_silently_fine(tmp_path: Path) -> None:
    member = (
        "principalSet://iam.googleapis.com/projects/9/locations/global/workloadIdentityPools/x/*"
    )
    data = {"access": [{"role": "READER", "iamMember": member}]}
    assert answer(tmp_path, "bigquery.outside_sharing", data) is U


def test_coverage_needs_an_answer(tmp_path: Path) -> None:
    with Snapshot.create(tmp_path / "s.sqlite", scope=ORG) as snap:
        from gcpguard.store import Asset

        unit = Unit("*", "NAMES", ORG)
        snap.add_units([unit])
        snap.save_page(
            unit, [Asset("//r/1", "redis.googleapis.com/Instance", "", (), {})], next_token=""
        )
        gone = (Evidence("u", Completeness.MISSING, "redis", "x"),)
        results = [decide("redis.no_auth", Resource(ORG, "t"), False, gone)]
        row = coverage(snap, list(CHECKS.values()), results).rows[0]
    assert row.state == "could not be read"


def test_unusable_history_is_a_gap() -> None:
    class Google:
        def call(self, *_: Any, **__: Any) -> dict[str, Any]:
            asset = {"name": "//x", "iamPolicy": {"bindings": []}}
            return {
                "assets": [
                    {
                        "window": {"startTime": "2027-01-01T00:00:00Z"},
                        "priorAssetState": "INVALID",
                        "asset": asset,
                    }
                ]
            }

    from datetime import UTC, datetime

    assert iam_changes(Google(), ORG, ["//x"], 30, datetime(2027, 1, 5, tzinfo=UTC)).gaps


# --- rules and exceptions


def test_rules_in_any_language_have_their_own_name(tmp_path: Path) -> None:
    path = tmp_path / "r.yaml"
    body = "    org_policy_enforced: {constraint: iam.x, on: organizations/1}\n"
    path.write_text(
        f"rules:\n  - name: قاعدة أولى\n{body}  - name: قاعدة ثانية\n{body}", encoding="utf-8"
    )
    assert len({rule.id for rule in read_rules(path)}) == 2
    path.write_text(f"rules:\n  - name: same\n{body}  - name: same\n{body}", encoding="utf-8")
    with pytest.raises(FileMistake, match="line 4"):
        read_rules(path)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "exceptions:\n",
        "exceptions: []\n",
        "exceptions:\n- {check: redis.no_auth, resource: a, reason: r, owner: o, expires: 2027-02-01}\n",
    ],
)
def test_adding_works_with_every_valid_file(tmp_path: Path, text: str) -> None:
    file = ExceptionFile(tmp_path / "e.yaml")
    file.path.write_text(text, encoding="utf-8")
    today = date(2027, 1, 10)
    before = len(file.read(today))
    file.add(
        fail("redis.no_auth", "r"), reason="r", owner="o", expires=date(2027, 3, 1), today=today
    )
    assert len(file.read(today)) == before + 1


def test_a_strange_character_in_a_file_is_a_mistake_not_a_crash(tmp_path: Path) -> None:
    path = tmp_path / "r.yaml"
    path.write_bytes(b"rules:\n  - name: a\x07\n")
    with pytest.raises(FileMistake):
        read_rules(path)


# --- hostile names


QUOTES = "\u2018\u2019\u201a\u201b'"


@pytest.mark.skipif(sys.platform != "win32", reason="needs PowerShell")
@pytest.mark.process
@pytest.mark.parametrize("mark", QUOTES)
def test_no_quote_character_can_end_a_powershell_text(mark: str) -> None:
    value = quote(f"x{mark}; [Console]::Out.Write('INJECTED') #", "powershell")
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", f"$null = @({value}); 'end'"],  # noqa: S607
        capture_output=True, encoding="utf-8", errors="replace",
    )  # fmt: skip
    assert "INJECTED" not in done.stdout and "end" in done.stdout, done.stderr


@pytest.mark.parametrize("mark", QUOTES)
def test_every_powershell_quote_is_doubled(mark: str) -> None:
    assert quote(f"a{mark}b", "powershell") == f"'a{mark}{mark}b'"


@pytest.mark.parametrize("char", ["\uffff", "\ufffe", "\ufdd0", "\U0001ffff"])
def test_characters_that_xml_forbids_are_made_visible(char: str) -> None:
    text = clean(f"a{char}b")
    assert char not in text
    ET.fromstring(f"<a>{text}</a>")  # noqa: S314 - our own text


# --- fixes that hit the right thing


def command(check: str, name: str, **more: str) -> list[str]:
    values = {**names_in(name), "project": names_in(name).get("project", ""), **more}
    return shlex.split(fix_command(CHECKS[check], values))


def test_a_function_is_never_deployed_from_the_current_folder() -> None:
    for check in CHECKS.values():
        if "gcloud functions deploy" in check.fix:
            assert "--source=" in check.fix and "source" in check.warning, check.id


@pytest.mark.parametrize(
    ("check", "name", "flags"),
    [
        (
            "logging.sink_disabled",
            "//logging.googleapis.com/organizations/12/sinks/s",
            ["--organization=12"],
        ),
        ("logging.sink_disabled", "//logging.googleapis.com/projects/p/sinks/s", ["--project=p"]),
        (
            "logging.short_retention",
            "//logging.googleapis.com/folders/5/locations/global/buckets/b",
            ["--folder=5", "--location=global"],
        ),
        (
            "balancing.no_armor",
            "//compute.googleapis.com/projects/p/regions/eu/backendServices/b",
            ["--region=eu"],
        ),
        (
            "balancing.no_armor",
            "//compute.googleapis.com/projects/p/global/backendServices/b",
            ["--global"],
        ),
        (
            "vpcsc.nothing_protected",
            "//accesscontextmanager.googleapis.com/accessPolicies/77/servicePerimeters/x",
            ["--policy=77"],
        ),
    ],
)
def test_the_command_names_the_owner_and_the_place(check: str, name: str, flags: list[str]) -> None:
    words = command(check, name)
    for flag in flags:
        assert flag in words, words


def test_kubernetes_fixes_name_their_cluster(tmp_path: Path) -> None:
    check = CHECKS["gke.cluster_admin"]
    base = "//container.googleapis.com/projects/p/locations/eu/clusters/shop/k8s"
    data = {"roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "User", "name": "a"}]}
    world = World(tmp_path)
    world.add(
        "rbac.authorization.k8s.io/RoleBinding",
        data,
        f"{base}/namespaces/web/rbac.authorization.k8s.io/rolebindings/b",
    )
    result = next(r for r in run_check(check, world.context([check])) if r.status is F)
    words = shlex.split(make_plan([result])[0].command("posix"))
    assert words[:4] == ["kubectl", "delete", "rolebinding", "b"]
    assert "--context=gke_id-3_eu_shop" in words and "--namespace=web" in words


def test_a_conditional_grant_is_removed_whatever_its_condition(tmp_path: Path) -> None:
    org = Org(tmp_path, {"projects/3": ORG})
    org.grant("projects/3", "roles/viewer", "user:bob@other.test", condition="request.time < x")
    found = find_identity_risks(org.build(), ORG, own_domains=("x.test",))
    bad = [r for r in found.results if r.check_id == "identity.external_member" and r.status is F]
    words = shlex.split(make_plan(bad)[0].command("posix"))
    assert "--all" in words and not any(w.startswith("--condition") for w in words)
    org.snap.close()


# --- ordinary use


def test_an_existing_folder_keeps_its_rights(tmp_path: Path) -> None:
    from datetime import datetime

    from gcpguard.export import bundle

    touched: list[Path] = []
    shared = tmp_path / "shared"
    shared.mkdir()
    real = bundle.make_private_dir
    try:
        bundle.make_private_dir = lambda p: (touched.append(p), real(p))[1]  # type: ignore[assignment]
        with Snapshot.create(tmp_path / "s.sqlite", scope=ORG) as snap:
            from gcpguard.report import evaluate

            bundle.write_bundle(evaluate(snap), shared, now=datetime(2027, 1, 1), pdf=False)
    finally:
        bundle.make_private_dir = real
    assert shared not in touched and touched


def test_a_damaged_scan_does_not_stop_the_others(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    library = Library(tmp_path / "scans")
    name, snap = library.create(ORG, datetime(2027, 1, 1, tzinfo=UTC))
    snap.close()
    for broken, text in (
        ("20270102-000000", b""),
        ("20270103-000000", b"not a database at all, really"),
    ):
        (library.folder / broken).mkdir()
        (library.folder / broken / "scan.sqlite").write_bytes(text)
    assert [s.id for s in library.scans()] == [name]
    assert set(library.damaged()) == {"20270102-000000", "20270103-000000"}
    assert len(library.purge(older_than=None, now=datetime(2027, 2, 1, tzinfo=UTC))) == 3


def test_a_running_scan_is_not_purged(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    library = Library(tmp_path / "scans")
    name, snap = library.create(ORG, datetime(2027, 1, 1, tzinfo=UTC))
    with snap:
        assert library.purge(older_than=None, now=datetime(2027, 2, 1, tzinfo=UTC)) == []
        assert library.path(name).exists()


def test_a_bucket_that_was_deleted_meanwhile_is_no_gap() -> None:
    google = cloud()
    google.answers["buckets.getIamPolicy", "open"] = http(404)
    found, gaps = read_all(google)
    assert len(found) == 2 and not gaps


# --- false alarms


@pytest.mark.parametrize(
    ("destination", "want"),
    [
        ("logging.googleapis.com/organizations/1/locations/global/buckets/_Default", P),
        ("logging.googleapis.com/organizations/999/locations/global/buckets/_Default", F),
    ],
)
def test_the_built_in_sinks_stay_inside(tmp_path: Path, destination: str, want: Status) -> None:
    assert answer(tmp_path, "logging.sink_outside", {"destination": destination}) is want


def test_dangling_names_are_unknown_in_a_part_of_the_organization(tmp_path: Path) -> None:
    check = CHECKS["dns.dangling"]
    data = {"name": "www.x.test.", "type": "CNAME", "rrdatas": ["c.storage.googleapis.com."]}
    context = build(tmp_path, check, {"data": data})
    context.scope = "projects/3"
    assert worst(r.status for r in run_check(check, context)) is U


def test_cloud_run_addresses_in_the_old_form(tmp_path: Path) -> None:
    urls = json.dumps(["https://api-123.europe-west1.run.app"])
    service = {"metadata": {"annotations": {"run.googleapis.com/urls": urls}}, "spec": {}}
    data = {"name": "api.x.test.", "type": "CNAME", "rrdatas": ["api-123.europe-west1.run.app."]}
    other = {"type": "run.googleapis.com/Service", "data": service}
    assert answer(tmp_path, "dns.dangling", data, **{"with": [other]}) is P


@pytest.mark.parametrize(
    ("match", "want"),
    [
        ({"srcIpRanges": ["0.0.0.0/0"], "srcNetworkType": "NON_INTERNET"}, P),
        ({"srcIpRanges": ["0.0.0.0/0"], "srcSecureTags": [{"name": "tagValues/1"}]}, F),
        ({"srcRegionCodes": ["DE"]}, P),
    ],
)
def test_sources_of_policy_rules(tmp_path: Path, match: dict[str, Any], want: Status) -> None:
    layer = [{"ipProtocol": "tcp", "ports": ["22"]}]
    rule = {
        "priority": 1,
        "action": "allow",
        "direction": "INGRESS",
        "match": {**match, "layer4Configs": layer},
    }
    data = {"associations": [{"attachmentTarget": "x"}], "rules": [rule]}
    assert answer(tmp_path, "network.policy_open", data) is want


def test_a_conditional_grant_on_a_topic_gets_advice_instead_of_a_broken_command() -> None:
    from gcpguard.review.plan import _remove_grant

    values = {
        "grant_node": "//pubsub.googleapis.com/projects/p/topics/t",
        "grant_role": "roles/pubsub.viewer", "grant_member": "user:a@b.test",
    }  # fmt: skip
    assert _remove_grant(values)[1].startswith("gcloud pubsub topics")
    _, command, _, _, advice = _remove_grant({**values, "grant_condition": "request.time < x"})
    assert not command and "Open the permissions" in advice


def test_a_sink_to_another_project_says_why_a_part_cannot_judge_it(tmp_path: Path) -> None:
    check = CHECKS["logging.sink_outside"]
    data = {"destination": "pubsub.googleapis.com/projects/elsewhere/topics/t"}
    context = build(tmp_path, check, {"data": data})
    context.scope = "projects/3"
    [result] = [r for r in run_check(check, context) if r.resource.name.endswith("/r0")]
    assert result.status is U
    assert next(g.missing for g in result.gaps).startswith("which projects outside this scan")

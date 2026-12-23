import shlex
import subprocess
import sys
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gcpguard.checks.engine import fill, fix_command, load_checks, names_in, quote

HOSTILE = [
    "a; rm -rf ~",
    "$(whoami)",
    "`id`",
    "a'b",
    'a"b',
    "--delete",
    "a\nb",
    "@file",
    "a|b",
    "مشروع",
    "\u2019;x",
]


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_name_stays_one_argument(name: str) -> None:
    check = load_checks()["gke.legacy_abac"]
    values = {"name": name, "location": "z", "project": "p"}
    parts = shlex.split(fix_command(check, values))
    normal = shlex.split(fix_command(check, values | {"name": "plain"}))
    assert len(parts) == len(normal)


@given(st.text(min_size=1, max_size=60))
def test_posix_quoting_survives_any_text(text: str) -> None:
    assert len(shlex.split(quote(text, "posix"))) == 1


@pytest.mark.skipif(sys.platform != "win32", reason="needs PowerShell")
@pytest.mark.process
def test_powershell_quoting_in_a_real_powershell() -> None:
    from gcpguard.safetext import clean

    listed = ",".join(quote(name, "powershell") for name in HOSTILE)
    script = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        f'foreach ($x in @({listed})) {{ [Console]::Out.Write($x + "`0") }}'
    )
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],  # noqa: S607
        capture_output=True, encoding="utf-8",
    )  # fmt: skip
    assert done.stdout.split("\0")[:-1] == [
        # The old PowerShell splits arguments at a double quote, so another sign stands for it.
        clean(name).replace('"', "\u201d")
        for name in HOSTILE
    ], done.stderr


def test_names_come_from_the_resource_name() -> None:
    found = names_in("//container.googleapis.com/projects/p/zones/europe-west1-b/clusters/main")
    assert (found["project"], found["location"], found["name"]) == ("p", "europe-west1-b", "main")


def test_every_command_names_a_place_for_what_only_a_person_knows() -> None:
    for check in load_checks().values():
        command = fix_command(check, {"name": "n", "location": "l", "project": "p"})
        assert "{" not in command and "YOUR_YOUR" not in command, check.id
        shlex.split(command)


def _secret_fixes(kind: str, data: dict[str, object], check: str) -> list[str]:
    from gcpguard.checks.functions.serverless import secrets_in
    from gcpguard.redact import redact

    clean = redact(data)
    asset = SimpleNamespace(data=clean.data, secrets=clean.hits)
    places = load_checks()[check].args["places"]
    names = names_in(f"//{kind}/projects/p/locations/l/services/api")
    return [
        fill(seen.fix or load_checks()[check].fix, names | dict(seen.values))
        for seen in secrets_in(asset, None, places)  # type: ignore[arg-type]
        if seen.violated
    ]


def test_the_name_of_the_variable_comes_from_the_finding() -> None:
    env = [{"name": "MODE", "value": "x"}, {"name": "API_TOKEN", "value": "abcdef"}]
    (fix,) = _secret_fixes(
        "run.googleapis.com",
        {"template": {"containers": [{"env": env}]}},
        "run.secret_in_variables",
    )
    # Without the removal first, gcloud refuses to turn a plain variable into a secret.
    assert fix.endswith("--remove-env-vars=API_TOKEN --update-secrets=API_TOKEN=YOUR_SECRET:latest")
    assert "abcdef" not in fix
    assert "--container" not in fix


@pytest.mark.parametrize("old_form", [False, True])
def test_the_right_container_is_named_when_there_are_several(old_form: bool) -> None:
    env = [{"name": "API_TOKEN", "value": "abcdef"}]
    inside = {"containers": [{"name": "web"}, {"name": "side", "env": env}]}
    data = {"spec": {"template": {"spec": inside}}} if old_form else {"template": inside}
    (fix,) = _secret_fixes("run.googleapis.com", data, "run.secret_in_variables")
    assert "--container=side --remove-env-vars=API_TOKEN" in fix


@pytest.mark.parametrize("name", ["", "A B_TOKEN", "x,y_TOKEN", "a]b_TOKEN", "--x_TOKEN"])
def test_a_variable_with_an_odd_name_is_left_to_the_person(name: str) -> None:
    env = [{"name": name, "value": "ghp_" + "a1B2" * 9}]
    fixes = _secret_fixes(
        "run.googleapis.com",
        {"template": {"containers": [{"env": env}]}},
        "run.secret_in_variables",
    )
    assert fixes and all("YOUR_VARIABLE" in fix for fix in fixes)


def test_build_variables_of_a_function_are_not_mixed_up_with_the_others() -> None:
    data = {"buildConfig": {"environmentVariables": {"NPM_TOKEN": "abcdef"}}}
    (fix,) = _secret_fixes("cloudfunctions.googleapis.com", data, "functions.secret_in_variables")
    assert fix.startswith("gcloud functions describe "), "no command changes a build variable"


def _fixes(check: str, data: dict[str, object]) -> list[str]:
    from datetime import UTC, datetime

    from gcpguard.checks.engine import FUNCTIONS, _looks, _many
    from gcpguard.store import Asset

    found = load_checks()[check]
    asset = Asset("//x/projects/p/locations/l/things/t", found.types[0], "projects/3", (), data)
    function = FUNCTIONS.get(found.function)
    answer = _many(function(asset, None)) if function else _looks(found, asset, datetime.now(UTC))
    names = names_in(asset.name) | {"cluster": "c"}
    return [
        fill(seen.fix or found.fix, names | dict(seen.values)) for seen in answer if seen.violated
    ]


@pytest.mark.parametrize(
    ("version", "backups", "wanted", "never"),
    [
        ("MYSQL_8_4", True, "--enable-bin-log", "point-in-time"),
        ("POSTGRES_16", True, "--enable-point-in-time-recovery", "backup-start"),
        ("POSTGRES_16", False, "--backup-start-time=02:00", "bin-log"),
    ],
)
def test_recovery_uses_the_flags_of_the_database(
    version: str, backups: bool, wanted: str, never: str
) -> None:
    data = {"databaseVersion": version, "settings": {"backupConfiguration": {"enabled": backups}}}
    (fix,) = _fixes("sql.no_recovery", data)
    assert wanted in fix and never not in fix


def test_a_new_push_address_keeps_the_sign_in() -> None:
    token = {"serviceAccountEmail": "a@p.iam.gserviceaccount.com", "audience": "shop"}
    push = {
        "pushEndpoint": "http://x.test/in",
        "oidcToken": token,
        "noWrapper": {"writeMetadata": True},
    }
    (fix,) = _fixes("pubsub.plain_http", {"pushConfig": push})
    for flag in ("--push-auth-service-account=a@p.iam.gserviceaccount.com",
                 "--push-auth-token-audience=shop", "--push-no-wrapper-write-metadata"):  # fmt: skip
        assert flag in fix


@pytest.mark.parametrize(
    ("address", "shown"),
    [
        ("https://x.test/in", "https://x.test/in"),
        ("https://x.test/in?token=[removed]", "YOUR_ENDPOINT"),
    ],
)
def test_the_push_address_is_kept_unless_a_secret_was_cut_out(address: str, shown: str) -> None:
    (fix,) = _fixes("pubsub.push_without_identity", {"pushConfig": {"pushEndpoint": address}})
    assert f"--push-endpoint={shown} " in fix


def test_every_node_pool_gets_its_own_command() -> None:
    off = {"management": {}, "networkConfig": {"enablePrivateNodes": False}}
    good = {"management": {"autoUpgrade": True}, "networkConfig": {"enablePrivateNodes": True}}
    pools = [{"name": "a"} | off, {"name": "fine"} | good, {"name": "b"} | off]
    for check in ("gke.auto_upgrade_off", "gke.public_nodes"):
        fixes = _fixes(check, {"nodePools": pools})
        assert [fix.split()[4] for fix in fixes] == ["a", "b"]


def test_every_exclusion_gets_its_own_command() -> None:
    bad = [{"name": n, "filter": 'logName:"cloudaudit.googleapis.com"'} for n in ("ex1", "ex2")]
    fixes = _fixes("logging.audit_excluded", {"exclusions": bad})
    assert [fix.rsplit("=", 1)[1] for fix in fixes] == ["ex1", "ex2"]

import shlex
import subprocess
import sys
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from gcpguard.checks.engine import fix_command, load_checks, names_in, quote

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
        fix_command(load_checks()[check], names | dict(seen.values))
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
    assert "NPM_TOKEN" not in fix

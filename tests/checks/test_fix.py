import shlex
import subprocess
import sys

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

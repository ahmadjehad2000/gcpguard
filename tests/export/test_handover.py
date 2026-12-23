"""Scripts, code changes and tickets. The scripts really run here, with a harmless gcloud."""

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from gcpguard.checks.engine import load_checks
from gcpguard.export.handover import (
    BLANKS,
    HandoverError,
    blanks,
    code_change,
    problem,
    save,
    script,
    settings,
    ticket,
)
from gcpguard.model import Completeness, Evidence, Resource, Result, Severity, Source, decide
from gcpguard.review.exceptions import accept
from gcpguard.review.jobs import Job, by_hand, make_jobs
from gcpguard.review.plan import make_plan

FULL = (Evidence("u", Completeness.COMPLETE),)
NOW = datetime(2027, 1, 10, 8, 30)
HOSTILE = [
    "a; touch pwned", "$(touch pwned)", "`touch pwned`", "a'b; touch pwned; '", 'a" ; touch pwned "',
    "--quiet", "a\ntouch pwned", "a\r\ntouch pwned", "a\u2028touch pwned", "a&touch pwned",
    "a|touch pwned", "%PATH%", "\u2019; New-Item pwned; \u2019", "@file", "$env:PATH", "a,b", "#x",
    "مشروع", "@{a=1}", "~",
]  # fmt: skip


def fail(check: str, name: str, **values: str) -> Result:
    resource = Resource(f"//x/projects/p/locations/l/things/{name}", "x/T", "projects/3")
    every = {"name": name, "location": "l", "project": "p"} | values
    severity = load_checks()[check].severity
    return decide(
        check, resource, True, FULL, severity=severity, source=Source.NATIVE,
        values=tuple(every.items()), part=values.get("your_variable", ""),
    )  # fmt: skip


def job_of(*results: Result) -> Job:
    (job,) = make_jobs(make_plan(results), results)
    return job


def make(job: Job, shell: str, **answers: str) -> str:
    return script(job, job.actions, answers, shell)


# --- the scripts really run


def _bash() -> str | None:
    found = shutil.which("bash")
    if sys.platform != "win32":
        return found
    # The bash in the folder of Windows starts another system.
    if found and not re.search(r"system32|windowsapps", found, re.I):
        return found
    git = shutil.which("git")
    here = Path(git).parent.parent / "bin" / "bash.exe" if git else None
    return str(here) if here and here.exists() else None


SHELLS = {
    "bash": _bash(),
    "powershell": shutil.which("powershell"),
    "pwsh": shutil.which("pwsh"),
}
WITH_SHELL = pytest.mark.parametrize(
    "shell",
    [
        pytest.param(name, marks=pytest.mark.skipif(not path, reason=f"needs {name}"))
        for name, path in SHELLS.items()
    ],
)
_NOTE = """
import json, sys
with open(sys.argv[1], "a", encoding="utf-8") as file:
    file.write(json.dumps(sys.argv[2:]) + "\\n")
sys.exit(7 if any("break" in word for word in sys.argv[2:]) else 0)
"""


def run(shell: str, text: str, tmp_path: Path, answers: str) -> tuple[int, list[list[str]], str]:
    """Start a script with a gcloud that only writes down what it was asked to do."""
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "note.py").write_text(_NOTE, encoding="utf-8")
    log = tmp_path / "log"
    if shell == "bash":
        fake = tools / "gcloud"
        words = [Path(p).as_posix() for p in (sys.executable, tools / "note.py", log)]
        lines = ["#!/bin/sh", 'exec "{}" -I "{}" "{}" "$@" </dev/null'.format(*words), ""]
        fake.write_text("\n".join(lines), encoding="utf-8", newline="\n")
        fake.chmod(0o755)
    else:  # like the real one on Windows, which is a PowerShell script too
        (tools / "gcloud.ps1").write_text(
            f"$run = @('-I', '{tools / 'note.py'}', '{log}')\n$run += $args\n"
            f"& '{sys.executable}' $run\nexit $LASTEXITCODE\n",
            encoding="utf-8-sig",
        )
    kind = "posix" if shell == "bash" else "powershell"
    path = save(text, tmp_path / "out", job_of(fail("redis.no_auth", "x")), kind, NOW)
    program = SHELLS[shell]
    assert program
    command = [program, str(path)] if shell == "bash" else [
        program, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path),
    ]  # fmt: skip
    env = os.environ | {"PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"}
    done = subprocess.run(
        command, input=answers.encode(), capture_output=True, env=env, cwd=tmp_path, timeout=60,
        check=False,
    )  # fmt: skip
    calls = [json.loads(x) for x in log.read_text("utf-8").splitlines()] if log.exists() else []
    return done.returncode, calls, (done.stdout + done.stderr).decode("utf-8", "replace")


def names(calls: list[list[str]]) -> list[str]:
    return [call[3] for call in calls]


LOGS = [fail("network.firewall_logs_off", n) for n in ("r1", "r2", "r3", "r4")]


@WITH_SHELL
@pytest.mark.parametrize(
    ("answers", "ran", "code", "words"),
    [
        ("y\ny\ny\ny\n", ["r1", "r2", "r3", "r4"], 0, "4 run, 0 failed, 0 left out, 0 not reached"),
        ("n\ny\nn\ny\n", ["r2", "r4"], 0, "2 run, 0 failed, 2 left out, 0 not reached"),
        ("n\na\n", ["r2", "r3", "r4"], 0, "3 run, 0 failed, 1 left out, 0 not reached"),
        ("y\ns\n", ["r1"], 0, "1 run, 0 failed, 0 left out, 3 not reached"),
        ("", [], 0, "0 run, 0 failed, 0 left out, 4 not reached"),
        ("what\nis\nthis\ny\n", [], 0, "0 run, 0 failed, 0 left out, 4 not reached"),
    ],
    ids=["yes", "some", "all", "stop", "no answer", "nonsense"],
)
def test_a_script_does_only_what_the_person_answers(
    shell: str, answers: str, ran: list[str], code: int, words: str, tmp_path: Path
) -> None:
    text = make(job_of(*LOGS), "posix" if shell == "bash" else "powershell")
    done, calls, out = run(shell, text, tmp_path, answers)
    assert (names(calls), done) == (ran, code), out
    assert words in out
    if calls:
        wanted = ["compute", "firewall-rules", "update", ran[0], "--project=p", "--enable-logging"]
        assert calls[0] == wanted


@WITH_SHELL
def test_a_script_ends_at_the_first_error(shell: str, tmp_path: Path) -> None:
    job = job_of(*(fail("network.firewall_logs_off", n) for n in ("r1", "r2-break", "r3")))
    text = make(job, "posix" if shell == "bash" else "powershell")
    code, calls, out = run(shell, text, tmp_path, "a\n")
    assert code == 1
    assert len(calls) == 2, out
    assert "failed with code 7" in out
    assert "1 run, 1 failed, 0 left out, 1 not reached" in out


@WITH_SHELL
def test_no_name_can_become_a_command(shell: str, tmp_path: Path) -> None:
    results = [fail("network.firewall_logs_off", name) for name in HOSTILE]
    job = job_of(*results, fail("network.firewall_logs_off", "plain"))
    text = make(job, "posix" if shell == "bash" else "powershell")
    code, calls, out = run(shell, text, tmp_path, "a\n")
    assert code == 0, out
    assert not list(tmp_path.rglob("pwned"))
    asked = [call for call in calls if call[:3] == ["compute", "firewall-rules", "update"]]
    assert len(asked) == len(calls)
    assert all(len(call) == 6 for call in calls), "every name stays one argument"
    assert set(names(calls)) <= {*HOSTILE, "plain"}, "a name is never changed on the way"
    assert {"plain", "مشروع", "a,b"} <= set(names(calls))
    # As an option, as a file, or as the home folder these would mean something else.
    assert not {"--quiet", "@file", "~"} & set(names(calls))
    assert "Do these by hand" in text and "things/--quiet" in text


@WITH_SHELL
def test_commas_and_colons_arrive_as_they_are(shell: str, tmp_path: Path) -> None:
    kind = "posix" if shell == "bash" else "powershell"
    ranges = "10.0.0.0/8,192.0.2.0/24"
    job = job_of(fail("network.database_ports_open", "db"))
    code, calls, out = run(shell, make(job, kind, cidr=ranges), tmp_path, "y\n")
    assert code == 0, out
    assert calls[0][-1] == f"--source-ranges={ranges}"


# --- what may be in a script


def test_an_item_that_was_not_chosen_is_not_in_the_script() -> None:
    job = job_of(*LOGS)
    text = script(job, job.actions[1:3], {}, "posix")
    assert "r2" in text and "r3" in text
    assert "r1" not in text and "r4" not in text


def test_an_accepted_item_can_never_get_in() -> None:
    open_, accepted = LOGS[0], accept(LOGS[1], "meant to be")
    job = job_of(open_, accepted)
    assert "r2" not in make(job, "posix")
    (foreign,) = make_plan([LOGS[1]])
    for form in (
        lambda: script(job, [foreign], {}, "posix"),
        lambda: ticket(job, [foreign], {}),
        lambda: code_change(job, [foreign]),
    ):
        with pytest.raises(HandoverError):
            form()


def test_there_is_no_script_while_something_is_missing() -> None:
    job = job_of(fail("scheduler.no_identity", "a"))
    assert blanks(job.actions) == ("account",)
    with pytest.raises(HandoverError, match="Service account"):
        make(job, "posix")
    assert "YOUR_" not in make(job, "posix", account="a@p.iam.gserviceaccount.com")
    with pytest.raises(HandoverError):
        script(job, [], {"account": "a"}, "posix")


@pytest.mark.parametrize(
    "answer",
    ["a b\nc", "a & b", "a|b", '"', "%X%", "`x`", "a\u202eb", "~/x", "--y", "C:\\my code\\"],
)
def test_an_answer_with_odd_characters_is_refused(answer: str) -> None:
    job = job_of(fail("scheduler.no_identity", "a"))
    with pytest.raises(HandoverError, match="cannot start"):
        make(job, "posix", account=answer)


def test_the_same_code_is_never_put_into_several_functions() -> None:
    job = job_of(*(fail("functions.plain_http", n) for n in ("f1", "f2")))
    assert "own value" in problem(job.actions, {"source": "./code"})
    assert not problem(job.actions[:1], {"source": "./code"})
    text = make(job, "posix", source="./code/{name}")
    assert "--source=./code/f1" in text and "--source=./code/f2" in text


def test_different_variables_never_share_one_secret() -> None:
    def item(name: str, variable: str) -> Result:
        return fail("run.secret_in_variables", name, your_variable=variable)

    same = job_of(item("a", "API_KEY"), item("b", "API_KEY"))
    assert "right for all" in problem(same.actions, {"secret": "api-key"})
    assert not problem(same.actions, {"secret": "api-key", "shared": "yes"})
    mixed = job_of(item("a", "API_KEY"), item("a", "DB_PASSWORD"))
    assert "different secrets" in problem(mixed.actions, {"secret": "api-key", "shared": "yes"})
    # A ticket is no way around it.
    assert "=api-key:latest" not in ticket(
        mixed, mixed.actions, {"secret": "api-key", "shared": "y"}
    )
    text = make(mixed, "posix", secret="{name}-{variable}")
    assert "--update-secrets=API_KEY=a-API_KEY:latest" in text
    assert "--update-secrets=DB_PASSWORD=a-DB_PASSWORD:latest" in text


@pytest.mark.parametrize(
    ("check", "blank"),
    [("filestore.root_access", "flags_file"), ("functions.old_runtime", "runtime"),
     ("sql.old_version", "version"), ("logging.audit_excluded", "exclusion")],
)  # fmt: skip
def test_one_answer_for_several_items_needs_a_person(check: str, blank: str) -> None:
    job = job_of(fail(check, "a", owner="project=p"), fail(check, "b", owner="project=p"))
    answers = {name: "{name}" for name in blanks(job.actions)} | {blank: "same"}
    assert problem(job.actions, answers)
    assert not problem(job.actions[:1], answers)


def test_an_unknown_part_of_an_answer_is_refused() -> None:
    job = job_of(fail("functions.plain_http", "f"))
    assert "Only {name}" in problem(job.actions, {"source": "./{cluster}"})


@WITH_SHELL
def test_a_backslash_at_the_end_swallows_nothing(shell: str, tmp_path: Path) -> None:
    job = job_of(*(fail("network.firewall_logs_off", n) for n in ("a b\\", "plain", "x\\")))
    text = make(job, "posix" if shell == "bash" else "powershell")
    code, calls, out = run(shell, text, tmp_path, "a\n")
    assert (code, names(calls)) == (0, ["plain"]), out
    assert text.count("#   //x/") == 2, "the others are listed for a person"


def test_control_characters_never_reach_the_terminal() -> None:
    job = job_of(fail("balancing.no_redirect", "a\x1b[2J\nb"))
    text = make(job, "posix", url_map="m", redirect_file="r.yaml")
    assert "\x1b" not in text and "\\x1b[2J" in text


def test_access_that_was_accepted_is_named_in_script_and_ticket() -> None:
    values = {"grant_node": "//run.googleapis.com/projects/p/locations/l/services/web",
              "grant_role": "roles/run.invoker", "grant_member": "allUsers"}  # fmt: skip

    def result(check: str) -> Result:
        return decide(
            check, Resource(values["grant_node"], "run", "projects/3"), True, FULL,
            severity=Severity.HIGH, part="allUsers", source=Source.IDENTITY,
            values=tuple(values.items()),
        )  # fmt: skip

    job = job_of(result("identity.takeover_path"), accept(result("identity.public_access"), "shop"))
    assert "somebody accepted this access: shop" in make(job, "posix")
    assert "Somebody accepted this access" in ticket(job, job.actions, {})


def test_a_change_without_one_command_is_no_script() -> None:
    job = job_of(fail("kms.short_destroy_delay", "k"))
    assert blanks(job.actions) == ()
    with pytest.raises(HandoverError, match="ticket"):
        make(job, "posix")


def test_every_blank_has_words() -> None:
    needed = {
        name
        for check in load_checks().values()
        if not by_hand(check.fix)
        for name in re.findall(r"\{your_(\w+)\}", check.fix)
    }
    assert needed <= set(BLANKS)


# --- files


def test_a_script_is_saved_for_this_user_and_never_over_another(tmp_path: Path) -> None:
    job = job_of(*LOGS)
    first = save("one\n", tmp_path / "new", job, "powershell", NOW)
    second = save("two\n", tmp_path / "new", job, "powershell", NOW)
    assert first != second
    assert first.read_bytes() == b"\xef\xbb\xbfone\r\n", "the old PowerShell needs the mark"
    assert save("x\n", tmp_path / "new", job, "posix", NOW).read_bytes() == b"x\n"
    if sys.platform != "win32":
        assert first.stat().st_mode & 0o077 == 0


# --- ticket and code

EVIL = "x`](http://evil.test) @everyone <img src=x> **b**\n# Heading\n```\n"


def _outside_code(text: str) -> str:
    """What Markdown would format: everything that is not code."""
    text = re.sub(r"^(`{3,})[^\n]*\n.*?^\1$", "", text, flags=re.S | re.M)
    return re.sub(r"(?<!`)(`+)(?!`)(.*?)(?<!`)\1(?!`)", "", text)


@pytest.mark.parametrize("form", ["ticket", "code"])
def test_no_name_becomes_formatting(form: str) -> None:
    job = job_of(fail("network.firewall_logs_off", EVIL), fail("network.firewall_logs_off", "r1"))
    text = ticket(job, job.actions, {}) if form == "ticket" else code_change(job, job.actions)
    left = _outside_code(text)
    for word in ("evil", "@everyone", "<img", "**b**", "# Heading"):
        assert word not in left
    assert "evil.test" in text


def test_a_ticket_says_all_that_a_colleague_needs() -> None:
    job = job_of(fail("scheduler.no_identity", "nightly"))
    text = ticket(job, job.actions, {})
    for word in ("Severity: medium", "What is wrong", "nightly", "Before you start", "YOUR_ACCOUNT",
                 "How to check it", "scheduler.no_identity"):  # fmt: skip
        assert word in text


def test_taking_access_away_can_be_handed_over() -> None:
    values = {"grant_node": "//run.googleapis.com/projects/p/locations/l/services/web",
              "grant_role": "roles/run.invoker", "grant_member": "allUsers"}  # fmt: skip
    result = decide(
        "identity.public_access", Resource(values["grant_node"], "run", "projects/3"), True, FULL,
        severity=Severity.HIGH, part="allUsers", source=Source.IDENTITY,
        values=tuple(values.items()),
    )  # fmt: skip
    job = job_of(result)
    assert "'--member=allUsers' '--role=roles/run.invoker'" in make(job, "posix")
    assert "_iam_member" in code_change(job, job.actions)
    assert "allUsers" in ticket(job, job.actions, {})


def test_an_unverified_setting_is_never_named_as_terraform() -> None:
    check = next(c for c in load_checks().values() if not c.terraform and not by_hand(c.fix))
    job = job_of(fail(check.id, "x"))
    text = code_change(job, job.actions)
    assert "No Terraform setting was verified" in text
    assert 'resource "google_' not in text


def test_settings_are_nested_blocks() -> None:
    assert settings(["google_a.b.c = true", 'google_a.b.d = "x"']) == {
        "google_a": [(("b", "c"), "true"), (("b", "d"), '"x"')]
    }
    with pytest.raises(ValueError, match="not a Terraform setting"):
        settings(["aws_a.b = 1"])


def test_five_thousand_items_are_quick() -> None:
    import time

    job = job_of(*(fail("scheduler.no_identity", f"j{i}") for i in range(5000)))
    start = time.perf_counter()
    text = make(job, "powershell", account="a@p.iam.gserviceaccount.com")
    ticket(job, job.actions, {})
    assert text.count("\nInvoke-Change ") == 5000
    assert time.perf_counter() - start < 40  # 1 second here, and 9 on a busy Mac of GitHub


def test_the_code_form_names_the_verified_setting_and_the_danger() -> None:
    job = job_of(fail("redis.plain_connections", "cache"))
    text = code_change(job, job.actions)
    assert 'resource "google_redis_instance" "..." {' in text
    assert '  transit_encryption_mode = "SERVER_AUTHENTICATION"' in text
    assert "must be replaced" in text, "Terraform would delete the data"


def test_the_tool_finds_wrong_terraform_settings() -> None:
    sys.path.insert(0, str(Path(__file__).parent.parent.parent / "tools"))
    from verify_terraform import mistake

    words = 'Mode. Possible values: ["ON", "OFF"]'
    schema = {
        "attributes": {
            "size": {"type": "number", "optional": True},
            "mode": {"type": "string", "optional": True, "description": words},
            "seen": {"type": "string", "computed": True},
        },
        "block_types": {"log": {"block": {"attributes": {"on": {"type": "bool", "required": 1}}}}},
    }
    assert not mistake(schema, ("log", "on"), "true")
    assert not mistake(schema, ("mode",), '"ON"')
    assert "no block" in mistake(schema, ("logs", "on"), "true")
    assert "no setting" in mistake(schema, ("log", "off"), "true")
    assert "only be read" in mistake(schema, ("seen",), '"x"')
    assert "is a number" in mistake(schema, ("size",), "true")
    assert "does not allow" in mistake(schema, ("mode",), '"on"')

"""Take a job with you: as a script, as a change in code, or as a ticket.

gcpguard writes these and never starts them. Names from Google Cloud are hostile: in a script each
one stays one argument, and in a ticket each one stays plain text.
"""

import re
import shlex
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from gcpguard.checks.engine import fill, load_checks
from gcpguard.model import Source, Status
from gcpguard.private import make_private_dir, make_private_file
from gcpguard.review.jobs import Job, by_hand, item_name
from gcpguard.review.plan import Action
from gcpguard.safetext import clean

# What only a person can know, in words.
BLANKS: dict[str, str] = {
    "account": "Service account to use, by its email address",
    "app_yaml": "Path of the app.yaml file",
    "cidr": "Address ranges that may connect, like 203.0.113.0/24",
    "conditions_file": "Path of the file with the conditions",
    "cors_file": "Path of the CORS file with the websites that may read",
    "endpoint": "Address that receives the messages",
    "exclusion": "Name of the exclusion to remove",
    "file": "Path of the new certificate",
    "flags_file": "Path of the flags file",
    "https_address": "New address, starting with https://",
    "https_endpoint": "New address, starting with https://",
    "ip_range": "Address ranges that may open the page",
    "key": "Name of the key",
    "key_file": "Path of the private key of the certificate",
    "organization": "Number of the organization",
    "policies_file": "Path of the file with the rules",
    "policy": "Name of the Cloud Armor policy",
    "policy_file": "Path of the policy file",
    "pool": "Name of the node pool",
    "redirect_file": "Path of the file with the redirect",
    "runtime": "New runtime, like python312",
    "secret": "Name of the secret in Secret Manager, not its value",
    "services": "Services to protect, like storage.googleapis.com",
    "source": "Folder with the code",
    "ssl_policy": "Name of the SSL policy",
    "url_map": "Name of the URL map",
    "variable": "Name of the variable",
    "version": "New version",
}
# One value for all would be wrong: the same code in every function, one address for every job.
_DIFFERENT = {
    "app_yaml", "conditions_file", "endpoint", "file", "https_address", "https_endpoint",
    "key_file", "policies_file", "policy_file", "source", "url_map", "variable",
}  # fmt: skip
_BLANK = re.compile(r"\{your_(\w+)\}")
_PART = re.compile(r"\{(name|project|location|variable)\}")
# Command prompts give these a meaning, even inside an argument. At the start, a name could be
# read as an option or as a file, and PowerShell 7 turns ~ into the home folder.
_ODD = re.compile(r"[&|<>^%\"`!]|^[~@-]")
NOBODY = "gcpguard did not run any of this."


class HandoverError(ValueError):
    """Why this form cannot be made, in words for a person."""


@dataclass(frozen=True, slots=True)
class Change:
    """One item, ready to be written down."""

    name: str
    place: str
    argv: tuple[str, ...]  # empty when a person has to do it
    warning: str
    advice: str


def blanks(actions: Iterable[Action]) -> tuple[str, ...]:
    """What the commands of these items need from a person, each thing once."""
    found: dict[str, None] = {}
    for action in actions:
        if not by_hand(action.template):
            known = dict(action.values)
            for name in _BLANK.findall(action.template):
                if not known.get(f"your_{name}"):
                    found[name] = None
    return tuple(found)


def example(blank: str) -> str:
    """How one answer can fit many items."""
    if blank == "secret":
        return "For different secrets, write {name} or {variable} in it"
    if blank in _DIFFERENT:
        return "Write {name} where the name of each item goes"
    return "The same for all"


def _values(action: Action, answers: Mapping[str, str]) -> dict[str, str]:
    values = dict(action.values)
    parts = {k: values.get(k, "") for k in ("name", "project", "location")}
    parts["variable"] = values.get("your_variable", "") or answers.get("variable", "")
    for blank in blanks([action]):
        if answer := answers.get(blank, "").strip():
            values[f"your_{blank}"] = _PART.sub(lambda m: parts[m[1]], answer)
    return values


def problem(actions: Sequence[Action], answers: Mapping[str, str]) -> str:
    """The first reason why there can be no script, or nothing."""
    if not actions:
        return "Choose something first."
    if all(by_hand(a.template) for a in actions):
        return "No command makes this change. Take it with you as a ticket."
    for blank in blanks(actions):
        words = BLANKS[blank]
        answer = answers.get(blank, "").strip()
        if not answer:
            return f"Missing: {words}."
        if _ODD.search(answer) or clean(answer) != answer:
            return f'It cannot start with ~ - @ or contain & | < > ^ % ! " `. See: {words}.'
        used: dict[str, set[str]] = {}
        for action in actions:
            if blank in blanks([action]):
                values = _values(action, answers)
                about = (
                    values.get("your_variable", "") if blank == "secret" else action.closes[0].key
                )
                used.setdefault(values[f"your_{blank}"], set()).add(about)
        if (blank in _DIFFERENT or blank == "secret") and any(len(v) > 1 for v in used.values()):
            part = "{variable}" if blank == "secret" else "{name}, {location} or {project}"
            return f"Every item needs its own value here. Write {part} in it. See: {words}."
    return ""


def _change(action: Action, answers: Mapping[str, str]) -> Change:
    result = action.closes[0]
    argv: tuple[str, ...] = ()
    if not by_hand(action.template):
        values = _values(action, answers)
        used = re.findall(r"\{(?:opt_)?(\w+)\}", action.template)
        odd = any(_ODD.search(v) or clean(v) != v for v in (values.get(n, "") for n in used))
        words = tuple(shlex.split(fill(action.template, values, "posix")))
        if not odd and not any("YOUR_" in word for word in words):
            argv = words
    return Change(item_name(action), result.resource.name, argv, action.warning, action.advice)


def not_in_script(actions: Iterable[Action], answers: Mapping[str, str]) -> int:
    """How many items a person has to do by hand."""
    return sum(not _change(action, answers).argv for action in actions)


def _checked(job: Job, actions: Sequence[Action]) -> Sequence[Action]:
    """Only open items of this job. Nothing else may ever get into a script."""
    known = {id(action) for action in job.actions}
    for action in actions:
        if id(action) not in known or any(r.status is not Status.FAIL for r in action.closes):
            raise HandoverError("One of the chosen items is not an open item of this job.")
    return actions


# --- script


def _bash(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _powershell(text: str) -> str:
    # PowerShell accepts five characters as a single quote. Doubling makes each one a letter.
    return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", text) + "'"


_START_BASH = r"""
set -u
total=@TOTAL@ number=0 ran=0 left_out=0 all=

finish() {
  printf '\n%s run, %s left out, %s not reached.\nScan again to see what is fixed.\n' \
    "$ran" "$left_out" "$((total - ran - left_out))"
}

change() {
  local name=$1 shown=$2 answer= tries=0 code=0
  shift 2
  number=$((number + 1))
  printf '\n[%s of %s] %s\n  %s\n' "$number" "$total" "$name" "$shown"
  while [ -z "$all" ]; do
    printf '  Run it? [y]es, [n]o, [a]ll that follow, [s]top: '
    read -r answer || answer=s
    tries=$((tries + 1))
    case $answer in
      [yY]|[yY]es) break ;;
      [aA]|[aA]ll) all=1 ;;
      [nN]|[nN]o) left_out=$((left_out + 1)); return 0 ;;
      [sS]|[sS]top) finish; exit 0 ;;
      *) [ "$tries" -lt 3 ] || { finish; exit 0; } ;;
    esac
  done
  "$@" || code=$?
  if [ "$code" -ne 0 ]; then
    printf '\nThis command failed with code %s, so nothing more is run.\n' "$code"
    finish
    exit 1
  fi
  ran=$((ran + 1))
}

for program in @PROGRAMS@; do
  command -v "$program" >/dev/null || { printf '%s is not installed.\n' "$program"; exit 1; }
done
"""

_START_POWERSHELL = r"""
$Total = @TOTAL@; $script:Number = 0; $script:Ran = 0; $script:LeftOut = 0; $script:All = $false

function Show-End {
    $rest = $Total - $script:Ran - $script:LeftOut
    Write-Host ''
    Write-Host "$script:Ran run, $script:LeftOut left out, $rest not reached."
    Write-Host 'Scan again to see what is fixed.'
}

function Invoke-Change([string]$Name, [string]$Shown, [string]$Program, [string[]]$Words) {
    $script:Number++
    Write-Host ''
    Write-Host "[$script:Number of $Total] $Name"
    Write-Host "  $Shown"
    $tries = 0
    while (-not $script:All) {
        $answer = "$(Read-Host '  Run it? [y]es, [n]o, [a]ll that follow, [s]top')".Trim()
        $tries++
        if ($answer -in 'y', 'yes') { break }
        elseif ($answer -in 'a', 'all') { $script:All = $true }
        elseif ($answer -in 'n', 'no') { $script:LeftOut++; return }
        elseif ($answer -in 's', 'stop' -or $tries -ge 3) { Show-End; exit 0 }
    }
    $global:LASTEXITCODE = 0
    $worked = $true
    try { & $Program @Words; $worked = $? } catch { Write-Host "$_"; $worked = $false }
    if ($LASTEXITCODE -ne 0 -or -not $worked) {
        Write-Host ''
        Write-Host "This command failed with code $LASTEXITCODE, so nothing more is run."
        Show-End
        exit 1
    }
    $script:Ran++
}

foreach ($program in @PROGRAMS@) {
    if (-not (Get-Command $program -ErrorAction SilentlyContinue)) {
        Write-Host "$program is not installed."
        exit 1
    }
}
"""


def script(job: Job, actions: Sequence[Action], answers: Mapping[str, str], shell: str) -> str:
    """Asks before each command, and ends at the first error."""
    if wrong := problem(_checked(job, actions), answers):
        raise HandoverError(wrong)
    changes = [_change(action, answers) for action in actions]
    ready = [c for c in changes if c.argv]
    rest = [c for c in changes if not c.argv]
    if not ready:
        raise HandoverError("These names need care, so no script can be made. Take a ticket.")
    power = shell == "powershell"
    text = _powershell if power else _bash
    lines = [
        f"# {clean(job.title)}: {_many(len(ready), 'change')}",
        f"# {NOBODY} Read it before you start it.",
        "# It asks before each command, and ends at the first error.",
        *(f"# Before you start: {clean(w)}" for w in dict.fromkeys(c.warning for c in ready) if w),
    ]
    if rest:
        lines += ["#", "# Not in this script. Do these by hand:"]
        lines += [f"#   {clean(c.place)}" for c in rest]
    programs = sorted({c.argv[0] for c in ready})
    start = _START_POWERSHELL if power else _START_BASH
    start = start.replace("@TOTAL@", str(len(ready)))
    lines += start.replace("@PROGRAMS@", (", " if power else " ").join(map(text, programs))).split(
        "\n"
    )
    for change in ready:
        shown = _shown(change.argv, shell)
        words = [text(word) for word in change.argv]
        if power:
            call = f"{words[0]} @({', '.join(words[1:])})"
            lines.append(f"Invoke-Change {text(change.name)} {text(shown)} {call}")
        else:
            lines.append(f"change {text(change.name)} {text(shown)} {' '.join(words)}")
    lines += ["", "Show-End" if power else "finish", ""]
    return "\n".join(lines if power else ["#!/usr/bin/env bash", *lines])


def _shown(argv: Sequence[str], shell: str) -> str:
    """The command as a person would write it."""
    text = _powershell if shell == "powershell" else _bash
    plain = re.compile(r"^[A-Za-z0-9_@%+=:./-]+$" if shell == "powershell"
                       else r"^[A-Za-z0-9_@%+=:,./-]+$")  # fmt: skip
    return " ".join(word if plain.match(word) else text(word) for word in argv)


def _many(number: int, word: str) -> str:
    return f"{number:,} {word}{'' if number == 1 else 's'}"


# --- text for people


def _code(text: str) -> str:
    """Text that Markdown shows as it is, with no links, mentions or formatting."""
    text = clean(text)
    fence = "`" * (max((len(run) for run in re.findall("`+", text)), default=0) + 1)
    space = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{space}{text}{space}{fence}"


def _block(lines: Iterable[str], kind: str) -> list[str]:
    body = [clean(line) for line in lines]
    longest = max((len(run) for line in body for run in re.findall("`+", line)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}{kind}", *body, fence]


def _head(job: Job) -> str:
    # Titles of own rules are the words of a person, so they are shown as they are.
    return f"# {_code(job.title)}" if ":" in job.title else f"# {job.title}"


def ticket(job: Job, actions: Sequence[Action], answers: Mapping[str, str]) -> str:
    """For a colleague who has never seen gcpguard."""
    if not _checked(job, actions):
        raise HandoverError("Choose something first.")
    changes = [_change(action, answers) for action in actions]
    check = load_checks().get(job.key)
    lines = [_head(job), "", f"Severity: {job.severity.value}", ""]
    if check:
        lines += ["## What is wrong", "", f"{check.finding}. {check.reason}", ""]
    lines += [f"## Where ({len(changes):,})", ""]
    lines += [f"- [ ] {_code(change.place)}" for change in changes]
    if job.key.startswith("identity."):
        lines += ["", "In detail:", "", *(f"- {_code(change.name)}" for change in changes)]
    lines += ["", "## What to do", ""]
    advice = dict.fromkeys(c.advice for c in changes if c.advice)
    commands = [fill(a.template, _values(a, answers), "posix") for a in actions if a.template]
    if commands:
        lines += ["Replace every `YOUR_...` first. These commands are for bash and zsh.", ""]
        lines += [*_block(commands, "bash"), ""]
    lines += [f"- {_code(text)}" for text in advice if not commands or not check]
    if warnings := dict.fromkeys(c.warning for c in changes if c.warning):
        lines += ["", "## Before you start", "", *(f"- {warning}" for warning in warnings)]
    lines += [
        "", "## How to check it", "",
        "Scan again with gcpguard. It is fixed when these resources are no longer listed for:",
        _code(job.key) + ".",
        "", f"{NOBODY}", "",
    ]  # fmt: skip
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines))


# Some settings can only be chosen when a resource is made. Terraform then makes a new one.
_REPLACED = (
    "Read the output of `terraform plan` before you apply it. If it says that a resource "
    "**must be replaced**, stop: it would be deleted, with its data, and made again."
)
_SETTING = re.compile(r"^(google_\w+)\.([\w.]+) = (.+)$")


def settings(specs: Iterable[str]) -> dict[str, list[tuple[tuple[str, ...], str]]]:
    """Terraform settings by resource type: the place inside it, and the value."""
    found: dict[str, list[tuple[tuple[str, ...], str]]] = {}
    for spec in specs:
        match = _SETTING.match(spec)
        if not match:
            raise ValueError(f"not a Terraform setting: {spec}")
        found.setdefault(match[1], []).append((tuple(match[2].split(".")), match[3]))
    return found


def _nested(entries: Sequence[tuple[tuple[str, ...], str]], depth: int) -> list[str]:
    space = "  " * depth
    lines: list[str] = []
    blocks: dict[str, list[tuple[tuple[str, ...], str]]] = {}
    for place, value in entries:
        if len(place) == 1:
            lines.append(f"{space}{place[0]} = {value}")
        else:
            blocks.setdefault(place[0], []).append((place[1:], value))
    for name, inside in blocks.items():
        lines += [f"{space}{name} {{", *_nested(inside, depth + 1), f"{space}}}"]
    return lines


def code_change(job: Job, actions: Sequence[Action]) -> str:
    """What to change in Terraform. Only settings that were compared with the provider."""
    if not _checked(job, actions):
        raise HandoverError("Choose something first.")
    changes = [_change(action, {}) for action in actions]
    check = load_checks().get(job.key)
    lines = [_head(job), ""]
    if check and check.terraform:
        lines += [
            "Set this in the code of each resource below. Replace every `YOUR_...` first.",
            "",
        ]
        body: list[str] = []
        for kind, entries in settings(check.terraform).items():
            body += [f'resource "{kind}" "..." {{', *_nested(entries, 1), "}", ""]
        lines += [*_block(body[:-1], "terraform"), "", _REPLACED, ""]
    elif actions[0].closes[0].source is Source.IDENTITY:
        lines += [
            "Look for the code that gives this access, and remove it. In Terraform these are "
            "resources whose type ends with `_iam_member`, `_iam_binding` or `_iam_policy`.", "",
        ]  # fmt: skip
    else:
        lines += ["No Terraform setting was verified for this, so none is named here.", ""]
        if check and check.schema:
            lines += ["Google calls the setting:", "", *(f"- `{s}`" for s in check.schema), ""]
        if commands := [a.template for a in actions[:1] if a.template]:
            lines += ["This command shows the value that it should have:", ""]
            shown = fill(commands[0], dict(actions[0].values), "posix")
            lines += [*_block([shown], "bash"), ""]
    if warnings := dict.fromkeys(c.warning for c in changes if c.warning):
        lines += [*(f"Before you start: {warning}" for warning in warnings), ""]
    lines += [f"## Resources ({len(changes):,})", ""]
    if job.key.startswith("identity."):
        lines += [f"- {_code(change.name)} on {_code(change.place)}" for change in changes]
    else:
        lines += [f"- {_code(change.place)}" for change in changes]
    return "\n".join([*lines, "", NOBODY, ""])


# --- files


def save(text: str, folder: Path, job: Job, kind: str, now: datetime) -> Path:
    """Write one form into the folder of the reports. Only this user can read it."""
    end = {"powershell": ".ps1", "posix": ".sh", "ticket": "-ticket.md", "code": "-code.md"}[kind]
    if not folder.exists():
        make_private_dir(folder)
    plain = re.sub(r"[^a-z0-9]+", "-", job.key.lower()).strip("-")[:60]
    first = f"{now:%Y-%m-%d-%H%M%S}_{plain}"
    path = folder / f"{first}{end}"
    number = 2
    while path.exists():
        path, number = folder / f"{first}-{number}{end}", number + 1
    make_private_file(path)
    # The old PowerShell reads a file as UTF-8 only when it starts with this mark.
    coding = "utf-8-sig" if kind == "powershell" else "utf-8"
    path.write_text(text, encoding=coding, newline="\r\n" if kind == "powershell" else "\n")
    return path


__all__ = [
    "BLANKS", "Change", "HandoverError", "blanks", "code_change", "example",
    "not_in_script", "problem", "save",
    "script", "settings", "ticket",
]  # fmt: skip

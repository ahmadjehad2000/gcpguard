"""Accepted risks. Each one has a reason, an owner and an end."""

import difflib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from gcpguard.model import Result, Status, accept
from gcpguard.private import make_private_dir, make_private_file
from gcpguard.review.lines import Entry, FileMistake, mistake, only_keys, read_entries
from gcpguard.safetext import clean

LONGEST = 365
_KEYS = {"check", "resource", "part", "reason", "owner", "expires"}
_HEADER = "# Accepted risks of gcpguard. Each entry ends on its expiry date.\n"

__all__ = ["ExceptionFile", "FileMistake", "RiskException", "apply_exceptions"]


@dataclass(frozen=True, slots=True)
class RiskException:
    check: str
    resource: str  # * and ? are wildcards
    reason: str
    owner: str
    expires: date
    part: str = ""
    line: int = 0

    def covers(self, result: Result) -> bool:
        return (
            result.check_id == self.check
            and (
                result.resource.name == self.resource
                or fnmatchcase(result.resource.name, self.resource)
            )
            and self.part in ("", result.part)
        )

    def __str__(self) -> str:
        return f"{self.reason} (accepted by {self.owner} until {self.expires.isoformat()})"


@dataclass(frozen=True, slots=True)
class Applied:
    results: tuple[Result, ...]
    used: tuple[RiskException, ...]
    expired: tuple[RiskException, ...]
    unused: tuple[RiskException, ...]


def _known_checks() -> set[str]:
    from gcpguard.checks.engine import load_checks

    return set(load_checks())


def _literal(name: str) -> str:
    """Write a resource name so that its own * and ? are not wildcards."""
    return "".join(f"[{c}]" if c in "*?[" else c for c in name)


def _what(result: Result) -> dict[str, object]:
    """One failure, and nothing else."""
    found: dict[str, object] = {
        "check": result.check_id,
        "resource": _literal(result.resource.name),
    }
    return found | ({"part": result.part} if result.part else {})


class _Plain(yaml.SafeDumper):
    """Write the same date many times instead of pointing back to the first one."""

    def ignore_aliases(self, data: object) -> bool:
        return True


def _text(dumper: yaml.SafeDumper, text: str) -> yaml.Node:
    # Line ends and invisible characters only survive between quotes.
    style = '"' if clean(text) != text else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", text, style=style)


_Plain.add_representer(str, _text)


class ExceptionFile:
    def __init__(self, path: Path) -> None:
        self.path = path

    def read(self, today: date) -> list[RiskException]:
        return [self._entry(entry, today) for entry in read_entries(self.path, "exceptions")]

    def _entry(self, entry: Entry, today: date) -> RiskException:
        only_keys(self.path, entry, _KEYS)
        for key in ("check", "resource", "reason", "owner", "expires"):
            if not entry.get(key):
                raise mistake(self.path, entry.line, f"{key} is missing")
        check = str(entry["check"])
        if (
            not check.startswith(("prowler.", "identity.", "rule."))
            and check not in _known_checks()
        ):
            near = difflib.get_close_matches(check, _known_checks(), 1)
            hint = f". Did you mean {near[0]}?" if near else ""
            raise mistake(self.path, entry.lines["check"], f"no check is called {check}{hint}")
        expires = entry["expires"]
        if isinstance(expires, datetime):
            expires = expires.date()
        if not isinstance(expires, date):
            raise mistake(
                self.path, entry.lines["expires"], "expires must be a date like 2027-06-30"
            )
        if expires > today + timedelta(days=LONGEST):
            text = f"an exception may last at most {LONGEST} days"
            raise mistake(self.path, entry.lines["expires"], text)
        return RiskException(
            check, str(entry["resource"]), str(entry["reason"]), str(entry["owner"]), expires,
            str(entry.get("part", "")), entry.line,
        )  # fmt: skip

    def add(self, result: Result, *, reason: str, owner: str, expires: date, today: date) -> None:
        self.add_many([result], reason=reason, owner=owner, expires=expires, today=today)

    def add_many(
        self, results: Sequence[Result], *, reason: str, owner: str, expires: date, today: date
    ) -> None:
        """All of them, or none. Half a decision would be worse than an error."""
        if not reason.strip() or not owner.strip():
            raise FileMistake("an exception needs a reason and an owner")
        if not today < expires <= today + timedelta(days=LONGEST):
            raise FileMistake(f"the end must be between tomorrow and {LONGEST} days from now")
        known = self.read(today)  # never add to a file that is already broken
        why = {"reason": reason.strip(), "owner": owner.strip(), "expires": expires}
        entries = [_what(result) | why for result in {r.key: r for r in results}.values()]
        if not entries:
            return
        added = yaml.dump(entries, Dumper=_Plain, allow_unicode=True, sort_keys=False, width=1000)
        old = self.path.read_text(encoding="utf-8") if self.path.exists() else ""
        if not old.strip():
            old = f"{_HEADER}exceptions:\n"
        # Keep the file as its author wrote it, and only add to its end.
        text = old.rstrip("\n") + "\n" + "".join(f"  {line}\n" for line in added.splitlines())
        wanted = [(e.check, e.resource, e.part) for e in known]
        wanted += [(str(e["check"]), str(e["resource"]), str(e.get("part", ""))) for e in entries]
        if not self._replace(text, wanted, today):
            # The list is written in another style. Then write all of it in ours.
            every = [dict(e) for e in read_entries(self.path, "exceptions")]
            text = yaml.dump(
                {"exceptions": [*every, *entries]}, Dumper=_Plain, allow_unicode=True,
                sort_keys=False, width=1000,
            )  # fmt: skip
            if not self._replace(_HEADER + text, wanted, today):
                raise FileMistake(f"{self.path} could not be changed. Add the exception by hand")

    def _replace(self, text: str, wanted: list[tuple[str, str, str]], today: date) -> bool:
        """Put new text in place of the file, but only if it reads back correctly."""
        if not self.path.parent.exists():
            make_private_dir(self.path.parent)
        draft = self.path.with_name(self.path.name + ".new")
        make_private_file(draft)
        draft.write_text(text, encoding="utf-8", newline="\n")
        try:
            found = ExceptionFile(draft).read(today)
            good = [(e.check, e.resource, e.part) for e in found] == wanted
        except FileMistake:
            good = False
        if good:
            Path(draft).replace(self.path)
        else:
            draft.unlink()
        return good


def apply_exceptions(
    results: Sequence[Result], rules: Sequence[RiskException], today: date
) -> Applied:
    active = [rule for rule in rules if today < rule.expires]
    used: list[RiskException] = []
    out = []
    for result in results:
        rule = None
        if result.status is Status.FAIL:
            rule = next((r for r in active if r.covers(result)), None)
        if rule:
            used.append(rule)
        out.append(accept(result, str(rule)) if rule else result)
    kept = tuple(rule for rule in active if rule in used)
    return Applied(
        tuple(out),
        kept,
        tuple(rule for rule in rules if today >= rule.expires),
        tuple(rule for rule in active if rule not in used),
    )

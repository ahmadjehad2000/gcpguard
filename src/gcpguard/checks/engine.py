"""Checks are data. This file reads them and turns assets into results."""

import dataclasses
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from importlib import resources
from typing import Any, Final

import yaml

from gcpguard.model import Completeness, Evidence, Resource, Result, Severity, Source, decide
from gcpguard.scan.hierarchy import Hierarchy
from gcpguard.store import Asset, Snapshot

MISSING: Final = object()


class CheckError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Seen:
    """What a check saw on one asset. None means that the data cannot answer the question."""

    violated: bool | None
    detail: str = ""
    part: str = ""
    applicable: bool = True
    evidence: tuple[Evidence, ...] = ()
    values: tuple[tuple[str, str], ...] = ()
    resource: Resource | None = None
    fact: bool = False  # the text describes what is there, and not what is wrong
    fix: str = ""  # another command, written by us, when the usual one does not fit


@dataclass(frozen=True, slots=True)
class Check:
    id: str
    tier: int
    severity: Severity
    types: tuple[str, ...]
    finding: str
    reason: str
    fix: str
    content: str = "RESOURCE"
    warning: str = ""
    cis: str = ""
    verified: bool = True
    unverified_because: str = ""
    field: str = ""
    op: str = ""
    value: Any = None
    missing: str = ""
    function: str = ""
    args: Mapping[str, Any] = dataclasses.field(default_factory=dict)
    schema: tuple[str, ...] = ()  # "container.v1:Cluster.legacyAbac.enabled"
    needs: tuple[str, ...] = ()  # other asset types the function reads
    whole_scope: bool = False  # the function looks at all assets at once
    job: str = ""  # what to do about it, for one resource or for fifty
    terraform: tuple[str, ...] = ()  # "google_x.block.setting = value", compared with the provider
    choose_first: bool = False  # it is often meant to be like this, so nothing is chosen for you

    @property
    def service(self) -> str:
        return self.id.split(".", 1)[0]


Answer = Seen | Iterable[Seen]
Function = Callable[..., Answer]
FUNCTIONS: dict[str, Function] = {}


def check_function(name: str) -> Callable[[Function], Function]:
    def register(function: Function) -> Function:
        if name in FUNCTIONS:
            raise CheckError(f"two functions are called {name}")
        FUNCTIONS[name] = function
        return function

    return register


# --- reading the catalogue

_KEYS = {
    "id", "tier", "severity", "type", "content", "field", "op", "value", "missing", "function",
    "args", "schema", "needs", "whole_scope", "finding", "reason", "fix", "warning", "cis",
    "verified", "unverified_because", "job", "choose_first",
    "terraform",
}  # fmt: skip


def parse_check(raw: Mapping[str, Any]) -> Check:
    name = raw.get("id", "?")
    if extra := set(raw) - _KEYS:
        raise CheckError(f"{name}: unknown keys {sorted(extra)}")
    for key in ("id", "tier", "severity", "type", "finding", "reason", "fix"):
        if not raw.get(key):
            raise CheckError(f"{name}: {key} is required")
    if bool(raw.get("field")) == bool(raw.get("function")):
        raise CheckError(f"{name}: give either a field or a function")
    if raw.get("field"):
        if raw.get("op") not in OPERATORS:
            raise CheckError(f"{name}: unknown operator {raw.get('op')}")
        if raw.get("missing") not in ("pass", "fail", "unknown"):
            raise CheckError(f"{name}: say what a missing field means: pass, fail or unknown")
    if raw.get("tier") not in (1, 2):
        raise CheckError(f"{name}: tier is 1 or 2")
    if raw.get("verified", True) is False and not raw.get("unverified_because"):
        raise CheckError(f"{name}: say why it is not verified")
    kinds = raw["type"] if isinstance(raw["type"], list) else [raw["type"]]
    return Check(
        id=raw["id"],
        tier=raw["tier"],
        severity=Severity(raw["severity"]),
        types=tuple(kinds),
        content=raw.get("content", "RESOURCE"),
        finding=raw["finding"],
        reason=raw["reason"],
        fix=raw["fix"],
        warning=raw.get("warning", ""),
        cis=str(raw.get("cis", "")),
        verified=raw.get("verified", True),
        unverified_because=raw.get("unverified_because", ""),
        field=raw.get("field", ""),
        op=raw.get("op", ""),
        value=raw.get("value"),
        missing=raw.get("missing", ""),
        function=raw.get("function", ""),
        args=raw.get("args", {}),
        schema=tuple(raw.get("schema", ())),
        needs=tuple(raw.get("needs", ())),
        whole_scope=raw.get("whole_scope", False),
        job=raw.get("job", ""),
        choose_first=raw.get("choose_first", False),
        terraform=tuple(raw.get("terraform", ())),
    )


@cache
def load_checks() -> dict[str, Check]:
    from gcpguard.checks import functions

    functions.load()
    text = resources.files("gcpguard.checks").joinpath("checks.yaml").read_text(encoding="utf-8")
    found: dict[str, Check] = {}
    for raw in yaml.safe_load(text):
        check = parse_check(raw)
        if check.id in found:
            raise CheckError(f"two checks are called {check.id}")
        if check.function and check.function not in FUNCTIONS:
            raise CheckError(f"{check.id}: no function is called {check.function}")
        found[check.id] = check
    return found


def types_to_read(checks: Iterable[Check]) -> list[str]:
    return sorted({t for check in checks for t in (*check.types, *check.needs)})


# --- looking at one field


def extract(data: Any, path: str) -> Iterator[Any]:
    """Every value at the path. a[].b looks into each element. Absent values are MISSING."""
    key, _, rest = path.partition(".")
    each = key.endswith("[]")
    found: Any = data.get(key.removesuffix("[]"), MISSING) if isinstance(data, dict) else MISSING
    if each and (found is MISSING or not found):
        return  # Google leaves out empty lists, and in an empty list nothing can be wrong
    if found is MISSING or found is None:
        yield MISSING
    elif each:
        for item in found:
            yield from extract(item, rest) if rest else (item,)
    elif rest:
        yield from extract(found, rest)
    else:
        yield found


_DURATION = re.compile(r"^(\d+(?:\.\d+)?)s$")


def _seconds(value: Any) -> float:
    match = _DURATION.match(str(value))
    if not match:
        raise ValueError(value)
    return float(match[1])


def when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


OPERATORS: Final[dict[str, Callable[[Any, Any, datetime], bool]]] = {
    "is_true": lambda found, _, __: found is True,
    "is_false": lambda found, _, __: found is False,
    "equals": lambda found, want, _: bool(found == want),
    "not_equals": lambda found, want, _: bool(found != want),
    "in": lambda found, want, _: found in want,
    "not_in": lambda found, want, _: found not in want,
    "contains": lambda found, want, _: want in found,
    "is_empty": lambda found, _, __: not found,
    "less_than": lambda found, want, _: float(found) < want,
    "shorter_than_seconds": lambda found, want, _: _seconds(found) < want,
    "older_than_days": lambda found, want, now: (now - when(found)).days >= want,
}


def look(check: Check, asset: Asset, now: datetime) -> Seen:
    answers: list[bool | None] = []
    shown = ""
    for found in extract(asset.data, check.field):
        if found is MISSING:
            answers.append({"fail": True, "pass": False, "unknown": None}[check.missing])
            shown = shown or f"{check.field} is not set"
            continue
        try:
            answers.append(OPERATORS[check.op](found, check.value, now))
        except (TypeError, ValueError):
            answers.append(None)
        if answers[-1]:
            shown = f"{check.field} is {found}"
    if not answers:
        # An empty list is fine where a missing value is fine. Elsewhere the rule has no subject.
        fine = check.missing == "pass"
        return Seen(False, "" if fine else "there is nothing to check in it", applicable=fine)
    if any(answers):
        return Seen(True, shown)
    return Seen(None if None in answers else False, shown, fact=True)


def _looks(check: Check, asset: Asset, now: datetime) -> Iterator[Seen]:
    """Each node pool is changed by its own command, so each one gets its own answer."""
    pools = asset.data.get("nodePools") if check.field.startswith("nodePools[].") else None
    if not pools:
        yield look(check, asset, now)
        return
    for pool in pools:
        seen = look(check, dataclasses.replace(asset, data={"nodePools": [pool]}), now)
        name = str(pool.get("name", ""))
        detail = f"node pool {name}: {seen.detail}" if name and seen.detail else seen.detail
        values = (("your_pool", name),) if name else ()
        yield dataclasses.replace(seen, detail=detail, part=name, values=values)


# --- running


class Context:
    """What a check function may ask for. Every answer comes with its evidence."""

    def __init__(
        self, snapshot: Snapshot, *, now: datetime | None = None, own_domains: Sequence[str] = ()
    ) -> None:
        self.snapshot = snapshot
        self.scope = snapshot.get_meta("scope")
        self.now = now or datetime.now(UTC)
        self.tree = Hierarchy(snapshot)
        self.extra_domains = tuple(d.lower() for d in own_domains)
        self._assets: dict[tuple[str, str], tuple[list[Asset], tuple[Evidence, ...]]] = {}
        self.memo: dict[Any, Any] = {}

    def assets(
        self, kind: str, content: str = "RESOURCE"
    ) -> tuple[list[Asset], tuple[Evidence, ...]]:
        key = kind, content
        if key not in self._assets:
            self._assets[key] = self.snapshot.assets(kind, content)
        return self._assets[key]


_PLACES = ("locations", "zones", "regions")


def names_in(resource: str) -> dict[str, str]:
    """The parts of a full resource name, for use in a command."""
    # Kubernetes objects carry extra words that are not pairs of a kind and a name.
    plain = re.sub(r"(/clusters/[^/]+)/k8s/", r"\1/", resource)
    plain = re.sub(r"/[a-z.]+\.k8s\.io/", "/", plain)
    parts = plain.removeprefix("//").split("/")[1:]
    pairs = dict(zip(parts[::2], parts[1::2], strict=False))
    values = {_singular(kind): name for kind, name in pairs.items()}
    for kind in ("project", "folder", "organization"):
        if kind in values:
            values["owner"] = f"{kind}={values[kind]}"
            break
    values["place"] = f"region={pairs['regions']}" if "regions" in pairs else "global"
    values["location"] = next((pairs[k] for k in _PLACES if k in pairs), "global")
    values["name"] = parts[-1] if parts else resource
    values["full"] = "/".join(parts)
    return values


def _singular(word: str) -> str:
    return f"{word[:-3]}y" if word.endswith("ies") else word.removesuffix("s")


def _resource(asset: Asset, kind: str) -> Resource:
    return Resource(asset.name, kind, asset.project, names_in(asset.name)["location"])


def scope_resource(scope: str) -> Resource:
    kind = {"p": "Project", "f": "Folder", "o": "Organization"}[scope[0]]
    return Resource(
        f"//cloudresourcemanager.googleapis.com/{scope}",
        f"cloudresourcemanager.googleapis.com/{kind}",
        scope if scope.startswith("projects/") else "",
    )


def run_check(check: Check, context: Context) -> list[Result]:
    function = FUNCTIONS.get(check.function)
    results: list[Result] = []

    def add(seen: Seen, resource: Resource, own: tuple[Evidence, ...]) -> None:
        target = seen.resource or resource
        values = {**names_in(target.name), "project": _project(context, target)}
        if seen.fix:
            values["fix"] = seen.fix
        evidence = (*own, *seen.evidence)
        passes = seen.violated is False and seen.applicable and all(e.complete for e in evidence)
        # "PASS, reachable from the internet" would confuse everyone.
        detail = "" if passes and not seen.fact else seen.detail
        results.append(
            decide(
                check.id,
                target,
                seen.violated,
                evidence,
                applicable=seen.applicable,
                severity=check.severity,
                source=Source.NATIVE,
                detail=detail,
                part=seen.part,
                values=tuple(sorted({**values, **dict(seen.values)}.items())),
            )
        )

    whole = scope_resource(context.scope)
    if check.whole_scope:
        if function is None:
            raise CheckError(f"{check.id}: a check of the whole scope needs a function")
        for seen in _many(function(context, **check.args)):
            add(seen, whole, ())
        return results
    for kind in check.types:
        assets, evidence = context.assets(kind, check.content)
        for asset in assets:
            own = (Evidence(asset.name, Completeness.COMPLETE),)
            answer = (
                function(asset, context, **check.args)
                if function
                else _looks(check, asset, context.now)
            )
            for seen in _many(answer):
                add(seen, _resource(asset, kind), own)
        off = [item for item in evidence if item.off]
        if off:
            # The proof is the list of services, which was read. It is no proof of emptiness.
            add(Seen(False, _off(off), f"off|{kind}", applicable=False), whole,
                tuple(Evidence(item.unit_id, Completeness.COMPLETE) for item in off))  # fmt: skip
        gaps = tuple(item for item in evidence if not item.complete and not item.off)
        if gaps:
            # What was read is judged above. What was not read must stay visible.
            add(Seen(False, "not every resource could be read", f"rest|{kind}"), whole, gaps)
    if not results:
        proof = tuple(e for kind in check.types for e in context.assets(kind, check.content)[1])
        add(Seen(False, "nothing of this kind exists here", applicable=False), whole, proof)
    return results


def _off(gaps: Sequence[Evidence]) -> str:
    more = f", and the same in {len(gaps) - 1} more places" if len(gaps) > 1 else ""
    return f"{gaps[0].missing}{more}"


def _many(answer: Answer) -> Iterable[Seen]:
    return (answer,) if isinstance(answer, Seen) else answer


def _project(context: Context, resource: Resource) -> str:
    """Commands read better with the project ID than with its number."""
    if not resource.project:
        return names_in(resource.name).get("project", "")
    known = context.memo.setdefault("projects", None) or context.tree.projects()
    context.memo["projects"] = known
    return known.get(resource.project) or names_in(resource.name).get(
        "project", resource.project.removeprefix("projects/")
    )


def run_checks(context: Context, checks: Iterable[Check]) -> list[Result]:
    return [result for check in checks for result in run_check(check, context)]


# --- fix commands

_SAFE = re.compile(r"^[A-Za-z0-9_@%+=:,./-]+$")
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def quote(value: str, shell: str) -> str:
    """Quote one value so that a hostile name stays a name."""
    from gcpguard.safetext import clean

    value = clean(value)
    comma = shell == "powershell" and "," in value  # it would become a list of two arguments
    if _SAFE.match(value) and not value.startswith(("-", "@", "~")) and not comma:
        return value
    if shell == "powershell":
        # PowerShell accepts five characters as a single quote. Doubling makes each one a letter.
        value = re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", value)
        # The old PowerShell splits arguments at this character, so a similar one stands for it.
        return "'" + value.replace('"', "\u201d") + "'"
    return "'" + value.replace("'", "'\"'\"'") + "'"


def fix_command(check: Check, values: Mapping[str, str], shell: str = "posix") -> str:
    return fill(check.fix, values, shell)


def fill(template: str, values: Mapping[str, str], shell: str = "posix") -> str:
    """Put quoted values into a command. The template is ours, the values are hostile."""

    def one(match: re.Match[str]) -> str:
        if match[1] in ("owner", "place"):  # a whole flag, like --organization=12 or --global
            flag, equals, value = values.get(match[1], "project=YOUR_PROJECT").partition("=")
            return f"--{flag}={quote(value, shell)}" if equals else f"--{flag}"
        if match[1].startswith("opt_"):  # a flag that is left out when there is no value
            flag = match[1].removeprefix("opt_")
            return f"--{flag}={quote(values[flag], shell)}" if values.get(flag) else ""
        # What only a person can know is written like YOUR_ACCOUNT.
        blank = "YOUR_" + match[1].removeprefix("your_").upper()
        return quote(values.get(match[1]) or blank, shell)

    words = template.split()
    if shell == "powershell":
        words = [f"'{w}'" if "," in w and not set(w) & set("'\"{") else w for w in words]
    return " ".join(_PLACEHOLDER.sub(one, " ".join(words)).split()).strip()

"""Rules that an organization writes for itself."""

import difflib
import hashlib
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from gcpguard.checks.engine import Context, scope_resource
from gcpguard.checks.functions.governance import policy_state
from gcpguard.identity.paths import PathFinder, tell
from gcpguard.identity.permissions import SET_POLICY
from gcpguard.identity.policy import Identity, Verdict, normal
from gcpguard.model import Completeness, Evidence, Result, Severity, Source, decide
from gcpguard.review.lines import Entry, mistake, only_keys, read_entries

KINDS = ("cannot_control", "only_members", "org_policy_enforced")
_MEMBER = re.compile(
    r"^(?:(?:user|group|serviceAccount|domain):.+|principal(?:Set)?://.+|allUsers|allAuthenticatedUsers)$"
)
_NODE = re.compile(r"^(?:projects|folders|organizations)/[^/]+$")
_FULL = (Evidence("rule", Completeness.COMPLETE),)


@dataclass(frozen=True, slots=True)
class Rule:
    name: str
    kind: str
    severity: Severity
    who: tuple[str, ...]
    what: tuple[str, ...]
    names: tuple[str, ...]  # a role, or the constraints

    @property
    def id(self) -> str:
        words = re.sub(r"[^a-z0-9]+", "_", self.name.lower()).strip("_") or "rule"
        # The short sum keeps names apart that differ only in signs or are in another script.
        return f"rule.{words}.{hashlib.sha256(self.name.encode('utf-8')).hexdigest()[:6]}"


def _texts(path: Path, body: Entry, key: str, *, empty: bool = False) -> tuple[str, ...]:
    value = body.get(key)
    if isinstance(value, str):
        value = [value]
    good = isinstance(value, list) and all(isinstance(v, str) for v in value)
    if value is None or not good or not (value or empty):
        raise mistake(
            path, body.lines.get(key, body.line), f"{key} needs a text or a list of texts"
        )
    return tuple(value)


def read_rules(path: Path) -> list[Rule]:
    rules: list[Rule] = []
    for entry in read_entries(path, "rules"):
        only_keys(path, entry, {"name", "severity", *KINDS})
        if not entry.get("name"):
            raise mistake(path, entry.line, "a rule needs a name")
        if any(rule.name == str(entry["name"]) for rule in rules):
            raise mistake(path, entry.lines["name"], "another rule already has this name")
        found = [kind for kind in KINDS if kind in entry]
        if len(found) != 1 or not isinstance(entry[found[0]], Entry):
            raise mistake(path, entry.line, f"a rule needs exactly one of {', '.join(KINDS)}")
        severity = entry.get("severity", "high")
        if severity not in list(Severity):
            raise mistake(
                path, entry.lines["severity"], f"severity is one of {', '.join(Severity)}"
            )
        kind, body = found[0], entry[found[0]]
        who: tuple[str, ...] = ()
        names: tuple[str, ...] = ()
        if kind == "cannot_control":
            only_keys(path, body, {"who", "what"})
            who, what = _texts(path, body, "who"), _texts(path, body, "what")
        elif kind == "only_members":
            only_keys(path, body, {"role", "on", "members"})
            who, what = _texts(path, body, "members", empty=True), _texts(path, body, "on")
            names = _texts(path, body, "role")
            if not all("roles/" in name for name in names):
                raise mistake(path, body.lines["role"], "a role looks like roles/owner")
        else:
            only_keys(path, body, {"constraint", "on"})
            what, names = _texts(path, body, "on"), _texts(path, body, "constraint")
            names = tuple(name.removeprefix("constraints/") for name in names)
        for member in who:
            if not _MEMBER.match(member):
                key = "who" if kind == "cannot_control" else "members"
                text = f"{member} needs its kind in front, like user:{member} or group:{member}"
                raise mistake(path, body.lines[key], text)
        for node in what:
            if not _NODE.match(node):
                key = "what" if kind == "cannot_control" else "on"
                text = f"{node} is not a place. Write projects/ID, folders/123 or organizations/123"
                raise mistake(path, body.lines[key], text)
        rules.append(Rule(str(entry["name"]), kind, Severity(severity), who, what, names))
    return rules


# --- checking


def check_rules(rules: Sequence[Rule], identity: Identity, context: Context) -> list[Result]:
    checker = _Checker(identity, context)
    return [result for rule in rules for result in checker.check(rule)]


class _Checker:
    def __init__(self, identity: Identity, context: Context) -> None:
        self.identity = identity
        self.context = context
        self.finder = PathFinder(identity)
        self.evidence = (
            *identity.grant_evidence,
            *identity.hierarchy_evidence,
            *identity.role_evidence,
            *(
                Evidence(
                    g, Completeness.MISSING, why, "let the scanner see the members of this group"
                )
                for g, why in sorted(identity.unreadable_groups.items())
            ),
        )
        self.nodes = {
            *identity.parents, *identity.parents.values(), *identity.tree.projects(), context.scope,
        }  # fmt: skip
        self.people = {
            *identity.of_member, *identity.members,
            *(m for inside in identity.members.values() for m in inside),
            *(f"serviceAccount:{email}" for email in identity.accounts),
        }  # fmt: skip

    def _result(
        self, rule: Rule, node: str, violated: bool | None, evidence: Sequence[Evidence],
        detail: str, part: str = "", *, applicable: bool = True,
    ) -> Result:  # fmt: skip
        return decide(
            rule.id, scope_resource(node), violated, evidence, applicable=applicable,
            severity=rule.severity, source=Source.RULE, detail=detail, part=part,
            values=(("rule", rule.name),),
        )  # fmt: skip

    def check(self, rule: Rule) -> list[Result]:
        out: list[Result] = []
        for written in rule.what:
            node = self.identity.project(written) if written.startswith("projects/") else written
            if node not in self.nodes:
                ids = [f"projects/{pid}" for pid in self.identity.tree.projects().values()]
                hint = _hint(written, [*ids, *self.nodes])
                text = f"{rule.name}: {written} is not part of this scan{hint}"
                out.append(
                    self._result(rule, self.context.scope, None, self.identity.hierarchy_evidence
                                 or _FULL, text, written, applicable=False)
                )  # fmt: skip
                continue
            out += getattr(self, f"_{rule.kind}")(rule, node)
        return out

    def _cannot_control(self, rule: Rule, node: str) -> list[Result]:
        chosen, strangers = [], []
        for pattern in map(normal, rule.who):
            found = sorted(m for m in self.people if m == pattern or fnmatchcase(m, pattern))
            chosen += found
            if not found:
                strangers.append(pattern)
        out = []
        for pattern in strangers:
            text = f"{rule.name}: nobody matches {pattern}{_hint(pattern, self.people)}"
            out.append(
                self._result(rule, node, None, self.evidence, text, pattern, applicable=False)
            )
        if not chosen:
            return out
        failed: set[str] = set()
        bad = []
        for who in self._with_members(chosen):
            if self.identity.identities(who)[0] & failed:
                continue  # the group that includes this person is reported already
            violated, detail = self._control(who, node)
            if violated is False:
                continue
            if violated:
                failed.add(who)
            gap = Evidence(
                who, Completeness.PARTIAL, detail, "read the condition and decide by hand"
            )
            proof = _FULL if violated else (gap,)
            bad.append(self._result(rule, node, violated, proof, f"{rule.name}: {detail}", who))
        if bad:
            return out + bad
        text = f"{rule.name}: no way was found"
        return [*out, self._result(rule, node, False, self.evidence, text)]

    def _with_members(self, chosen: Iterable[str]) -> list[str]:
        """The groups first, and then everybody inside them."""
        seen, todo = dict.fromkeys(chosen), list(chosen)
        while todo:
            for member in sorted(self.identity.members.get(todo.pop(0), ())):
                if member not in seen:
                    seen[member] = None
                    todo.append(member)
        return list(seen)

    def _control(self, who: str, node: str) -> tuple[bool | None, str]:
        permission = SET_POLICY[node.split("/", 1)[0]]
        direct = self.identity.access(who, permission, node)
        if direct.verdict is Verdict.ALLOWED:
            return True, f"{who} can change who has access to {node}: {'; '.join(direct.why)}"
        path = self.finder.to(who, node)
        if path is not None and path.sure:
            return True, tell(path)
        if path is not None:
            return None, path.doubt
        if direct.verdict is Verdict.UNKNOWN and not direct.gap:
            return None, "; ".join(direct.why)
        return False, ""

    def _only_members(self, rule: Rule, node: str) -> list[Result]:
        for role in rule.names:
            if self.identity.permissions(role) is None:
                known = {g.role for grants in self.identity.on_node.values() for g in grants}
                hint = _hint(role, known | self.identity.known_roles)
                text = f"{rule.name}: no role is called {role}{hint}"
                evidence = tuple(self.identity.role_evidence) or _FULL
                return [self._result(rule, node, None, evidence, text, applicable=False)]
        allowed = [normal(member) for member in rule.who]
        bad = []
        for place in self.identity.chain(node):
            for grant in self.identity.on_node.get(place, ()):
                if grant.role not in rule.names:
                    continue
                if any(grant.member == a or fnmatchcase(grant.member, a) for a in allowed):
                    continue
                detail = f"{rule.name}: {grant}"
                bad.append(self._result(rule, node, True, _FULL, detail, f"{grant.member}|{place}"))
        if bad:
            return bad
        evidence = (*self.identity.grant_evidence, *self.identity.hierarchy_evidence)
        text = f"{rule.name}: nobody else holds it"
        return [self._result(rule, node, False, evidence, text)]

    def _org_policy_enforced(self, rule: Rule, node: str) -> list[Result]:
        state = policy_state(self.context, node, rule.names)
        names = " or ".join(rule.names)
        if state.enforced:
            text = f"{rule.name}: {names} is enforced on {state.where}"
            return [self._result(rule, node, False, state.evidence, text)]
        proven = state.enforced is False and all(e.complete for e in state.evidence)
        text = f"{rule.name}: {names} is not enforced on {node}"
        return [self._result(rule, node, True if proven else None, state.evidence, text)]


def _hint(word: str, known: Iterable[str]) -> str:
    near = difflib.get_close_matches(word, list(known), 1, 0.75)
    return f". Did you mean {near[0]}?" if near else ". Check the spelling"

"""Organization policies, audit logs and VPC Service Controls."""

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from gcpguard.checks.engine import Context, Seen, check_function, scope_resource
from gcpguard.checks.functions.gke import everywhere
from gcpguard.model import Completeness, Evidence, Resource
from gcpguard.scan.hierarchy import ANCESTRY, NODE
from gcpguard.scan.routes import ORGANIZATION
from gcpguard.store import Asset

POLICY = "orgpolicy.googleapis.com/Policy"
SINK = "logging.googleapis.com/LogSink"


def own_domains(context: Context) -> tuple[frozenset[str], tuple[Evidence, ...]]:
    found, _ = context.assets(NODE, ORGANIZATION)
    names = {str(a.data.get("displayName", "")).lower() for a in found} | set(context.extra_domains)
    own = frozenset(names - {""})
    if own:
        return own, ()
    gap = Evidence(
        ORGANIZATION,
        Completeness.MISSING,
        "the organization's own domain",
        "name it with --own-domain example.com",
    )
    return own, (gap,)


# --- organization policies


@dataclass(frozen=True, slots=True)
class PolicyState:
    enforced: bool | None
    evidence: tuple[Evidence, ...]
    where: str = ""


def _policies(context: Context) -> dict[tuple[str, str], dict[str, Any]]:
    if "policies" not in context.memo:
        ids = {pid: number for number, pid in context.tree.projects().items() if pid}
        found = {}
        for asset in context.assets(POLICY)[0]:
            name = str(asset.data.get("name") or asset.name.split(".com/", 1)[-1])
            match = re.match(r"^((?:projects|folders|organizations)/([^/]+))/policies/(.+)$", name)
            if match:
                node = ids.get(match[2], match[1])
                found[node, match[3]] = asset.data
        context.memo["policies"] = found
    policies: dict[tuple[str, str], dict[str, Any]] = context.memo["policies"]
    return policies


def _strict(
    spec: dict[str, Any], bad: Sequence[str] = (), must_deny: Sequence[str] = ()
) -> bool | None:
    """Does this policy restrict what it should? None when only a person can tell."""

    def restricts(rule: dict[str, Any]) -> bool | None:
        values = rule.get("values", {})
        if rule.get("enforce") is True or rule.get("denyAll"):
            return True
        if allowed := values.get("allowedValues"):
            return not any(str(v).removeprefix("is:") in bad for v in allowed)
        if denied := values.get("deniedValues"):
            if must_deny:
                return set(must_deny) <= {str(v).removeprefix("is:") for v in denied}
            return None  # forbidding some values says little about the others
        return False

    rules = spec.get("rules", ())
    plain = [restricts(r) for r in rules if not r.get("condition")]
    conditional = [restricts(r) for r in rules if r.get("condition")]
    if any(r.get("allowAll") for r in rules if not r.get("condition")):
        plain = [False]
    if True in plain:
        return True if all(conditional) else None
    if None in plain:
        return None
    return None if any(answer is not False for answer in conditional) else False


def _read_at(context: Context, place: str) -> tuple[Evidence, ...]:
    """Proof that the policies on this very node were read."""
    above = context.tree.ancestors(place)
    seen = []
    for unit in context.snapshot.units():
        if (unit.data_type, unit.content) != (POLICY, "RESOURCE"):
            continue
        if unit.scope in above or unit.scope == f"{place}#self":
            seen.append(context.snapshot.unit_evidence(unit))
    if any(e.complete for e in seen):
        return (Evidence(place, Completeness.COMPLETE),)
    if seen:
        return tuple(e for e in seen if not e.complete)
    return (
        Evidence(place, Completeness.MISSING, f"organization policies on {place}",
                 "scan from the organization, or let the scanner read it"),
    )  # fmt: skip


def policy_state(
    context: Context,
    node: str,
    constraints: Sequence[str],
    bad: Sequence[str] = (),
    must_deny: Sequence[str] = (),
) -> PolicyState:
    """Is one of these constraints in force on this node? Any version of it counts."""
    policies = _policies(context)
    chain = context.tree.ancestors(node)
    best: bool | None = False
    for constraint in constraints:
        proof: list[Evidence] = []
        for place in chain:
            proof += _read_at(context, place)
            spec = (policies.get((place, constraint)) or {}).get("spec")
            if spec is None:
                continue
            if spec.get("reset"):
                break
            strict = _strict(spec, bad, must_deny)
            if strict:
                # Every node on the way up could have switched it off again.
                return PolicyState(True, tuple(proof), place)
            if strict is None:
                best = None
            if not spec.get("inheritFromParent"):
                break
    # "Not in force" is proven only when the whole way up to the top was seen.
    above = tuple(e for e in context.snapshot.evidence_of(ANCESTRY) if not e.complete)
    return PolicyState(best, (*(e for place in chain for e in _read_at(context, place)), *above))


@check_function("orgpolicy.enforced")
def orgpolicy_enforced(
    context: Context,
    constraints: list[str],
    bad: Sequence[str] = (),
    must_deny: Sequence[str] = (),
) -> Iterator[Seen]:
    names = " or ".join(constraints)
    state = policy_state(context, context.scope, constraints, bad, must_deny)
    if state.enforced is None:
        yield Seen(
            None, f"how far {names} reaches must be read by a person", evidence=state.evidence
        )
    elif state.enforced:
        yield Seen(False, f"enforced on {state.where}", fact=True, evidence=state.evidence)
    else:
        # A missing policy can only be called missing when every policy was read.
        proven = all(e.complete for e in state.evidence)
        yield Seen(True if proven else None, f"{names} is not enforced", evidence=state.evidence)
        return
    for (node, constraint), data in sorted(_policies(context).items()):
        if constraint not in constraints or node == context.scope:
            continue
        if context.scope not in context.tree.ancestors(node):
            continue
        spec = data.get("spec") or {}
        strict = _strict(spec, bad, must_deny)
        if strict or (strict is False and spec.get("inheritFromParent") and not spec.get("reset")):
            continue
        if policy_state(context, node, constraints, bad, must_deny).enforced is True:
            continue
        off = strict is False or bool(spec.get("reset"))
        words = "is switched off" if off else "applies only in part"
        yield Seen(
            True if off else None,
            f"{constraint} {words} on {node}",
            part=node,
            resource=scope_resource(node),
            evidence=(Evidence(node, Completeness.COMPLETE),),
        )
    if gaps := tuple(e for e in context.assets(POLICY)[1] if not e.complete):
        text = "a project that could not be read may switch it off"
        yield Seen(None, text, part="rest", evidence=gaps)


# --- audit logs


def _organization(context: Context) -> str:
    top = context.tree.ancestors(context.scope)[-1]
    return top if top.startswith("organizations/") else ""


_AUDIT = r"cloudaudit\.googleapis\.com"
_ALL_AUDIT = re.compile(rf'^\(?\s*logname\s*[:=]~?\s*"?{_AUDIT}/?"?\s*\)?$', re.I)
_ONE_LOG = re.compile(r'^\(?\s*(?:logname\s*=\s*"[^"]+"|log_id\(\s*"[^"]+"\s*\))\s*\)?$', re.I)


def _keeps_audit_logs(text: str) -> bool | None:
    """Does a filter match all audit logs? A filter can be anything, so judge only clear cases."""
    plain = " ".join(text.split())
    if not plain or _ALL_AUDIT.match(plain):
        return True
    lowered = plain.lower()
    if (
        "audit" in lowered
        or "protopayload" in lowered
        or re.search(r"\bnot\b|!=|!:|(?:^|\s)-\w", lowered)
    ):
        return None
    return False


def _drops_audit_logs(text: str) -> bool | None:
    """Does an exclusion remove audit logs? Only one named other log is clearly harmless."""
    plain = " ".join(text.split())
    if not plain or _ALL_AUDIT.match(plain):
        return True
    if _ONE_LOG.match(plain) and not re.search(_AUDIT, plain, re.I):
        return False
    return None


def _sinks(context: Context, organization: str) -> list[Asset]:
    return [
        a
        for a in context.assets(SINK)[0]
        if f"/{organization}/sinks/" in a.name and not a.name.endswith(("/_Default", "/_Required"))
    ]


@check_function("logging.no_org_sink")
def no_org_sink(context: Context) -> Seen:
    organization = _organization(context)
    evidence = context.assets(SINK)[1]
    if not organization:
        gap = Evidence("organization", Completeness.MISSING, "the organization above this scope",
                       "scan from the organization, or let the scanner read it")  # fmt: skip
        return Seen(None, evidence=(gap,))
    unsure = []
    for sink in _sinks(context, organization):
        if sink.data.get("disabled") or not sink.data.get("includeChildren"):
            continue
        keeps = _keeps_audit_logs(str(sink.data.get("filter", "")))
        dropped = [
            _drops_audit_logs(str(e.get("filter", "")))
            for e in sink.data.get("exclusions", ())
            if not e.get("disabled")
        ]
        if keeps and any(answer is not False for answer in dropped):
            keeps = None
        if keeps:
            return Seen(
                False,
                f"{sink.data.get('name')} collects them",
                fact=True,
                evidence=(Evidence(sink.name, Completeness.COMPLETE),),
            )
        if keeps is None:
            unsure.append(str(sink.data.get("name")))
    if unsure:
        return Seen(None, f"the filter of {', '.join(unsure)} needs a person", evidence=evidence)
    proven = all(e.complete for e in evidence)
    return Seen(
        True if proven else None, "no sink collects them for all projects", evidence=evidence
    )


@check_function("logging.audit_excluded")
def audit_excluded(asset: Asset, context: Context) -> Iterator[Seen]:
    bad = False
    for exclusion in asset.data.get("exclusions", ()):
        if exclusion.get("disabled"):
            continue
        drops = _drops_audit_logs(str(exclusion.get("filter", "")))
        if drops is not False:
            bad = True
            name = str(exclusion.get("name", "?"))
            words = "drops" if drops else "may drop"
            yield Seen(drops, f"the exclusion {name} {words} audit logs", part=name,
                       values=(("your_exclusion", name),) if name != "?" else ())  # fmt: skip
    if not bad:
        yield Seen(False)


@check_function("logging.sink_outside")
def sink_outside(asset: Asset, context: Context) -> Seen:
    destination = str(asset.data.get("destination", ""))
    match = re.search(r"/projects/([^/]+)", destination)
    known = context.tree.projects()
    inside = {*known.values(), *(n.removeprefix("projects/") for n in known)}
    inside.add(context.scope.removeprefix("projects/"))
    if match:
        if match[1] in inside:
            return Seen(False)
        whole = context.scope.startswith("organizations/")
        gaps = _hierarchy_gaps(context)
        if whole and not gaps:
            return Seen(True, f"logs leave the organization: {destination}")
        return Seen(None, f"{destination} is outside of this scan", evidence=gaps)
    if other := re.search(r"/((?:organizations|folders)/[^/]+)/", destination):
        chain = context.tree.ancestors(context.scope)
        if other[1] in (*chain, *context.tree.folders()):
            return Seen(False)
        whole = context.scope.startswith("organizations/") and not _hierarchy_gaps(context)
        text = f"logs leave the organization: {destination}"
        return Seen(True if whole else None, text, evidence=_hierarchy_gaps(context))
    bucket = destination.removeprefix("storage.googleapis.com/")
    buckets, evidence = context.assets("storage.googleapis.com/Bucket")
    if any(a.name.endswith(f"/{bucket}") for a in buckets):
        return Seen(False)
    proven = context.scope.startswith("organizations/") and all(e.complete for e in evidence)
    return Seen(
        True if proven else None,
        f"the bucket {bucket} is not in this scan",
        evidence=tuple(e for e in evidence if not e.complete),
    )


def _hierarchy_gaps(context: Context) -> tuple[Evidence, ...]:
    from gcpguard.scan.hierarchy import FOLDER, HIERARCHY, PROJECT

    if not context.scope.startswith("organizations/"):
        return (
            Evidence(
                f"{context.scope}|outside", Completeness.MISSING,
                "which projects outside this scan belong to your organization",
                "scan the organization",
            ),
        )  # fmt: skip
    return tuple(
        e
        for kind in (FOLDER, PROJECT)
        for e in context.assets(kind, HIERARCHY)[1]
        if not e.complete
    )


# --- VPC Service Controls


@check_function("vpcsc.access_level_open")
def access_level_open(asset: Asset, context: Context) -> Seen:
    basic = asset.data.get("basic")
    if basic is None:
        text = str(asset.data.get("custom", {}).get("expr", {}).get("expression", "")).strip()
        if text == "true":
            return Seen(True, "its expression is always true")
        return Seen(None, "a custom expression must be read by a person")
    loose = [_matches_everyone(c) for c in basic.get("conditions", ())]
    if basic.get("combiningFunction", "AND") == "OR":
        is_open = True if True in loose else None if None in loose else False
    else:
        is_open = False if not loose or False in loose else None if None in loose else True
    if is_open is None:
        return Seen(None, "a condition with an exception must be read by a person")
    return Seen(is_open, "it accepts nearly every address and every identity" if is_open else "")


def _matches_everyone(condition: dict[str, Any]) -> bool | None:
    limits = {k: v for k, v in condition.items() if v and k != "negate"}
    ranges = limits.pop("ipSubnetworks", None)
    whole = ranges is not None and any(everywhere(r) for r in ranges)
    if condition.get("negate"):
        # "Everyone except these". Without a range that is all, that is nearly everyone.
        if limits:
            return None
        return ranges is not None and not whole
    return not limits and (ranges is None or whole)


@check_function("vpcsc.any_identity")
def any_identity(asset: Asset, context: Context) -> Iterator[Seen]:
    bad = False
    for i, rule in enumerate(asset.data.get("status", {}).get("ingressPolicies", ())):
        source = rule.get("ingressFrom", {})
        everywhere_ok = any(s.get("accessLevel") == "*" for s in source.get("sources", ()))
        if source.get("identityType") == "ANY_IDENTITY" and everywhere_ok:
            bad = True
            yield Seen(True, f"ingress rule {i + 1} lets anyone in from anywhere", part=str(i))
    if not bad:
        yield Seen(False)


__all__ = ["Resource", "own_domains", "policy_state"]

"""Organization policies, audit logs and VPC Service Controls."""

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from gcpguard.checks.engine import Context, Seen, check_function, scope_resource
from gcpguard.checks.functions.gke import everywhere
from gcpguard.model import Completeness, Evidence, Resource
from gcpguard.scan.hierarchy import NODE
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


def _strict(spec: dict[str, Any]) -> bool | None:
    """Does this policy restrict anything? None when only part of the resources is covered."""
    plain = [r for r in spec.get("rules", ()) if not r.get("condition")]
    conditional = [r for r in spec.get("rules", ()) if r.get("condition")]

    def restricts(rule: dict[str, Any]) -> bool:
        values = rule.get("values", {})
        return bool(
            rule.get("enforce") is True
            or rule.get("denyAll")
            or values.get("allowedValues")
            or values.get("deniedValues")
        )

    strict = any(restricts(r) for r in plain) and not any(r.get("allowAll") for r in plain)
    if strict:
        return None if any(not restricts(r) for r in conditional) else True
    return None if any(restricts(r) for r in conditional) else False


def policy_state(context: Context, node: str, constraints: Sequence[str]) -> PolicyState:
    """Is one of these constraints in force on this node? Any version of it counts."""
    policies = _policies(context)
    chain = context.tree.ancestors(node)
    best: bool | None = False
    for constraint in constraints:
        for place in chain:
            spec = (policies.get((place, constraint)) or {}).get("spec")
            if spec is None:
                continue
            if spec.get("reset"):
                break
            strict = _strict(spec)
            if strict:
                return PolicyState(True, (Evidence(place, Completeness.COMPLETE),), place)
            if strict is None:
                best = None
            if not spec.get("inheritFromParent"):
                break
    evidence = context.assets(POLICY)[1]
    # A policy read on the node itself settles the matter. Otherwise all must have been read.
    return PolicyState(best, evidence)


@check_function("orgpolicy.enforced")
def orgpolicy_enforced(context: Context, constraints: list[str]) -> Iterator[Seen]:
    names = " or ".join(constraints)
    state = policy_state(context, context.scope, constraints)
    if state.enforced is None:
        yield Seen(None, f"{names} applies only to some resources", evidence=state.evidence)
    elif state.enforced:
        yield Seen(False, f"enforced on {state.where}", evidence=state.evidence)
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
        off = spec.get("reset") or (_strict(spec) is False and not spec.get("inheritFromParent"))
        if off and policy_state(context, node, constraints).enforced is not True:
            yield Seen(
                True,
                f"{constraint} is switched off on {node}",
                part=node,
                resource=scope_resource(node),
                evidence=(Evidence(node, Completeness.COMPLETE),),
            )


# --- audit logs


def _organization(context: Context) -> str:
    top = context.tree.ancestors(context.scope)[-1]
    return top if top.startswith("organizations/") else ""


def _keeps_audit_logs(text: str) -> bool | None:
    """A filter can be any expression. Judge only the clear cases."""
    if not text.strip():
        return True
    lowered = text.lower()
    audit = "cloudaudit.googleapis.com" in lowered or "protopayload" in lowered
    negative = re.search(r"\bnot\b|!=|!:|(?:^|\s)-\w", lowered)
    if audit and not negative:
        return True
    return None if audit or negative else False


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
        if keeps:
            return Seen(
                False,
                f"{sink.data.get('name')} collects them",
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
        drops = _keeps_audit_logs(str(exclusion.get("filter", "")))
        if drops is not False:
            bad = True
            name = str(exclusion.get("name", "?"))
            yield Seen(drops, f"the exclusion {name} drops audit logs", part=name)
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
    conditions = basic.get("conditions", ())
    loose = [_matches_everyone(c) for c in conditions]
    together = basic.get("combiningFunction", "AND")
    is_open = any(loose) if together == "OR" else bool(loose) and all(loose)
    return Seen(is_open, "it accepts every address and every identity" if is_open else "")


def _matches_everyone(condition: dict[str, Any]) -> bool:
    limits = {k: v for k, v in condition.items() if v and k != "negate"}
    if condition.get("negate"):
        return False
    ranges = limits.pop("ipSubnetworks", None)
    return not limits and (ranges is None or any(everywhere(r) for r in ranges))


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

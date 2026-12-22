"""Storage and databases."""

import re
from collections.abc import Iterator
from typing import Any

from gcpguard.checks.engine import Context, Seen, check_function
from gcpguard.checks.functions.gke import everywhere
from gcpguard.checks.functions.governance import own_domains, policy_state
from gcpguard.store import Asset


@check_function("storage.public_prevention_off")
def public_prevention_off(asset: Asset, context: Context) -> Seen:
    value = asset.data.get("iamConfiguration", {}).get("publicAccessPrevention", "inherited")
    if value == "enforced":
        return Seen(False)
    state = policy_state(
        context, asset.project or context.scope, ("storage.publicAccessPrevention",)
    )
    if state.enforced:
        return Seen(False, "enforced by an organization policy", evidence=state.evidence)
    # Without the policies above it, "inherited" cannot be judged.
    gaps = tuple(e for e in state.evidence if not e.complete)
    if gaps or state.enforced is None:
        return Seen(None, "the bucket inherits this setting", evidence=gaps)
    return Seen(True, "neither the bucket nor an organization policy enforces it")


@check_function("bigquery.outside_sharing")
def outside_sharing(asset: Asset, context: Context) -> Iterator[Seen]:
    own, evidence = own_domains(context)
    bad = False
    for entry in asset.data.get("access", ()):
        who, outside = _reader(entry, own)
        if outside is None:
            bad = True
            yield Seen(None, f"shared with {who}", part=who, evidence=evidence)
        elif outside:
            bad = True
            role = entry.get("role", "access")
            yield Seen(True, f"shared with {who} ({role})", part=f"{who}|{role}")
    if not bad:
        yield Seen(False)


def _reader(entry: dict[str, Any], own: frozenset[str]) -> tuple[str, bool | None]:
    if entry.get("specialGroup") == "allAuthenticatedUsers":
        return "every Google account", True
    member = str(entry.get("iamMember", ""))
    if member in ("allUsers", "allAuthenticatedUsers"):
        return member, True
    email = str(entry.get("userByEmail") or entry.get("groupByEmail") or "")
    if email.endswith(".gserviceaccount.com"):
        return email, False  # accounts of other projects are found by the identity checks
    name = str(entry.get("domain") or email.rpartition("@")[2]).lower()
    if not name:
        return member, False
    return email or f"the domain {name}", (name not in own) if own else None


@check_function("sql.root_from_anywhere")
def root_from_anywhere(asset: Asset, context: Context) -> Seen:
    data = asset.data
    if data.get("name") != "root" or data.get("type", "BUILT_IN") != "BUILT_IN":
        return Seen(False)
    host = data.get("host", "")
    if host not in ("", "%", "%.%.%.%"):
        return Seen(False)
    return Seen(
        True,
        "root may sign in from every address",
        values=(("instance", data.get("instance", "")),),
    )


_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_ALLOW = re.compile(r"allow\s+([\w\s,]+?)\s*(?::\s*if\s+(.*?))?;", re.S)


@check_function("firebase.open_rules")
def open_rules(asset: Asset, context: Context) -> Seen:
    releases, evidence = context.assets("firebaserules.googleapis.com/Release")
    name = asset.data.get("name") or asset.name.split(".com/", 1)[-1]
    if not any(r.data.get("rulesetName") == name for r in releases):
        gaps = tuple(e for e in evidence if not e.complete)
        if gaps:
            return Seen(None, "it is not known whether these rules are in use", evidence=gaps)
        return Seen(False, "these rules are not in use", applicable=False)
    files = asset.data.get("source", {}).get("files", ())
    if not files:
        return Seen(None, "the text of the rules was not delivered")
    for file in files:
        for what, condition in _ALLOW.findall(_COMMENT.sub("", str(file.get("content", "")))):
            if condition.strip().strip("()").strip() in ("", "true"):
                return Seen(True, f"anyone may {' '.join(what.split())}")
    return Seen(False)


@check_function("filestore.root_access")
def filestore_root_access(asset: Asset, context: Context) -> Iterator[Seen]:
    for share in asset.data.get("fileShares", ()):
        options = share.get("nfsExportOptions") or [{}]
        # Without options, every client in the network keeps root rights.
        loose = [
            o for o in options
            if o.get("squashMode", "NO_ROOT_SQUASH") != "ROOT_SQUASH"
            and o.get("accessMode", "READ_WRITE") != "READ_ONLY"
            and (not o.get("ipRanges") or any(everywhere(r) for r in o["ipRanges"]))
        ]  # fmt: skip
        name = str(share.get("name", ""))
        yield Seen(bool(loose), f"share {name}: every client keeps root rights", part=name)


@check_function("pubsub.push_without_identity")
def push_without_identity(asset: Asset, context: Context) -> Seen:
    push = asset.data.get("pushConfig") or {}
    if not push.get("pushEndpoint"):
        return Seen(False, applicable=False)
    return Seen(not push.get("oidcToken"), "the receiver cannot check who sends the messages")

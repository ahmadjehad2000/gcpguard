"""Storage and databases."""

import re
from collections.abc import Iterator
from datetime import date
from typing import Any

from gcpguard.checks.engine import Context, Seen, check_function, load_checks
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
        return Seen(False, "enforced by an organization policy", fact=True, evidence=state.evidence)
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
        role = entry.get("role", "access")
        who, outside = _reader(entry, own)
        if outside is None:
            bad = True
            yield Seen(None, f"shared with {who}", part=f"{who}|{role}", evidence=evidence)
        elif outside:
            bad = True
            yield Seen(True, f"shared with {who} ({role})", part=f"{who}|{role}")
    if not bad:
        yield Seen(False)


def _reader(entry: dict[str, Any], own: frozenset[str]) -> tuple[str, bool | None]:
    """Who gets access, and whether they are outside. None means that a person must look."""
    if entry.get("specialGroup") == "allAuthenticatedUsers":
        return "every Google account", True
    member = str(entry.get("iamMember", ""))
    if member in ("allUsers", "allAuthenticatedUsers"):
        return member, True
    kind, _, rest = member.partition(":")
    if member and kind not in ("user", "group", "serviceAccount", "domain"):
        return member, None  # for example a workload of another cloud
    email = str(entry.get("userByEmail") or entry.get("groupByEmail") or rest)
    if email.endswith(".gserviceaccount.com"):
        return email, False  # accounts of other projects are found by the identity checks
    name = str(entry.get("domain") or email.rpartition("@")[2] or "").lower()
    if not name:
        return "a role inside the project", False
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


_STRING = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'")
_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_ALLOW = re.compile(r"allow\s+([\w\s,]+?)\s*(?::\s*if\b\s*(.*?))?;", re.S)
_FUNCTION = re.compile(r"function\s+(\w+)\s*\([^)]*\)\s*\{(.*?)\}", re.S)
_ALWAYS = re.compile(r"(?:^|\|\|)[\s(]*true[\s)]*(?:$|\|\|)")
_UNTIL = re.compile(r"request\.time\s*<=?\s*timestamp\.date\((\d+),\s*(\d+),\s*(\d+)\)")


def _rule_is_open(condition: str, safe: set[str], today: date) -> bool | None:
    """None when only a person can say what the condition lets through."""
    text = condition.strip()
    if not text or _ALWAYS.search(text):
        return True
    if text.strip("() ") == "false":
        return False
    if "request.auth" in text or any(re.search(rf"\b{name}\s*\(", text) for name in safe):
        return False
    if (match := _UNTIL.search(text)) and "&&" not in text and "||" not in text:
        year, month, day = map(int, match.groups())
        return date(year, month, day) > today  # Firebase's test mode: open until a day
    return None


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
    unclear = ""
    for file in files:
        # Texts first: an address in a text contains two slashes, but is no comment.
        text = _COMMENT.sub("", _STRING.sub('""', str(file.get("content", ""))))
        safe = {name for name, body in _FUNCTION.findall(text) if "request.auth" in body}
        for what, condition in _ALLOW.findall(text):
            answer = _rule_is_open(condition, safe, context.now.date())
            words = " ".join(what.split())
            if answer:
                until = " until a date" if "request.time" in condition else ""
                return Seen(True, f"anyone may {words}{until}")
            if answer is None:
                unclear = unclear or f"who may {words}, if {' '.join(condition.split())[:120]}"
    return Seen(None, unclear) if unclear else Seen(False)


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


def push_settings(push: dict[str, Any]) -> tuple[str, tuple[tuple[str, str], ...]]:
    """gcloud replaces all push settings at once, so the others have to be repeated."""
    more, values = "", []
    token = push.get("oidcToken") or {}
    if account := token.get("serviceAccountEmail"):
        more += " --push-auth-service-account={push_account}"
        values.append(("push_account", str(account)))
        if audience := token.get("audience"):
            more += " --push-auth-token-audience={push_audience}"
            values.append(("push_audience", str(audience)))
    if (wrapper := push.get("noWrapper")) is not None:
        more += " --push-no-wrapper"
        more += " --push-no-wrapper-write-metadata" if wrapper.get("writeMetadata") else ""
    return more, tuple(values)


@check_function("pubsub.push_without_identity")
def push_without_identity(asset: Asset, context: Context) -> Seen:
    push = asset.data.get("pushConfig") or {}
    if not push.get("pushEndpoint"):
        return Seen(False, applicable=False)
    more, _ = push_settings(push)
    address = str(push["pushEndpoint"])
    # Behind a question mark a secret may have been cut out, so a person has to give the address.
    values = () if "?" in address else (("your_endpoint", address),)
    return Seen(not push.get("oidcToken"), "the receiver cannot check who sends the messages",
                values=values,
                fix=load_checks()["pubsub.push_without_identity"].fix + more)  # fmt: skip

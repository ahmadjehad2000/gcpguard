"""Cloud Run services and jobs, and Cloud Functions."""

import re
from collections.abc import Iterator
from typing import Any

from gcpguard.checks.engine import Context, Seen, check_function
from gcpguard.store import Asset

DEFAULT_ACCOUNTS = (
    "-compute@developer.gserviceaccount.com",
    "@appspot.gserviceaccount.com",
    "@cloudbuild.gserviceaccount.com",
)


def is_default_account(email: str) -> bool:
    return not email or email == "default" or email.endswith(DEFAULT_ACCOUNTS)


@check_function("secrets_in")
def secrets_in(asset: Asset, context: Context, places: list[str]) -> Iterator[Seen]:
    """Secrets were found and removed while reading. Only their places are left."""
    hits = [hit for hit in asset.secrets if any(place in hit.path for place in places)]
    for hit in hits:
        name = _variable(hit.path, places)
        known = {"your_variable": name, "your_key": name, "container": _container(asset, hit.path)}
        values = tuple((key, value) for key, value in known.items() if value)
        # Only a new build changes these, so the command just shows them.
        look = "gcloud functions describe {name} --region={location} --project={project}"
        fix = look if hit.path.startswith("buildConfig.") else ""
        yield Seen(True, f"{hit.kind} at {hit.path}", part=hit.path, values=values, fix=fix)
    if not hits:
        yield Seen(False)


def _variable(path: str, places: list[str]) -> str:
    """The name of the variable, which is the end of the place. Never its value."""
    if path.startswith("buildConfig."):
        return ""  # another kind of variable, which these commands do not change
    place = next(p for p in places if p in path)
    name = path[path.rindex(place) + len(place) :]
    if place.endswith("["):
        if not name.endswith("]"):
            return ""
        name = name[:-1]
    # A number is a position, for a variable without a name.
    return name if re.fullmatch(r"[A-Za-z_][\w.-]*", name, re.ASCII) else ""


def _container(asset: Asset, path: str) -> str:
    """Which container has the variable, when there are several."""
    match = re.match(r"((?:spec\.)?(?:template\.)+(?:spec\.)?(?:template\.)?(?:spec\.)?)"
                     r"containers\[(\d+)\]", path)  # fmt: skip
    if not match:
        return ""
    data: Any = asset.data
    for word in match[1].split(".")[:-1]:
        data = data.get(word, {}) if isinstance(data, dict) else {}
    every = data.get("containers", []) if isinstance(data, dict) else []
    one = every[int(match[2])] if len(every) > 1 and int(match[2]) < len(every) else {}
    return str(one.get("name", "")) if isinstance(one, dict) else ""


def _annotations(data: dict[str, Any]) -> dict[str, str]:
    found: dict[str, str] = data.get("metadata", {}).get("annotations", {})
    return found


def _old_form(data: dict[str, Any]) -> bool:
    """Cloud Run has two API versions that describe the same service differently."""
    return "spec" in data or "metadata" in data


@check_function("run.invoker_check_off")
def invoker_check_off(asset: Asset, context: Context) -> Seen:
    if _old_form(asset.data):
        value = _annotations(asset.data).get("run.googleapis.com/invoker-iam-disabled", "")
        return Seen(value.lower() == "true")
    return Seen(asset.data.get("invokerIamDisabled") is True)


@check_function("run.public_ingress")
def public_ingress(asset: Asset, context: Context) -> Seen:
    if _old_form(asset.data):
        value = _annotations(asset.data).get("run.googleapis.com/ingress", "all")
        return Seen(value == "all", "reachable from the whole internet")
    ingress = asset.data.get("ingress", "INGRESS_TRAFFIC_UNSPECIFIED")
    if ingress == "INGRESS_TRAFFIC_UNSPECIFIED":
        return Seen(None, "the service does not report its ingress setting")
    return Seen(ingress == "INGRESS_TRAFFIC_ALL", "reachable from the whole internet")


@check_function("run.default_account")
def run_default_account(asset: Asset, context: Context) -> Seen:
    data = asset.data
    if _old_form(data):
        inner = data.get("spec", {}).get("template", {}).get("spec", {})
        inner = inner.get("template", {}).get("spec", inner)  # jobs are nested once more
        email = inner.get("serviceAccountName", "")
    else:
        inner = data.get("template", {})
        email = inner.get("template", inner).get("serviceAccount", "")
    return Seen(is_default_account(email), f"runs as {email or 'the default account'}", fact=True)


@check_function("functions.default_account")
def functions_default_account(asset: Asset, context: Context) -> Seen:
    email = asset.data.get("serviceConfig", {}).get("serviceAccountEmail", "")
    return Seen(is_default_account(email), f"runs as {email or 'the default account'}", fact=True)


@check_function("functions.plain_http")
def functions_plain_http(asset: Asset, context: Context) -> Seen:
    data = asset.data
    if data.get("environment") == "GEN_2" or data.get("eventTrigger"):
        return Seen(False, applicable=False)
    level = data.get("serviceConfig", {}).get("securityLevel", "SECURITY_LEVEL_UNSPECIFIED")
    if level == "SECURITY_LEVEL_UNSPECIFIED":
        return Seen(None, "the function does not report whether it needs HTTPS")
    return Seen(level != "SECURE_ALWAYS", "accepts connections without encryption")

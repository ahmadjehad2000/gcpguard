"""Things that end: runtimes, database versions, certificates and keys."""

from datetime import date, timedelta
from functools import cache
from importlib import resources
from typing import Any

import yaml

from gcpguard.checks.engine import Context, Seen, check_function, when
from gcpguard.store import Asset


@cache
def _support() -> dict[str, Any]:
    text = resources.files("gcpguard.checks").joinpath("support.yaml").read_text(encoding="utf-8")
    found: dict[str, Any] = yaml.safe_load(text)
    return found


def _ended(name: str, end: date | None, context: Context) -> Seen:
    if end is None:
        return Seen(None, f"{name} is not in the list of support dates")
    if end <= context.now.date():
        return Seen(True, f"support for {name} ended on {end.isoformat()}")
    return Seen(False, f"{name} is supported until {end.isoformat()}", fact=True)


@check_function("lifecycle.runtime")
def runtime(asset: Asset, context: Context, field: str) -> Seen:
    value: Any = asset.data
    for key in field.split("."):
        value = value.get(key, {}) if isinstance(value, dict) else {}
    if not isinstance(value, str) or not value:
        return Seen(False, "it brings its own container", applicable=False)
    return _ended(value, _support()["runtimes"].get(value), context)


@check_function("lifecycle.sql_version")
def sql_version(asset: Asset, context: Context) -> Seen:
    version = str(asset.data.get("databaseVersion", ""))
    support = _support()
    if any(version.startswith(name) for name in support["sql_without_end"]):
        return Seen(False)
    # Longer names first, so that POSTGRES_1 can never stand for POSTGRES_10.
    names = sorted(support["sql"], key=len, reverse=True)
    name = next((n for n in names if version == n or version.startswith(f"{n}_")), "")
    return _ended(version or "an unnamed version", support["sql"].get(name), context)


@check_function("lifecycle.certificate")
def certificate(asset: Asset, context: Context, days: int) -> Seen:
    data = asset.data
    managed = data.get("managed") or {}
    end = data.get("expireTime")
    left = when(str(end)) - context.now if end else None
    if left is not None and left.total_seconds() < 0:
        return Seen(True, f"it ended on {str(end)[:10]}")
    if managed or data.get("type") == "MANAGED":
        # Compute Engine calls it status, Certificate Manager calls it state.
        state = str(managed.get("state") or managed.get("status") or "")
        if "FAILED" in state:
            return Seen(True, f"Google could not issue or renew it ({state})")
        if state in ("ACTIVE", "PROVISIONING"):
            return Seen(False, "Google renews it", fact=True)
        return Seen(None, "the certificate does not report its state")
    if left is None:
        return Seen(None, "the certificate does not report when it ends")
    return Seen(left <= timedelta(days=days), f"it ends on {str(end)[:10]}", fact=True)


@check_function("storage.old_hmac_key")
def old_hmac_key(asset: Asset, context: Context, days: int) -> Seen:
    if asset.data.get("state", "ACTIVE") != "ACTIVE":
        return Seen(False, "the key is switched off", applicable=False)
    created = asset.data.get("timeCreated")
    if not created:
        return Seen(None, "the key does not report its age")
    age = (context.now - when(str(created))).days
    return Seen(age > days, f"the key is {age} days old", fact=True)

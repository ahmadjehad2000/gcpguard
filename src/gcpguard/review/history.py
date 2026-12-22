"""Who got or lost access lately, from the history that Asset Inventory keeps for 35 days."""

import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from gcpguard.scan.errors import classify
from gcpguard.scan.google import Caller

LONGEST = 35
NAMES_PER_CALL = 100


@dataclass(frozen=True, slots=True, order=True)
class IamChange:
    at: str
    resource: str
    action: str  # added or removed
    member: str
    role: str
    condition: str = ""


@dataclass(frozen=True, slots=True)
class History:
    changes: tuple[IamChange, ...]  # newest first
    gaps: tuple[str, ...]


def parse_age(text: str) -> int:
    match = re.match(r"^(\d+)([dw])$", text.strip().lower())
    days = int(match[1]) * (7 if match[2] == "w" else 1) if match else 0
    if not 1 <= days <= LONGEST:
        raise ValueError(f"write an age like 7d or 2w. Google keeps {LONGEST} days")
    return days


def _grants(asset: dict[str, Any]) -> set[tuple[str, str, str]]:
    return {
        (
            member,
            str(binding.get("role", "")),
            str((binding.get("condition") or {}).get("expression", "")),
        )
        for binding in asset.get("iamPolicy", {}).get("bindings", ())
        for member in binding.get("members", ())
    }


def iam_changes(
    google: Caller, parent: str, names: Sequence[str], days: int, now: datetime
) -> History:
    versions: dict[str, list[dict[str, Any]]] = defaultdict(list)
    gaps = []
    # Google counts its 35 days to the second, so stay a little inside.
    start = (now - timedelta(days=days) + timedelta(minutes=5)).isoformat()
    for i in range(0, len(names), NAMES_PER_CALL):
        part = list(names[i : i + NAMES_PER_CALL])
        try:
            answer = google.call(
                "cloudasset.v1", "v1.batchGetAssetsHistory", parent=parent, assetNames=part,
                contentType="IAM_POLICY", readTimeWindow_startTime=start,
            )  # fmt: skip
        except Exception as error:
            gaps.append(f"the history of {len(part)} resources, from {part[0]}: {classify(error)}")
            continue
        for item in answer.get("assets", ()):
            versions[str(item.get("asset", {}).get("name", ""))].append(item)
    for name, found in versions.items():
        found.sort(key=lambda v: str(v.get("window", {}).get("startTime", "")))
        if found[0].get("priorAssetState") not in ("PRESENT", "DOES_NOT_EXIST"):
            gaps.append(
                f"what {name} looked like before {found[0].get('window', {}).get('startTime')}"
            )
    changes = [change for name in versions for change in _compare(name, versions[name])]
    return History(tuple(sorted(changes, reverse=True)), tuple(gaps))


def _compare(name: str, versions: list[dict[str, Any]]) -> list[IamChange]:
    out = []
    before: set[tuple[str, str, str]] | None = None
    first = versions[0]
    if first.get("priorAssetState") == "PRESENT":
        before = _grants(first.get("priorAsset", {}))
    elif first.get("priorAssetState") == "DOES_NOT_EXIST":
        before = set()
    for version in versions:
        now = set() if version.get("deleted") else _grants(version.get("asset", {}))
        at = str(version.get("window", {}).get("startTime", ""))
        if before is not None:
            for action, grants in (("added", now - before), ("removed", before - now)):
                out += [IamChange(at, name, action, m, r, c) for m, r, c in grants]
        before = now
    return out

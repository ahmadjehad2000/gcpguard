"""Do not trust a listing: compare random nodes with what the nodes themselves say."""

import json
import random
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Any

from gcpguard.scan.errors import ErrorKind, classify
from gcpguard.scan.google import Caller
from gcpguard.scan.hierarchy import Hierarchy
from gcpguard.scan.table import IAM_POLICY
from gcpguard.store import Snapshot, UnitState

SAMPLE = 20
_PREFIX = "//cloudresourcemanager.googleapis.com/"


CHOSEN = "sample for the second look"


class Stopped(Exception):
    """Somebody asked to stop, or the time is over."""


@dataclass(frozen=True, slots=True)
class Verification:
    checked: int
    refused: int
    wrong: tuple[str, ...]


def _grants(policy: dict[str, Any]) -> set[tuple[str, str, str]]:
    return {
        (binding["role"], member, str((binding.get("condition") or {}).get("expression", "")))
        for binding in policy.get("bindings", ())
        for member in binding.get("members", ())
    }


def _ask(google: Caller, node: str) -> dict[str, Any]:
    kind = node.split("/", 1)[0]
    return google.call(
        "cloudresourcemanager.v3",
        f"{kind}.getIamPolicy",
        resource=node,
        body={"options": {"requestedPolicyVersion": 3}},
    )


def _doubt(snapshot: Snapshot, wrong: list[str]) -> None:
    """The listing left something out, so nothing that it says is complete."""
    for unit in snapshot.units(UnitState.COMPLETE, UnitState.PARTIAL):
        if unit.content == IAM_POLICY:
            snapshot.finish(
                unit,
                UnitState.PARTIAL,
                missing=f"grants on {', '.join(sorted(wrong))} that the listing left out",
                how_to_clear="start a new scan; if it repeats, the listing cannot be trusted",
            )


def verify_iam(
    snapshot: Snapshot, tree: Hierarchy, google: Caller, rng: random.Random | None = None,
    patiently: Callable[[Callable[[], dict[str, Any]]], dict[str, Any]] = lambda work: work(),
) -> Verification:  # fmt: skip
    """Read a sample again. Each find is saved at once, because the scan can stop at any time."""
    assets, _ = snapshot.assets("*", IAM_POLICY)
    listed = {a.name.removeprefix(_PREFIX): a.data for a in assets if a.name.startswith(_PREFIX)}
    scope = snapshot.get_meta("scope")
    nodes = sorted({scope, *tree.projects(), *tree.folders()})
    # The same sample after a stop. A new one could miss what this one was about to find.
    chosen = [n for n in json.loads(snapshot.get_meta(CHOSEN) or "[]") if n in nodes]
    if not chosen:
        chosen = (rng or random.Random()).sample(nodes, min(SAMPLE, len(nodes)))  # noqa: S311
        snapshot.set_meta(CHOSEN, json.dumps(chosen))
    checked, refused, wrong = 0, 0, []
    ids = tree.projects()
    for node in chosen:
        try:
            truth = patiently(partial(_ask, google, node))
        except Stopped:
            raise
        except Exception as error:
            failure = classify(error)
            if failure.kind is ErrorKind.AUTH_EXPIRED:
                raise
            refused += 1
            if failure.kind is ErrorKind.POLICY_BLOCK:
                snapshot.set_meta("verified", f"stopped: a security policy blocked {node}")
                break
            snapshot.log("verify", "not verified", f"{node}: {failure}")
            continue
        checked += 1
        # Projects are named by ID in some listings and by number in others.
        policy = listed.get(node) or listed.get(f"projects/{ids.get(node, '')}") or {}
        if _grants(truth) - _grants(policy):
            wrong.append(node)
            _doubt(snapshot, wrong)
    snapshot.log("verify", "verified", f"{checked} nodes compared, {len(wrong)} differ")
    return Verification(checked, refused, tuple(sorted(wrong)))

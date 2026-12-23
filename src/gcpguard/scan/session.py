"""One scan from start to finish: what to read, in which order, and what is still missing."""

import json
import threading
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import Future, wait
from dataclasses import dataclass
from typing import Any

from gcpguard.scan.direct import Known
from gcpguard.scan.engine import WALLS, Engine, Outcome
from gcpguard.scan.errors import ErrorKind, classify
from gcpguard.scan.google import Caller
from gcpguard.scan.hierarchy import (
    ANCESTRY,
    FOLDER,
    HIERARCHY,
    NODE,
    ORGANIZATION,
    PROJECT,
    Hierarchy,
    hierarchy_units,
    self_scope,
)
from gcpguard.scan.limiter import RealClock
from gcpguard.scan.routes import GROUP, MEMBERS, PREDEFINED, ROLE, all_routes
from gcpguard.scan.table import ACCESS_POLICY, IAM_POLICY, NAMES, RESOURCE
from gcpguard.scan.verify import Stopped, verify_iam
from gcpguard.store import FINAL, UNCHECKED, Snapshot, Unit, UnitState

# Settings on an ancestor that also apply to everything below it.
INHERITED = (
    ("*", IAM_POLICY),
    ("iam.googleapis.com/PolicyV2", RESOURCE),
    ("iam.googleapis.com/PolicyBinding", RESOURCE),
    ("orgpolicy.googleapis.com/Policy", RESOURCE),
    ("logging.googleapis.com/LogSink", RESOURCE),
)
# Asset Inventory delivers these under their own kind of content.
ACCESS_POLICY_TYPES = frozenset(
    {
        "identity.accesscontextmanager.googleapis.com/AccessLevel",
        "identity.accesscontextmanager.googleapis.com/ServicePerimeter",
    }
)
# Data the identity engine needs in every scan.
IDENTITY_TYPES = (
    "iam.googleapis.com/PolicyBinding",
    "iam.googleapis.com/PolicyV2",
    "iam.googleapis.com/Role",
    "iam.googleapis.com/ServiceAccount",
)


@dataclass(frozen=True, slots=True)
class ScanEnd:
    outcome: Outcome
    complete: bool


def resolve_scope(google: Caller, scope: str) -> str:
    """Google names projects by number in policies and listings, people name them by ID."""
    kind, _, name = scope.partition("/")
    if kind not in ("projects", "folders", "organizations") or not name:
        raise ValueError("a scope looks like organizations/123, folders/123 or projects/my-project")
    if kind == "projects" and not name.isdigit():
        node = google.call("cloudresourcemanager.v3", "projects.get", name=scope)
        return str(node["name"])
    return f"{kind}/{name}"


def first_units(scope: str) -> list[Unit]:
    units = hierarchy_units(scope)
    if scope.startswith("organizations/"):
        units.append(Unit(NODE, ORGANIZATION, scope))
    else:
        units.append(Unit(NODE, ANCESTRY, scope))
    return units


def main_units(scope: str, types: Iterable[str]) -> list[Unit]:
    return [
        Unit("*", NAMES, scope),
        Unit("*", IAM_POLICY, scope),
        Unit(ROLE, PREDEFINED, "google"),
        *(
            Unit(kind, ACCESS_POLICY if kind in ACCESS_POLICY_TYPES else RESOURCE, scope)
            for kind in sorted({*types, *IDENTITY_TYPES})
        ),
    ]


class Expander:
    """New work that finished units reveal."""

    def __init__(self, snapshot: Snapshot, tree: Hierarchy) -> None:
        self._snap = snapshot
        self._tree = tree

    def __call__(self, unit: Unit) -> Iterable[Unit]:
        if unit.content == HIERARCHY:
            return self._tree.expand(unit)
        if unit.content == ANCESTRY:
            return self._ancestors(unit)
        if unit.content in (IAM_POLICY, MEMBERS):
            return self._groups(unit)
        return ()

    def _ancestors(self, unit: Unit) -> list[Unit]:
        found = []
        for asset in self._snap.unit_assets(unit):
            parent = str(asset.data.get("parent", ""))
            if not parent:
                continue
            found += [Unit(kind, content, self_scope(parent)) for kind, content in INHERITED]
            top = parent.startswith("organizations/")
            found.append(Unit(NODE, ORGANIZATION if top else ANCESTRY, parent))
        return found

    def _groups(self, unit: Unit) -> list[Unit]:
        groups = set()
        for asset in self._snap.unit_assets(unit):
            if unit.content == MEMBERS:
                email = str(asset.data.get("preferredMemberKey", {}).get("id", "")).lower()
                if asset.data.get("type") == "GROUP" and email:
                    groups.add(f"group:{email}")
                continue
            for binding in asset.data.get("bindings", ()):
                groups.update(
                    m.lower() for m in binding.get("members", ()) if m.startswith("group:")
                )
        return [Unit(GROUP, MEMBERS, group) for group in sorted(groups)]


class Control:
    """Lets another part of the program stop a running scan at a safe moment."""

    def __init__(self) -> None:
        self._engine: Engine | None = None
        self.stopped = threading.Event()

    def attach(self, engine: Engine) -> None:
        self._engine = engine
        if self.stopped.is_set():
            engine.stop()

    def stop(self) -> None:
        self.stopped.set()
        if self._engine is not None:
            self._engine.stop()


def _time_left(engine_options: dict[str, Any]) -> Callable[[], float | None]:
    limit = engine_options.get("max_seconds")
    clock = engine_options.get("clock") or RealClock()
    began = clock.now()
    return lambda: None if limit is None else max(0.0, limit - (clock.now() - began))


def _halt_reason(
    control: Control | None, left: Callable[[], float | None]
) -> Callable[[], Outcome | None]:
    def reason() -> Outcome | None:
        if control is not None and control.stopped.is_set():
            return Outcome.STOPPED
        return Outcome.TIME_UP if left() == 0 else None

    return reason


def patiently[T](work: Callable[[], T], stopped: Callable[[], bool]) -> T:
    """Wait for an answer, but not when somebody wants to stop. Then nobody hears the answer."""
    if stopped():
        raise Stopped
    answer: Future[T] = Future()

    def ask() -> None:
        try:
            answer.set_result(work())
        except BaseException as error:
            answer.set_exception(error)

    threading.Thread(target=ask, daemon=True, name="gcpguard-question").start()
    while not wait([answer], timeout=0.1).done:
        if stopped():
            raise Stopped
    return answer.result()


async def scan(
    snapshot: Snapshot,
    google: Caller,
    types: Sequence[str],
    *,
    control: Control | None = None,
    **engine_options: Any,
) -> ScanEnd:
    """Start or continue the scan in this snapshot."""
    scope = snapshot.get_meta("scope")
    if not snapshot.get_meta("verified"):
        snapshot.set_meta(UNCHECKED, "yes")
    left = _time_left(engine_options)
    tree = Hierarchy(snapshot)
    known = Known(google)
    if scope.startswith("projects/"):
        known.payers.append(scope)
    known.walls.update((kind, node) for kind, node in json.loads(snapshot.get_meta(WALLS) or "[]"))
    routes = all_routes(google, known)
    expand = Expander(snapshot, tree)
    # The hierarchy comes first, because splitting a scope needs to know what is below it.
    for units in (first_units(scope), main_units(scope, types)):
        snapshot.add_units(units)
        known.learn(tree.projects())
        snapshot.tell("", "names", json.dumps(tree.titles()))
        # One limit for the whole scan, and not a new one for each part of it.
        engine = Engine(snapshot, routes, split=tree.split, expand=expand, walls=known.walls,
                        **{**engine_options, "max_seconds": left()})  # fmt: skip
        if control is not None:
            control.attach(engine)
        outcome = await engine.run()
        snapshot.tell("", "names", json.dumps(tree.titles()))
        if outcome is not Outcome.FINISHED:
            return ScanEnd(outcome, complete=False)
        note_unlisted_projects(snapshot, tree)
    blocked = [u for u in snapshot.units(UnitState.BLOCKED) if u.content == IAM_POLICY]
    if blocked and not snapshot.get_meta("verified"):
        # Reading the same grants another way would go around the policy that refused them.
        snapshot.set_meta("verified", "not allowed: a security policy blocked the listing")
    if not snapshot.get_meta("verified"):
        halt = _halt_reason(control, left)
        try:
            verify_iam(
                snapshot, tree, google, engine_options.get("rng"),
                lambda work: patiently(work, lambda: halt() is not None),
            )  # fmt: skip
        except Stopped:
            return ScanEnd(halt() or Outcome.STOPPED, complete=False)
        except Exception as error:
            if classify(error).kind is not ErrorKind.AUTH_EXPIRED:
                raise
            return ScanEnd(Outcome.SIGN_IN_EXPIRED, complete=False)
        if not snapshot.get_meta("verified"):
            snapshot.set_meta("verified", "yes")
    snapshot.set_meta(UNCHECKED, "")
    unfinished = [u for u in snapshot.units() if snapshot.state(u) not in FINAL]
    complete = not snapshot.units(UnitState.PARTIAL, UnitState.FAILED, UnitState.BLOCKED) and all(
        snapshot.state(u) is UnitState.SPLIT for u in unfinished
    )
    return ScanEnd(outcome, complete)


def note_unlisted_projects(snapshot: Snapshot, tree: Hierarchy) -> None:
    """A project seen in other data but not in the walk means that the walk was not complete."""
    if snapshot.get_meta("scope").startswith("projects/"):
        return
    seen = {a.project for a in snapshot.assets("*", NAMES)[0] if a.project}
    hidden = tree.unlisted(seen)
    if not hidden:
        return
    for unit in snapshot.units(UnitState.COMPLETE):
        if unit.content == HIERARCHY and unit.data_type in (FOLDER, PROJECT):
            snapshot.finish(
                unit,
                UnitState.PARTIAL,
                missing=f"projects that the folder walk did not show: {', '.join(hidden[:20])}",
                how_to_clear="run gcpguard doctor; the scanner cannot list every folder",
            )

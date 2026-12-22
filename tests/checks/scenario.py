"""Build a snapshot from the short notation in cases.yaml."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gcpguard.checks.engine import Check, Context
from gcpguard.scan.hierarchy import FOLDER, HIERARCHY, NODE, PROJECT
from gcpguard.scan.routes import ORGANIZATION
from gcpguard.store import Asset, Snapshot, Unit, UnitState

ORG = "organizations/1"
NOW = datetime(2027, 1, 10, tzinfo=UTC)
KEYS = {"data", "name", "project", "with", "unread", "domain", "constraint"}
RULES = {
    "enforce": [{"enforce": True}],
    "off": [{"enforce": False}],
    "allowed": [{"values": {"allowedValues": ["is:good"]}}],
    "allow_all": [{"allowAll": True}],
    "tls": [{"values": {"deniedValues": ["TLS_VERSION_1", "TLS_VERSION_1_1"]}}],
}


def normal(case: dict[str, Any]) -> dict[str, Any]:
    special = {"data", "unread", "with", "constraint", "domain"} & set(case)
    return case if special and set(case) <= KEYS else {"data": case}


class World:
    def __init__(self, folder: Path) -> None:
        self.snap = Snapshot.create(folder / "s.sqlite", scope=ORG)
        self.assets: dict[tuple[str, str], list[Asset]] = {}
        self.unread: set[str] = set()
        self.domain = True

    def add(self, kind: str, data: Any, name: str = "", project: str = "projects/3",
            content: str = "RESOURCE") -> None:  # fmt: skip
        rows = self.assets.setdefault((kind, content), [])
        name = name or f"//{kind.split('/')[0]}/projects/id-3/zones/z/things/r{len(rows)}"
        rows.append(Asset(name, kind, project, (), data))

    def context(self, checks: list[Check], **options: Any) -> Context:
        def save(unit: Unit, rows: list[Asset]) -> None:
            self.snap.add_units([unit])
            self.snap.save_page(unit, rows, next_token="")

        numbers = {f"projects/{n}": f"id-{n}" for n in (3, 4)}
        rows = [Asset(n, PROJECT, "", (), {"name": n, "projectId": i}) for n, i in numbers.items()]
        save(Unit(PROJECT, HIERARCHY, ORG), rows)
        save(Unit(FOLDER, HIERARCHY, ORG), [])
        if self.domain:
            save(
                Unit(NODE, ORGANIZATION, ORG), [Asset(ORG, NODE, "", (), {"displayName": "x.test"})]
            )
        kinds = {(k, c.content) for c in checks for k in c.types}
        kinds |= {(k, "RESOURCE") for c in checks for k in c.needs}
        for key in kinds | set(self.assets):
            unit = Unit(key[0], key[1], ORG)
            if key[0] in self.unread:
                self.snap.add_units([unit])
                self.snap.finish(
                    unit, UnitState.FAILED, missing=f"{key[0]} refused", how_to_clear="x"
                )
            else:
                save(unit, self.assets.get(key, []))
        return Context(self.snap, now=NOW, **options)


def build(folder: Path, check: Check, raw: dict[str, Any]) -> Context:
    case = normal(raw)
    world = World(folder)
    world.unread = set(case.get("unread", ()))
    world.domain = case.get("domain", True)
    if "constraint" in case:
        name = check.args["constraints"][-1]
        spec = {"name": f"{ORG}/policies/{name}", "spec": {"rules": RULES[case["constraint"]]}}
        world.add(check.types[0], spec, f"//orgpolicy.googleapis.com/{ORG}/policies/{name}")
    if "data" in case:
        world.add(check.types[0], case["data"], case.get("name", ""), content=check.content)
    for other in case.get("with", ()):
        world.add(other["type"], other["data"], other.get("name", ""))
    return world.context([check])

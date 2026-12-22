"""500 scans with random failures, kills and resumes. Two promises must hold in all of them:

1. Data marked complete equals the truth.
2. No PASS where the truth is FAIL.
"""

import random
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from errors_for_tests import http
from fakecloud import BUCKET, FIREWALL, FakeCloud, random_cloud
from google.auth.exceptions import RefreshError
from world import FakeClock, direct_call

from gcpguard.identity.policy import Identity, Verdict
from gcpguard.model import Completeness, Resource, Status, decide
from gcpguard.scan.engine import Outcome
from gcpguard.scan.session import scan
from gcpguard.store import Snapshot, UnitState

TYPES = (FIREWALL, BUCKET)
RUNS, SHARDS = 500, 20


class Killed(BaseException):
    pass


class FragileSnapshot(Snapshot):
    """Dies at random moments, before or after a commit, like a killed process."""

    SYNCHRONOUS = "OFF"  # these tests are about logic, not about power loss
    rng: random.Random
    risk = 0.0

    @contextmanager
    def _write(self) -> Iterator[None]:
        with super()._write():
            yield
            if self.rng.random() < self.risk:
                raise Killed
        if self.rng.random() < self.risk:
            raise Killed


class Chaos:
    """Lasting refusals for some calls, and passing trouble for all of them."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.lasting: dict[tuple[str, str, str], str] = {}
        self.blocked: list[tuple[int, str, str]] = []
        self.calls = 0

    def __call__(self, method: str, kind: str, scope: str, token: str) -> None:
        self.calls += 1
        key = (method, kind, scope)
        if key not in self.lasting:
            self.lasting[key] = self.rng.choices(
                ["fine", "denied", "off", "blocked", "gone", "down"], [82, 7, 3, 4, 2, 2]
            )[0]
        match self.lasting[key]:
            case "denied":
                raise http(403, "IAM_PERMISSION_DENIED")
            case "off":
                raise http(403, "SERVICE_DISABLED")
            case "blocked":
                self.blocked.append((self.calls, kind, scope))
                raise http(403, "SECURITY_POLICY_VIOLATED")
            case "gone":
                raise http(404)
            case "down":
                raise http(503)
        roll = self.rng.random()
        if roll < 0.08:
            raise http(self.rng.choice([500, 502, 503]))
        if roll < 0.12:
            raise http(429, headers={"retry-after": str(self.rng.randint(1, 30))})
        if roll < 0.13:
            raise RefreshError("expired")
        if token and roll < 0.15:
            raise http(400)
        if roll < 0.16:
            raise TimeoutError


async def one_run(seed: int, folder: Path) -> dict[str, int]:
    rng = random.Random(seed)
    cloud = random_cloud(rng)
    cloud.before = chaos = Chaos(rng)

    def lose_a_zone(answer: dict) -> dict:
        if "items" in answer and rng.random() < 0.1:
            return {**answer, "items": answer["items"][1:], "unreachable": ["zone-x"]}
        return answer

    cloud.after = lose_a_zone
    path = folder / f"{seed}.sqlite"
    FragileSnapshot.rng = rng
    FragileSnapshot.risk = 0.0
    FragileSnapshot.create(path, scope="organizations/1").close()
    seen = {"kills": 0, "resumes": 0, "complete": 0, "passes": 0, "blocks": 0}
    died = False
    for _ in range(300):
        FragileSnapshot.risk = 0.0
        snap = FragileSnapshot.open(path)
        FragileSnapshot.risk = 0.02
        try:
            end = await scan(
                snap, cloud, TYPES, clock=FakeClock(), call=direct_call, rng=rng,
                max_seconds=rng.choice([None, 200]),
            )  # fmt: skip
            if end.outcome is Outcome.FINISHED:
                break
            seen["resumes"] += 1
        except Killed:
            seen["kills"] += 1
            died = True
        except RefreshError:
            seen["resumes"] += 1  # expired during verification
        finally:
            snap.close()
        if died:
            died = False
            forget_unsaved_blocks(path, chaos)
    else:
        raise AssertionError(f"seed {seed} never finished")
    check_promises(seed, path, cloud, seen)
    seen["blocks"] = len(chaos.blocked)
    for number, kind, scope in chaos.blocked:
        later = [c for c in cloud.calls[number:] if c[1:] == (kind, scope)]
        assert not later, f"seed {seed}: {scope} was asked again after a policy block"
    return seen


def forget_unsaved_blocks(path: Path, chaos: Chaos) -> None:
    """A refusal that arrived in the very moment of the kill could not be saved.

    Only the last few calls may be forgiven, and only when the snapshot really lacks them.
    """
    FragileSnapshot.risk = 0.0
    with FragileSnapshot.open(path) as snap:
        saved = set()
        for unit in snap.units(UnitState.BLOCKED):
            scope = unit.scope.removesuffix("#self")
            match unit.content:
                case "IAM_POLICY":
                    saved.add(("IAM", scope))
                case "HIERARCHY":
                    saved.add((f"{unit.data_type.rsplit('/', 1)[1].lower()}s.list", scope))
                case "MEMBERS":
                    email = scope.removeprefix("group:")
                    saved.add(("groups.lookup", email))
                    saved.add(("groups.memberships.list", f"groups/{email}"))
                case "PREDEFINED":
                    saved.add(("roles.list", ""))
                case _:
                    saved.add((unit.data_type, scope))
    chaos.blocked = [
        (number, kind, scope)
        for number, kind, scope in chaos.blocked
        if (kind, scope) in saved or number <= chaos.calls - 8
    ]


def check_promises(seed: int, path: Path, cloud: FakeCloud, seen: dict[str, int]) -> None:
    FragileSnapshot.risk = 0.0
    with FragileSnapshot.open(path) as snap:
        for kind in TYPES:
            truth = {
                a["name"]: a["resource"]["data"]["open"]
                for a in cloud.under("organizations/1", kind)
            }
            found, evidence = snap.assets(kind)
            names = {a.name for a in found}
            assert names <= set(truth), f"seed {seed}: invented {names - set(truth)}"
            if all(e.completeness is Completeness.COMPLETE for e in evidence):
                assert names == set(truth), f"seed {seed}: {kind} is marked complete but is not"
                seen["complete"] += 1
            violated = any(a.data["open"] for a in found)
            result = decide("open", Resource("org", kind), violated, evidence)
            if result.status is Status.PASS:
                assert not any(truth.values()), f"seed {seed}: PASS where the truth is FAIL"
                seen["passes"] += 1
        check_identity(seed, snap, cloud)
        for unit in snap.units(UnitState.COMPLETE):
            if unit.data_type in TYPES and unit.content == "RESOURCE":
                expected = {a["name"] for a in cloud.under(unit.scope, unit.data_type)}
                assert {a.name for a in snap.unit_assets(unit)} == expected, f"seed {seed}: {unit}"


def check_identity(seed: int, snap: Snapshot, cloud: FakeCloud) -> None:
    """Everyone who may act somewhere is either found or named as unknown."""
    identity = Identity(snap)
    people = [f"user:{n}@x.test" for n in ("a", "b", "0", "1", "2")]
    inside = {f"user:{m['preferredMemberKey']['id']}" for m in cloud.groups["g@x.test"]}
    for node, policy in cloud.policies.items():
        for person in people:
            members = {m for n in cloud.chain(node) for b in cloud.policies[n]["bindings"]
                       for m in b["members"]}  # fmt: skip
            truth = person in members or ("group:g@x.test" in members and person in inside)
            if policy and truth:
                found = identity.access(person, "resourcemanager.projects.setIamPolicy", node)
                assert found.verdict is not Verdict.DENIED, f"seed {seed}: {person} on {node}"


@pytest.mark.parametrize("shard", range(SHARDS))
async def test_500_random_failure_runs(
    shard: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # File privacy has its own tests. Setting it 1000 times here would only cost time.
    monkeypatch.setattr("gcpguard.store.make_private_file", lambda path: path.touch())
    totals: dict[str, int] = {}
    for seed in range(shard, RUNS, SHARDS):
        for name, number in (await one_run(seed, tmp_path)).items():
            totals[name] = totals.get(name, 0) + number
    # The test is worthless if nothing went wrong, or if nothing ever completed.
    assert min(totals["kills"], totals["resumes"], totals["blocks"]) > 0, totals
    assert min(totals["complete"], totals["passes"]) > 0, totals


KILLABLE = """
import asyncio, random, sys, time
from pathlib import Path
sys.path[:0] = [sys.argv[3], sys.argv[4]]
from fakecloud import BUCKET, FIREWALL, random_cloud
from world import FakeClock
from gcpguard.scan.session import scan
from gcpguard.store import Snapshot
cloud = random_cloud(random.Random(int(sys.argv[2])))
cloud.page = 1
cloud.before = lambda *_: print("call", flush=True)
path = Path(sys.argv[1])
snap = Snapshot.open(path) if path.exists() else Snapshot.create(path, scope="organizations/1")
asyncio.run(scan(snap, cloud, (FIREWALL, BUCKET), clock=FakeClock()))
print("done", flush=True)
"""


@pytest.mark.process
@pytest.mark.parametrize("shard", range(4))
def test_20_real_processes_killed_and_resumed(shard: int, tmp_path: Path) -> None:
    here = Path(__file__).parent

    def one(seed: int) -> int:
        rng = random.Random(seed)
        path = tmp_path / f"{seed}.sqlite"
        kills = 0
        for attempt in range(30):
            child = subprocess.Popen(
                [sys.executable, "-c", KILLABLE, str(path), str(seed), str(here), str(here.parent)],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8",
            )  # fmt: skip
            assert child.stdout is not None
            # Kill by progress, not by time: fast and slow computers then behave alike.
            allowed = rng.randint(1, 12) + 12 * attempt
            finished = False
            for number, line in enumerate(child.stdout, 1):
                finished = finished or line.startswith("done")
                if number == allowed and not finished:
                    child.kill()
                    kills += 1
                    break
            # A killed child can live a moment longer. Closing the pipe under it would make its
            # own print fail, and that would look like a failed read.
            child.stdout.read()
            child.stdout.close()
            child.wait(60)
            if finished:
                break
        else:
            raise AssertionError(f"seed {seed} never finished")
        cloud = random_cloud(random.Random(seed))
        with Snapshot.open(path) as snap:
            for kind in TYPES:
                found, evidence = snap.assets(kind)
                assert all(e.complete for e in evidence), [e.missing for e in evidence]
                assert {a.name for a in found} == {
                    a["name"] for a in cloud.under("organizations/1", kind)
                }
        return kills

    kills = [one(seed) for seed in range(shard, 20, 4)]
    assert sum(kills) >= 5, f"too few kills hit a running scan: {kills}"

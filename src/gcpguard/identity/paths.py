"""The shortest ways to become an administrator."""

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace

from gcpguard.identity.permissions import (
    ACT_AS,
    DELEGATE,
    IMPERSONATE,
    ROLE_UPDATE,
    RUN_AS,
    SA_SET_POLICY,
    SET_POLICY,
    TOKEN,
)
from gcpguard.identity.policy import PUBLIC, Grant, Identity, Verdict, is_service_agent

MAX_STEPS = 4
_RANK = {"projects": 1, "folders": 2, "organizations": 3}
_CONTAINERS = tuple(f"{kind}/" for kind in _RANK)
# Whoever holds one of these is an administrator on purpose, and is listed as one.
KNOWN_ADMIN = frozenset(
    {
        "roles/owner",
        "roles/admin",
        "roles/iam.securityAdmin",
        "roles/resourcemanager.organizationAdmin",
        "roles/resourcemanager.folderAdmin",
        "roles/resourcemanager.folderIamAdmin",
        "roles/resourcemanager.projectIamAdmin",
    }
)


@dataclass(frozen=True, slots=True)
class Step:
    actor: str
    becomes: str  # the next identity, or the node that is now controlled
    permission: str
    grant: Grant
    text: str
    doubt: str = ""

    @property
    def node(self) -> str:
        return self.grant.node

    @property
    def role(self) -> str:
        return self.grant.role


@dataclass(frozen=True, slots=True)
class Path:
    origin: str
    target: str
    steps: tuple[Step, ...]
    final: Grant  # what makes the last identity an administrator
    cut: int = 0  # removing the grant behind this step ...
    cut_closes: int = 1  # ... closes this many paths

    @property
    def doubt(self) -> str:
        return next((step.doubt for step in self.steps if step.doubt), "")

    @property
    def sure(self) -> bool:
        return not self.doubt


@dataclass(frozen=True, slots=True)
class _State:
    who: str
    delegate: bool = False  # only usable as a link, not as an identity


@dataclass(frozen=True, slots=True)
class _Goal:
    node: str
    grant: Grant
    doubt: str
    step: Step | None = None  # set when reaching the goal takes an action of its own

    @property
    def rank(self) -> int:
        return _RANK[self.node.split("/", 1)[0]]


def _member(email: str) -> str:
    return f"serviceAccount:{email}"


class _Graph:
    def __init__(self, identity: Identity) -> None:
        self.identity = identity
        self._edges: dict[_State, list[tuple[Step, _State]]] = {}
        self._goals: dict[str, list[_Goal]] = {}

    # --- what one identity can do next

    def edges(self, state: _State) -> list[tuple[Step, _State]]:
        if state not in self._edges:
            best: dict[_State, Step] = {}
            for step, following in self._find_edges(state):
                known = best.get(following)
                if following.who != state.who and (
                    known is None or (known.doubt and not step.doubt)
                ):
                    best[following] = step
            self._edges[state] = [(step, following) for following, step in best.items()]
        return self._edges[state]

    def _find_edges(self, state: _State) -> Iterator[tuple[Step, _State]]:
        who, identity = state.who, self.identity
        for grant in identity.grants(who):
            permissions = identity.permissions(grant.role) or frozenset()
            emails = self._accounts(grant.node)
            if not emails:
                continue
            if state.delegate:
                for permission, link in ((TOKEN, False), (DELEGATE, True)):
                    if permission in permissions:
                        for email in emails:
                            text = "passes the delegation on to"
                            yield from self._step(who, email, permission, grant, text, link)
                continue
            for permission in IMPERSONATE:
                if permission in permissions:
                    for email in emails:
                        text = _HOW[permission]
                        yield from self._step(who, email, permission, grant, text)
            if SA_SET_POLICY in permissions:
                for email in emails:
                    text = "gives itself access to, and then acts as,"
                    yield from self._step(who, email, SA_SET_POLICY, grant, text)
            if DELEGATE in permissions:
                for email in emails:
                    text = "delegates through"
                    yield from self._step(who, email, DELEGATE, grant, text, True)
            if ACT_AS in permissions:
                for email in emails:
                    yield from self._run_as(who, email, grant)
        if not state.delegate:
            for held, updater in self._editable(who):
                if held.node.startswith("sa:"):
                    email = held.node.removeprefix("sa:")
                    text = f"adds permissions to {held.role} and acts as"
                    yield from self._step(who, email, ROLE_UPDATE, updater, text, node=updater.node)

    def _accounts(self, node: str) -> list[str]:
        if node.startswith("sa:"):
            return [node.removeprefix("sa:")]
        return self.identity.accounts_below.get(node, [])

    def _step(
        self, who: str, email: str, permission: str, grant: Grant, text: str,
        link: bool = False, node: str = "",
    ) -> Iterator[tuple[Step, _State]]:  # fmt: skip
        blocked, reason = self.identity.denied(who, permission, node or f"sa:{email}")
        if blocked is Verdict.DENIED:
            return
        doubt = reason or _condition(grant)
        following = _member(email)
        yield (
            Step(who, following, permission, grant, f"{text} {email}", doubt),
            _State(following, link),
        )

    def _run_as(self, who: str, email: str, grant: Grant) -> Iterator[tuple[Step, _State]]:
        project = self.identity.accounts.get(email, "")
        if not project:
            return
        maybe: tuple[str, tuple[str, ...], str] | None = None
        for what, needed in RUN_AS.items():
            answers = [self.identity.access(who, permission, project) for permission in needed]
            if all(answer.verdict is Verdict.ALLOWED for answer in answers):
                text = f"creates {what} that runs as"
                yield from self._step(who, email, " + ".join((ACT_AS, *needed)), grant, text)
                return
            seen = [a for a in answers if a.verdict is Verdict.UNKNOWN]
            conditional = [a for a in seen if "condition" in " ".join(a.why)]
            if conditional and not any(a.verdict is Verdict.DENIED for a in answers):
                maybe = maybe or (what, needed, conditional[0].why[0])
        if maybe:
            what, needed, reason = maybe
            text = f"creates {what} that runs as"
            for step, following in self._step(
                who, email, " + ".join((ACT_AS, *needed)), grant, text
            ):
                yield replace(step, doubt=step.doubt or reason), following

    def _editable(self, who: str) -> Iterator[tuple[Grant, Grant]]:
        """Custom roles that this identity holds and may also change."""
        grants = list(self.identity.grants(who))
        updaters = [
            g for g in grants if ROLE_UPDATE in (self.identity.permissions(g.role) or frozenset())
        ]
        for held in grants if updaters else ():
            home = self.identity.role_home(held.role)
            for updater in updaters:
                if home and updater.node in self.identity.chain(home):
                    yield held, updater

    # --- goals

    def goals(self, who: str) -> list[_Goal]:
        if who not in self._goals:
            self._goals[who] = list(self._find_goals(who))
        return self._goals[who]

    def _find_goals(self, who: str) -> Iterator[_Goal]:
        identity = self.identity
        for grant in identity.grants(who):
            if not grant.node.startswith(_CONTAINERS):
                continue
            permissions = identity.permissions(grant.role) or frozenset()
            level = _RANK[grant.node.split("/", 1)[0]]
            for kind, permission in SET_POLICY.items():
                if permission in permissions and _RANK[kind] <= level:
                    blocked, reason = identity.denied(who, permission, grant.node)
                    if blocked is not Verdict.DENIED:
                        yield _Goal(grant.node, grant, reason or _condition(grant))
        for held, updater in self._editable(who):
            if held.node.startswith(_CONTAINERS):
                blocked, reason = identity.denied(who, ROLE_UPDATE, updater.node)
                if blocked is Verdict.DENIED:
                    continue
                doubt = reason or _condition(updater) or _condition(held)
                text = f"adds permissions to {held.role}, which it already holds on {held.node}"
                step = Step(who, held.node, ROLE_UPDATE, updater, text, doubt)
                yield _Goal(held.node, updater, doubt, step)

    def owns(self, who: str) -> set[str]:
        """Nodes that this identity openly administers. Nobody means to make everyone an admin."""
        return {
            goal.node
            for goal in self.goals(who)
            if goal.step is None
            and goal.grant.role in KNOWN_ADMIN
            and not goal.doubt
            and goal.grant.member not in PUBLIC
        }

    # --- search

    def best_path(self, origin: str, max_steps: int, *, unsure: bool) -> Path | None:
        owned = self.owns(origin)
        found: tuple[tuple[int, int], Path] | None = None
        level: dict[_State, tuple[Step, ...]] = {_State(origin): ()}
        seen = set(level)
        for _ in range(max_steps + 1):
            for state, steps in level.items():
                if state.delegate:
                    continue
                for goal in self.goals(state.who):
                    if goal.doubt and not unsure:
                        continue
                    if owned.intersection(self.identity.chain(goal.node)):
                        continue
                    whole = steps
                    if goal.step is not None:
                        whole = (*steps, goal.step)
                    elif not steps:
                        text = f"can change who has access to {goal.node}"
                        permission = SET_POLICY[goal.node.split("/", 1)[0]]
                        whole = (Step(origin, goal.node, permission, goal.grant, text, goal.doubt),)
                    elif goal.doubt:
                        whole = (
                            *steps[:-1],
                            replace(steps[-1], doubt=steps[-1].doubt or goal.doubt),
                        )
                    if len(whole) > max_steps:
                        continue
                    order = (goal.rank, -len(whole))
                    if found is None or order > found[0]:
                        found = order, Path(origin, goal.node, whole, goal.grant)
            following: dict[_State, tuple[Step, ...]] = {}
            for state, steps in level.items():
                for step, new in self.edges(state):
                    if new not in seen and (unsure or not step.doubt):
                        seen.add(new)
                        following[new] = (*steps, step)
            level = following
        return found[1] if found else None


_HOW = {
    "iam.serviceAccounts.getAccessToken": "creates an access token for",
    "iam.serviceAccountKeys.create": "creates a key for",
    "iam.serviceAccounts.signBlob": "signs a sign-in as",
    "iam.serviceAccounts.signJwt": "signs a sign-in as",
}


def _condition(grant: Grant) -> str:
    return f"{grant}, but only under a condition: {grant.condition}" if grant.condition else ""


def _origins(identity: Identity) -> list[str]:
    found = {*identity.of_member, *(m for inside in identity.members.values() for m in inside)}
    return sorted(
        member
        for member in found
        if not member.startswith(("deleted:", "projectOwner:", "projectEditor:", "projectViewer:"))
        and not is_service_agent(member)
    )


def takeover_paths(identity: Identity, max_steps: int = MAX_STEPS) -> list[Path]:
    """The best path of every identity that has one, most dangerous first."""
    graph = _Graph(identity)
    paths: dict[str, Path] = {}
    for origin in _origins(identity):
        path = graph.best_path(origin, max_steps, unsure=False) or graph.best_path(
            origin, max_steps, unsure=True
        )
        if path:
            paths[origin] = path
    for origin in list(paths):
        # A person who gets a path only from a group is covered by the path of that group.
        for other in identity.identities(origin)[0]:
            if other != origin and (wide := paths.get(other)) and _covers(wide, paths[origin]):
                del paths[origin]
                break
    return sorted(_with_cuts(list(paths.values())), key=_danger)


def _covers(wide: Path, narrow: Path) -> bool:
    rank = _RANK[wide.target.split("/")[0]], -len(wide.steps), wide.sure
    return rank >= (_RANK[narrow.target.split("/")[0]], -len(narrow.steps), narrow.sure)


def _danger(path: Path) -> tuple[bool, bool, int, int, str]:
    rank = _RANK[path.target.split("/")[0]]
    return not path.sure, path.origin not in PUBLIC, -rank, len(path.steps), path.origin


def _with_cuts(paths: list[Path]) -> list[Path]:
    """Mark the grant whose removal closes the most paths at once."""
    uses = Counter(grant for path in paths for grant in {step.grant for step in path.steps})
    out = []
    for path in paths:
        cut = max(range(len(path.steps)), key=lambda i: (uses[path.steps[i].grant], -i))
        out.append(replace(path, cut=cut, cut_closes=uses[path.steps[cut].grant]))
    return out

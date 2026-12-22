"""The shortest ways to become an administrator."""

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace

from gcpguard.identity.permissions import (
    ACT_AS,
    BUILD,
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
    reach: str = "projects"  # projects, folders or organizations: whose policies can be changed
    cut: int = 0  # removing the grant behind this step ...
    cut_closes: int = 1  # ... closes this many paths

    @property
    def what(self) -> str:
        """What is taken over, in words."""
        if self.target.startswith(f"{self.reach}/"):
            return self.target
        return f"every {self.reach.removesuffix('s')} in {self.target}"

    @property
    def rank(self) -> tuple[int, int]:
        return _RANK[self.reach], _RANK[_kind(self.target)]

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
    kind: str
    grant: Grant
    doubt: str
    step: Step | None = None  # set when reaching the goal takes an action of its own

    @property
    def rank(self) -> tuple[int, int]:
        return _RANK[self.kind], _RANK[_kind(self.node)]


def _kind(node: str) -> str:
    return node.split("/", 1)[0]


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
            if not permissions:
                continue
            emails = self._accounts(grant.node)
            if state.delegate:
                # Google accepts a chain of delegates for tokens and for signatures.
                for permission, link in (*((p, False) for p in _DELEGATED), (DELEGATE, True)):
                    if permission in permissions:
                        text = "passes the delegation on to"
                        for email in emails:
                            yield from self._step(who, email, permission, grant, text, link=link)
                continue
            for permission in IMPERSONATE:
                if permission in permissions:
                    for email in emails:
                        yield from self._step(who, email, permission, grant, _HOW[permission])
            if SA_SET_POLICY in permissions:
                text = "gives itself access to, and then acts as,"
                for email in emails:
                    yield from self._step(who, email, SA_SET_POLICY, grant, text, granting=True)
            if DELEGATE in permissions:
                for email in emails:
                    yield from self._step(
                        who, email, DELEGATE, grant, "delegates through", link=True
                    )
            if ACT_AS in permissions:
                for email in emails:
                    yield from self._run_as(who, email, grant)
            if BUILD in permissions:
                yield from self._old_build_accounts(who, grant)
            yield from self._through_policy(who, grant, permissions, emails)
        if not state.delegate:
            yield from self._through_role(who)

    def _accounts(self, node: str) -> list[str]:
        if node.startswith("sa:"):
            email = node.removeprefix("sa:")
            return [] if email in self.identity.disabled else [email]
        return self.identity.accounts_below.get(node, []) if node.startswith(_CONTAINERS) else []

    def _step(
        self,
        who: str,
        email: str,
        permission: str,
        grant: Grant,
        text: str,
        *,
        link: bool = False,
        granting: bool = False,
        denied_at: str = "",
        shown: str = "",
        doubt: str = "",
    ) -> Iterator[tuple[Step, _State]]:
        """One step, unless a deny policy forbids the permission where it is used."""
        blocked, reason = self.identity.denied(who, permission, denied_at or f"sa:{email}")
        if blocked is Verdict.DENIED:
            return
        if granting:  # a new grant is worth nothing when using it is forbidden as well
            usable, later = self._can_impersonate(who, email)
            if not usable:
                return
            reason = reason or later
        following = _member(email)
        yield (
            Step(
                who,
                following,
                shown or permission,
                grant,
                f"{text} {email}",
                reason or doubt or _condition(grant),
            ),
            _State(following, link),
        )

    def _can_impersonate(self, who: str, email: str) -> tuple[bool, str]:
        reasons = []
        for permission in IMPERSONATE:
            blocked, reason = self.identity.denied(who, permission, f"sa:{email}")
            if blocked is None:
                return True, ""
            if blocked is Verdict.UNKNOWN:
                reasons.append(reason)
        return bool(reasons), reasons[0] if reasons else ""

    def _run_as(self, who: str, email: str, grant: Grant) -> Iterator[tuple[Step, _State]]:
        """actAs is worth nothing alone: something must be started in the same project."""
        project = self.identity.accounts.get(email, "")
        if not project:
            return
        maybe: tuple[str, tuple[str, ...], str] | None = None
        for what, needed in RUN_AS.items():
            answers = [self.identity.access(who, permission, project) for permission in needed]
            text = f"creates {what} that runs as"
            shown = " + ".join((ACT_AS, *needed))
            if all(answer.verdict is Verdict.ALLOWED for answer in answers):
                yield from self._step(who, email, ACT_AS, grant, text, shown=shown)
                return
            open_ones = [a for a in answers if a.verdict is not Verdict.ALLOWED]
            if all(a.verdict is Verdict.UNKNOWN and not a.gap for a in open_ones):
                maybe = maybe or (text, needed, "; ".join(open_ones[0].why))
        if maybe:
            text, needed, reason = maybe
            shown = " + ".join((ACT_AS, *needed))
            yield from self._step(who, email, ACT_AS, grant, text, shown=shown, doubt=reason)

    def _old_build_accounts(self, who: str, grant: Grant) -> Iterator[tuple[Step, _State]]:
        """Builds can run as the project's old Cloud Build account without actAs."""
        for email, project in self.identity.build_accounts.items():
            if grant.node in self.identity.chain(project):
                text = "starts a build that runs as"
                yield from self._step(who, email, BUILD, grant, text, denied_at=project)

    def _through_policy(
        self, who: str, grant: Grant, permissions: frozenset[str], emails: list[str]
    ) -> Iterator[tuple[Step, _State]]:
        """Who can change the policy of a container can act as every account inside it."""
        for kind, permission in self._controls(grant, permissions):
            text = f"gives itself access to {grant.node}, and then acts as"
            for email in emails:
                home = self.identity.accounts.get(email, "") if kind == "projects" else grant.node
                yield from self._step(
                    who, email, permission, grant, text, granting=True, denied_at=home
                )

    @staticmethod
    def _controls(grant: Grant, permissions: frozenset[str]) -> list[tuple[str, str]]:
        """The kinds of policy that this grant allows to change, where it was given."""
        if not grant.node.startswith(_CONTAINERS):
            return []
        level = _RANK[_kind(grant.node)]
        return [(k, p) for k, p in SET_POLICY.items() if p in permissions and _RANK[k] <= level]

    def _through_role(self, who: str) -> Iterator[tuple[Step, _State]]:
        for held, updater, home in self._editable(who):
            text = f"adds permissions to {held.role} and acts as"
            for email in self._accounts(held.node):
                yield from self._step(
                    who, email, ROLE_UPDATE, updater, text,
                    granting=True, denied_at=home, doubt=_condition(held),
                )  # fmt: skip

    def _editable(self, who: str) -> Iterator[tuple[Grant, Grant, str]]:
        """Custom roles that this identity holds and may also change, and where they live."""
        grants = list(self.identity.grants(who))
        updaters = [
            g for g in grants if ROLE_UPDATE in (self.identity.permissions(g.role) or frozenset())
        ]
        for held in grants if updaters else ():
            home = self.identity.role_home(held.role)
            for updater in updaters:
                if home and updater.node in self.identity.chain(home):
                    yield held, updater, home

    # --- goals

    def goals(self, who: str) -> list[_Goal]:
        if who not in self._goals:
            self._goals[who] = list(self._find_goals(who))
        return self._goals[who]

    def _find_goals(self, who: str) -> Iterator[_Goal]:
        identity = self.identity
        for grant in identity.grants(who):
            permissions = identity.permissions(grant.role) or frozenset()
            for kind, permission in self._controls(grant, permissions):
                blocked, reason = identity.denied(who, permission, grant.node)
                if blocked is not Verdict.DENIED:
                    yield _Goal(grant.node, kind, grant, reason or _condition(grant))
        for held, updater, home in self._editable(who):
            if held.node.startswith(_CONTAINERS):
                blocked, reason = identity.denied(who, ROLE_UPDATE, home)
                if blocked is Verdict.DENIED:
                    continue
                doubt = reason or _condition(updater) or _condition(held)
                text = f"adds permissions to {held.role}, which it already holds on {held.node}"
                step = Step(who, held.node, ROLE_UPDATE, updater, text, doubt)
                yield _Goal(held.node, _kind(held.node), updater, doubt, step)

    def owns(self, who: str) -> set[tuple[str, str]]:
        """What this identity openly administers. Nobody means to make everyone an admin."""
        return {
            (goal.kind, goal.node)
            for goal in self.goals(who)
            if goal.step is None
            and goal.grant.role in KNOWN_ADMIN
            and not goal.doubt
            and goal.grant.member not in PUBLIC
        }

    def _is_owned(self, goal: _Goal, owned: set[tuple[str, str]]) -> bool:
        above = self.identity.chain(goal.node)
        # Control of a node's own policy includes everything below it.
        return any(node in above and kind in (goal.kind, _kind(node)) for kind, node in owned)

    # --- search

    def best_path(self, origin: str, max_steps: int, *, unsure: bool, to: str = "") -> Path | None:
        """The highest goal in the fewest steps, or the shortest way to one given node."""
        owned = set() if to else self.owns(origin)
        wanted = self.identity.chain(to) if to else []
        found: tuple[tuple[tuple[int, int], int], Path] | None = None
        level: dict[_State, tuple[Step, ...]] = {_State(origin): ()}
        seen = set(level)
        for _ in range(max_steps + 1):
            for state, steps in level.items():
                if state.delegate:
                    continue
                for goal in self.goals(state.who):
                    if goal.doubt and not unsure:
                        continue
                    if to and not (
                        goal.node in wanted and goal.kind in (_kind(to), _kind(goal.node))
                    ):
                        continue
                    if self._is_owned(goal, owned):
                        continue
                    whole = steps
                    if goal.step is not None:
                        whole = (*steps, goal.step)
                    elif not steps:
                        text = f"can change who has access to {_words(goal)}"
                        permission = SET_POLICY[goal.kind]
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
                        found = order, Path(origin, goal.node, whole, goal.grant, goal.kind)
            following: dict[_State, tuple[Step, ...]] = {}
            for state, steps in level.items():
                for step, new in self.edges(state):
                    if new not in seen and (unsure or not step.doubt):
                        seen.add(new)
                        following[new] = (*steps, step)
            level = following
        return found[1] if found else None


def _words(goal: _Goal) -> str:
    return Path("", goal.node, (), goal.grant, goal.kind).what


_DELEGATED = (TOKEN, "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt")
_HOW = {
    "iam.serviceAccounts.getAccessToken": "creates an access token for",
    "iam.serviceAccountKeys.create": "creates a key for",
    "iam.serviceAccounts.signBlob": "signs a sign-in as",
    "iam.serviceAccounts.signJwt": "signs a sign-in as",
}


def _condition(grant: Grant) -> str:
    return f"{grant}, but only under a condition: {grant.condition}" if grant.condition else ""


class PathFinder:
    """Asks about one identity and one node."""

    def __init__(self, identity: Identity) -> None:
        self._graph = _Graph(identity)

    def to(self, who: str, node: str, max_steps: int = MAX_STEPS) -> Path | None:
        return self._graph.best_path(who, max_steps, unsure=False, to=node) or (
            self._graph.best_path(who, max_steps, unsure=True, to=node)
        )


def tell(path: Path) -> str:
    """One sentence for a path."""
    steps = "; then ".join(f"{step.actor} {step.text}" for step in path.steps)
    count = len(path.steps)
    words = "1 step" if count == 1 else f"{count} steps"
    return f"{path.origin} can take over {path.what} in {words}: {steps}"


def _origins(identity: Identity) -> list[str]:
    found = {*identity.of_member, *(m for inside in identity.members.values() for m in inside)}
    return sorted(
        member
        for member in found
        if not member.startswith(("deleted:", "projectOwner:", "projectEditor:", "projectViewer:"))
        and not is_service_agent(member)
    )


def takeover_paths(identity: Identity, max_steps: int = MAX_STEPS) -> list[Path]:
    """The best path of every identity that has one, most dangerous first.

    An uncertain path is added when it leads higher than the certain one.
    """
    graph = _Graph(identity)
    paths: dict[str, list[Path]] = {}
    for origin in _origins(identity):
        sure = graph.best_path(origin, max_steps, unsure=False)
        best = graph.best_path(origin, max_steps, unsure=True)
        found = [sure] if sure else []
        if best and not best.sure and (sure is None or best.rank > sure.rank):
            found.append(best)
        if found:
            paths[origin] = found
    kept = [
        path
        for origin, mine in paths.items()
        for path in mine
        # A person who gets a path only from a group is covered by the path of that group.
        if not any(
            _covers(wide, path)
            for other in identity.identities(origin)[0]
            if other != origin
            for wide in paths.get(other, ())
        )
    ]
    return sorted(_with_cuts(kept), key=_danger)


def _covers(wide: Path, narrow: Path) -> bool:
    return wide.sure >= narrow.sure and (wide.rank, -len(wide.steps)) >= (
        narrow.rank,
        -len(narrow.steps),
    )


def _danger(path: Path) -> tuple[bool, bool, tuple[int, int], int, str]:
    rank = -path.rank[0], -path.rank[1]
    return not path.sure, path.origin not in PUBLIC, rank, len(path.steps), path.origin


def _with_cuts(paths: list[Path]) -> list[Path]:
    """Mark the grant whose removal closes the most paths at once."""
    uses = Counter(grant for path in paths for grant in {step.grant for step in path.steps})
    out = []
    for path in paths:
        cut = max(range(len(path.steps)), key=lambda i: (uses[path.steps[i].grant], -i))
        out.append(replace(path, cut=cut, cut_closes=uses[path.steps[cut].grant]))
    return out

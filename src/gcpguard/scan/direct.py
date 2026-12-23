"""Read one data type from the service that owns it, without Asset Inventory."""

import hashlib
import threading
from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import quote

from gcpguard.scan.errors import ErrorKind, classify
from gcpguard.scan.google import Caller, places_of
from gcpguard.scan.table import CRM, IAM_POLICY, NAMES, V3, Detail, Direct, Step
from gcpguard.scan.units import ListChanged, NotHere, Page
from gcpguard.store import Asset, Unit

# These answer, or keep their settings in force, even when a project never switched them on.
ALWAYS_THERE = frozenset(
    {
        "accesscontextmanager", "bigquery", "cloudresourcemanager", "iam", "logging",
        "orgpolicy", "serviceusage", "storage",
    }
)  # fmt: skip
# These name projects by number in their own answers. All others want the ID: some of them
# answer "permission denied" to a number, although the account has the permission.
_BY_NUMBER = frozenset({"cloudresourcemanager", "iam/v2", "iam/v3", "orgpolicy", "serviceusage"})
_USERS = {"firebaserules": ("firebaserules", "firestore", "firebasestorage")}
_PAYERS = 3  # projects that are tried for a question about a folder or an organization
_AT_ONCE = 8  # places that are asked at the same time
# Every way in which Google's services say "OK, but some places did not reply".
GAP_FIELDS = (
    "unreachable", "unreachables", "warnings", "warning", "missingZones", "failedLocations",
    "failedLocation",
)  # fmt: skip
_HARMLESS = "NO_RESULTS_ON_PAGE"


def gaps_in(answer: dict[str, Any]) -> list[str]:
    """Look for all of them, whatever the service is said to use."""
    found = []
    for name in GAP_FIELDS:
        value = answer.get(name) or ()
        for gap in (value,) if isinstance(value, dict | str) else value:
            if isinstance(gap, dict):
                if gap.get("code") == _HARMLESS:
                    continue
                gap = gap.get("region") or gap.get("name") or gap.get("code") or gap
            found.append(str(gap))
    return found


def fingerprint(names: Sequence[str]) -> str:
    """Tells whether a list is still the one that a saved position was made for."""
    return hashlib.sha256("\0".join(names).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def say_gaps(gaps: Sequence[str]) -> str:
    return f"did not answer: {', '.join(sorted(set(gaps)))}" if gaps else ""


def _placeholder(raw: dict[str, Any]) -> str:
    """Some services put an entry called - into the list for a place that did not answer."""
    name = str(raw.get("name", ""))
    return name.rsplit("/", 2)[0] if name.endswith("/-") else ""


def _join(gaps: Sequence[str]) -> str:
    return "; ".join(gap for gap in gaps if gap)


class Known:
    """What was already learned about each project: its ID and its switched-on services."""

    def __init__(self, google: Caller) -> None:
        self._google = google
        self._lock = threading.Lock()
        self._ids: dict[str, str] = {}
        self._on: dict[str, frozenset[str] | None] = {}
        self._blocked: dict[str, Exception] = {}  # by a security policy, so never asked again
        self.payers: list[str] = []  # projects that may pay for questions about what is above
        self.walls: set[tuple[str, str]] = set()  # data type and project, shared by all routes

    def learn(self, ids: Mapping[str, str]) -> None:
        """IDs that the scan already knows from the folder walk."""
        with self._lock:
            self._ids.update({scope: name for scope, name in ids.items() if name})
            self.payers += [scope for scope in sorted(ids) if scope not in self.payers]

    def _ask(self, scope: str, method: str, **params: Any) -> dict[str, Any]:
        api, _, name = method.partition(":")
        if method + scope in self._blocked:
            raise self._blocked[method + scope]
        try:
            return self._google.call(api, name, **params)
        except Exception as error:
            if classify(error).kind is ErrorKind.POLICY_BLOCK:
                self._blocked[method + scope] = error
            raise

    def project_id(self, scope: str) -> str:
        with self._lock:
            if scope not in self._ids:
                try:
                    node = self._ask(scope, f"{CRM}:projects.get", name=scope)
                except Exception as error:
                    if classify(error).kind not in (ErrorKind.DENIED, ErrorKind.API_OFF):
                        raise
                    node = {}
                self._ids[scope] = str(node.get("projectId") or scope.split("/", 1)[1])
            return self._ids[scope]

    def switched_on(self, scope: str) -> frozenset[str] | None:
        """Every service that is on in this project. None when the list cannot be read."""
        with self._lock:
            if scope not in self._on:
                self._on[scope] = self._read_services(scope)
            return self._on[scope]

    def _read_services(self, scope: str) -> frozenset[str] | None:
        found: set[str] = set()
        token, seen = "", {""}
        while True:
            more = {"pageToken": token} if token else {}
            try:
                answer = self._ask(
                    scope, "serviceusage.v1:services.list", parent=scope, pageSize=200,
                    filter="state:ENABLED", **more,
                )  # fmt: skip
            except Exception as error:
                if classify(error).kind in (ErrorKind.DENIED, ErrorKind.API_OFF):
                    return None
                raise
            found |= {str(s.get("name", "")).rsplit("/", 1)[-1] for s in answer.get("services", ())}
            token = str(answer.get("nextPageToken", ""))
            if not token:
                # Every project has some services. An empty list means that something is hidden.
                return frozenset(found - {""}) or None
            if token in seen:
                return None
            seen.add(token)

    def may(self, scope: str, permission: str) -> bool:
        """Does the account have this permission on the whole project?"""
        kind = scope.split("/", 1)[0]
        answer = self._ask(
            scope, f"{CRM}:{kind}.testIamPermissions", resource=scope,
            body={"permissions": [permission]},
        )  # fmt: skip
        return permission in answer.get("permissions", ())

    def must_be_on(self, api: str, scope: str) -> None:
        if api in ALWAYS_THERE or not scope.startswith("projects/"):
            return
        on = self.switched_on(scope)
        # Firebase rules stay in force without their own API, as long as something uses them.
        users = _USERS.get(api, (api,))
        if on is not None and not any(f"{name}.googleapis.com" in on for name in users):
            raise NotHere(
                f"{api}.googleapis.com is switched off in {scope}, "
                "so what may be left over from before was not seen",
                "nothing to do if this service was never used here",
            )


class _Names(dict[str, Any]):
    """Values for a template. A missing one becomes empty instead of an error."""

    def __missing__(self, key: str) -> Any:
        return _Empty()


class _Empty(str):
    def __getitem__(self, _: Any) -> str:
        return ""


class DirectRoute:
    def __init__(self, google: Caller, spec: Direct, known: Known | None = None) -> None:
        self._google = google
        self._spec = spec
        self._known = known or Known(google)
        # The API belongs to the name: many services have a method called instances.list.
        self.name = f"direct:{spec.api}:{spec.method}"
        self.api = spec.api.split(".", 1)[0]
        self._parents: dict[str, tuple[list[str], str]] = {}
        self._payers: dict[str, str] = {}
        self._helpers: ThreadPoolExecutor | None = None

    def weakness(self, unit: Unit) -> str:
        if self._spec.primary or self._spec.complete:
            return ""  # exactly the data that was asked for
        if self._spec.content == NAMES:
            return "only the switched-on services are known, not the resources in them"
        if self._spec.content == IAM_POLICY:
            return "" if unit.scope.endswith("#self") else "policies on resources were not read"
        if unit.scope.endswith("#self"):
            return ""
        return "read from the service itself, which may leave out resources"

    def accepts(self, unit: Unit) -> bool:
        spec, scope = self._spec, unit.scope
        node = scope.removesuffix("#self")
        return (
            (unit.data_type, unit.content) == (spec.data_type, spec.content)
            and node.split("/", 1)[0] in spec.scopes
            and (scope.startswith("projects/") or scope.endswith("#self") or spec.primary)
        )

    # --- asking

    def _call(self, scope: str, api: str, method: str, **params: Any) -> dict[str, Any]:
        """Ask, and let a scanned project pay when the API is off only in the paying one."""
        if payer := self._payers.get(scope):
            params["gcp_payer"] = payer
        try:
            return self._google.call(api, method, **params)
        except Exception as error:
            if payer or classify(error).kind is not ErrorKind.API_OFF:
                raise
            # A project pays for itself. A folder or an organization has no quota of its own.
            itself = scope.startswith("projects/")
            service = f"{api.split('.', 1)[0]}.googleapis.com"
            for project in [scope] if itself else self._known.payers[:_PAYERS]:
                if service not in (self._known.switched_on(project) or ()):
                    continue
                own = self._known.project_id(project)
                try:
                    answer = self._google.call(api, method, **params, gcp_payer=own)
                except Exception as second:
                    if not itself and classify(second).reason == "IAM_PERMISSION_DENIED":
                        raise  # the service answered, so this is the real reason
                    continue
                self._payers[scope] = own
                return answer
            raise  # the first refusal is the one to explain

    def _values(self, scope: str, over: str = "") -> _Names:
        named, version = scope, self._spec.api.replace(".", "/", 1)
        if scope.startswith("projects/") and not {self.api, version} & _BY_NUMBER:
            named = f"projects/{self._known.project_id(scope)}"
        return _Names(
            scope=named, pid=named.split("/", 1)[-1], quoted=quote(named, safe=""), over=over
        )

    def _list_parents(self, scope: str) -> tuple[list[str], str]:
        """The things to ask about one by one, for example every Cloud Run region."""
        if scope not in self._parents:
            if self._spec.regional:
                self._parents[scope] = sorted(places_of(self._spec.api)), ""
                return self._parents[scope]
            gaps: list[str] = []
            above = [scope]
            for step in self._spec.over:
                above = [name for owner in above for name in self._step(scope, owner, step, gaps)]
            self._parents[scope] = sorted(set(above) - {""}), say_gaps(gaps)
        return self._parents[scope]

    def _step(self, scope: str, owner: str, step: Step, gaps: list[str]) -> list[str]:
        values = self._values(scope)
        above = values["scope"] if owner == scope else owner
        params: dict[str, Any] = {step.parent: step.value.format_map({**values, "above": above})}
        if step.size:
            params[step.size] = 100
        found = [place.format_map(values) for place in step.plus]
        token, seen = "", {""}
        while True:
            more = {"pageToken": token} if token else {}
            answer = self._call(scope, step.api or self._spec.api, step.method, **params, **more)
            for raw in answer.get(step.items) or ():
                if place := _placeholder(raw):
                    gaps.append(place)
                    continue
                found.append(step.form.format_map(_Names({**raw, "scope": values["scope"]})))
            gaps += gaps_in(answer)
            token = str(answer.get("nextPageToken", ""))
            if not token:
                return [name for name in found if name != step.never.format_map(values)]
            if token in seen:
                raise RuntimeError(f"{step.method}: repeated page position")
            seen.add(token)

    def _fetch_nested(self, scope: str, token: str) -> Page:
        """The position is "list|parent|token", so a resume continues with the right parent."""
        parents, gap = self._list_parents(scope)
        now = fingerprint(parents)
        before, _, rest = token.partition("|")
        here, _, inner = rest.partition("|")
        if token and before != now:
            raise ListChanged  # a parent that is new could sort before this position
        left = [name for name in parents if name >= here]
        if not left:
            return Page((), "", gap)
        first = left[0] == parents[0] and not inner
        # The very first one goes alone: a refusal there usually means a refusal everywhere.
        batch = left[: 1 if first or inner else _AT_ONCE]
        assets: list[Asset] = []
        gaps = [gap]
        for name, page in zip(batch, self._several(scope, batch, inner), strict=True):
            if isinstance(page, Exception):
                failure = classify(page)
                # With a page position, "invalid" means that the position is too old.
                only_here = failure.not_found or (failure.invalid_argument and not inner)
                if not only_here and (failure.kind is not ErrorKind.DENIED or first):
                    raise page
                # One place refuses. The others can still answer.
                page = Page((), "", f"{name} ({failure})")
            assets += page.assets
            gaps.append(page.gap)
            if page.next_token:
                # What came after this one is asked again, so that no position gets lost.
                return Page(tuple(assets), f"{now}|{name}|{page.next_token}", _join(gaps))
        following = f"{now}|{left[len(batch)]}|" if len(left) > len(batch) else ""
        return Page(tuple(assets), following, _join(gaps))

    def _several(self, scope: str, names: Sequence[str], inner: str) -> list[Page | Exception]:
        def one(name: str) -> Page | Exception:
            try:
                return self._fetch_one(scope, name, inner)
            except Exception as error:
                return error

        if len(names) == 1:
            return [one(names[0])]
        if self._helpers is None:
            self._helpers = ThreadPoolExecutor(_AT_ONCE, "gcpguard-places")
        return list(self._helpers.map(one, names))

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        scope = unit.scope.removesuffix("#self")
        self._known.must_be_on(self.api, scope)
        if self._spec.over or self._spec.regional:
            return self._fetch_nested(scope, token)
        page = self._fetch_one(scope, "", token)
        right = self._spec.sees_only
        if right and not page.next_token and not self._known.may(scope, right):
            hidden = f"Google shows only what this account may see, because {right} is missing"
            return Page(page.assets, "", _join((page.gap, hidden)))
        return page

    def _fetch_one(self, scope: str, over: str, token: str) -> Page:
        spec = self._spec
        values = self._values(scope, over)
        params: dict[str, Any] = {spec.parent: spec.form.format_map(values), **dict(spec.extra)}
        params |= {key: value.format_map(values) for key, value in spec.fixed}
        if spec.page_size:
            params[spec.page_size] = 500 if spec.api == "compute.v1" else 100
        if token:
            params["pageToken"] = token
        if spec.content == IAM_POLICY:
            params["body"] = V3
        if spec.regional:
            params["gcp_place"] = over
        answer = self._call(scope, spec.api, spec.method, **params)
        gaps = gaps_in(answer)
        found = tuple(
            self._asset(scope, values, raw) for raw in self._items(scope, answer, values, gaps)
        )
        return Page(found, str(answer.get("nextPageToken", "")), say_gaps(gaps))

    # --- understanding the answer

    def _items(
        self, scope: str, answer: dict[str, Any], values: _Names, gaps: list[str]
    ) -> Iterator[dict[str, Any]]:
        spec = self._spec
        if not spec.items:
            yield answer
            return
        found = answer.get(spec.items) or ()
        if isinstance(found, dict):  # Compute groups results by zone or region
            grouped, found = found, []
            for place, group in grouped.items():
                for key, items in group.items():
                    if key != "warning":
                        found += items
                    elif items.get("code") not in (None, _HARMLESS):
                        gaps.append(str(place))
        for raw in found:
            if place := _placeholder(raw):
                gaps.append(place)
                continue
            region = str(raw.get("region", "")).rsplit("/", 1)[-1]
            how = spec.get_regional if spec.get_regional and region else spec.get
            if how is None:
                yield raw
                continue
            more = self._detail(scope, how, _Names({**values, **raw, "region_name": region}))
            if more is not None:
                yield {**raw, **more}

    def _detail(self, scope: str, how: Detail, values: _Names) -> dict[str, Any] | None:
        params = {
            key: value[1:] if value.startswith("=") else value.format_map(values)
            for key, value in how.params
        }
        try:
            return self._call(scope, self._spec.api, how.method, **params)
        except Exception as error:
            if classify(error).not_found:
                return None  # it was deleted after the listing
            raise

    def _asset(self, scope: str, values: _Names, raw: dict[str, Any]) -> Asset:
        spec = self._spec
        if spec.content == IAM_POLICY:
            name = f"//cloudresourcemanager.googleapis.com/{scope}"
        elif "selfLink" in raw and spec.api in ("compute.v1", "container.v1"):
            service, link = spec.data_type.split("/", 1)[0], str(raw["selfLink"])
            _, found, path = link.partition("/projects/")
            path = f"projects/{path}" if found else link.partition("/v1/")[2]
            name = f"//{service}/{path}"
        else:
            name = spec.name.format_map(_Names({**values, **raw, "scope": values["scope"]}))
        data = {k: v for k, v in raw.items() if k != "name"} if spec.content == IAM_POLICY else raw
        project = scope if scope.startswith("projects/") else ""
        kind = spec.data_type
        if spec.content == NAMES:
            kind, data = f"{raw.get('config', {}).get('name', '')}/(enabled API)", {}
        return Asset(name, kind, project, (scope,), data)

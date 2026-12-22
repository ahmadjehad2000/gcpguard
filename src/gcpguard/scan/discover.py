"""What this account can see: organizations, folders and projects, without any admin right."""

import threading
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import pairwise
from typing import Any

from gcpguard.scan.errors import ErrorKind, classify
from gcpguard.scan.google import Caller
from gcpguard.scan.hierarchy import FOLDER, HIERARCHY, PROJECT
from gcpguard.scan.table import CRM
from gcpguard.scan.units import Page
from gcpguard.store import Asset, Unit


@dataclass(frozen=True, slots=True)
class Place:
    """Something that can be scanned."""

    name: str  # organizations/1, folders/2 or projects/3
    title: str  # what people call it
    parent: str = ""


def _search(google: Caller, kind: str) -> Iterator[dict[str, Any]]:
    token, seen = "", {""}
    while True:
        more = {"pageToken": token} if token else {}
        answer = google.call(CRM, f"{kind}.search", pageSize=200, **more)
        for node in answer.get(kind) or ():
            if node.get("state", "ACTIVE") == "ACTIVE":
                yield node
        token = str(answer.get("nextPageToken", ""))
        if not token:
            return
        if token in seen:
            raise RuntimeError(f"{kind}.search: repeated page position")
        seen.add(token)


def whoami(google: Caller) -> str:
    """The address of the person who is signed in, if Google tells it."""
    try:
        return str(google.call("oauth2.v2", "userinfo.get").get("email", ""))
    except Exception:
        return ""  # only for display, so it must never stop anybody


class Visible:
    """The part of the tree that this account can see, with the gaps between the visible nodes."""

    def __init__(self, google: Caller) -> None:
        self._google = google
        self._lock = threading.Lock()
        self._projects: dict[str, Place] | None = None
        self._parents: dict[str, str] = {}

    def places(self) -> list[Place]:
        """For the person who chooses what to scan. A refusal of one kind hides only that kind."""
        found = []
        for kind in ("organizations", "folders", "projects"):
            try:
                found += [self._place(node) for node in _search(self._google, kind)]
            except Exception as error:
                if classify(error).kind not in (ErrorKind.DENIED, ErrorKind.API_OFF):
                    raise
        return found

    @staticmethod
    def _place(node: dict[str, Any]) -> Place:
        name = str(node["name"])
        title = str(node.get("projectId") or node.get("displayName") or name)
        return Place(name, title, str(node.get("parent", "")))

    def _load(self) -> dict[str, Place]:
        with self._lock:
            if self._projects is None:
                folders = [self._place(node) for node in _search(self._google, "folders")]
                projects = [self._place(node) for node in _search(self._google, "projects")]
                parents = {p.name: p.parent for p in (*folders, *projects) if p.parent}
                for project in projects:
                    if not self._reaches_the_top(project.name, parents):
                        parents |= self._ancestry(project)
                self._parents = parents
                self._projects = {p.name: p for p in projects}
            return self._projects

    @staticmethod
    def _reaches_the_top(name: str, parents: dict[str, str]) -> bool:
        seen = set()
        while name in parents and name not in seen:
            seen.add(name)
            name = parents[name]
        return name.startswith("organizations/")

    def _ancestry(self, project: Place) -> dict[str, str]:
        """The folders above a project, also those that this account may not open."""
        try:
            answer = self._google.call(
                "cloudresourcemanager.v1", "projects.getAncestry", projectId=project.title, body={}
            )
        except Exception as error:
            if classify(error).kind not in (ErrorKind.DENIED, ErrorKind.API_OFF):
                raise
            return {}
        chain = [
            f"{a['resourceId']['type']}s/{a['resourceId']['id']}"
            for a in answer.get("ancestor") or ()
        ]
        if chain:
            chain[0] = project.name  # Google names it by its ID here
        return dict(pairwise(chain))

    def children(self, scope: str, kind: str) -> list[dict[str, Any]]:
        """Folders or projects directly below. A folder that nobody may open is there by name."""
        projects = self._load()
        start = "folders/" if kind == FOLDER else "projects/"
        found = []
        for name in sorted(n for n, p in self._parents.items() if p == scope):
            if name.startswith(start):
                place = projects.get(name)
                found.append(
                    {"name": name, "parent": scope} | ({"projectId": place.title} if place else {})
                )
        return found

    def projects_below(self, scope: str) -> list[str]:
        """Every visible project in an organization or folder, however deep."""
        found = []
        for name in sorted(self._load()):
            above, seen = name, {""}
            while above not in seen and above != scope:
                seen.add(above)
                above = self._parents.get(above, "")
            if above == scope:
                found.append(name)
        return found


class SearchRoute:
    """When the tree may not be listed: everything that this account can find in it."""

    name = "search"
    api = "cloudresourcemanager"

    def __init__(self, google: Caller) -> None:
        self._visible = Visible(google)

    def weakness(self, unit: Unit) -> str:
        kind = "folders" if unit.data_type == FOLDER else "projects"
        return f"only {kind} that this account can see were found"

    def accepts(self, unit: Unit) -> bool:
        return unit.content == HIERARCHY and unit.data_type in (FOLDER, PROJECT)

    def fetch(self, unit: Unit, token: str, read_time: str) -> Page:
        found = self._visible.children(unit.scope, unit.data_type)
        return Page(tuple(Asset(str(n["name"]), unit.data_type, "", (), n) for n in found))

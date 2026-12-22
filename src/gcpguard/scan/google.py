"""The only door to Google Cloud. It opens for reading and for nothing else."""

import json
import threading
from functools import cached_property
from pathlib import Path
from typing import Any, Protocol

import google_auth_httplib2
import httplib2
from googleapiclient.discovery import build_from_document
from googleapiclient.discovery_cache import DISCOVERY_DOC_DIR
from googleapiclient.http import HttpRequest

import gcpguard

# Google uses POST for a few calls that only read.
_READING_POSTS = frozenset({"getIamPolicy", "testIamPermissions"})
_TIMEOUT_SECONDS = 60


class WriteRefused(RuntimeError):
    pass


class Caller(Protocol):
    def call(self, api: str, method: str, **params: Any) -> dict[str, Any]: ...


# Google's client library does not come with every description that Google publishes.
_OWN_DESCRIPTIONS = Path(__file__).parent / "apis"


def _load(api: str) -> dict[str, Any]:
    own = _OWN_DESCRIPTIONS / f"{api}.json"
    path = own if own.exists() else Path(DISCOVERY_DOC_DIR, f"{api}.json")
    text = path.read_text(encoding="utf-8")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


class GoogleCaller:
    """Calls Google with descriptions bundled in the official client: no discovery requests."""

    def __init__(self, credentials: Any, quota_project: str = "") -> None:
        self._credentials = credentials
        self._quota_project = quota_project
        self._documents: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    @cached_property
    def _local(self) -> threading.local:
        return threading.local()

    def _document(self, api: str) -> dict[str, Any]:
        with self._lock:
            if api not in self._documents:
                self._documents[api] = _load(api)
            return self._documents[api]

    def _method(self, api: str, method: str) -> dict[str, Any]:
        *parents, name = method.split(".")
        node = self._document(api)
        for parent in parents:
            node = node["resources"][parent]
        found: dict[str, Any] = node["methods"][name]
        return found

    def check(self, api: str, method: str) -> None:
        verb = self._method(api, method)["httpMethod"]
        if verb != "GET" and method.rsplit(".", 1)[-1] not in _READING_POSTS:
            raise WriteRefused(f"{api} {method} is not a read")

    def response_fields(self, api: str, method: str) -> dict[str, Any]:
        reference = self._method(api, method)["response"]["$ref"]
        fields: dict[str, Any] = self._document(api)["schemas"][reference]["properties"]
        return fields

    def _service(self, api: str) -> Any:
        # httplib2 is not safe to share between threads.
        services: dict[str, Any] = self._local.__dict__.setdefault("services", {})
        if api not in services:
            http = google_auth_httplib2.AuthorizedHttp(
                self._credentials, http=httplib2.Http(timeout=_TIMEOUT_SECONDS)
            )
            services[api] = build_from_document(self._document(api), http=http)
        return services[api]

    def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
        self.check(api, method)
        node = self._service(api)
        *parents, name = method.split(".")
        for parent in parents:
            node = getattr(node, parent)()
        request: HttpRequest = getattr(node, name)(**params)
        request.headers["user-agent"] = f"gcpguard/{gcpguard.__version__}"
        if self._quota_project:
            request.headers["x-goog-user-project"] = self._quota_project
        # No retries here: the engine owns waiting, and must see every error.
        answer: dict[str, Any] = request.execute(num_retries=0)
        return answer

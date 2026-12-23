"""Run Prowler as a separate program, in small batches, and find out which project breaks it."""

import json
import os
import re
import threading
from collections.abc import Callable, Sequence
from typing import Any

from google.auth.exceptions import GoogleAuthError

from gcpguard import leaving
from gcpguard.private import make_private_dir
from gcpguard.procs import find_program, run
from gcpguard.store import FINAL, Asset, Snapshot, Unit, UnitState

VERSION = "5.55.0"
COMMAND = [
    find_program("uv") or "uv-was-not-found",
    "tool", "run", "--python", "3.12", "--from", f"prowler=={VERSION}", "prowler",
]  # fmt: skip
BATCH = 20
TIMEOUT = 20 * 60.0
INSTALL_TIMEOUT = 15 * 60.0
KIND, CONTENT = "prowler", "FINDINGS"
ERROR = "prowler error"


def prowler_unit(project_id: str) -> Unit:
    return Unit(KIND, CONTENT, f"projects/{project_id}")


class _Failed(Exception):
    pass


class _Stopped(Exception):
    """Somebody stopped it, so nothing is known about these projects."""


class ProwlerRunner:
    def __init__(
        self,
        snapshot: Snapshot,
        *,
        command: Sequence[str] | None = None,
        sign_in: Callable[[], tuple[dict[str, str], str]] = lambda: ({}, ""),
        timeout: float = TIMEOUT,
        cancel: threading.Event | None = None,
    ) -> None:
        self._snap = snapshot
        self._command = list(command or COMMAND)
        self._sign_in = sign_in  # asked before every batch, because tokens end
        self._timeout = timeout
        self._cancel = cancel or threading.Event()
        self.starts = 0

    def prepare(self) -> bool:
        """Install Prowler outside the time limit of the first batch."""
        try:
            done = run([*self._command, "gcp", "--list-services"], timeout=INSTALL_TIMEOUT,
                       cancel=self._cancel, env=self._env({}))  # fmt: skip
        except OSError:
            return False
        return done.returncode == 0

    def run(self, project_ids: Sequence[str]) -> None:
        self._snap.add_units(prowler_unit(p) for p in project_ids)
        left = [p for p in project_ids if self._snap.state(prowler_unit(p)) not in FINAL]
        todo = [left[i : i + BATCH] for i in range(0, len(left), BATCH)]
        while todo and not self._cancel.is_set():
            batch = todo.pop(0)
            try:
                found, errors = self._batch(batch)
            except _Stopped:
                return  # it is asked again when the scan goes on
            except _Failed as failure:
                if self._cancel.is_set():
                    return
                if len(batch) > 1:
                    middle = len(batch) // 2
                    todo[:0] = [batch[:middle], batch[middle:]]
                    self._snap.log(KIND, "split", f"{len(batch)} projects: {failure}")
                    continue
                self._snap.finish(
                    prowler_unit(batch[0]),
                    UnitState.FAILED,
                    missing=f"Prowler's checks for {batch[0]}: {failure}",
                    how_to_clear="run gcpguard scan --resume, or use --no-prowler",
                )
                self._snap.log(KIND, "failed", f"{batch[0]}: {failure}")
            else:
                for project in batch:
                    self._save(project, found.get(project, []), errors)

    def _save(self, project: str, findings: list[Asset], errors: list[str]) -> None:
        # Prowler logs a refused call and goes on. Its silence must not look like a clean result.
        about = [line for line in errors if _may_concern(line, project)]
        gap = ""
        if not findings:
            gap = f"Prowler returned nothing for {project}"
        elif about:
            gap = f"Prowler reported {len(about)} errors for {project}, first: {about[0][:200]}"
        self._snap.save_page(
            prowler_unit(project),
            [*findings, *(_error(line, i) for i, line in enumerate(about))],
            next_token="",
            gap=gap,
            how_to_clear="see which permission Prowler is missing with gcpguard doctor",
        )

    @staticmethod
    def _env(sign_in: dict[str, str]) -> dict[str, str]:
        # A token from outside would win over the sign-in that the person chose.
        rest = {k: v for k, v in os.environ.items() if k != "CLOUDSDK_AUTH_ACCESS_TOKEN"}
        fixed = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1"}
        return {**rest, **fixed, **sign_in}

    def _batch(self, projects: list[str]) -> tuple[dict[str, list[Asset]], list[str]]:
        self.starts += 1
        try:
            environment, impersonate = self._sign_in()
        except GoogleAuthError as error:
            raise _Failed(f"the sign-in did not work ({type(error).__name__})") from None
        with leaving.temporary() as place:
            # The raw output has not been filtered yet, so nobody else may see it.
            folder = place / "out"
            make_private_dir(folder)
            log = folder / "prowler.log"
            args = [
                *self._command, "gcp", "--project-ids", *projects,
                "-M", "json-ocsf", "-o", str(folder), "-F", "findings", "-z", "-b", "--no-color",
                "--log-level", "ERROR", "--log-file", str(log),
            ]  # fmt: skip
            if impersonate:
                args += ["--impersonate-service-account", impersonate]
            try:
                done = run(args, timeout=self._timeout, cancel=self._cancel, cwd=folder,
                           env=self._env(environment))  # fmt: skip
            except OSError as error:
                raise _Failed(f"Prowler could not be started ({type(error).__name__})") from None
            if done.cancelled:
                raise _Stopped
            if done.timed_out:
                raise _Failed(f"no answer within {self._timeout / 60:.0f} minutes")
            if done.returncode != 0:
                raise _Failed(f"Prowler ended with code {done.returncode}")
            files = sorted(folder.rglob("*.ocsf.json"))
            if not files:
                raise _Failed("Prowler wrote no result file")
            try:
                raw = [item for f in files for item in json.loads(f.read_text(encoding="utf-8"))]
            except (ValueError, UnicodeDecodeError):
                raise _Failed("Prowler's result file is damaged") from None
            errors = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        found: dict[str, list[Asset]] = {}
        for item in raw:
            asset = _asset(item)
            found.setdefault(asset.data["project"], []).append(asset)
        return found, [line for line in errors.splitlines() if line.strip()]


def _may_concern(line: str, project: str) -> bool:
    """False only when the line clearly names other projects."""
    named = set(re.findall(r"projects?[/ =]([a-z][a-z0-9-]{4,28}[a-z0-9])", line))
    return project in line or not named


# Prowler's own names for the services that it reads through differently named APIs.
_SERVICE_OF_API = {
    "accessapproval": "iam", "essentialcontacts": "iam", "cloudasset": "iam",
    "cloudresourcemanager": "iam", "serviceusage": "iam", "iam": "iam", "apikeys": "apikeys",
    "appengine": "appengine", "artifactregistry": "artifacts", "bigquery": "bigquery",
    "cloudfunctions": "cloudfunction", "cloudkms": "kms", "compute": "compute",
    "container": "gke", "containerregistry": "gcr", "containerscanning": "gcr",
    "dataproc": "dataproc", "dns": "dns", "generativelanguage": "gemini", "logging": "logging",
    "monitoring": "logging", "notebooks": "vertexai", "secretmanager": "secretmanager",
    "sqladmin": "cloudsql", "storage": "cloudstorage",
}  # fmt: skip


def concerned_services(line: str) -> list[str]:
    """Which of Prowler's services an error belongs to. A star when that cannot be told."""
    found = {
        _SERVICE_OF_API.get(api, "*") for api in re.findall(r"([a-z0-9]+)\.googleapis\.com", line)
    }
    if match := re.search(r'"module": "(\w+)_service"', line):
        found.add(match[1])
    return sorted(found) or ["*"]


def _error(line: str, number: int) -> Asset:
    return Asset(
        f"error {number}", ERROR, "", (), {"services": concerned_services(line), "text": line[:500]}
    )


def _asset(raw: dict[str, Any]) -> Asset:
    resource = (raw.get("resources") or [{}])[0]
    info = raw.get("finding_info", {})
    check = str(raw.get("metadata", {}).get("event_code", ""))
    project = str(raw.get("cloud", {}).get("account", {}).get("uid", ""))
    name = str(resource.get("uid") or resource.get("name") or project)
    compliance = raw.get("unmapped", {}).get("compliance") or {}
    data = {
        "check": check,
        "status": str(raw.get("status_code", "")),
        "detail": str(raw.get("status_detail") or raw.get("message") or ""),
        "severity": str(raw.get("severity", "medium")).lower(),
        "title": str(info.get("title", "")),
        "advice": str(raw.get("remediation", {}).get("desc", "")),
        "resource": name,
        "resource_name": str(resource.get("name", "")),
        "resource_type": str(resource.get("type", "")),
        "region": str(resource.get("region", "")),
        "project": project,
        "frameworks": {str(k): [str(i) for i in v] for k, v in compliance.items()},
    }
    return Asset(str(info.get("uid") or f"{check}|{name}"), KIND, "", (), data)

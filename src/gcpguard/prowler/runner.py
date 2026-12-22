"""Run Prowler as a separate program, in small batches, and find out which project breaks it."""

import json
import os
import shutil
import tempfile
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from gcpguard.private import make_private_dir
from gcpguard.procs import run
from gcpguard.store import FINAL, Asset, Snapshot, Unit, UnitState

VERSION = "5.55.0"
COMMAND = [
    shutil.which("uv") or "uv",
    "tool", "run", "--python", "3.12", "--from", f"prowler=={VERSION}", "prowler",
]  # fmt: skip
BATCH = 20
TIMEOUT = 20 * 60.0
INSTALL_TIMEOUT = 15 * 60.0
KIND, CONTENT = "prowler", "FINDINGS"


def prowler_unit(project_id: str) -> Unit:
    return Unit(KIND, CONTENT, f"projects/{project_id}")


class _Failed(Exception):
    pass


class ProwlerRunner:
    def __init__(
        self,
        snapshot: Snapshot,
        *,
        command: Sequence[str] = COMMAND,
        impersonate: str = "",
        key_file: Path | None = None,
        timeout: float = TIMEOUT,
        cancel: threading.Event | None = None,
    ) -> None:
        self._snap = snapshot
        self._command = list(command)
        self._impersonate = impersonate
        self._key_file = key_file
        self._timeout = timeout
        self._cancel = cancel or threading.Event()
        self.starts = 0

    def prepare(self) -> bool:
        """Install Prowler outside the time limit of the first batch."""
        try:
            done = run([*self._command, "gcp", "--list-services"], timeout=INSTALL_TIMEOUT,
                       cancel=self._cancel, env=self._env())  # fmt: skip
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
        named = [line for line in errors if project in line]
        about = named or ([] if _names_a_project(errors, project) else errors)
        gap = ""
        if not findings:
            gap = f"Prowler returned nothing for {project}"
        elif about:
            gap = f"Prowler reported {len(about)} errors for {project}, first: {about[0][:200]}"
        self._snap.save_page(
            prowler_unit(project),
            findings,
            next_token="",
            gap=gap,
            how_to_clear="see which permission Prowler is missing with gcpguard doctor",
        )

    def _env(self) -> dict[str, str]:
        env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1"}
        if self._key_file:
            env["GOOGLE_APPLICATION_CREDENTIALS"] = str(self._key_file)
        return env

    def _batch(self, projects: list[str]) -> tuple[dict[str, list[Asset]], list[str]]:
        self.starts += 1
        with tempfile.TemporaryDirectory(prefix="gcpguard-", ignore_cleanup_errors=True) as name:
            # The raw output has not been filtered yet, so nobody else may see it.
            folder = Path(name, "out")
            make_private_dir(folder)
            log = folder / "prowler.log"
            args = [
                *self._command, "gcp", "--project-ids", *projects,
                "-M", "json-ocsf", "-o", str(folder), "-F", "findings", "-z", "-b", "--no-color",
                "--log-level", "ERROR", "--log-file", str(log),
            ]  # fmt: skip
            if self._impersonate:
                args += ["--impersonate-service-account", self._impersonate]
            try:
                done = run(args, timeout=self._timeout, cancel=self._cancel, env=self._env(),
                           cwd=folder)  # fmt: skip
            except OSError as error:
                raise _Failed(f"Prowler could not be started ({type(error).__name__})") from None
            if done.cancelled:
                raise _Failed("stopped")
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


def _names_a_project(errors: list[str], project: str) -> bool:
    """True when every error names some other project, so that this one is not concerned."""
    return bool(errors) and all("projects/" in line and project not in line for line in errors)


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

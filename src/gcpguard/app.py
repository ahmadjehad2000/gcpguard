"""Run a scan from sign-in to saved report. The command line and the terminal page share this."""

import asyncio
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gcpguard import leaving
from gcpguard.checks.engine import load_checks, types_to_read
from gcpguard.export.bundle import Saved, default_folder, write_bundle
from gcpguard.library import Library, config_file
from gcpguard.prowler.runner import ProwlerRunner
from gcpguard.report import Report, Settings, evaluate, save_score
from gcpguard.review.exceptions import ExceptionFile
from gcpguard.review.rules import read_rules
from gcpguard.scan.auth import WORDS, SignIn, Way, sign_in
from gcpguard.scan.discover import whoami
from gcpguard.scan.engine import Outcome
from gcpguard.scan.google import Caller, GoogleCaller
from gcpguard.scan.hierarchy import Hierarchy
from gcpguard.scan.session import Control, patiently, resolve_scope, scan
from gcpguard.scan.verify import Stopped
from gcpguard.store import Snapshot


@dataclass(frozen=True, slots=True)
class Options:
    scope: str = ""
    resume: str = ""  # the name of a scan
    impersonate: str = ""
    allow_key_file: bool = False
    key_file: Path | None = None
    max_minutes: float | None = None
    prowler: bool = True
    own_domains: tuple[str, ...] = ()
    rules: Path | None = None
    exceptions: Path | None = None
    label: str = ""
    logo: Path | None = None
    out: Path | None = None
    export: bool = True
    way: Way | None = None  # how to sign in; decided by the other options when not given
    account: str = ""
    pays: str = ""  # the project whose quota is used
    folder: Path | None = None  # where a browser sign-in is kept
    connection: str = ""  # the name of a saved connection


@dataclass(frozen=True, slots=True)
class Finished:
    scan_id: str
    outcome: Outcome
    report: Report | None = None
    saved: Saved | None = None

    @property
    def exit_code(self) -> int:
        return self.report.exit_code if self.report else 3


def clock() -> datetime:
    return datetime.now(UTC)


def connect(options: Options) -> tuple[Caller, SignIn]:
    signed = sign_in(
        options.way, impersonate=options.impersonate, allow_key_file=options.allow_key_file,
        key_file=options.key_file, account=options.account, folder=options.folder,
        quota_project=options.pays,
    )  # fmt: skip
    if not signed.quota_project and options.scope.startswith("projects/"):
        # Somebody's quota has to be used. The scanned project itself is the least surprising.
        signed = replace(signed, quota_project=options.scope.split("/", 1)[1])
    google = GoogleCaller(signed.credentials, signed.quota_project)
    return google, _really(google, signed, options)


def _really(google: Caller, signed: SignIn, options: Options) -> SignIn:
    """Ask Google who this is. A saved name or a gcloud setting may point to somebody else."""
    if signed.impersonate or signed.way not in (Way.GCLOUD, Way.BROWSER, Way.OAUTH_APP):
        return signed
    who = whoami(google)
    if not who:
        return signed
    if signed.way is Way.GCLOUD and options.account and who.lower() != options.account.lower():
        raise ValueError(
            f"gcloud answers for {who} and not for {options.account}. Look for an impersonation "
            "or a token in its settings: gcloud config list"
        )
    return replace(signed, identity=who)


def read_settings(options: Options) -> Settings:
    """Read rules and exceptions before the scan, so that a mistake is found at once."""
    if options.logo is not None:
        with options.logo.open("rb") as file:
            # Other picture formats have readers with a long history of flaws.
            if file.read(8) != b"\x89PNG\r\n\x1a\n":
                raise ValueError(f"{options.logo} is not a PNG file")
    for given in (options.rules, options.exceptions):
        if given is not None and not given.exists():
            raise FileNotFoundError(f"there is no file called {given}")
    exceptions = ExceptionFile(options.exceptions or config_file("exceptions.yaml"))
    return Settings(
        own_domains=options.own_domains,
        rules=tuple(read_rules(options.rules or config_file("rules.yaml"))),
        exceptions=tuple(exceptions.read(clock().date())),
        label=options.label,
        logo=options.logo,
    )


def judge(library: Library, name: str, settings: Settings, **options: Any) -> Report:
    """Evaluate a stored scan and compare it with the one before."""
    path = library.path(name)
    with Snapshot.open(path, read_only=True) as snapshot:
        earlier = library.before(name, snapshot.get_meta("scope"))
        trend = [(s.created, s.low, s.high) for s in reversed(earlier[:11])]
        previous = Snapshot.open(earlier[0].path, read_only=True) if earlier else None
        try:
            report = evaluate(
                snapshot, settings, now=clock(), previous=previous, trend=trend, **options
            )
        finally:
            if previous is not None:
                previous.close()
    now = (report.started, report.score.low, report.score.high)
    return replace(report, trend=(*report.trend, now)[-12:])


def export(report: Report, options: Options) -> Saved:
    return write_bundle(report, options.out or default_folder(), now=clock().astimezone())


def _yes(value: bool) -> str:
    return "yes" if value else "no"


@dataclass
class ScanRun:
    """One scan with everything around it."""

    options: Options
    library: Library = field(default_factory=Library)
    control: Control = field(default_factory=Control)
    tell: Callable[[str, str, str], None] = lambda unit, kind, text: None
    engine_options: dict[str, Any] = field(default_factory=dict)
    over: threading.Event = field(default_factory=threading.Event)  # nothing is open any more

    def execute(self) -> Finished:
        """Run it in this thread. A question to Google that is still open keeps nobody here."""
        loop = asyncio.new_event_loop()
        loop.set_default_executor(ThreadPoolExecutor(thread_name_prefix="gcpguard-google"))
        try:
            return loop.run_until_complete(self.run())
        finally:
            loop.close()
            self.over.set()

    async def run(self) -> Finished:
        options = self.options
        leaving.sweep()
        settings = read_settings(options)
        started = asyncio.get_running_loop().time()
        stopped = self.control.stopped.is_set
        try:
            google, signed = patiently(lambda: connect(options), stopped)
            asked = options.scope
            scope = patiently(lambda: resolve_scope(google, asked), stopped) if asked else ""
        except Stopped:
            return Finished(options.resume, Outcome.STOPPED)  # nothing was read yet
        if options.resume:
            name = options.resume
            snapshot = Snapshot.open(self.library.path(name))
            if scope and scope != (found := snapshot.get_meta("scope")):
                snapshot.close()
                raise ValueError(f"{name} is a scan of {found}, not of {options.scope}")
        else:
            name, snapshot = self.library.create(scope, clock())
        with snapshot:
            snapshot.listeners.append(self.tell)
            self.tell("", "scan", name)
            self._remember(snapshot, signed)
            for note in signed.notes:
                self.tell("", "sign-in", note)
            limit = None if options.max_minutes is None else options.max_minutes * 60
            end = await scan(
                snapshot, google, types_to_read(load_checks().values()), control=self.control,
                max_seconds=limit, **self.engine_options,
            )  # fmt: skip
            if end.outcome in (Outcome.SIGN_IN_EXPIRED, Outcome.STOPPED):
                return Finished(name, end.outcome)
            if not options.prowler:
                snapshot.set_meta("no_prowler", "--no-prowler was given")
            elif end.outcome is Outcome.FINISHED:
                left = (
                    None if limit is None else limit - (asyncio.get_running_loop().time() - started)
                )
                await self._prowler(snapshot, left, signed)
                if self.control.stopped.is_set():
                    return Finished(name, Outcome.STOPPED)
            else:
                snapshot.set_meta("no_prowler", "the time limit came first")
            if self.control.stopped.is_set():
                return Finished(name, Outcome.STOPPED)
        self.tell("", "judge", "")
        report = judge(self.library, name, settings)
        with Snapshot.open(self.library.path(name)) as snapshot:
            save_score(snapshot, report)
        self.tell("", "write", "")
        saved = export(report, options) if options.export else None
        return Finished(name, end.outcome, report, saved)

    def _remember(self, snapshot: Snapshot, signed: SignIn) -> None:
        """Keep how this scan was made, for the page that explains it."""
        options = self.options
        words = WORDS[signed.way] + (" with impersonation" if signed.impersonate else "")
        snapshot.set_meta("signed_in", f"{signed.identity}, with {words}")
        snapshot.set_meta("pays", signed.quota_project or "nobody was named")
        snapshot.set_meta("connection", options.connection)
        limit = f"{options.max_minutes:g} minutes" if options.max_minutes else "none"
        snapshot.set_meta("options", f"time limit {limit}, Prowler {_yes(options.prowler)}")

    async def _prowler(self, snapshot: Snapshot, seconds: float | None, signed: SignIn) -> None:
        tree = Hierarchy(snapshot)
        ids = sorted(pid for pid in tree.projects().values() if pid)
        if not ids:
            snapshot.set_meta("no_prowler", "no project was found")
            return
        cancel = threading.Event()
        timer = None
        if seconds is not None:
            timer = threading.Timer(max(1.0, seconds), cancel.set)
            timer.daemon = True
            timer.start()
        path = snapshot.path

        def work() -> None:
            # SQLite connections stay in the thread that opened them.
            with Snapshot.open(path, shared_lock=True) as own:
                own.listeners.append(self.tell)
                runner = ProwlerRunner(own, cancel=cancel, sign_in=signed.for_prowler)
                self.tell("", "prowler", f"{len(ids)} projects")
                runner.run(ids)

        task = asyncio.create_task(asyncio.to_thread(work))
        while not task.done():
            await asyncio.wait({task}, timeout=0.3)
            if self.control.stopped.is_set():
                cancel.set()
        if timer is not None:
            timer.cancel()
        await task

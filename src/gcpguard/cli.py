"""Command line entry point."""

import json
import os
import signal
import sys
import threading
from collections.abc import Callable
from concurrent.futures import Future, wait
from contextlib import suppress
from datetime import timedelta
from io import TextIOWrapper
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, NoReturn

import typer

import gcpguard
from gcpguard import leaving
from gcpguard.model import Status
from gcpguard.plain import Story, data_name, place_name
from gcpguard.safetext import clean, shorten

_stopped = False  # somebody asked a running scan to stop
app = typer.Typer(
    name="gcpguard",
    help="Security posture scanner for Google Cloud. It only reads.",
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode=None,
    pretty_exceptions_enable=False,
)
if TYPE_CHECKING:
    from gcpguard.app import Options

# Exit code 2 means "incomplete" here, so wrong options must not use it.
typer.BadParameter.__mro__[1].exit_code = 3  # type: ignore[attr-defined]

ScopeOption = Annotated[
    str, typer.Option(help="organizations/123, folders/123 or projects/my-project.")
]
Impersonate = Annotated[str, typer.Option(help="Read as this service account.")]
KeyFile = Annotated[Path | None, typer.Option(help="A key file. Also needs --allow-key-file.")]
AllowKey = Annotated[bool, typer.Option("--allow-key-file", help="Accept a service account key.")]
ConnectionName = Annotated[
    str, typer.Option("--connection", help="A connection that was saved in the interface.")
]
Domains = Annotated[
    list[str] | None, typer.Option("--own-domain", help="A domain of your own. Can be repeated.")
]
Rules = Annotated[Path | None, typer.Option(help="Your rules file.")]
Exceptions = Annotated[Path | None, typer.Option(help="Your accepted risks.")]
Label = Annotated[str, typer.Option(help="A client name for the report.")]
Logo = Annotated[Path | None, typer.Option(help="A PNG logo for the report.", exists=True)]
Out = Annotated[Path | None, typer.Option(help="Folder for reports. Default: ~/gcpguard-reports")]
ScanName = Annotated[str, typer.Option("--scan", help="The name of a scan. Default: the latest.")]


def _show_version(wanted: bool) -> None:
    if wanted:
        typer.echo(f"gcpguard {gcpguard.__version__}")
        raise typer.Exit


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_show_version, is_eager=True, help="Show the version."),
    ] = False,
) -> None:
    """Security posture scanner for Google Cloud. It only reads."""


def _stop(text: str) -> NoReturn:
    typer.echo(f"gcpguard: {text}", err=True)
    raise typer.Exit(3)


def _guarded[T](work: Callable[[], T]) -> T:
    """Expected problems become one sentence. Exit code 3 always means a tool problem."""
    from google.auth.exceptions import GoogleAuthError

    from gcpguard.review.lines import FileMistake
    from gcpguard.scan.auth import KeyFileRefused
    from gcpguard.scan.errors import ErrorKind, classify
    from gcpguard.store import SnapshotBusy, SnapshotTooNew

    try:
        return work()
    except (FileMistake, KeyFileRefused, SnapshotBusy, SnapshotTooNew, FileNotFoundError) as error:
        _stop(clean(str(error)))
    except ValueError as error:
        _stop(clean(str(error)))
    except GoogleAuthError:
        _stop("sign in first: gcloud auth application-default login")
    except OSError as error:
        _stop(clean(str(error)))
    except Exception as error:
        failure = classify(error)
        if failure.kind is ErrorKind.OTHER and not failure.reason.startswith("HTTP"):
            if os.environ.get("GCPGUARD_DEBUG"):
                raise
            text = f"{type(error).__name__}: {clean(str(error))}"
            _stop(f"this is a mistake in gcpguard, please report it. {text}")
        _stop(f"Google refused: {failure}. Run gcpguard doctor to see why")


class _Progress:
    """A few plain lines. Good for a terminal, and good for the log of a build system."""

    def __init__(self, quiet: bool) -> None:
        self._quiet = quiet
        self._done = 0
        self._story = Story()

    def __call__(self, unit: str, kind: str, text: str) -> None:
        if self._quiet:
            return
        if kind == "done":
            self._done += 1
            if self._done % 25 == 0:
                typer.echo(f"  {self._done} data sets read", err=True)
        elif kind == "scan":
            typer.echo(f"Scan {text}. Stop with Ctrl+C at any time, nothing is lost.", err=True)
        elif kind == "prowler":
            typer.echo(f"  Prowler checks {text}. This can take a while.", err=True)
        elif kind == "sign-in":
            typer.echo(f"  {clean(text)}", err=True)
        elif kind == "judge":
            typer.echo("  Judging what was read", err=True)
        elif kind == "names":
            self._story.names.update(json.loads(text))
        elif cause := self._story.hear(unit, kind, text):
            if cause.kind in ("closed", "pause", "note"):
                words = cause.title(self._story.names)
            else:
                where = place_name(cause.scope, self._story.names)
                words = f"{cause.words} in {where}: {next(iter(cause.data))}, and maybe more"
            typer.echo(f"  {shorten(clean(words), 160)}", err=True)


def _in_background[T](work: Callable[[], T]) -> T:
    """This thread stays free, because a signal is only heard between two steps of it."""
    result: Future[T] = Future()

    def do() -> None:
        try:
            result.set_result(work())
        except BaseException as error:
            result.set_exception(error)

    threading.Thread(target=do, daemon=True).start()
    while not result.done():
        wait([result], timeout=0.2)
    return result.result()


def _summary(finished: object) -> None:
    from gcpguard.app import Finished
    from gcpguard.palette import WORD

    assert isinstance(finished, Finished)  # noqa: S101 - for the type checker
    report = finished.report
    if report is None:
        return
    typer.echo("")
    typer.echo(report.verdict)
    typer.echo(report.proven)
    counts = report.score.counts
    typer.echo(", ".join(f"{counts[s]} {WORD[s]}" for s in WORD))
    for number, job in enumerate(report.jobs[:3], 1):
        typer.echo(f"  {number}. {shorten(clean(job.summary), 150)}")
    if counts[Status.UNKNOWN] and report.gaps:
        typer.echo(f"Could not see, for example: {shorten(clean(report.gaps[0].missing), 150)}")
    for warning in report.rule_warnings:
        typer.echo(f"Your rules: {clean(warning)}")
    if finished.saved:
        typer.echo(f"Report saved: {finished.saved.folder}")
        for problem in finished.saved.problems:
            typer.echo(f"  Problem: {clean(problem)}", err=True)


@app.command()
def scan(
    scope: ScopeOption = "",
    connection: ConnectionName = "",
    resume: Annotated[str, typer.Option(help="Continue a scan: its name, or 'latest'.")] = "",
    max_minutes: Annotated[
        float | None, typer.Option(min=0.1, help="Stop after this time.")
    ] = None,
    no_prowler: Annotated[
        bool, typer.Option("--no-prowler", help="Only gcpguard's checks.")
    ] = False,
    impersonate: Impersonate = "",
    key_file: KeyFile = None,
    allow_key_file: AllowKey = False,
    own_domain: Domains = None,
    rules: Rules = None,
    exceptions: Exceptions = None,
    label: Label = "",
    logo: Logo = None,
    out: Out = None,
    no_export: Annotated[bool, typer.Option("--no-export", help="Write no report files.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", help="Only show the result.")] = False,
) -> None:
    """Read a scope, judge it and save a report."""
    from gcpguard.app import Options, ScanRun
    from gcpguard.library import Library
    from gcpguard.scan.engine import Outcome

    library = Library()

    def work() -> object:
        name = resume
        if name == "latest":
            newest = library.latest()
            if newest is None:
                raise FileNotFoundError("there is no scan to resume")
            name = newest.id
        if connection:
            from dataclasses import replace

            from gcpguard.connections import ConnectionFile

            if scope or impersonate or key_file or allow_key_file:
                raise ValueError("--connection already says what to scan and how to sign in")
            saved = ConnectionFile().find(connection).options()
            given = {
                "max_minutes": max_minutes, "own_domains": tuple(own_domain or ()), "out": out,
                "rules": rules, "exceptions": exceptions, "label": label, "logo": logo,
            }  # fmt: skip
            changes: dict[str, Any] = {key: value for key, value in given.items() if value}
            if no_prowler:
                changes["prowler"] = False
            return _run(replace(saved, resume=name, export=not no_export, **changes))
        if not name and not scope:
            raise ValueError("give a --scope, for example --scope organizations/123456789")
        options = Options(
            scope=scope, resume=name, impersonate=impersonate, allow_key_file=allow_key_file,
            key_file=key_file, max_minutes=max_minutes, prowler=not no_prowler,
            own_domains=tuple(own_domain or ()), rules=rules, exceptions=exceptions, label=label,
            logo=logo, out=out, export=not no_export,
        )  # fmt: skip
        return _run(options)

    def _run(options: "Options") -> object:
        global _stopped
        _stopped = False
        run = ScanRun(options, library, tell=_Progress(quiet))
        # Closing the terminal or a stop by the system must end Prowler too, like Ctrl+C.
        names = ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK")
        kinds = [getattr(signal, name) for name in names if hasattr(signal, name)]
        # Somebody who starts it with nohup wants it to go on without a terminal.
        kinds = [kind for kind in kinds if signal.getsignal(kind) is not signal.SIG_IGN]
        previous = {kind: signal.getsignal(kind) for kind in kinds}

        def interrupted(*_: object) -> None:
            global _stopped
            if _stopped:
                for kind in kinds:
                    signal.signal(kind, signal.SIG_IGN)  # it is ending already
                leaving.now(130, [run.over])
            _stopped = True
            run.control.stop()
            with suppress(OSError):  # the terminal may be gone
                text = "Stopping. Everything that was read is kept. Ctrl+C again leaves at once."
                typer.echo(text, err=True)

        with suppress(ValueError):  # only possible in the main thread
            for kind in kinds:
                signal.signal(kind, interrupted)
        try:
            return _in_background(run.execute)
        finally:
            with suppress(ValueError):
                for kind, handler in previous.items():
                    signal.signal(kind, handler)

    finished = _guarded(work)
    _summary(finished)
    outcome, name = finished.outcome, finished.scan_id  # type: ignore[attr-defined]
    if outcome is Outcome.SIGN_IN_EXPIRED:
        typer.echo("Your sign-in expired. Everything read so far is saved.", err=True)
        typer.echo("Sign in again, then continue: gcloud auth application-default login", err=True)
    if not name:
        typer.echo("Stopped before anything was read.")
    elif outcome is not Outcome.FINISHED:
        typer.echo(f"Continue with: gcpguard scan --resume {name}")
    raise typer.Exit(finished.exit_code)  # type: ignore[attr-defined]


def _options(
    own_domain: list[str] | None,
    rules: Path | None,
    exceptions: Path | None,
    label: str = "",
    logo: Path | None = None,
    out: Path | None = None,
) -> "Options":
    from gcpguard.app import Options

    return Options(
        own_domains=tuple(own_domain or ()), rules=rules, exceptions=exceptions, label=label,
        logo=logo, out=out,
    )  # fmt: skip


def _named(name: str) -> str:
    from gcpguard.library import Library

    if name and name != "latest":
        return name
    newest = Library().latest()
    if newest is None:
        raise FileNotFoundError("there is no scan yet. Start with gcpguard scan")
    return newest.id


@app.command()
def ui(
    scan_name: ScanName = "",
    scope: ScopeOption = "",
    ascii_only: Annotated[
        bool, typer.Option("--ascii", help="Draw with plain characters.")
    ] = False,
    impersonate: Impersonate = "",
    no_prowler: Annotated[
        bool, typer.Option("--no-prowler", help="Only gcpguard's checks.")
    ] = False,
    own_domain: Domains = None,
    rules: Rules = None,
    exceptions: Exceptions = None,
    label: Label = "",
    logo: Logo = None,
    out: Out = None,
) -> None:
    """Open the terminal interface."""
    from dataclasses import replace

    from gcpguard.tui.app import GcpguardApp

    base = _options(own_domain, rules, exceptions, label, logo, out)
    options = replace(base, scope=scope, impersonate=impersonate, prowler=not no_prowler)
    GcpguardApp(options, scan_id=scan_name, plain=ascii_only).run_and_leave()


@app.command("eval")
def evaluate_again(
    scan_name: ScanName = "",
    own_domain: Domains = None,
    rules: Rules = None,
    exceptions: Exceptions = None,
) -> None:
    """Judge a stored scan again with today's checks, rules and exceptions. No network."""
    from gcpguard.app import Finished, judge, read_settings
    from gcpguard.library import Library
    from gcpguard.scan.engine import Outcome

    def work() -> Finished:
        name = _named(scan_name)
        settings = read_settings(_options(own_domain, rules, exceptions))
        return Finished(name, Outcome.FINISHED, judge(Library(), name, settings))

    finished = _guarded(work)
    _summary(finished)
    raise typer.Exit(finished.exit_code)


@app.command()
def export(
    scan_name: ScanName = "",
    out: Out = None,
    label: Label = "",
    logo: Logo = None,
    own_domain: Domains = None,
    rules: Rules = None,
    exceptions: Exceptions = None,
) -> None:
    """Write the report files of a stored scan again."""
    from gcpguard.app import export as save
    from gcpguard.app import judge, read_settings
    from gcpguard.library import Library

    def work():  # type: ignore[no-untyped-def]
        options = _options(own_domain, rules, exceptions, label, logo, out)
        return save(judge(Library(), _named(scan_name), read_settings(options)), options)

    saved = _guarded(work)
    typer.echo(f"Report saved: {saved.folder}")
    for problem in saved.problems:
        typer.echo(f"  Problem: {clean(problem)}", err=True)
    if saved.problems:
        raise typer.Exit(3)


@app.command()
def diff(
    before: Annotated[str, typer.Argument(help="The older scan. Default: the one before.")] = "",
    after: Annotated[str, typer.Argument(help="The newer scan. Default: the latest.")] = "",
    own_domain: Domains = None,
    rules: Rules = None,
    exceptions: Exceptions = None,
) -> None:
    """Show what is new, fixed, lost from view and back in view."""
    from gcpguard.app import clock, read_settings
    from gcpguard.export.data import title
    from gcpguard.library import Library
    from gcpguard.report import evaluate
    from gcpguard.store import Snapshot

    def work():  # type: ignore[no-untyped-def]
        library = Library()
        settings = read_settings(_options(own_domain, rules, exceptions))
        new = _named(after)
        with Snapshot.open(library.path(new), read_only=True) as snapshot:
            old = before
            if not old:
                earlier = library.before(new, snapshot.get_meta("scope"))
                if not earlier:
                    raise FileNotFoundError("there is no earlier finished scan of this scope")
                old = earlier[0].id
            with Snapshot.open(library.path(old), read_only=True) as previous:
                if previous.get_meta("scope") != snapshot.get_meta("scope"):
                    raise ValueError("these scans have different scopes")
                return evaluate(snapshot, settings, now=clock(), previous=previous).changes

    changes = _guarded(work)
    for words, rows in (
        ("New", changes.new), ("Fixed", changes.fixed),
        ("Lost from view, not fixed", changes.lost), ("Back in view", changes.back),
    ):  # fmt: skip
        typer.echo(f"{words}: {len(rows)}")
        for row in rows:
            typer.echo(f"  {clean(title(row))}: {shorten(clean(row.resource.name), 120)}")
    raise typer.Exit(1 if changes.new else 0)


@app.command()
def since(
    age: Annotated[str, typer.Argument(help="For example 7d, 2w or 35d.")],
    scope: ScopeOption = "",
    impersonate: Impersonate = "",
    key_file: KeyFile = None,
    allow_key_file: AllowKey = False,
) -> None:
    """Show who gained or lost access lately, for up to 35 days."""
    from gcpguard.app import Options, clock, connect
    from gcpguard.library import Library
    from gcpguard.review.history import History, iam_changes, parse_age
    from gcpguard.scan.hierarchy import Hierarchy
    from gcpguard.scan.session import resolve_scope
    from gcpguard.store import Snapshot

    def work() -> History:
        days = parse_age(age)
        options = Options(impersonate=impersonate, key_file=key_file, allow_key_file=allow_key_file)
        google, _ = connect(options)
        library = Library()
        wanted = resolve_scope(google, scope) if scope else ""
        newest = library.latest(wanted)
        if newest is None:
            raise FileNotFoundError("scan this scope first. The scan tells which resources exist")
        prefix = "//cloudresourcemanager.googleapis.com/"
        with Snapshot.open(newest.path, read_only=True) as snapshot:
            tree = Hierarchy(snapshot)
            projects, folders, top = list(tree.projects()), tree.folders(), newest.scope
            names = [
                a.name
                for a in snapshot.assets("*", "IAM_POLICY")[0]
                if a.name.startswith("//iam.googleapis.com/")
            ]
        if top.startswith("folders/"):
            # Google answers for organizations and projects, but not for a folder.
            parts = [iam_changes(google, p, [prefix + p], days, clock()) for p in projects]
            gaps = [f"changes on {f}: scan the organization to see them" for f in (top, *folders)]
            every = sorted((c for part in parts for c in part.changes), reverse=True)
            return History(tuple(every), (*gaps, *(g for part in parts for g in part.gaps)))
        every_name = [prefix + n for n in dict.fromkeys((top, *folders, *projects))] + names
        return iam_changes(google, top, every_name, days, clock())

    history = _guarded(work)
    for change in history.changes:
        where = shorten(clean(change.resource.removeprefix("//")), 90)
        typer.echo(
            f"{change.at}  {change.action:7}  {clean(change.member)}  {change.role}  {where}"
        )
    if not history.changes:
        typer.echo("No change was found.")
    for gap in history.gaps:
        typer.echo(f"Could not see: {clean(gap)}", err=True)
    raise typer.Exit(2 if history.gaps else 0)


@app.command()
def doctor(
    scope: ScopeOption = "",
    impersonate: Impersonate = "",
    key_file: KeyFile = None,
    allow_key_file: AllowKey = False,
) -> None:
    """Say what is missing for a complete scan, and the exact command that grants it."""
    from gcpguard.app import Options, connect
    from gcpguard.checks.engine import load_checks, types_to_read
    from gcpguard.doctor import Diagnosis, diagnose
    from gcpguard.procs import find_program
    from gcpguard.scan.readiness import Readiness, readiness
    from gcpguard.scan.session import resolve_scope

    def work() -> tuple[Diagnosis, Readiness, str]:
        if not scope:
            raise ValueError("give a --scope, for example --scope organizations/123456789")
        options = Options(impersonate=impersonate, key_file=key_file, allow_key_file=allow_key_file)
        google, signed = connect(options)
        member = "user:YOUR_ACCOUNT"
        if "@" in signed.identity:
            member = f"serviceAccount:{signed.identity}"
        node = resolve_scope(google, scope)
        types = types_to_read(load_checks().values())
        ready = readiness(google, node, types, signed.quota_project)
        return diagnose(google, node, member), ready, signed.identity

    found, ready, identity = _guarded(work)
    typer.echo(f"Signed in as: {identity}")
    typer.echo(f"Scope: {found.scope}")
    if found.problem:
        typer.echo(f"Problem: {clean(found.problem)}")
    typer.echo(f"Now: {clean(ready.sentence)}")
    for kind in ready.refused:
        typer.echo(f"  refused  {data_name(kind.data_type)}  ({', '.join(kind.missing)})")
    for level in ready.above:
        for kind in level.refused:
            where = clean(level.title or level.node)
            words = f"{data_name(kind.data_type)} of {where}, which is above"
            typer.echo(f"  refused  {words}  ({', '.join(kind.missing)})")
    typer.echo("For a complete scan through Asset Inventory:")
    for permission in found.granted:
        typer.echo(f"  ok       {permission}")
    for item in found.missing:
        typer.echo(f"  missing  {item.permission}  ({item.purpose})")
    if found.missing:
        typer.echo("\nAn administrator can grant what is missing. gcpguard never does this itself:")
        for command in dict.fromkeys(item.command for item in found.missing):
            typer.echo(f"  {command}")
    if found.can_change_iam:
        typer.echo("\nWarning: this identity may change who has access:")
        typer.echo(f"  {', '.join(found.can_change_iam)}")
        typer.echo("  gcpguard only reads. Use an identity that can do no more than that.")
    typer.echo(
        "\nReading group members also needs a Groups Reader role in the Google Admin console."
    )
    if not find_program("uv"):
        typer.echo("Prowler needs uv, which was not found. Without it, use --no-prowler.")
    raise typer.Exit(0 if found.healthy else 2)


@app.command()
def purge(
    older_than: Annotated[
        int | None, typer.Option(min=1, help="Only scans older than N days.")
    ] = None,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask.")] = False,
) -> None:
    """Delete stored scans from this computer. Reports that were saved stay."""
    from gcpguard.app import clock
    from gcpguard.library import Library

    library = Library()
    which = f"older than {older_than} days" if older_than else "all"
    if not yes and not typer.confirm(f"Delete stored scans ({which}) from {library.folder}?"):
        raise typer.Exit(0)
    age = timedelta(days=older_than) if older_than else None
    gone = _guarded(lambda: library.purge(older_than=age, now=clock()))
    typer.echo(f"Deleted {len(gone)} scans. Saved reports were not touched.")
    if broken := library.damaged():
        typer.echo(f"Not readable, and still there: {', '.join(broken)}")


def main() -> None:
    # Windows consoles may use a legacy code page; resource names can be any language.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        app()
    except SystemExit as end:
        if _stopped:  # a question to Google may still be open, and nobody should wait for it
            leaving.now(end.code if isinstance(end.code, int) else 1)
        raise
    finally:
        leaving.clean()  # for example half a report, after Ctrl+C

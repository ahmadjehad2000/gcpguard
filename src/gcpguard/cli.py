"""Command line entry point."""

import sys
from io import TextIOWrapper
from typing import Annotated

import typer

import gcpguard

app = typer.Typer(
    name="gcpguard",
    help="Security posture scanner for Google Cloud. Read-only.",
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode=None,
    pretty_exceptions_enable=False,
)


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
    """Security posture scanner for Google Cloud. Read-only."""


def main() -> None:
    # Windows consoles may use a legacy code page; resource names can be any language.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, TextIOWrapper):
            stream.reconfigure(encoding="utf-8", errors="replace")
    app()

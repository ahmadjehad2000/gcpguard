import socket
import subprocess
import sys

import pytest
from conftest import NetworkBlocked
from typer.testing import CliRunner

import gcpguard
from gcpguard.cli import app


def test_version_prints_the_package_version() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"gcpguard {gcpguard.__version__}"


def test_runs_as_a_module_in_a_real_process() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "gcpguard", "--version"], capture_output=True, encoding="utf-8"
    )
    assert (done.returncode, done.stdout.strip()) == (0, f"gcpguard {gcpguard.__version__}")


def test_unit_tests_cannot_reach_the_network() -> None:
    with pytest.raises(NetworkBlocked):
        socket.create_connection(("example.com", 443), timeout=1)

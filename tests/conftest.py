"""Shared test setup: unit tests may never reach the network."""

import socket

import pytest
from blocked import NetworkBlocked


@pytest.fixture(autouse=True)
def no_real_prowler(monkeypatch: pytest.MonkeyPatch) -> None:
    """A child process would not see the blocked network, so it must never start."""
    monkeypatch.setattr("gcpguard.prowler.runner.COMMAND", ["prowler-is-blocked-in-tests"])


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    real_connect = socket.socket.connect

    def refuse_lookup(host: object, *args: object, **kwargs: object) -> None:
        raise NetworkBlocked(f"a unit test tried to look up {host!r}")

    def guarded_connect(self: socket.socket, address: object) -> None:
        # Event loops on Windows use a loopback socket pair internally.
        local = isinstance(address, tuple) and address[0] in ("127.0.0.1", "::1")
        if local or isinstance(address, str | bytes):
            real_connect(self, address)  # type: ignore[arg-type]
            return
        raise NetworkBlocked(f"a unit test tried to connect to {address!r}")

    monkeypatch.setattr(socket, "getaddrinfo", refuse_lookup)
    monkeypatch.setattr(socket.socket, "connect", guarded_connect)

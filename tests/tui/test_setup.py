"""Everything from the sign-in to the report, without leaving the interface."""

import shutil
import threading
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from demo import ORG, demo_cloud
from google.auth.exceptions import RefreshError
from test_tui import SIZES, actions_on_screen, ready, screen_text, until
from textual.widgets import Button, Input

from gcpguard import app as controller
from gcpguard import gcloud
from gcpguard.app import Options
from gcpguard.connections import Connection, ConnectionFile
from gcpguard.scan.auth import SignIn, Way
from gcpguard.tui.app import GcpguardApp
from gcpguard.tui.look import Say
from gcpguard.tui.rows import Rows
from gcpguard.tui.setup import Setup
from gcpguard.tui.welcome import Welcome
from gcpguard.tui.windows import Connections, LiveScan, ReportSaved, Stopped

Make = Callable[..., GcpguardApp]
SHOP = Connection("Shop", ORG, Way.GCLOUD, account="ann@x.test", prowler=False)


class Desk:
    """What the outside world would do: gcloud, the browser and Google."""

    def __init__(self) -> None:
        self.cloud: Any = demo_cloud()
        self.seen: list[Options] = []
        self.logins: list[tuple[str, Any]] = []
        self.problem: Exception | None = None
        self.pays = "id-501"

    def connect(self, options: Options) -> tuple[Any, SignIn]:
        self.seen.append(options)
        if self.problem:
            raise self.problem
        return self.cloud, SignIn(None, options.pays or self.pays, options.account or "ann@x.test")


@pytest.fixture
def desk(make_app: Make, monkeypatch: pytest.MonkeyPatch) -> Desk:
    desk = Desk()
    monkeypatch.setattr(controller, "connect", desk.connect)
    monkeypatch.setattr(gcloud, "accounts", lambda: [gcloud.Account("ann@x.test", True)])

    def login(folder: Path, client: Path | None = None) -> None:
        desk.logins.append(("login", client))
        folder.mkdir(parents=True)
        (folder / gcloud.ADC_FILE).write_text("{}", encoding="utf-8")

    monkeypatch.setattr(gcloud, "login", login)
    monkeypatch.setattr(gcloud, "renew", lambda account: desk.logins.append(("renew", account)))
    monkeypatch.setattr(gcloud, "logout", lambda folder: shutil.rmtree(folder) or True)
    monkeypatch.setattr(GcpguardApp, "suspend", lambda self: nullcontext())
    return desk


async def open_setup(app: GcpguardApp, pilot: Any) -> Setup:
    await ready(pilot)
    await pilot.press("s")
    await until(pilot, lambda: isinstance(app.screen, Setup) and bool(app.screen.query("#ways")))
    setup = app.screen
    assert isinstance(setup, Setup)
    await until(pilot, lambda: "ann@x.test" in screen_text(app))
    return setup


async def stop_in_the_middle(app: GcpguardApp, pilot: Any, desk: Desk, options: Options) -> None:
    """The scan has begun, and Google has not answered everything yet."""
    real, go = desk.cloud.call, threading.Event()

    def slow(api: str, method: str, **params: Any) -> dict[str, Any]:
        if not method.endswith("s.get"):
            go.wait(20)
        return real(api, method, **params)  # type: ignore[no-any-return]

    desk.cloud.call = slow
    app._engine_options.pop("call")  # like the real one, it asks in another thread
    try:
        app.start_scan(options)
        await until(pilot, lambda: app._live is not None and bool(app._live.name_of_scan))
        app.stop_scan()
        await until(pilot, lambda: isinstance(app.screen, Stopped))
    finally:
        go.set()
        desk.cloud.call = real


async def step(setup: Setup, pilot: Any, number: int) -> None:
    await until(pilot, lambda: setup._step == number and not setup._busy)
    await pilot.pause()


def mistake(setup: Any) -> str:
    return setup.query_one("#mistake", Say).plain


async def test_the_whole_way_by_keyboard(make_app: Make, desk: Desk) -> None:
    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        setup = await open_setup(app, pilot)
        before = app.scan_id
        await pilot.press("enter")  # the active gcloud account is already chosen
        await step(setup, pilot, 1)
        await until(pilot, lambda: "Signed in as ann@x.test" in screen_text(app))
        setup.query_one("#scope", Input).value = ""
        await pilot.press("tab", "enter")  # the first row is the organization
        await step(setup, pilot, 2)
        await until(pilot, lambda: "Everything can be read" in screen_text(app))
        await pilot.press("enter")
        await step(setup, pilot, 3)
        assert setup.query_one("#name", Input).value
        setup.query_one("#prowler").value = False  # type: ignore[attr-defined]
        await pilot.press("ctrl+n")
        await until(pilot, lambda: isinstance(app.screen, LiveScan) or app.scan_id != before)
        for _ in range(400):
            await pilot.pause(0.05)
            if isinstance(app.screen, ReportSaved):
                break
        assert isinstance(app.screen, ReportSaved) and app.scan_id != before
    [saved] = ConnectionFile().read()
    assert (saved.scope, saved.sign_in, saved.account) == (ORG, Way.GCLOUD, "ann@x.test")
    assert app.report is not None
    made = dict(app.report.made)
    assert made["Connection"] == saved.name and "ann@x.test" in made["Signed in as"]


async def test_the_first_start_welcomes_and_leads_to_the_setup(
    make_app: Make, desk: Desk, tmp_path: Path
) -> None:
    shutil.rmtree(tmp_path / "home" / "scans")
    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        await until(pilot, lambda: isinstance(app.screen, Welcome) and bool(app.focused))
        for words in ("cannot change anything", "Look at an example first"):
            await until(pilot, lambda w=words: w in " ".join(screen_text(app).split()))
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Setup))
        await until(pilot, lambda: "How do you want to sign in?" in screen_text(app))
        await pilot.press("escape")
        await until(pilot, lambda: not isinstance(app.screen, Setup))
        await until(pilot, lambda: "press s" in screen_text(app))


@pytest.mark.parametrize("plain", [False, True], ids=["unicode", "ascii"])
@pytest.mark.parametrize("size", SIZES, ids=lambda s: f"{s[0]}x{s[1]}")
async def test_every_step_fits_on_every_screen(
    make_app: Make, desk: Desk, size: tuple[int, int], plain: bool
) -> None:
    desk.cloud.refused = {"cloudasset.assets.listResource", "redis.instances.list"}
    app = make_app(plain=plain)
    async with app.run_test(size=size) as pilot:
        setup = await open_setup(app, pilot)
        for number, words in enumerate(("sign in", "scan?", "can read", "Ready to scan")):
            await step(setup, pilot, number)
            await until(pilot, lambda w=words: w in screen_text(app))
            await until(
                pilot, lambda: any(w in screen_text(app) for w in (" Next ", "Save and scan"))
            )
            text = screen_text(app)
            assert all(b.region.bottom <= size[1] for b in setup.query(Button) if b.display)
            if plain:
                assert all(ord(c) < 127 for c in text if not "\u0600" <= c <= "\u06ff"), number
            if number == 1:
                setup.query_one("#scope", Input).value = ORG
            if number < 3:
                await pilot.press("ctrl+n")


async def test_what_is_refused_is_shown_and_an_admin_can_be_asked(
    make_app: Make, desk: Desk
) -> None:
    desk.cloud.refused = {"cloudasset.assets.listResource", "redis.instances.list"}
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        setup = await open_setup(app, pilot)
        await pilot.press("enter")
        await step(setup, pilot, 1)
        setup.query_one("#scope", Input).value = "projects/id-501"
        await pilot.press("enter")
        await step(setup, pilot, 2)
        text = screen_text(app)
        assert "Redis instances  needs the role Security Reviewer" in text
        assert "Refused here (1)" in text and "redis.googleapis.com" not in text
        assert "never passed" in text
        await pilot.click("#letter")
        await pilot.pause()
        letter = app.clipboard
    assert "--member=user:ann@x.test --role=roles/iam.securityReviewer" in letter
    assert "roles/cloudasset.viewer" in letter and "only reads" in letter


async def test_typing_searches_and_a_typed_scope_counts(make_app: Make, desk: Desk) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        setup = await open_setup(app, pilot)
        await pilot.press("enter")
        await step(setup, pilot, 1)
        scope = setup.query_one("#scope", Input)
        scope.value = "id-502"
        await pilot.pause()
        rows = setup.query_one("#places", Rows)
        assert rows.current.title == "id-502"
        scope.value = "nothing-like-this"
        await pilot.pause()
        await pilot.press("enter")
        await until(pilot, lambda: "Choose one" in mistake(setup))
        scope.value = "projects/id-503"
        await pilot.press("enter")
        await step(setup, pilot, 2)
    assert setup.draft.scope == "projects/id-503"


async def test_a_browser_sign_in_gives_the_terminal_to_gcloud(make_app: Make, desk: Desk) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        setup = await open_setup(app, pilot)
        ways = setup.query_one("#ways", Rows)
        ways.cursor = next(
            i for i, r in enumerate(ways.items) if getattr(r, "way", "") is Way.BROWSER
        )
        await pilot.press("enter")
        await step(setup, pilot, 1)
        folder = setup.draft.folder
        assert desk.logins == [("login", None)] and folder.exists()
        assert desk.seen[-1].folder == folder
        await pilot.press("escape")
        await step(setup, pilot, 0)
        await pilot.press("escape")
        await until(pilot, lambda: not folder.exists())  # nobody will use it again


async def test_a_failed_browser_sign_in_is_explained(
    make_app: Make, desk: Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    def closed(*_: Any) -> None:
        raise gcloud.GcloudProblem("the sign-in was not finished")

    monkeypatch.setattr(gcloud, "login", closed)
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        setup = await open_setup(app, pilot)
        ways = setup.query_one("#ways", Rows)
        ways.cursor = next(
            i for i, r in enumerate(ways.items) if getattr(r, "way", "") is Way.BROWSER
        )
        await pilot.press("enter")
        await until(pilot, lambda: "not finished" in mistake(setup))
        assert setup._step == 0


async def test_a_key_file_needs_a_tick(make_app: Make, desk: Desk, tmp_path: Path) -> None:
    key = tmp_path / "key.json"
    key.write_text('{"type": "service_account", "client_email": "s@p"}', encoding="utf-8")
    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        setup = await open_setup(app, pilot)
        ways = setup.query_one("#ways", Rows)
        ways.cursor = next(
            i for i, r in enumerate(ways.items) if getattr(r, "way", "") is Way.KEY_FILE
        )
        words = "remembers only where the file is"
        await until(pilot, lambda: words in " ".join(screen_text(app).split()))
        await pilot.press("enter")
        await until(pilot, lambda: "needs a file" in mistake(setup))
        setup.query_one("#file", Input).value = f'"{key}"'
        await pilot.press("enter")
        await until(pilot, lambda: "Tick the box" in mistake(setup))
        setup.query_one("#key").value = True  # type: ignore[attr-defined]
        await pilot.press("enter")
        await step(setup, pilot, 1)
    assert desk.seen[-1].key_file == key and desk.seen[-1].allow_key_file


async def test_a_refused_sign_in_can_be_tried_again(make_app: Make, desk: Desk) -> None:
    desk.problem = RefreshError("Reauthentication is needed")
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        setup = await open_setup(app, pilot)
        await pilot.press("enter")
        await until(pilot, lambda: "sign-in expired" in mistake(setup))
        assert setup._step == 0 and not setup.query_one("#next", Button).disabled
        desk.problem = None
        await pilot.press("enter")
        await step(setup, pilot, 1)


async def test_wrong_options_are_found_before_the_scan(make_app: Make, desk: Desk) -> None:
    ConnectionFile().save(SHOP)
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        await ready(pilot)
        await pilot.press("s")
        await until(pilot, lambda: isinstance(app.screen, Connections))
        await pilot.pause()
        await pilot.click("#edit")
        await until(pilot, lambda: isinstance(app.screen, Setup))
        setup: Any = app.screen
        await until(pilot, lambda: "ann@x.test" in screen_text(app))
        for number in range(3):
            await step(setup, pilot, number)
            await pilot.press("ctrl+n")
        await step(setup, pilot, 3)
        for name, value, words in (
            ("minutes", "soon", "number of minutes"), ("rules", "typo.yaml", "no file called"),
            ("name", "", "a name"),
        ):  # fmt: skip
            old = setup.query_one(f"#{name}", Input).value
            setup.query_one(f"#{name}", Input).value = value
            await pilot.press("ctrl+n")
            await until(pilot, lambda w=words: w in mistake(setup))
            setup.query_one(f"#{name}", Input).value = old
        setup.query_one("#name", Input).value = "Shop 2"
        await pilot.click("#save")
        await until(pilot, lambda: not isinstance(app.screen, Setup))
    assert [c.name for c in ConnectionFile().read()] == ["Shop 2"]


async def test_deleting_needs_a_second_press(make_app: Make, desk: Desk) -> None:
    ConnectionFile().save(SHOP)
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("s")
        await until(pilot, lambda: isinstance(app.screen, Connections))
        await pilot.pause()
        await pilot.click("#delete")
        await until(pilot, lambda: "Press Delete again" in mistake(app.screen))
        assert ConnectionFile().read()
        await pilot.pause(0.4)  # a button ignores a very fast second click
        await pilot.click("#delete")
        await until(pilot, lambda: not isinstance(app.screen, Connections))
    assert not ConnectionFile().read()


async def test_an_expired_sign_in_continues_in_place(make_app: Make, desk: Desk) -> None:
    ConnectionFile().save(SHOP)
    calls = 0

    def before(*_: str) -> None:
        nonlocal calls
        calls += 1
        if calls == 25:
            raise RefreshError("expired")

    desk.cloud.before = before
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("s")
        await until(pilot, lambda: isinstance(app.screen, Connections))
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Stopped))
        stopped = app.scan_id
        await pilot.pause()
        await until(pilot, lambda: "sign-in expired" in screen_text(app))
        await pilot.click("#again")
        for _ in range(400):
            await pilot.pause(0.05)
            if isinstance(app.screen, ReportSaved):
                break
        assert isinstance(app.screen, ReportSaved) and app.scan_id == stopped
    assert desk.logins == [("renew", "ann@x.test")]


async def test_a_stopped_scan_is_offered_after_a_restart(make_app: Make, desk: Desk) -> None:
    ConnectionFile().save(SHOP)
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await stop_in_the_middle(app, pilot, desk, replace(SHOP.options(), connection="Shop"))
        await pilot.pause()
        await pilot.click("#later")
        name = app.scan_id
    again = make_app()
    async with again.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("s")
        await until(pilot, lambda: isinstance(again.screen, Connections))
        await pilot.pause()
        assert f"continue {name}" in screen_text(again)


async def test_names_from_google_are_only_text(make_app: Make, desk: Desk) -> None:
    evil = "[@click=app.quit]x[/]\x1b]0;hi\x07\u202e"
    real = desk.cloud.call

    def call(api: str, method: str, **params: Any) -> dict[str, Any]:
        if method == "organizations.search":
            return {"organizations": [{"name": ORG, "displayName": evil}]}
        return real(api, method, **params)

    desk.cloud.call = call
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        setup = await open_setup(app, pilot)
        await pilot.press("enter")
        await step(setup, pilot, 1)
        setup.query_one("#scope", Input).value = "click"
        await pilot.pause()
        text = screen_text(app)
        assert "[@click=app.quit]" in text and "\x1b" not in text and "\u202e" not in text
        assert not any("quit" in a for a in actions_on_screen(app))


# --- found by the third independent review


async def test_a_late_list_of_accounts_keeps_the_choice(
    make_app: Make, desk: Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    arrive = threading.Event()

    def slow() -> list[gcloud.Account]:
        arrive.wait(10)
        return [gcloud.Account("ann@x.test", True)]

    monkeypatch.setattr(gcloud, "accounts", slow)
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("s")
        await until(
            pilot, lambda: isinstance(app.screen, Setup) and bool(app.screen.query("#ways"))
        )
        setup: Any = app.screen
        ways = setup.query_one("#ways", Rows)
        await until(pilot, lambda: bool(ways.items))
        ways.cursor = next(
            i for i, r in enumerate(ways.items) if getattr(r, "way", "") is Way.KEY_FILE
        )
        arrive.set()
        await until(pilot, lambda: "ann@x.test" in screen_text(app))
        assert ways.current.way is Way.KEY_FILE


async def test_cancelling_an_edit_keeps_the_old_sign_in(make_app: Make, desk: Desk) -> None:
    saved = ConnectionFile().save(replace(SHOP, sign_in=Way.BROWSER, account="ann@x.test"))
    saved.folder.mkdir(parents=True)
    old = saved.folder / gcloud.ADC_FILE
    old.write_text("old", encoding="utf-8")
    desk.problem = RefreshError("too old")
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        app._set_up(saved)
        await until(
            pilot, lambda: isinstance(app.screen, Setup) and bool(app.screen.query("#ways"))
        )
        setup: Any = app.screen
        await until(pilot, lambda: "ann@x.test" in screen_text(app))
        await pilot.press("enter")
        await until(pilot, lambda: "expired" in mistake(setup))
        desk.problem = None
        await pilot.press("enter")
        await step(setup, pilot, 1)
        new = setup.draft.folder
        assert new != saved.folder and new.exists()
        await pilot.click("#cancel")
        await until(pilot, lambda: not new.exists())
    assert old.read_text(encoding="utf-8") == "old"
    assert ConnectionFile().read() == [saved]


async def test_the_payer_belongs_to_the_chosen_organization(make_app: Make, desk: Desk) -> None:
    desk.pays = ""
    desk.cloud.parents = {
        "organizations/9": "",
        "projects/1": "organizations/9",
        **desk.cloud.parents,
    }
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        setup = await open_setup(app, pilot)
        await pilot.press("enter")
        await step(setup, pilot, 1)
        setup.query_one("#scope", Input).value = ORG
        await pilot.press("enter")
        await step(setup, pilot, 2)
    assert setup.draft.pays == "id-501"


async def test_a_scan_of_unknown_origin_needs_a_new_sign_in(make_app: Make, desk: Desk) -> None:
    ConnectionFile().save(SHOP)
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await stop_in_the_middle(
            app, pilot, desk, replace(SHOP.options(), connection="deleted since", label="Client A")
        )
        await pilot.pause()
        await pilot.click("#later")
        await pilot.pause()
        await pilot.press("s")
        await until(pilot, lambda: isinstance(app.screen, Connections))
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Setup))
        assert app.screen.draft.scope == ORG and not app.screen.draft.label  # type: ignore[attr-defined]


async def test_a_broken_file_does_not_end_the_interface(make_app: Make, desk: Desk) -> None:
    file = ConnectionFile()
    file.save(SHOP)
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await stop_in_the_middle(app, pilot, desk, SHOP.options())
        file.path.write_text("connections: nonsense", encoding="utf-8")
        await pilot.pause()
        await pilot.click("#later")
        await pilot.press("s")
        await pilot.pause()
        assert app.is_running and not isinstance(app.screen, Connections)


async def test_a_click_only_chooses_a_connection(make_app: Make, desk: Desk) -> None:
    ConnectionFile().save(SHOP)
    ConnectionFile().save(replace(SHOP, name="Two"))
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("s")
        await until(pilot, lambda: isinstance(app.screen, Connections))
        await pilot.pause()
        await pilot.click(Rows, offset=(4, 1))
        await pilot.pause()
        assert isinstance(app.screen, Connections)
        assert app.screen.query_one(Rows).current.name == "Two"


async def test_changing_the_way_ends_the_browser_sign_in(make_app: Make, desk: Desk) -> None:
    saved = ConnectionFile().save(replace(SHOP, sign_in=Way.BROWSER))
    saved.folder.mkdir(parents=True)
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        await ready(pilot)
        app._set_up(saved)
        await until(
            pilot, lambda: isinstance(app.screen, Setup) and bool(app.screen.query("#ways"))
        )
        setup: Any = app.screen
        await until(pilot, lambda: "ann@x.test" in screen_text(app))
        ways = setup.query_one("#ways", Rows)
        ways.cursor = next(i for i, r in enumerate(ways.items) if getattr(r, "account", ""))
        for number in range(3):
            await step(setup, pilot, number)
            await pilot.press("ctrl+n")
        await step(setup, pilot, 3)
        await pilot.click("#save")
        await until(pilot, lambda: not saved.folder.exists())
    [now] = ConnectionFile().read()
    assert now.sign_in is Way.GCLOUD


def test_a_crash_shows_no_values(make_app: Make) -> None:
    app = make_app()
    secret = "-".join(["hunter2", "in", "memory"])
    try:
        raise RuntimeError(secret[:3])
    except RuntimeError:
        app._close_messages_no_wait = lambda: None  # type: ignore[method-assign]
        app._fatal_error()
    with app.console.capture() as shown:
        for part in app._exit_renderables:
            app.console.print(part)
    assert secret not in shown.get() and "RuntimeError" in shown.get()

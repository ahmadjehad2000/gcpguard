import re
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from demo import ARABIC, HOSTILE
from textual.pilot import Pilot
from textual.widgets import Input

from gcpguard.model import Completeness, Evidence, Resource, Severity, Status, decide
from gcpguard.tui.app import GcpguardApp
from gcpguard.tui.filter import ResultIndex, parse
from gcpguard.tui.look import Say
from gcpguard.tui.pages import PAGES, AllResults
from gcpguard.tui.rows import Rows
from gcpguard.tui.windows import AcceptRisk, Help, LiveScan, Menu, ReportSaved

Make = Callable[..., GcpguardApp]
SIZES = [(80, 24), (110, 32), (160, 48)]


async def ready(pilot: Pilot[int]) -> GcpguardApp:
    app = pilot.app
    assert isinstance(app, GcpguardApp)
    for _ in range(1500):
        await pilot.pause(0.02)
        if app.report is not None:
            await pilot.pause()
            return app
    raise AssertionError("the report never came")


async def until(pilot: Pilot[int], happened: Callable[[], bool]) -> None:
    """Wait for something to be true instead of guessing how long it takes."""
    end = time.monotonic() + 30  # the machines of GitHub can be ten times slower than a desk
    while not happened():
        assert time.monotonic() < end, "it never happened"
        await pilot.pause(0.02)


def screen_text(app: GcpguardApp) -> str:
    strips = app.screen._compositor.render_strips()
    return "\n".join("".join(segment.text for segment in strip) for strip in strips)


def actions_on_screen(app: GcpguardApp) -> set[str]:
    """Every click action that is hidden in the styles of the visible text."""
    found = set()
    for strip in app.screen._compositor.render_strips():
        for segment in strip:
            if segment.style and segment.style.meta:
                found |= {str(v) for k, v in segment.style.meta.items() if k.startswith("@")}
    return found


@pytest.mark.parametrize("plain", [False, True], ids=["unicode", "ascii"])
@pytest.mark.parametrize("theme", ["dark", "light"])
@pytest.mark.parametrize("size", SIZES, ids=lambda s: f"{s[0]}x{s[1]}")
async def test_every_page_in_every_size(
    make_app: Make, size: tuple[int, int], theme: str, plain: bool
) -> None:
    app = make_app(plain=plain)
    async with app.run_test(size=size) as pilot:
        await ready(pilot)
        if theme == "light":
            await pilot.press("t")
        for page in PAGES:
            await pilot.press(str(page.number))
            wanted = (page.label, "Quit")
            await until(pilot, lambda w=wanted: all(x in screen_text(app) for x in w))
            text = screen_text(app)
            lines = text.splitlines()
            assert len(lines) == size[1] and page.label in text
            wide = ("Scan", "Search") if size[0] >= 110 and not plain else ()
            for word in ("Move", "Panes", "Help", "Quit", *wide):
                assert word in lines[-1], (page.label, lines[-1])
            if page.number > 1:
                rows = app.page.query_one(Rows)
                # The label is also in the menu, so the page itself may still be on its way.
                await until(pilot, lambda r=rows: r.size.height >= 3 and r.size.width >= 40)
            if plain:
                ours = re.sub(re.escape(ARABIC) + r"|[\u0600-\u06ff]", "", text)
                strange = {c for c in ours if ord(c) > 126} - set("…")
                assert not strange, (page.label, strange)


async def test_hostile_names_never_become_buttons(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(230, 60)) as pilot:
        await ready(pilot)
        shown = False
        for page in PAGES:
            await pilot.press(str(page.number))
            for _ in range(12):
                await pilot.press("down")
                shown = shown or "[@click=app.quit]" in screen_text(app)
                for action in actions_on_screen(app):
                    assert "quit" not in action or "app.quit" in str(app.BINDINGS), action
                    assert "alert" not in action
            for widget in app.screen.query(Say):
                assert widget._render_markup is False
        assert shown, "the hostile name was never on the screen"
        assert app.is_running and HOSTILE


async def test_a_click_on_a_hostile_name_only_chooses_the_row(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(160, 48)) as pilot:
        await ready(pilot)
        await pilot.press("4")
        app.query_one(AllResults).set_filter("click")
        await pilot.pause()
        for x in range(2, 60, 6):
            await pilot.click("#page4 Rows", offset=(x, 0))
        assert app.is_running and len(app.screen_stack) == 1


async def test_the_filter_and_the_groups(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("4", "slash", *"status:fail service:network")
        await pilot.pause()
        rows = app.page.rows
        assert rows.items and all(r.check_id.startswith("network.") for r in rows.items)
        await pilot.press("enter")
        assert app.focused is rows
        title = app.page.query_one(".title", Say)
        await pilot.press("g")
        await until(pilot, lambda: "grouped by check" in title.plain)
        await pilot.press("slash", *" colour:red")
        await until(pilot, lambda: "colour: is not known" in title.plain)


async def test_the_five_numbers_open_their_results(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        report = (await ready(pilot)).report
        assert report is not None
        await pilot.click("#count-unknown")
        await pilot.pause()
        assert app.page.number == 4
        assert len(app.page.rows.items) == report.score.counts[Status.UNKNOWN]


async def test_the_footer_shows_only_keys_that_work(make_app: Make) -> None:
    app = make_app()

    async def shown(pilot: Pilot[int], key: str) -> str:
        await pilot.press(key)
        await pilot.pause()
        return screen_text(app).splitlines()[-1]

    async with app.run_test(size=(140, 40)) as pilot:
        await ready(pilot)
        overview = await shown(pilot, "1")
        assert "Enter Show the job" in overview and "Group" not in overview
        plan = await shown(pilot, "2")
        assert "Enter Open the job" in plan and "Group" not in plan
        results = await shown(pilot, "4")
        assert "Search" in results and "Status" in results and "Group" in results
        app.query_one(AllResults).set_filter("status:pass")
        for _ in range(20):
            await pilot.pause(0.02)
        passed = screen_text(app).splitlines()[-1]
        assert "Copy" not in passed and "Accept" not in passed


async def test_copy_sends_the_command_and_runs_nothing(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("2")
        assert app.report is not None
        rows = app.page.rows
        rows.select(
            next(j for j in app.report.jobs if len(j.actions) > 1 and j.actions[0].template)
        )
        await pilot.press("c")
        assert not app.clipboard, "one command would not be the whole job"
        rows.select(
            next(j for j in app.report.jobs if len(j.actions) == 1 and j.actions[0].template)
        )
        await pilot.press("c")
        assert app.clipboard.startswith("gcloud ")


async def test_accepting_a_risk(make_app: Make, tmp_path: Path) -> None:
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        await ready(pilot)
        await pilot.press("4")
        app.query_one(AllResults).set_filter("redis.no_auth status:fail")
        await pilot.pause()
        app.page.rows.focus()
        await pilot.press("x")
        await until(
            pilot, lambda: isinstance(app.screen, AcceptRisk) and bool(app.screen.query("#accept"))
        )
        await pilot.pause()
        await pilot.click("#accept")
        assert "reason" in app.screen.query_one("#mistake", Say).plain
        app.screen.query_one("#reason", Input).value = "only a cache"
        app.screen.query_one("#owner", Input).value = "ann@example.test"
        app.report = None
        await pilot.pause(0.2)  # the message has moved the button
        await pilot.click("#accept")
        await pilot.pause()
        assert not isinstance(app.screen, AcceptRisk)
        report = (await ready(pilot)).report
        assert report is not None
        assert [r.check_id for r in report.having(Status.EXCEPTED)] == ["redis.no_auth"]
        assert (tmp_path / "home" / "exceptions.yaml").exists()


async def test_exporting_shows_the_folder_and_three_buttons(make_app: Make, tmp_path: Path) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("e")
        for _ in range(300):
            await pilot.pause(0.05)
            if isinstance(app.screen, ReportSaved):
                break
        assert isinstance(app.screen, ReportSaved)
        await pilot.pause()
        text = screen_text(app)
        assert all(word in text for word in ("report is saved", "Open PDF", "Show results"))
        assert (app.screen.saved.folder / "report.pdf").exists()
        await pilot.click("#close")
        assert len(app.screen_stack) == 1


async def test_menu_help_and_quit(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(100, 40)) as pilot:
        await ready(pilot)
        await pilot.press("question_mark")
        assert isinstance(app.screen, Help)
        await pilot.press("escape", "m")
        assert isinstance(app.screen, Menu)
        await pilot.press("down", "down", "enter")
        await pilot.pause()
        assert app.page.number == 3
        await pilot.press("q")
    assert app.return_value == 0


async def test_the_live_page_says_each_cause_once_and_in_plain_words(make_app: Make) -> None:
    """The scan of a project below an organization that this account may not read."""
    app = make_app()
    kinds = ("compute.googleapis.com/Firewall", "sqladmin.googleapis.com/Instance",
             "run.googleapis.com/Service")  # fmt: skip
    async with app.run_test(size=(120, 30)) as pilot:
        live = LiveScan("projects/shop")
        await app.push_screen(live)
        live.note("", "names", '{"projects/7": "shop", "organizations/9": "example.test"}')
        for kind in kinds:
            text = "inventory: permission denied (HTTP 403); next: direct:x.v1:things.list"
            live.note(f"{kind}|RESOURCE|projects/7", "reroute", text)
        for kind in ("orgpolicy.googleapis.com/Policy", "logging.googleapis.com/LogSink"):
            unit = f"{kind}|RESOURCE|organizations/9#self"
            why = "permission denied (IAM_PERMISSION_DENIED)"
            live.note(unit, "reroute", f"direct:a.v2:b.list: {why}; next: smaller scopes")
            live.note(unit, "failed", why)
        live.note(f"{kinds[1]}|RESOURCE|projects/7", "done", "3")
        live.paint()
        await until(pilot, lambda: "Just read" in screen_text(app))
        assert "Cloud SQL databases in shop" in screen_text(app)
        assert "Reading: shop" in screen_text(app)
        live.note(f"{kinds[0]}|RESOURCE|projects/7", "page", "10")
        live.paint()
        await until(pilot, lambda: "Now reading" in screen_text(app))
        text = screen_text(app)
        assert "Firewall rules in shop" in text
        assert "Not readable in the organization example.test (2)" in text
        assert "Organization policies, Log exports" in text
        assert text.count("Asset Inventory is closed in shop") == 1
        for word in ("googleapis", "403", "#self", "IAM_PERMISSION", "smaller scopes", "RESOURCE"):
            assert word not in text
        wanted = "will be unknown, never passed"
        await until(pilot, lambda: wanted in " ".join(screen_text(app).split()))
        await pilot.press("down")
        await until(pilot, lambda: "Nothing is lost" in screen_text(app))
        await pilot.press("d")  # the technical log is one key away
        await until(pilot, lambda: "HTTP 403" in screen_text(app))
        assert "googleapis.com/LogSink" in screen_text(app)


async def test_the_live_page_logs_waits_and_refusals(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        live = LiveScan("organizations/1")
        await app.push_screen(live)
        live.note("a/B|RESOURCE|projects/1", "page", "10")
        live.note("a/C|RESOURCE|projects/1", "wait", "rate limit; 30 s")
        live.note(f"a/D|RESOURCE|{HOSTILE}", "blocked", "policy")
        live.paint()
        await pilot.pause()
        text = screen_text(app)
        assert "a/B in project 1" in text and "Short pause" in text and "Blocked: a/D" in text
        assert not any("quit" in action for action in actions_on_screen(app))
        await pilot.press("d")
        await until(pilot, lambda: "rate limit; 30 s" in screen_text(app))
        assert "blocked" in screen_text(app)


async def test_without_any_scan_it_says_what_to_do(make_app: Make, tmp_path: Path) -> None:
    import shutil

    app = make_app()
    shutil.rmtree(tmp_path / "home" / "scans")
    # Somebody who has set up a connection before is not asked again.
    (tmp_path / "home" / "connections.yaml").write_text("connections: []", encoding="utf-8")
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        assert "press s" in screen_text(app)
        for key in "123456789":
            await pilot.press(key)
        await pilot.press("c", "x", "e", "g", "slash")
        assert app.is_running


def many(number: int):
    full = (Evidence("u", Completeness.COMPLETE),)
    levels = list(Severity)
    return [
        decide(
            ("network.all_ports_open", "gke.legacy_abac", "storage.public_prevention_off")[i % 3],
            Resource(
                f"//compute.googleapis.com/projects/p-{i % 400}/zones/z/instances/vm-{i}",
                "t",
                f"projects/{i % 400}",
            ),
            i % 4 == 0,
            full,
            severity=levels[i % 4],
            detail=f"finding number {i}",
        )
        for i in range(number)
    ]


@pytest.mark.parametrize(
    "text", ["", "vm-49", "status:fail sev:critical project:p-39", "service:gke number"]
)
def test_filtering_50000_results_is_fast(text: str) -> None:
    index = ResultIndex(many(50_000))
    times = []
    for _ in range(5):
        started = time.perf_counter()
        index.find(parse(text))
        times.append(time.perf_counter() - started)
    assert min(times) < 0.2


async def test_typing_with_50000_results_redraws_fast(make_app: Make) -> None:
    from dataclasses import replace

    app = make_app()
    async with app.run_test(size=(160, 48)) as pilot:
        report = (await ready(pilot)).report
        assert report is not None
        page = app.query_one(AllResults)
        page.load(replace(report, results=tuple(many(50_000))))
        await pilot.press("4")
        times = []
        for text in ("vm-1", "vm-12", "status:fail", "sev:high vm"):
            started = time.perf_counter()
            page.set_filter(text)
            app.screen._compositor.render_strips()
            times.append(time.perf_counter() - started)
        assert min(times) < 0.2, times


async def test_a_path_keeps_its_line_when_text_wraps(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(110, 40)) as pilot:
        await ready(pilot)
        await pilot.press("3", "down")
        await pilot.pause()
        lines = app.page.query_one(".text", Say).plain.splitlines()
        width = app.page.query_one(".text", Say).size.width
        assert all(len(line) <= width for line in lines), [x for x in lines if len(x) > width]
        inside = [x for x in lines if "because" in x or "roles/" in x or "creates" in x]
        assert len(inside) >= 4 and all(x.startswith("  ") for x in inside), inside

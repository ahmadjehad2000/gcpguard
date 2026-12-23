"""Everything can be reached with the arrow keys, Enter and Esc, and the bottom line says so."""

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from test_setup import Desk
from test_setup import desk as _desk
from test_tui import SIZES, ready, screen_text, until
from textual.widgets import Input

from gcpguard.model import Status
from gcpguard.tui.app import GcpguardApp, Sidebar
from gcpguard.tui.job import JobScreen
from gcpguard.tui.keys import Hint, that_fit
from gcpguard.tui.pages import PAGES, AllResults, Count, Detail
from gcpguard.tui.rows import Rows
from gcpguard.tui.setup import Setup
from gcpguard.tui.welcome import Welcome, example_library

Make = Callable[..., GcpguardApp]
desk = _desk  # the outside world of the setup tests


def last_line(app: GcpguardApp) -> str:
    return screen_text(app).splitlines()[-1]


async def test_left_and_right_go_through_the_panes(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("2", "right")
        assert isinstance(app.focused, Detail)
        await pilot.press("left")
        await pilot.pause()
        assert isinstance(app.focused, Rows)
        await pilot.press("left")
        assert isinstance(app.focused, Sidebar)
        await pilot.press("down", "down")
        assert app.page.number == 4 and isinstance(app.focused, Sidebar)
        await pilot.press("up", "right")
        assert app.page.number == 3 and app.focused is app.page.rows


@pytest.mark.parametrize("size", SIZES, ids=lambda s: f"{s[0]}x{s[1]}")
async def test_every_page_can_be_walked_with_arrows_alone(
    make_app: Make, size: tuple[int, int]
) -> None:
    app = make_app()
    async with app.run_test(size=size) as pilot:
        await ready(pilot)
        await pilot.press("left")
        forward, back = ("right", "left") if app.narrow else ("down", "up")
        seen = [app.page.number]
        for _ in PAGES[1:]:
            await pilot.press(forward)
            seen.append(app.page.number)
        assert seen == [page.number for page in PAGES]
        await pilot.press(forward)
        assert app.page.number == 1, "after the last page comes the first"
        await pilot.press(back)
        assert app.page.number == len(PAGES)


async def test_enter_leads_from_the_overview_into_the_job_and_esc_back(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        report = (await ready(pilot)).report
        assert report is not None
        await pilot.press("down", "enter")
        assert app.page.number == 2 and app.page.rows.current is report.jobs[1]
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, JobScreen))
        await pilot.press("escape")
        await until(pilot, lambda: not isinstance(app.screen, JobScreen))
        assert app.focused is app.page.rows
        await pilot.press("escape")
        assert app.page.number == 1 and app.page.rows.current.lead.item is report.jobs[1]


async def test_a_gap_leads_to_the_answers_that_wait_for_it(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("5", "enter")
        page = app.page
        assert isinstance(page, AllResults) and page.only is not None
        assert {r.status for r in page.rows.items} == {Status.UNKNOWN}
        await pilot.press("escape")
        assert app.page.number == 5
        await pilot.press("4")
        assert app.report is not None
        assert len(app.page.rows.items) == len(app.report.results), "the restriction is over"


async def test_a_control_leads_to_its_answers(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("8")
        _, results = app.page.rows.current
        await pilot.press("enter")
        assert {r.key for r in app.page.rows.items} == {r.key for r in results}


async def test_search_works_from_every_page(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("3", "slash", *"redis")
        assert app.page.number == 4 and isinstance(app.focused, Input)
        assert app.page.rows.items
        await pilot.press("enter")
        assert app.focused is app.page.rows
        await pilot.press("escape")
        assert app.page.number == 3


async def test_f_goes_through_the_status_and_keeps_the_words(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("4")
        page = app.page
        assert isinstance(page, AllResults)
        page.set_filter("gke")
        for want in (Status.FAIL, Status.UNKNOWN, Status.PASS):
            await pilot.press("f")
            assert {r.status for r in page.rows.items} <= {want}
            assert "gke" in page.query_one(Input).value
        await pilot.press("f", "f")
        assert page.query_one(Input).value == "gke"


async def test_the_numbers_are_reached_with_up_and_left_and_right(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await ready(pilot)
        await pilot.press("up")
        assert isinstance(app.focused, Count)
        while app.focused.status is not Status.FAIL:  # type: ignore[union-attr]
            await pilot.press("left")
        await pilot.press("right")
        assert app.focused.status is Status.UNKNOWN  # type: ignore[union-attr]
        await pilot.press("down")
        assert app.focused is app.page.rows


async def test_details_fill_a_small_screen_and_leave_it_again(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        await ready(pilot)
        await pilot.press("3", "enter")
        await pilot.pause()
        assert not app.page.rows.display and app.page.query_one(Detail).size.height > 15
        await pilot.press("escape")
        await until(pilot, lambda: app.focused is app.page.rows)
        assert app.page.rows.display


async def test_shift_and_down_scrolls_the_details_from_the_list(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        await ready(pilot)
        await pilot.press("2")
        await pilot.pause()
        await pilot.press("shift+down")
        await pilot.pause()
        assert app.page.query_one(Detail).scroll_y > 0 and app.focused is app.page.rows


def test_the_most_useful_keys_stay_when_space_is_short() -> None:
    hints = [
        Hint("a", "first", weight=1),
        Hint("b", "second", weight=9),
        Hint("c", "third", weight=5),
    ]
    assert that_fit(hints, 100) == hints
    assert [h.key for h in that_fit(hints, 20)] == ["b", "c"]
    assert [h.key for h in that_fit(hints, 11)] == ["b"]


async def test_a_click_on_the_bottom_line_does_what_the_key_does(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(140, 40)) as pilot:
        await ready(pilot)
        await pilot.pause()
        await pilot.click("KeyBar", offset=(last_line(app).index("Search"), 0))
        await pilot.pause()
        assert isinstance(app.focused, Input)


async def test_a_long_message_on_an_empty_page_is_not_cut(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        await ready(pilot)
        await pilot.press("7")
        await pilot.pause()
        words = "to accept it for some time"
        await until(pilot, lambda: words in " ".join(screen_text(app).split()))


# --- looking around before signing in


async def test_the_example_needs_no_sign_in_and_leaves_nothing(
    make_app: Make,
    desk: Desk,
    tmp_path: Path,
) -> None:
    shutil.rmtree(tmp_path / "home" / "scans")
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        await until(pilot, lambda: isinstance(app.screen, Welcome) and bool(app.focused))
        await pilot.press("down", "enter")
        await ready(pilot)
        await until(pilot, lambda: "invented data" in screen_text(app))
        assert app.report is not None and app.report.changes is not None
        assert not desk.seen, "nobody was asked to sign in"
        for action in ("export", "accept"):
            assert not app.check_action(action, ()), f"{action} makes no sense for an example"
        place = app.library.folder
        await pilot.press("s")
        await until(pilot, lambda: isinstance(app.screen, Setup))
        assert not app.screen.draft.scope, "the invented company is not a suggestion"  # type: ignore[attr-defined]
    assert not place.exists() and not (tmp_path / "home" / "scans").exists()


def test_the_example_is_part_of_the_package_and_invented() -> None:
    library = example_library()
    scans = library.scans()
    assert len(scans) == 2 and all(scan.judged for scan in scans)
    names = {scan.scope for scan in scans}
    assert names == {"organizations/100200300"}
    shutil.rmtree(library.folder.parent)


async def test_a_smaller_list_keeps_the_chosen_row_in_sight(make_app: Make, desk: Desk) -> None:
    from gcpguard.scan.auth import Way

    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        await ready(pilot)
        app._set_up(None)
        await until(pilot, lambda: "ann@x.test" in screen_text(app))
        ways = app.screen.query_one("#ways", Rows)
        while ways.current.way is not Way.KEY_FILE:
            await pilot.press("down")
        await until(pilot, lambda: "A service account key file" in screen_text(app))
        await pilot.pause(0.1)
        await until(pilot, lambda: "A service account key file" in screen_text(app))

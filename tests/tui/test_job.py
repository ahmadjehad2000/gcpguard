"""A job: choose, mark as meant to be, and take it along. All of it by keyboard."""

import threading
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from test_tui import SIZES, actions_on_screen, ready, screen_text, until
from textual.pilot import Pilot
from textual.widgets import Button, Input

from gcpguard import app as controller
from gcpguard.export.handover import blanks
from gcpguard.model import (
    Completeness,
    Evidence,
    Resource,
    Result,
    Severity,
    Source,
    Status,
    decide,
)
from gcpguard.review.jobs import Job, by_hand, make_jobs
from gcpguard.review.plan import make_plan
from gcpguard.tui.app import GcpguardApp
from gcpguard.tui.job import JobScreen, Take, Taken
from gcpguard.tui.look import Say
from gcpguard.tui.setup import Tick
from gcpguard.tui.windows import AcceptRisk

Make = Callable[..., GcpguardApp]


async def open_job(pilot: Pilot[int], wanted: Callable[[Job], bool]) -> JobScreen:
    app = await ready(pilot)
    assert app.report is not None
    job = next(job for job in app.report.jobs if wanted(job))
    await pilot.press("2")
    app.page.rows.select(job)
    await pilot.press("enter")
    await until(pilot, lambda: isinstance(app.screen, JobScreen) and app.focused is not None)
    assert isinstance(app.screen, JobScreen)
    return app.screen


async def press_button(pilot: Pilot[int], name: str) -> None:
    button = pilot.app.screen.query_one(f"#{name}", Button)
    assert not button.disabled
    button.focus()
    await pilot.press("enter")


def easy(job: Job) -> bool:
    """Several items, nothing to fill in, and not careful."""
    return (
        len(job.actions) > 1 and not job.choose_first and not blanks(job.actions)
        and not any(by_hand(a.template) for a in job.actions)
    )  # fmt: skip


async def test_a_careful_job_starts_with_nothing_chosen(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        screen = await open_job(pilot, lambda job: job.choose_first and len(job.actions) > 1)
        assert screen.chosen == []
        text = screen_text(app)
        assert "nothing is chosen for you" in text and "[x]" not in text
        await pilot.press("c")
        assert app.screen is screen, "without a choice there is nothing to take along"
        await pilot.press("space")
        assert screen.chosen == [screen.job.actions[0]]
        await pilot.press("down", "enter")
        assert len(screen.chosen) == 2


async def test_choices_stay_while_gcpguard_is_open(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 40)) as pilot:
        screen = await open_job(pilot, easy)
        assert screen.chosen == list(screen.job.actions)
        await pilot.press("space", "escape")
        await until(pilot, lambda: len(app.screen_stack) == 1)
        assert app.page.number == 2
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, JobScreen) and app.focused is not None)
        assert isinstance(app.screen, JobScreen)
        assert app.screen.chosen == list(screen.job.actions[1:])
        await pilot.press("a")
        assert app.screen.chosen == list(screen.job.actions)
        await pilot.press("a")
        assert app.screen.chosen == []


async def test_only_chosen_items_are_in_the_saved_script(make_app: Make, tmp_path: Path) -> None:
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        screen = await open_job(pilot, easy)
        left_out, *taken = screen.job.actions
        await pilot.press("space", "c")
        await until(pilot, lambda: isinstance(app.screen, Take) and bool(app.screen.query(Button)))
        await pilot.pause()
        await press_button(pilot, "posix")
        await until(pilot, lambda: isinstance(app.screen, Taken))
        (path,) = (tmp_path / "reports").iterdir()
        text = path.read_text(encoding="utf-8")
        odd = [a for a in taken if ">" in dict(a.values)["name"]]  # a hostile name in the demo
        assert text.count("\nchange '") == len(taken) - len(odd)
        for action in taken:
            assert dict(action.values)["name"] in text
        name = dict(left_out.values)["name"]
        assert f"'{name}'" not in text
        await until(pilot, lambda: "Read it first" in screen_text(app))
        shown = screen_text(app)
        assert ("by hand" in shown) == bool(odd)


async def test_a_script_waits_until_everything_is_filled_in(make_app: Make, tmp_path: Path) -> None:
    app = make_app()

    def needs(job: Job) -> bool:
        return bool(blanks(job.actions)) and not any(by_hand(a.template) for a in job.actions)

    async with app.run_test(size=(120, 45)) as pilot:
        screen = await open_job(pilot, needs)
        if not screen.chosen:
            await pilot.press("space")
        await pilot.press("c")
        await until(pilot, lambda: isinstance(app.screen, Take) and isinstance(app.focused, Input))
        await pilot.pause()
        await press_button(pilot, "powershell")
        assert isinstance(app.screen, Take)
        assert "Missing" in app.screen.query_one("#mistake", Say).plain
        assert not (tmp_path / "reports").exists()
        await press_button(pilot, "ticket")  # a colleague can fill it in
        await until(pilot, lambda: isinstance(app.screen, Taken))
        (path,) = (tmp_path / "reports").iterdir()
        assert path.name.endswith("-ticket.md") and "YOUR_" in path.read_text(encoding="utf-8")


async def test_several_items_are_marked_as_meant_to_be_at_once(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        screen = await open_job(pilot, lambda job: easy(job) and len(job.actions) > 2)
        number, key = len(screen.job.actions), screen.job.key
        await pilot.press("space", "x")  # all but the first
        await until(
            pilot, lambda: isinstance(app.screen, AcceptRisk) and bool(app.screen.query("#owner"))
        )
        await pilot.pause()
        assert f"Accept {number - 1} items" in screen_text(app)
        app.screen.query_one("#reason", Input).value = "test systems"
        app.screen.query_one("#owner", Input).value = "ann@example.test"
        await press_button(pilot, "accept")
        await until(pilot, lambda: app.screen is screen and len(screen.job.actions) == 1)
        await until(pilot, lambda: len(screen.job.accepted) == number - 1)  # in the new report
        assert app.report is not None
        assert {r.check_id for r in app.report.having(Status.EXCEPTED)} == {key}
        await pilot.pause()
        text = screen_text(app)
        assert "Meant to be like this" in text and "until 2027-04-10" in text
        await pilot.press("a", "a", "x")
        assert "0 of 1 chosen" in screen_text(app) or isinstance(app.screen, AcceptRisk)


async def test_accepted_items_cannot_be_chosen(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        screen = await open_job(pilot, lambda job: easy(job) and len(job.actions) > 2)
        await pilot.press("space")
        app.accept_risks([r for a in screen.chosen for r in a.closes], 2)
        await until(pilot, lambda: bool(app.screen.query("#owner")))
        await pilot.pause()
        app.screen.query_one("#reason", Input).value = "x"
        app.screen.query_one("#owner", Input).value = "y"
        await press_button(pilot, "accept")
        await until(pilot, lambda: bool(screen.job.accepted) and app.screen is screen)
        await pilot.press("end")
        assert screen.rows.current in screen.job.accepted
        before = screen.chosen
        await pilot.press("space")
        assert screen.chosen == before
        await pilot.press("a")
        assert len(screen.chosen) <= len(screen.job.actions)


@pytest.mark.parametrize("plain", [False, True], ids=["unicode", "ascii"])
@pytest.mark.parametrize("size", SIZES, ids=lambda s: f"{s[0]}x{s[1]}")
async def test_every_job_fits_every_screen(
    make_app: Make, size: tuple[int, int], plain: bool
) -> None:
    app = make_app(plain=plain)
    async with app.run_test(size=size) as pilot:
        await ready(pilot)
        assert app.report is not None
        await pilot.press("2")
        for job in app.report.jobs:
            app.push_screen(JobScreen(job, {}, {}))
            await until(
                pilot, lambda: isinstance(app.screen, JobScreen) and app.focused is not None
            )
            await pilot.pause()
            text = screen_text(app)
            assert "chosen" in text and "Back" in text.splitlines()[-1]
            assert "Space" in text.splitlines()[-1]
            if plain:
                hostile = set(text) - set("مشروع-الإنتاج")
                assert all(ord(char) < 0x2500 or ord(char) > 0x259F for char in hostile)
            assert all("quit" not in action for action in actions_on_screen(app))
            await pilot.press("escape")
            await until(pilot, lambda: len(app.screen_stack) == 1)


async def test_the_window_shows_its_buttons_on_a_small_screen(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        screen = await open_job(pilot, lambda job: bool(blanks(job.actions)))
        if not screen.chosen:
            await pilot.press("space")
        await pilot.press("c")
        await until(pilot, lambda: isinstance(app.screen, Take) and isinstance(app.focused, Input))
        app.screen.query_one("#ticket", Button).focus()
        await until(pilot, lambda: "Ticket" in screen_text(app))
        for word in ("PowerShell", "Bash", "Code change", "Ticket"):
            assert word in screen_text(app)


async def accept(pilot: Pilot[int]) -> None:
    app = pilot.app
    await pilot.press("x")
    await until(
        pilot, lambda: isinstance(app.screen, AcceptRisk) and bool(app.screen.query("#owner"))
    )
    await pilot.pause()
    app.screen.query_one("#reason", Input).value = "test systems"
    app.screen.query_one("#owner", Input).value = "ann@example.test"
    await press_button(pilot, "accept")


@pytest.fixture
def slow_judge(monkeypatch: pytest.MonkeyPatch) -> threading.Event:
    """Judging a big scan again takes a while. Here it waits until a test lets it go."""
    go = threading.Event()
    go.set()
    real = controller.judge

    def judge(*args: Any) -> Any:
        go.wait(20)
        return real(*args)

    monkeypatch.setattr("gcpguard.tui.app.judge", judge)
    return go


async def test_accepted_items_leave_before_the_new_report_is_there(
    make_app: Make, tmp_path: Path, slow_judge: threading.Event
) -> None:
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        screen = await open_job(pilot, lambda job: easy(job) and len(job.actions) > 2)
        first, *others = screen.job.actions
        slow_judge.clear()
        await pilot.press("space")
        await accept(pilot)
        await until(pilot, lambda: app.screen is screen)
        assert screen.job.actions == (first,), "the report still calls the others open"
        await pilot.press("a", "c")
        await until(pilot, lambda: isinstance(app.screen, Take) and bool(app.screen.query(Button)))
        await pilot.pause()
        await press_button(pilot, "posix")
        await until(pilot, lambda: isinstance(app.screen, Taken))
        (path,) = (tmp_path / "reports").iterdir()
        text = path.read_text(encoding="utf-8")
        for action in others:
            assert dict(action.values)["name"] not in text
        slow_judge.set()
        await until(pilot, lambda: bool(screen.job.accepted))
        assert screen.job.actions and len(screen.job.actions) == 1


async def test_a_job_ends_when_all_of_it_is_accepted(
    make_app: Make, slow_judge: threading.Event
) -> None:
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        await open_job(pilot, easy)
        slow_judge.clear()
        await accept(pilot)
        await until(pilot, lambda: len(app.screen_stack) == 1)
        await pilot.press("enter")  # the page still shows the old report
        await pilot.pause()
        assert len(app.screen_stack) == 1, "a decided job does not open again"
        app.report = None
        slow_judge.set()
        await ready(pilot)
        await pilot.press("escape", "escape")
        assert app.is_running


async def test_a_new_report_closes_a_window_of_a_job_that_is_gone(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        screen = await open_job(pilot, easy)
        await pilot.press("c")
        await until(pilot, lambda: isinstance(app.screen, Take))
        assert app.report is not None
        app.show(
            replace(app.report, jobs=tuple(j for j in app.report.jobs if j.key != screen.job.key))
        )
        await until(pilot, lambda: len(app.screen_stack) == 1)
        await pilot.press("escape")
        assert app.is_running


async def test_a_no_is_never_forgotten(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(120, 45)) as pilot:
        screen = await open_job(pilot, easy)
        one, two, *_ = screen.job.actions
        await pilot.press("space")
        assert not screen.is_chosen(one)
        both = replace(one, closes=(*one.closes, *two.closes))
        assert not screen.is_chosen(both), "another failure behind the item changes nothing"
        fresh = replace(two.closes[0], part="new since the last scan")
        assert screen.is_chosen(replace(two, closes=(fresh,)))
        await pilot.press("a", "a")
        assert screen.chosen == []
        assert not screen.is_chosen(replace(two, closes=(fresh,))), "none of this job stays none"


async def test_one_value_for_many_needs_the_box(make_app: Make) -> None:
    app = make_app()
    async with app.run_test(size=(80, 24)) as pilot:
        await ready(pilot)
        env = "your_variable", "API_KEY"
        results = [secret(name, env) for name in ("cart", "stock")]
        (job,) = make_jobs(make_plan(results), results)
        app.push_screen(JobScreen(job, {}, {}))
        await until(pilot, lambda: isinstance(app.screen, JobScreen) and app.focused is not None)
        await pilot.press("a", "c")
        await until(pilot, lambda: isinstance(app.screen, Take) and isinstance(app.focused, Input))
        app.screen.query_one(Input).value = "shared-key"
        await press_button(pilot, "posix")
        assert "tick the box" in app.screen.query_one("#mistake", Say).plain
        app.screen.query_one(Tick).focus()
        await pilot.press("space")
        await press_button(pilot, "posix")
        await until(pilot, lambda: isinstance(app.screen, Taken))
        assert app.screen._text.count("=shared-key:latest'") == 4  # type: ignore[attr-defined]


def secret(name: str, variable: tuple[str, str]) -> Result:
    resource = Resource(f"//run.googleapis.com/projects/p/locations/l/services/{name}", "run", "p")
    values = (("location", "l"), ("name", name), ("project", "p"), variable)
    return decide(
        "run.secret_in_variables", resource, True, (Evidence("u", Completeness.COMPLETE),),
        severity=Severity.HIGH, values=values, source=Source.NATIVE, part=variable[1],
    )  # fmt: skip

"""Make the animation of the README: real screens of the interface with invented data.

Run: uv run python tools/demo_movie.py docs/images/demo.gif path/to/chrome
No network is used. Chrome only turns the screens into pictures.
"""

import asyncio
import html
import os
import re
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tests" / "scan")]

from demo import demo_cloud
from PIL import Image
from world import FakeClock

from gcpguard import app as controller
from gcpguard import gcloud
from gcpguard.app import Options
from gcpguard.scan.auth import SignIn
from gcpguard.scan.discover import Place
from gcpguard.tui.app import GcpguardApp
from gcpguard.tui.job import JobScreen, Take
from gcpguard.tui.pages import Detail
from gcpguard.tui.setup import Setup
from gcpguard.tui.windows import LiveScan, ReportSaved

SIZE = (104, 27)
WIDTH, HEIGHT = 1040, 640
ME = "ann@example.com"


class Film:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.frames: list[tuple[Path, str, int]] = []

    async def take(self, app: GcpguardApp, pilot: Any, words: str, seconds: float) -> None:
        await pilot.pause(0.35)
        path = self.folder / f"{len(self.frames):02}.svg"
        picture = app.export_screenshot(title="gcpguard")
        if re.search(r"[A-Z]:\\\\|/home/|/Users/|/tmp/", html.unescape(picture)):
            raise SystemExit(f"screen {len(self.frames)} shows a folder of this computer")
        path.write_text(picture, encoding="utf-8")
        self.frames.append((path, words, int(seconds * 1000)))


async def play(film: Film) -> None:
    cloud = demo_cloud(hostile=False, busy=True)
    cloud.refused = {"cloudasset.assets.listResource"}
    controller.connect = lambda _: (cloud, SignIn(None, "shop-prod", ME))
    gcloud.accounts = lambda: [gcloud.Account(ME, True)]
    app = GcpguardApp(Options(out=film.folder / "reports"), engine_options={"clock": FakeClock()})
    async with app.run_test(size=SIZE) as pilot:

        async def reach(step: int) -> Setup:
            while True:
                await pilot.pause(0.05)
                screen = app.screen
                if isinstance(screen, Setup) and screen._step == step and not screen._busy:
                    return screen

        await film.take(app, pilot, "Start it. Nobody asks you to sign up", 3.2)
        await pilot.press("enter")
        setup = await reach(0)
        while not any(getattr(r, "account", "") for r in setup.query_one("#ways").items):
            await pilot.pause(0.05)
        await film.take(app, pilot, "Sign in with the account you already use", 3)
        await pilot.press("enter")
        await reach(1)
        setup._places = [
            Place("organizations/100200300", "example.com"),
            Place("projects/501", "shop-prod"), Place("projects/502", "shop-build"),
            Place("projects/503", "shop-website"),
        ]  # fmt: skip
        setup._show_places()
        await film.take(app, pilot, "Pick a project, or the whole organization", 3)
        setup.query_one("#scope").value = "organizations/100200300"
        await pilot.press("enter")
        await reach(2)
        await pilot.press("enter")
        await reach(3)
        setup._scope_title = "example.com"
        setup._show_ready()
        setup.query_one("#name").value = "example.com"
        await film.take(app, pilot, "Check it once, then press Enter", 3)
        real = cloud.call

        def slowly(api: str, method: str, **params: Any) -> dict[str, Any]:
            time.sleep(0.12)
            return real(api, method, **params)

        cloud.call = slowly
        await pilot.press("enter")
        for wanted, clock in ((25, 45), (60, 125)):
            while not (isinstance(app.screen, LiveScan) and app.screen._over >= wanted):
                await pilot.pause(0.02)
            # Invented data is read in a second. The clock shows the pace of a real project.
            app.screen._began = time.monotonic() - clock
            await film.take(app, pilot, "gcpguard reads. It cannot change anything", 1.5)
        cloud.call = real
        while not isinstance(app.screen, ReportSaved):
            await pilot.pause(0.05)
        await pilot.press("escape")
        await film.take(app, pilot, "The answer in one sentence, and what to do first", 4.5)
        await pilot.press("2")
        rows = app.page.rows
        rows.select(next(j for j in rows.items if j.key == "run.public_ingress"))
        await pilot.press("enter")
        while not isinstance(app.screen, JobScreen):
            await pilot.pause(0.05)
        await pilot.press("space", "down", "space", "down", "space", "down")
        await film.take(app, pilot, "Ten services, one job. You choose what to fix", 4.5)
        await pilot.press("c")
        while not isinstance(app.screen, Take):
            await pilot.pause(0.05)
        await film.take(app, pilot, "Take it with you. gcpguard never runs it", 4)
        await pilot.press("escape")
        await pilot.pause(0.3)
        await pilot.press("escape")
        await pilot.pause(0.3)
        await pilot.press("3", "down", "enter")
        while not isinstance(app.focused, Detail):
            await pilot.pause(0.05)
        await film.take(app, pilot, "See the whole way in, and where to cut it", 5)


def picture(chrome: str, frame: tuple[Path, str, int]) -> Path:
    svg, words, _ = frame
    page, out = svg.with_suffix(".html"), svg.with_suffix(".png")
    page.write_text(
        "<meta charset=utf-8><style>*{margin:0}body{background:#15181b;overflow:hidden}"
        "p{font:600 22px 'IBM Plex Sans','Segoe UI',sans-serif;color:#e8bd4a;height:52px;"
        "line-height:56px;text-align:center}img{display:block;margin:0 auto;max-width:1020px;max-height:584px}"
        "</style>"
        f"<p>{html.escape(words)}</p><img src='{svg.as_uri()}'>",
        encoding="utf-8",
    )
    subprocess.run(  # noqa: S603 - our own file, and the program that was named
        [chrome, "--headless=new", "--disable-gpu", "--allow-file-access-from-files",
         f"--user-data-dir={svg.with_suffix('')}", f"--window-size={WIDTH},{HEIGHT}",
         "--hide-scrollbars", f"--screenshot={out}", page.as_uri()],
        check=True, capture_output=True, timeout=60,
    )  # fmt: skip
    return out


def main() -> None:
    target, chrome = Path(sys.argv[1]), sys.argv[2]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as place:
        folder = Path(place)
        os.environ["GCPGUARD_HOME"] = str(folder / "home")
        film = Film(folder)
        asyncio.run(play(film))
        with ThreadPoolExecutor(4) as several:
            files = list(several.map(lambda frame: picture(chrome, frame), film.frames))
        images = [Image.open(file).convert("RGB") for file in files]
        images = [
            i.quantize(64, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
            for i in images
        ]
        images[0].save(
            target, save_all=True, append_images=images[1:], loop=0, optimize=True,
            duration=[milliseconds for *_, milliseconds in film.frames],
        )  # fmt: skip
    print(f"{len(files)} screens, {target.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()

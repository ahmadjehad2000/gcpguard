"""Read Google's support schedules and write src/gcpguard/checks/support.yaml.

Run it now and then: uv run python tools/update_support.py
It needs the network. The scanner itself only reads the file it writes.
"""

import re
import sys
import urllib.request
from calendar import monthrange
from datetime import UTC, datetime
from pathlib import Path

PAGE = "https://docs.cloud.google.com/functions/docs/runtime-support"
TARGET = Path(__file__).resolve().parent.parent / "src/gcpguard/checks/support.yaml"
_NAME = r"(?:nodejs|python|go|java|ruby|php|dotnet)\d+"
_MONTHS = "January February March April May June July August September October November December"
ROW = re.compile(
    rf"\| ({_NAME}) \|(?:(?!\| {_NAME} \|).)*?"
    rf"\| (\d{{4}}-\d{{2}}-\d{{2}}|(?:{_MONTHS.replace(' ', '|')}) \d{{4}}) \|"
)


def day(text: str) -> str:
    """Some entries only name a month. Support then lasts until its last day."""
    if text[0].isdigit():
        return text
    month, year = text.split()
    number = _MONTHS.split().index(month) + 1
    return f"{year}-{number:02}-{monthrange(int(year), number)[1]}"


def text_of(html: str) -> str:
    html = re.sub(r"(?s)<(script|style).*?</\1>", " ", html)
    html = re.sub(r"</t[dh]>\s*<t[dh][^>]*>", " | ", html)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def main() -> int:
    if len(sys.argv) > 1:
        html = Path(sys.argv[1]).read_text(encoding="utf-8")
    else:
        with urllib.request.urlopen(PAGE, timeout=60) as answer:
            html = answer.read().decode("utf-8")
    found = {name: day(end) for name, end in ROW.findall(text_of(html))}
    if len(found) < 30:
        print("the page has changed: too few runtimes were found")
        return 1
    old = TARGET.read_text(encoding="utf-8") if TARGET.exists() else "\nsql:\n"
    databases = old[old.index("\nsql:") :]
    lines = [
        "# The day on which Google ends support. Written by tools/update_support.py.",
        f"# Source: {PAGE}, read on {datetime.now(UTC):%Y-%m-%d}",
        "runtimes:",
        *(f"  {name}: {found[name]}" for name in sorted(found)),
    ]
    TARGET.write_text("\n".join(lines) + "\n" + databases, encoding="utf-8", newline="\n")
    print(f"{len(found)} runtimes")
    return 0


if __name__ == "__main__":
    sys.exit(main())

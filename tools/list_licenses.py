"""Write THIRD_PARTY.md from the packages that gcpguard needs. Run: uv run python tools/list_licenses.py"""

import re
import subprocess
from importlib.metadata import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEAD = """# Parts by others

Written by `tools/list_licenses.py`. gcpguard itself is under the Apache License 2.0.

## Included in the package

| Part | License | From |
|---|---|---|
| IBM Plex Sans, Mono and Sans Arabic | SIL Open Font License 1.1, in `src/gcpguard/export/fonts/OFL.txt` | github.com/IBM/plex |
| `scan/apis/iam.v3.json` | Published by Google, shortened | iam.googleapis.com |

## Installed with it

"""
TAIL = """
`python-bidi` is under the LGPL. It is used unmodified, as a separate package that you can replace.

## Started as a separate program

Prowler 5.55.0, Apache License 2.0. It is not part of gcpguard. `uv` installs it when it is first used.
"""


def main() -> None:
    done = subprocess.run(
        ["uv", "export", "--no-dev", "--no-hashes", "--no-emit-project", "--quiet"],  # noqa: S607
        cwd=ROOT, capture_output=True, encoding="utf-8", check=True,
    )  # fmt: skip
    rows = []
    for line in done.stdout.splitlines():
        match = re.match(r"^([\w.-]+)==([\w.]+)( ;.*)?$", line)
        if not match:
            continue
        try:
            found = metadata(match[1])
        except ModuleNotFoundError:
            rows.append((match[1], match[2], "see the package, it is only for other systems"))
            continue
        names = [
            c.split(" :: ")[-1]
            for c in found.get_all("Classifier") or []
            if c.startswith("License ::")
        ]
        text = (
            found.get("License-Expression")
            or "; ".join(names)
            or (found.get("License") or "").splitlines()[0]
        )
        rows.append((match[1], match[2], text))
    lines = ["| Package | Version | License |\n", "|---|---|---|\n"]
    lines += [f"| {name} | {version} | {text} |\n" for name, version, text in sorted(rows)]
    (ROOT / "THIRD_PARTY.md").write_text(
        HEAD + "".join(lines) + TAIL, encoding="utf-8", newline="\n"
    )
    print(f"{len(rows)} packages")


if __name__ == "__main__":
    main()

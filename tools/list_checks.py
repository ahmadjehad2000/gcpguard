"""Write docs/checks.md from the catalogue. Run: uv run python tools/list_checks.py"""

from pathlib import Path

from gcpguard.checks.engine import load_checks
from gcpguard.export.data import IDENTITY_TITLES

TARGET = Path(__file__).resolve().parent.parent / "docs" / "checks.md"
INTRO = """# All checks

Written by `tools/list_checks.py`. Do not edit it by hand.

Tier 1 is what exposes data or allows a takeover. Tier 2 is hardening. CIS numbers refer to the
CIS Google Cloud Platform Foundation Benchmark 4.0. Its text is not copied here.

"""
PROWLER = """
## Left to Prowler

gcpguard does not repeat what Prowler 5.55.0 already checks well. With `--no-prowler` these
topics are not checked: rotation of KMS keys, secrets and service account keys; public addresses
and disk encryption of Compute Engine instances; database flags of Cloud SQL; audit log settings
of projects; alert rules for log metrics; DNSSEC; API keys; VPC flow logs; Workbench settings.
Public access to keys, secrets, buckets and every other resource is found by
`identity.public_access`, with or without Prowler.
"""


def text() -> str:
    checks = load_checks().values()
    lines = [INTRO, f"{len(checks)} checks of settings, {len(IDENTITY_TITLES)} checks of access.\n"]
    lines += ["\n## Access\n\n| Check | What it finds |\n|---|---|\n"]
    lines += [f"| `{name}` | {title} |\n" for name, title in IDENTITY_TITLES.items()]
    for tier, name in ((1, "Tier 1: essential"), (2, "Tier 2: recommended")):
        lines.append(f"\n## {name}\n\n| Check | Severity | What it finds | CIS | Schema |\n")
        lines.append("|---|---|---|---|---|\n")
        for check in sorted((c for c in checks if c.tier == tier), key=lambda c: c.id):
            state = "verified" if check.verified else f"not verified: {check.unverified_because}"
            row = (f"`{check.id}`", check.severity.value, check.finding, check.cis or "", state)
            lines.append(f"| {' | '.join(row)} |\n")
    return "".join(lines) + PROWLER


if __name__ == "__main__":
    TARGET.write_text(text(), encoding="utf-8", newline="\n")
    print(TARGET)

"""Compare every Terraform setting that gcpguard names with the provider's own description.

Needs terraform and the provider of benchmark/terraform. It asks no cloud and changes nothing:
    terraform -chdir=benchmark/terraform providers schema -json > schema.json
    python tools/verify_terraform.py schema.json
"""

import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from gcpguard.checks.engine import load_checks
from gcpguard.export.handover import settings


def mistake(block: Mapping[str, Any], place: Sequence[str], value: str) -> str:
    """Why this setting is wrong, or nothing."""
    for i, name in enumerate(place[:-1]):
        inside = block.get("block_types", {}).get(name)
        if inside is None:
            return f"no block {'.'.join(place[: i + 1])}"
        block = inside["block"]
    setting = block.get("attributes", {}).get(place[-1])
    if setting is None:
        return f"no setting {'.'.join(place)}"
    if not setting.get("optional") and not setting.get("required"):
        return f"{'.'.join(place)} can only be read"
    if setting.get("deprecated"):
        return f"{'.'.join(place)} is deprecated"
    kind = setting["type"]
    written = json.loads(value)
    fits = {
        "bool": isinstance(written, bool),
        "string": isinstance(written, str),
        "number": isinstance(written, int) and not isinstance(written, bool),
    }.get(kind if isinstance(kind, str) else "", isinstance(kind, list) and _is_list(written))
    if not fits:
        return f"{'.'.join(place)} is a {kind}, and not {value}"
    allowed = re.search(r'Possible values: (\[".*?"\])', setting.get("description", ""))
    if allowed and "YOUR_" not in value and written not in json.loads(allowed[1]):
        return f"{'.'.join(place)} does not allow {value}"
    return ""


def _is_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def problems(schema: Mapping[str, Any]) -> list[str]:
    provider = schema["provider_schemas"]["registry.terraform.io/hashicorp/google"]
    found = []
    for check in load_checks().values():
        for kind, entries in settings(check.terraform).items():
            resource = provider["resource_schemas"].get(kind)
            if resource is None:
                found.append(f"{check.id}: no resource {kind}")
                continue
            for place, value in entries:
                if wrong := mistake(resource["block"], place, value):
                    found.append(f"{check.id}: {kind}: {wrong}")
    return found


def main() -> int:
    schema = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
    found = problems(schema)
    print("\n".join(found))
    named = sum(bool(check.terraform) for check in load_checks().values())
    print(f"{named} checks name Terraform settings, {len(found)} problems")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())

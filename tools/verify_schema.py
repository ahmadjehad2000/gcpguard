"""Compare every field and enum value in checks.yaml with Google's own API descriptions.

Works offline: the descriptions come with Google's client library. The two that do not are in
tools/schemas. Run: uv run python tools/verify_schema.py
"""

import json
import sys
from pathlib import Path
from typing import Any

from googleapiclient.discovery_cache import DISCOVERY_DOC_DIR

from gcpguard.checks.engine import Check, load_checks

EXTRA = Path(__file__).parent / "schemas"


class Schemas:
    def __init__(self) -> None:
        self._known: dict[str, dict[str, Any]] = {}

    def load(self, api: str) -> dict[str, Any]:
        if api not in self._known:
            paths = (EXTRA / f"{api}.json", Path(DISCOVERY_DOC_DIR, f"{api}.json"))
            path = next(p for p in paths if p.exists())
            self._known[api] = json.loads(path.read_text(encoding="utf-8"))["schemas"]
        return self._known[api]

    def find(self, reference: str) -> dict[str, Any]:
        """Return the description of api.version:Schema.path.to.field, or raise KeyError."""
        api, _, path = reference.partition(":")
        schemas = self.load(api)
        root, *parts = path.split(".")
        node: dict[str, Any] = schemas[root]
        for part in parts:
            node = self._inside(schemas, node)["properties"][part]
        return node

    @staticmethod
    def _inside(schemas: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
        while "properties" not in node:
            if "$ref" in node:
                node = schemas[node["$ref"]]
            elif "items" in node:
                node = node["items"]
            else:
                node = node["additionalProperties"]
        return node


def problems(check: Check, schemas: Schemas) -> list[str]:
    found = []
    if not check.verified:
        return []
    if not check.schema:
        return [f"{check.id}: names no schema field"]
    for reference in check.schema:
        try:
            schemas.find(reference)
        except (KeyError, StopIteration):
            found.append(f"{check.id}: {reference} is not in Google's description")
    if check.field and not found:
        plain = check.field.replace("[]", "")
        exact = [r for r in check.schema if r.partition(":")[2].partition(".")[2] == plain]
        if not exact:
            found.append(f"{check.id}: the field {plain} is not among its schema fields")
        elif check.op in ("equals", "not_equals", "in", "not_in", "contains"):
            node = schemas.find(exact[0])
            allowed = node.get("enum") or node.get("items", {}).get("enum")
            wanted = check.value if isinstance(check.value, list) else [check.value]
            unknown = [value for value in wanted if allowed and value not in allowed]
            if unknown:
                found.append(f"{check.id}: {unknown} is not a value of {plain}")
    return found


def main() -> int:
    schemas = Schemas()
    checks = load_checks().values()
    found = [problem for check in checks for problem in problems(check, schemas)]
    print("\n".join(found))
    loose = [check.id for check in checks if not check.verified]
    print(f"{len(checks)} checks, {len(found)} problems, {len(loose)} not verified: {loose}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())

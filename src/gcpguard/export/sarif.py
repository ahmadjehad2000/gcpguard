"""SARIF 2.1.0, the format that code scanning tools read."""

import json
from typing import Any
from urllib.parse import quote

import gcpguard
from gcpguard.checks.engine import load_checks
from gcpguard.export.data import title
from gcpguard.model import Result, Severity, Status
from gcpguard.report import Report
from gcpguard.safetext import clean

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning"}
_SHOWN = (Status.FAIL, Status.UNKNOWN, Status.EXCEPTED)


def _rule(result: Result) -> dict[str, Any]:
    check = load_checks().get(result.check_id)
    rule: dict[str, Any] = {
        "id": result.check_id,
        "shortDescription": {"text": clean(title(result))[:1000] or result.check_id},
        "defaultConfiguration": {"level": _LEVEL.get(result.severity, "note")},
    }
    if check:
        rule["fullDescription"] = {"text": check.reason}
        rule["help"] = {
            "text": f"{check.reason} Before you change it: {check.warning or 'test it.'}"
        }
    return rule


def _entry(result: Result) -> dict[str, Any]:
    name = clean(result.resource.name)
    text = clean(result.detail) or title(result)
    unknown = result.status is Status.UNKNOWN
    if unknown:
        text = "Could not be checked. Missing: " + "; ".join(clean(g.missing) for g in result.gaps)
    entry: dict[str, Any] = {
        "ruleId": result.check_id,
        "kind": "open" if unknown else "fail",
        "level": "none" if unknown else _LEVEL.get(result.severity, "note"),
        "message": {"text": text},
        "locations": [
            {
                # Cloud resources are not files. Some readers insist on a file, so they get a name.
                "physicalLocation": {
                    "artifactLocation": {"uri": "gcp/" + quote(name.removeprefix("//"), safe="/")}
                },
                "logicalLocations": [{"fullyQualifiedName": name, "kind": "resource"}],
            }
        ],
        "partialFingerprints": {"gcpguardKey/v1": result.key},
    }
    if result.status is Status.EXCEPTED:
        entry["suppressions"] = [{"kind": "external", "justification": clean(result.exception)}]
    return entry


def to_sarif(report: Report) -> str:
    shown = [result for result in report.results if result.status in _SHOWN]
    rules = {result.check_id: _rule(result) for result in reversed(shown)}
    data = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gcpguard",
                        "version": gcpguard.__version__,
                        "rules": [rules[name] for name in sorted(rules)],
                    }
                },
                "invocations": [{"executionSuccessful": report.complete}],
                "results": [_entry(result) for result in shown],
            }
        ],
    }
    return json.dumps(data, ensure_ascii=False, indent=1) + "\n"

"""The filter of the results page: plain words, and status: sev: service: project: source:"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from gcpguard.export.data import title
from gcpguard.model import Result, Source, Status

KEYS = {
    "status": "status", "sev": "severity", "severity": "severity", "service": "service",
    "project": "project", "source": "source", "check": "check",
}  # fmt: skip
_STATUS = {
    "fail": Status.FAIL, "failed": Status.FAIL, "unknown": Status.UNKNOWN, "pass": Status.PASS,
    "passed": Status.PASS, "accepted": Status.EXCEPTED, "excepted": Status.EXCEPTED,
    "na": Status.NOT_APPLICABLE, "not_applicable": Status.NOT_APPLICABLE,
}  # fmt: skip


def service(result: Result) -> str:
    if result.source is Source.PROWLER:
        return result.check_id.removeprefix("prowler.").split("_", 1)[0]
    return result.check_id.split(".", 1)[0]


@dataclass(frozen=True, slots=True)
class Query:
    words: tuple[str, ...]
    fields: tuple[tuple[str, str], ...]
    unknown: tuple[str, ...]  # keys that do not exist, to tell the person


def parse(text: str) -> Query:
    words, fields, unknown = [], [], []
    for part in text.lower().split():
        key, colon, value = part.partition(":")
        if colon and key in KEYS:
            if value:
                fields.append((KEYS[key], value))
        elif colon and key.isalpha() and value and "/" not in part and "@" not in part:
            unknown.append(key)
        else:
            words.append(part)
    return Query(tuple(words), tuple(fields), tuple(unknown))


class ResultIndex:
    """Everything searchable about each result, prepared once."""

    def __init__(self, results: Sequence[Result], projects: dict[str, str] | None = None) -> None:
        self.results = results
        names = projects or {}
        self._text = [
            "\n".join(
                (r.check_id, title(r), r.resource.name, r.detail, names.get(r.resource.project, ""))
            ).lower()
            for r in results
        ]
        self._fields: dict[str, list[Any]] = {
            "status": [r.status for r in results],
            "severity": [r.severity.value for r in results],
            "service": [service(r) for r in results],
            "project": [
                " ".join(
                    (r.resource.project, names.get(r.resource.project, ""), r.resource.name)
                ).lower()
                for r in results
            ],
            "source": [r.source.value for r in results],
            "check": [r.check_id for r in results],
        }

    def find(self, query: Query) -> list[int]:
        rows = range(len(self.results))
        found: list[int] | range = rows
        for key, value in query.fields:
            column = self._fields[key]
            if key == "status":
                wanted = _STATUS.get(value)
                found = [i for i in found if column[i] is wanted]
            elif key == "project":
                found = [i for i in found if value in column[i]]
            else:
                found = [i for i in found if str(column[i]).startswith(value)]
        for word in query.words:
            text = self._text
            found = [i for i in found if word in text[i]]
        return list(found)

from datetime import UTC, datetime
from typing import Any

import pytest

from gcpguard.review.history import NAMES_PER_CALL, iam_changes, parse_age

NOW = datetime(2027, 1, 31, tzinfo=UTC)


class Google:
    def __init__(self, windows: list[dict[str, Any]]) -> None:
        self.windows, self.calls = windows, []

    def call(self, api: str, method: str, **params: Any) -> dict[str, Any]:
        self.calls.append(params)
        assert method == "v1.batchGetAssetsHistory"
        return {"assets": self.windows if len(self.calls) == 1 else []}


def window(start: str, *members: str, deleted: bool = False) -> dict[str, Any]:
    policy = {"bindings": [{"role": "roles/owner", "members": list(members)}]}
    return {
        "window": {"startTime": start},
        "deleted": deleted,
        "asset": {"name": "//cloudresourcemanager.googleapis.com/projects/3", "iamPolicy": policy},
    }


def test_changes_are_the_differences_between_versions() -> None:
    google = Google([
        window("2027-01-20T10:00:00Z", "user:ann@x", "user:eve@x"),
        window("2027-01-05T10:00:00Z", "user:ann@x"),
        window("2027-01-25T10:00:00Z", "user:eve@x"),
    ])  # fmt: skip
    found = iam_changes(
        google, "organizations/1", ["//cloudresourcemanager.googleapis.com/projects/3"], 30, NOW
    )
    assert [(c.at[:10], c.action, c.member) for c in found.changes] == [
        ("2027-01-25", "removed", "user:ann@x"),
        ("2027-01-20", "added", "user:eve@x"),
    ]


def test_many_names_are_split_into_allowed_requests() -> None:
    google = Google([])
    names = [f"//x/{n}" for n in range(NAMES_PER_CALL + 1)]
    iam_changes(google, "organizations/1", names, 5, NOW)
    assert [len(c["assetNames"]) for c in google.calls] == [NAMES_PER_CALL, 1]


@pytest.mark.parametrize(("text", "days"), [("30d", 30), ("2w", 14), ("35d", 35)])
def test_age(text: str, days: int) -> None:
    assert parse_age(text) == days


@pytest.mark.parametrize("text", ["36d", "0d", "yesterday", "-1d"])
def test_an_age_google_does_not_keep_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="35"):
        parse_age(text)

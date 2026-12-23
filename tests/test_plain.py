"""Google's internal names never reach a person where a better one is known."""

import pytest

from gcpguard.checks.engine import load_checks, types_to_read
from gcpguard.plain import DATA, Story, gap, place_name, unit_name
from gcpguard.scan.session import IDENTITY_TYPES
from gcpguard.scan.table import DIRECT

NAMES = {"projects/7": "shop", "organizations/9": "example.test", "folders/3": "Production"}
DENIED = "permission denied (IAM_PERMISSION_DENIED)"
INVENTORY = "inventory: permission denied (HTTP 403); next: direct:sqladmin.v1:instances.list"


def test_every_kind_of_data_has_a_name() -> None:
    needed = {*types_to_read(load_checks().values()), *IDENTITY_TYPES}
    needed |= {spec.data_type for spec in DIRECT} - {"*"}
    assert needed <= set(DATA), needed - set(DATA)
    assert len(set(DATA.values())) == len(DATA), "two kinds would look the same"
    assert not any(
        "googleapis" in name or "/" in name.replace("Pub/Sub", "") for name in DATA.values()
    )


@pytest.mark.parametrize(
    ("scope", "words"),
    [
        ("projects/7", "shop"), ("projects/8", "project 8"),
        ("organizations/9#self", "the organization example.test"),
        ("organizations/1", "the organization 1"), ("folders/3#self", "the folder Production"),
        ("group:a@x.test", "a@x.test"), ("google", "Google"),
    ],
)  # fmt: skip
def test_places_have_the_names_that_people_use(scope: str, words: str) -> None:
    assert place_name(scope, NAMES) == words


@pytest.mark.parametrize(
    ("stored", "words"),
    [
        (f"compute.googleapis.com/Firewall in projects/7: {DENIED}",
         "Firewall rules in shop: your account may not read this"),
        (f"* in organizations/9#self: {DENIED}",
         "Who has access in the organization example.test: your account may not read this"),
        ("run.googleapis.com/Job in projects/7: read from the service itself, which may leave out "
         "resources",
         "Cloud Run jobs in shop: read from the service itself, which may leave out resources"),
        ("redis.googleapis.com is switched off in projects/7, so what may be left was not seen",
         "Memorystore for Redis is switched off in shop, so what may be left was not seen"),
        ("something else entirely", "something else entirely"),
    ],
)  # fmt: skip
def test_what_is_missing_is_said_in_words(stored: str, words: str) -> None:
    assert gap(stored, NAMES) == words


def test_one_cause_is_told_once_however_much_it_touches() -> None:
    story = Story()
    first = story.hear("sqladmin.googleapis.com/Instance|RESOURCE|projects/7", "reroute", INVENTORY)
    again = story.hear("run.googleapis.com/Job|RESOURCE|projects/7", "reroute", INVENTORY)
    assert first is not None and again is None
    [cause] = story.causes()
    assert list(cause.data) == ["Cloud SQL databases", "Cloud Run jobs"]
    assert "closed in shop" in cause.title(NAMES) and "Nothing is lost" in cause.meaning


def test_what_needs_a_person_comes_first() -> None:
    story = Story()
    unit = "logging.googleapis.com/LogSink|RESOURCE|"
    story.hear(f"{unit}projects/7", "wait", "rate limit (rateLimitExceeded); 5 s")
    story.hear(f"{unit}projects/7", "reroute", INVENTORY)
    story.hear(f"{unit}projects/8", "failed", "API not available (SERVICE_DISABLED)")
    story.hear(f"{unit}organizations/9#self", "failed", DENIED)
    story.hear(
        f"{unit}projects/7", "blocked", "blocked by a security policy (VPC_SERVICE_CONTROLS)"
    )
    assert [c.kind for c in story.causes()] == ["wall", "refused", "off", "closed", "pause"]


def test_a_way_that_ends_is_only_told_by_its_result() -> None:
    story = Story()
    text = f"direct:logging.v2:sinks.list: {DENIED}; next: smaller scopes"
    assert story.hear("logging.googleapis.com/LogSink|RESOURCE|projects/7", "reroute", text) is None
    assert not story.causes()


def test_an_unknown_reason_keeps_its_own_words() -> None:
    story = Story()
    story.hear("a/B|RESOURCE|projects/7", "failed", "unexpected error (KeyError)")
    [cause] = story.causes()
    assert cause.why == "unexpected error (KeyError)"
    assert unit_name("a/B|RESOURCE|projects/7", NAMES) == "a/B in shop"

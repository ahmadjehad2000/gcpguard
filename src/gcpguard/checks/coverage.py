"""Every service that was found, and whether anything looked at it."""

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from gcpguard.checks.engine import Check
from gcpguard.model import Evidence, Result, Source, Status
from gcpguard.scan.table import NAMES
from gcpguard.store import Snapshot

ENABLED = "(enabled API)"
# Prowler's service names, and the Google service each of them reads.
_PROWLER = {
    "apikeys": "apikeys", "appengine": "appengine", "artifacts": "artifactregistry",
    "bigquery": "bigquery", "cloudfunction": "cloudfunctions", "cloudsql": "sqladmin",
    "cloudstorage": "storage", "compute": "compute", "dataproc": "dataproc", "dns": "dns",
    "gcr": "containerregistry", "gemini": "generativelanguage", "gke": "container",
    "iam": "iam", "kms": "cloudkms", "logging": "logging", "secretmanager": "secretmanager",
    "vertexai": "notebooks",
}  # fmt: skip


@dataclass(frozen=True, slots=True)
class Row:
    service: str
    resources: int
    checks: int  # different checks that gave at least one answer
    uncovered: tuple[str, ...]  # kinds of resource that nothing looked at
    tried: int = 0  # checks that exist, whether or not they could answer

    @property
    def state(self) -> str:
        if not self.checks:
            return "could not be read" if self.tried else "not covered"
        return "partly covered" if self.uncovered else "covered"


@dataclass(frozen=True, slots=True)
class Coverage:
    rows: tuple[Row, ...]
    gaps: tuple[Evidence, ...]  # why there may be more services than these


def service_of(asset_type: str) -> str:
    host = asset_type.split("/", 1)[0]
    if host.endswith("k8s.io") or host == "rbac.authorization.k8s.io":
        return "container"
    return host.removesuffix(".googleapis.com").removeprefix("identity.")


def coverage(snapshot: Snapshot, checks: Iterable[Check], results: Sequence[Result]) -> Coverage:
    names, evidence = snapshot.assets("*", NAMES)
    amounts = Counter(a.asset_type for a in names)
    looked_at = {kind for check in checks for kind in (*check.types, *check.needs)}
    answered: dict[str, set[str]] = defaultdict(set)
    kinds: dict[str, set[str]] = defaultdict(set)
    by_id = {check.id: check for check in checks}
    tried: dict[str, set[str]] = defaultdict(set)
    for result in results:
        # An answer that is unknown covers nothing.
        if result.part.startswith("off|"):
            continue
        known = result.status is not Status.UNKNOWN
        target = answered if known else tried
        if result.source is Source.NATIVE and result.check_id in by_id:
            for kind in by_id[result.check_id].types:
                target[service_of(kind)].add(result.check_id)
        elif result.source is Source.IDENTITY:
            for service in ("iam", "cloudresourcemanager"):
                target[service].add(result.check_id)
        elif result.source is Source.PROWLER:
            prefix = result.check_id.removeprefix("prowler.").split("_", 1)[0]
            if prefix in _PROWLER:
                target[_PROWLER[prefix]].add(result.check_id)
    for kind in amounts:
        kinds[service_of(kind)].add(kind)
    rows = [
        Row(
            service,
            sum(amounts[k] for k in found if not k.endswith(ENABLED)),
            len(answered.get(service, ())),
            tuple(sorted(k for k in found if k not in looked_at and not k.endswith(ENABLED))),
            len(tried.get(service, ())),
        )
        for service, found in kinds.items()
    ]
    order = {"not covered": 0, "could not be read": 1, "partly covered": 2, "covered": 3}
    rows.sort(key=lambda row: (order[row.state], row.service))
    return Coverage(tuple(rows), tuple(e for e in evidence if not e.complete))

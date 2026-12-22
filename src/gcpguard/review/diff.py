"""Compare two scans. What cannot be seen any more is lost from view, never fixed."""

from collections.abc import Iterable
from dataclasses import dataclass

from gcpguard.model import Result, Source, Status

_BAD = (Status.FAIL, Status.EXCEPTED)


@dataclass(frozen=True, slots=True)
class Changes:
    new: tuple[Result, ...]  # failures that were not there before
    fixed: tuple[Result, ...]  # failures that are proven to be gone
    lost: tuple[Result, ...]  # failures that can no longer be checked
    back: tuple[Result, ...]  # answers that were unknown and are known again

    @property
    def empty(self) -> bool:
        return not (self.new or self.fixed or self.lost or self.back)


def _listing_gap(result: Result) -> bool:
    """Says "there may be more", as opposed to one resource with an unclear setting."""
    whole = result.resource.asset_type.startswith("cloudresourcemanager.googleapis.com/")
    return result.status is Status.UNKNOWN and (
        result.part.split("|", 1)[0] == "rest" or (whole and not result.part)
    )


def compare(before: Iterable[Result], after: Iterable[Result]) -> Changes:
    old = {result.key: result for result in before}
    new = {result.key: result for result in after}
    ran = {result.check_id for result in new.values()}
    incomplete = {r.check_id for r in new.values() if _listing_gap(r)}
    # Prowler works project by project, so its gaps count for a project and not for a check.
    prowler = [r for r in new.values() if r.source is Source.PROWLER]
    unseen = {r.resource.project for r in prowler if r.check_id == "prowler.incomplete"}
    seen = {r.resource.project for r in prowler} - unseen

    def everything_was_seen(result: Result) -> bool:
        if result.source is Source.PROWLER:
            return result.resource.project in seen
        return result.check_id in ran and result.check_id not in incomplete

    fixed, lost = [], []
    # A rule that was made wider fails another check now. That is no repair.
    worse = {
        r.resource.name for k, r in new.items()
        if r.status is Status.FAIL and (k not in old or old[k].status not in _BAD)
    }  # fmt: skip
    for key, result in old.items():
        if result.status not in _BAD:
            continue
        now = new.get(key)
        if now is not None:
            if now.status is Status.UNKNOWN:
                lost.append(result)
            elif now.status is Status.PASS or (
                now.status is Status.NOT_APPLICABLE and result.resource.name not in worse
            ):
                fixed.append(result)
        # The resource is gone. That is a fix only when the whole check could see everything.
        elif everything_was_seen(result):
            fixed.append(result)
        else:
            lost.append(result)
    return Changes(
        new=tuple(
            r for k, r in new.items()
            if r.status is Status.FAIL and (k not in old or old[k].status is not Status.FAIL)
        ),
        fixed=tuple(fixed),
        lost=tuple(lost),
        back=tuple(
            r for k, r in new.items()
            if r.status is not Status.UNKNOWN and k in old and old[k].status is Status.UNKNOWN
        ),
    )  # fmt: skip

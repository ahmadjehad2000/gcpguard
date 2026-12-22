"""Cloud Build and Artifact Registry."""

from gcpguard.checks.engine import Context, Seen, check_function
from gcpguard.checks.functions.serverless import is_default_account
from gcpguard.store import Asset


@check_function("build.default_account")
def build_default_account(asset: Asset, context: Context) -> Seen:
    if asset.data.get("disabled") is True:
        return Seen(False, "the trigger is off", applicable=False)
    email = str(asset.data.get("serviceAccount", "")).rsplit("/", 1)[-1]
    return Seen(
        is_default_account(email), f"builds run as {email or 'the default account'}", fact=True
    )


@check_function("build.outside_pull_requests")
def outside_pull_requests(asset: Asset, context: Context) -> Seen:
    data = asset.data
    pull = data.get("github", {}).get("pullRequest") or data.get("repositoryEventConfig", {}).get(
        "pullRequest"
    )
    if not pull or data.get("disabled") is True:
        return Seen(False, applicable=False)
    # Google leaves out the first value of a list of choices, and here that is the risky one.
    control = pull.get("commentControl", "COMMENTS_DISABLED")
    return Seen(control == "COMMENTS_DISABLED", "pull requests from anyone start a build at once")

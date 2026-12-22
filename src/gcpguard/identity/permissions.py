"""Permissions that can turn one identity into another, or into an administrator."""

from typing import Final

SET_POLICY: Final = {
    "projects": "resourcemanager.projects.setIamPolicy",
    "folders": "resourcemanager.folders.setIamPolicy",
    "organizations": "resourcemanager.organizations.setIamPolicy",
}
SA_SET_POLICY: Final = "iam.serviceAccounts.setIamPolicy"
ROLE_UPDATE: Final = "iam.roles.update"
ACT_AS: Final = "iam.serviceAccounts.actAs"
BUILD: Final = "cloudbuild.builds.create"

# Each of these alone is enough to act as the service account.
IMPERSONATE: Final = (
    "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccountKeys.create",
    "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt",
)
# Only a link in a chain: A may delegate through B to C when B can create tokens for C.
DELEGATE: Final = "iam.serviceAccounts.implicitDelegation"
TOKEN: Final = "iam.serviceAccounts.getAccessToken"  # noqa: S105 - a permission name

# actAs plus every permission of one entry runs code as the service account.
RUN_AS: Final = {
    "a Compute Engine instance": ("compute.instances.create",),
    "a Cloud Function": ("cloudfunctions.functions.create",),
    "a Cloud Run service": ("run.services.create",),
    "a Cloud Run job": ("run.jobs.create", "run.jobs.run"),
    "a Cloud Build build": (BUILD,),
}

RELEVANT: Final = frozenset(
    {
        *SET_POLICY.values(),
        SA_SET_POLICY,
        ROLE_UPDATE,
        ACT_AS,
        DELEGATE,
        *IMPERSONATE,
        *(permission for needed in RUN_AS.values() for permission in needed),
    }
)

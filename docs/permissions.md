# Permissions

Use a service account that can only read, and let people impersonate it. Then the scanner can never do more than read, whoever runs it.

```
gcloud iam service-accounts create gcpguard --project=YOUR_PROJECT

for role in roles/cloudasset.viewer roles/iam.securityReviewer roles/iam.denyReviewer; do
  gcloud organizations add-iam-policy-binding YOUR_ORGANIZATION \
    --member=serviceAccount:gcpguard@YOUR_PROJECT.iam.gserviceaccount.com --role=$role --condition=None
done

gcloud iam service-accounts add-iam-policy-binding gcpguard@YOUR_PROJECT.iam.gserviceaccount.com \
  --member=user:YOU@example.com --role=roles/iam.serviceAccountTokenCreator

gcpguard scan --scope organizations/YOUR_ORGANIZATION \
  --impersonate gcpguard@YOUR_PROJECT.iam.gserviceaccount.com
```

| Role | What it is for |
|---|---|
| `roles/cloudasset.viewer` | Reads all resources and grants in a few listings. Without it, gcpguard asks each service, sees less and is slower |
| `roles/iam.securityReviewer` | Finds all folders and projects, reads grants and custom roles, and checks the listing with direct reads |
| `roles/iam.denyReviewer` | Reads the rules of deny policies |
| Groups Reader, in the Google Admin console | Shows who is in a group. Without it, access through groups is UNKNOWN |

The Cloud Asset API must be switched on in the project that pays for the requests. gcpguard never does this itself.

`gcpguard doctor --scope ...` shows what is missing. It also warns when the identity may change who has access, because a scanner should not be able to do that.

The contents of these roles were compared with Google's own definitions on 2026-12-22.

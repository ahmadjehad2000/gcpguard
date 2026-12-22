# Sign-in and permissions

You do not need an administrator to start. gcpguard reads what your account may read, and says what it could not read.

## Ways to sign in

`gcpguard ui` offers all of them. None of your secrets is stored by gcpguard.

| Way | Good for | What gcpguard keeps |
|---|---|---|
| Your current gcloud login | A first look, in seconds | The name of the account |
| Your Google account, in the browser | A sign-in of its own, separate from your gcloud | Google's sign-in file, in a private folder of gcpguard. “Delete” ends it at Google too |
| The browser, with an OAuth app of your own | Companies that block Google's standard app | The same, and the path of your client file |
| Any of these, acting as a service account | Teams. The scanner can do no more than that account | The name of the account |
| A service account key file | Computers without a person, when nothing else works | The path of the file. Keys leak and do not end, so you must confirm it |
| A workload identity file | Build systems, without any key | The path of the file. A file that starts a program or sends tokens anywhere but Google is refused |

Connections are saved in `connections.yaml` in the configuration folder of your user. `gcpguard scan --connection NAME` uses one on the command line.

## Without an administrator

For each kind of data, gcpguard asks the service that owns it. Before a scan it shows what your account can read, for example “57 of 63 kinds of data can be read now”.

- Services that are switched off in a project are not asked. Their checks do not count, and the report lists them.
- If you may not list an organization, gcpguard searches for everything you can see in it. Folders that you may not open stay in the tree by name, and what is set on them is UNKNOWN.
- If an API is off only in the project that pays for the requests, gcpguard asks again and lets the scanned project pay. That needs `serviceusage.services.use` there.

Two roles cover nearly everything on a project, a folder or an organization:

| Role | What it adds |
|---|---|
| `roles/iam.securityReviewer` | Lists nearly all resources, and reads who has access to them |
| `roles/viewer` | Details of BigQuery, Bigtable, Dataflow, Binary Authorization, firewall policies and project settings. It also shows the content of some services, so prefer the first one alone if you can do without these |
| `roles/iam.denyReviewer` | The rules of deny policies |
| `roles/firebaserules.viewer` | The text of Firebase rules |
| Groups Reader, in the Google Admin console | Who is in a group. Without it, access through groups is UNKNOWN |

In the interface, “Copy text for an admin” writes the commands for exactly what is missing.

## With Asset Inventory

`roles/cloudasset.viewer` lets gcpguard read all resources and grants in a few listings. That is faster, and it shows kinds of resources that gcpguard has no other way to read, such as roles inside Kubernetes clusters. For a team, use a service account that can only read:

```
gcloud iam service-accounts create gcpguard --project=YOUR_PROJECT

for role in roles/cloudasset.viewer roles/iam.securityReviewer roles/iam.denyReviewer; do
  gcloud organizations add-iam-policy-binding YOUR_ORGANIZATION \
    --member=serviceAccount:gcpguard@YOUR_PROJECT.iam.gserviceaccount.com --role=$role --condition=None
done

gcloud iam service-accounts add-iam-policy-binding gcpguard@YOUR_PROJECT.iam.gserviceaccount.com \
  --member=user:YOU@example.com --role=roles/iam.serviceAccountTokenCreator
```

The Cloud Asset API must be on in the project that pays for the requests. gcpguard never switches anything on and never runs these commands.

`gcpguard doctor --scope ...` shows the same on the command line. It also warns when the identity may change who has access, because a scanner should not be able to do that.

The contents of these roles were compared with Google's own definitions on 2026-12-23.

# Known limits

**Not proven yet**

- The benchmark has not been run. Nobody knows yet how gcpguard compares with other tools.
- Only one small real project has been scanned, with an account that could not use Asset Inventory. Field names are checked against Google's API descriptions, but not against real answers of Asset Inventory.
- Prowler was tried on Windows with one project. How long 20 projects take is not known. If they need more than 20 minutes, the batch is split, which costs time.
- The two checks of Kubernetes roles are not verified against a schema, because Google does not publish one for them.

**Takeover paths**

- Paths have up to 4 steps and use these ways: creating tokens or keys, signing, delegation, changing a policy, changing a custom role that is already held, and actAs together with creating a machine, a function, a Cloud Run service or job, or a build.
- Not followed: changing existing functions, services or machines, deployment tools, creating identity providers, Kubernetes accounts, and actAs across projects.
- Conditions are not evaluated. A path that depends on one is UNKNOWN.
- A scan of one project or folder cannot see who controls accounts of other projects. It says so.

**Jobs, scripts and code changes**

- gcpguard cannot know what is meant to be public. In jobs that can stop something, it chooses nothing, but the choice is yours.
- For some checks no single command makes the change, for example when a setting can only be chosen for a new cluster. These are tickets only.
- Names with characters that a command prompt could misread are left out of scripts. The script lists them.
- Terraform settings are named for 75 of the 136 checks. Names, kinds of value and listed values were compared with version 7.46.2 of the provider. Nobody applied them. gcpguard does not read your code, so it cannot say in which file a resource is.
- A script runs with the account of your terminal, which can be another one than the scan used.

**Without Asset Inventory**

- 61 of the 63 kinds of data have a direct route. Roles inside Kubernetes clusters do not. They are UNKNOWN when a project has a cluster.
- Grants on single resources are read for service accounts, buckets, Cloud Run services, functions, secrets, topics, subscriptions, key rings, keys and repositories. Grants on other resources, such as BigQuery tables and machines, are not read.
- Build triggers, worker pools, Dataproc, Composer, Vertex AI and secrets stay “partial”, because Google does not describe a listing that surely covers every location.
- Only Workbench instances that the second version of the Notebooks API lists are read.
- Google shows only those BigQuery datasets that the account may see. Without `bigquery.datasets.get` on the project, the list counts as incomplete.
- A switched-off service is not asked. What may be left over from an earlier use is not seen.
- A search for projects can lag some minutes behind changes.

**Signing in**

- Browser sign-in with your own OAuth app, key files and workload identity files were tested with invented files only.

**Settings**

- A listing from Asset Inventory can be some minutes old.
- Support dates of runtimes and databases are part of gcpguard and were read on 2026-12-22. `tools/update_support.py` renews the runtimes.
- Dangling names are found for buckets, Cloud Run and functions. The target is never contacted.
- `since` looks at the organization, folders, projects and service accounts. It does not show changes on buckets, secrets and other single resources, and none on a folder when only that folder was scanned.
- Organization policies with values are judged only where the meaning is clear. The others are UNKNOWN.
- In commands for PowerShell, a double quote inside a name is shown as ”, because the old PowerShell would split the command there. Such a command finds nothing until you correct the name.
- The DNS name of a GKE control plane can be reached from outside when that is allowed. Google checks the identity there, so gcpguard does not call it open.
- Filters of log sinks are judged only when they are simple. The others are UNKNOWN.

**Reports**

- Text copied from the PDF can have Arabic letters in their printed form. The data files hold the exact text.
- Languages that IBM Plex does not have, such as Chinese and Japanese, appear as boxes in the PDF. The HTML report shows them.

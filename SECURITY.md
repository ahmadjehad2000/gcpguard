# Security

## Reporting a problem

Please report security problems in private with “Report a vulnerability” on the Security tab of this repository. Do not open a public issue, and do not include data from a real organization. You will get a first answer within 7 days.

These count as security problems here:

- a way to make gcpguard write to Google Cloud, or go around a policy that refused it
- a secret value that reaches a file, a log or the screen
- a name in Google Cloud that becomes code, a button, a formula, a link or a command
- a report or a scan that other users of the computer can read
- a PASS about data that was not read

## Supported versions

Nothing has been released yet. After the first release, the newest version gets fixes.

## What protects you

| Risk | Protection |
|---|---|
| Changing the cloud | One caller for all requests. It checks each method in Google's API description and refuses everything that is not a read |
| Secrets in files | Removed in memory before saving. Values of environment variables, scripts and command lines are always removed, whether or not they look secret |
| Hostile names | No markup is parsed in the terminal or the PDF. HTML is escaped, has no script and a strict content policy. CSV formulas are disarmed. Values in commands are quoted for bash and PowerShell. In a saved script every argument is quoted on its own, and names with characters that a prompt could misread are left out. Names in tickets are shown as code |
| Sign-ins | gcpguard sees no password. Tokens are never written, logged or put into arguments. A browser sign-in is kept in a private folder, apart from your own gcloud, and is revoked when you delete the connection |
| The wrong identity | Before a scan, Google is asked who is signed in. If gcloud answers for somebody else, the scan does not start. The report names the person in the token |
| Hostile sign-in files | Only the expected kind of file is accepted. Workload identity files that start a program, or that send tokens anywhere but to Google, are refused. The address where such a file gets its first token is shown before it is used |
| Other users of the computer | Files and folders belong to your user alone. On Windows inherited rights are removed |
| Stolen reports | Every page says that the report is confidential. It shows how to take over the organization, so treat it like a password |
| The supply chain | Locked dependencies, no release younger than 14 days, actions pinned by commit, an SBOM and signed builds for each release |

Prowler runs as a separate program in its own environment, with the same sign-in as gcpguard. Its output is filtered for secrets before it is saved.

## What gcpguard keeps

Scans are stored without encryption in the data folder of your user. `gcpguard purge` deletes them. A browser sign-in is a file from Google that works until it is revoked. Deleting the connection in the interface does that. Use disk encryption on computers that hold them.

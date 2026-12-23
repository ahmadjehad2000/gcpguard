<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/banner-dark.svg">
    <img src="docs/brand/banner-light.svg" width="860" alt="gcpguard. See who can take over your Google Cloud. And what your scan could not see.">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/ahmadjehad2000/gcpguard/actions/workflows/ci.yml"><img src="https://github.com/ahmadjehad2000/gcpguard/actions/workflows/ci.yml/badge.svg?branch=main" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-1c6a5e" alt="License: Apache 2.0"></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-1f5f9e" alt="Python 3.12 or newer">
  <img src="https://img.shields.io/badge/Google%20Cloud-read--only-7a5600" alt="Only reads from Google Cloud">
</p>

<p align="center"><b>A free security scanner for Google Cloud that runs on your computer.</b><br>
It shows who can take over your cloud, what to fix first, and what nobody could check.</p>

<p align="center">
  <img src="docs/images/demo.gif" width="860" alt="From the first start to the fix: sign in, pick a project, scan, read the answer in one sentence, choose what to fix in a job, take it along as a script, and see a takeover path. All data is invented.">
</p>

<p align="center"><sub>Real screens, invented company. A real project took about three minutes in our test.</sub></p>

## Start

You need [uv](https://docs.astral.sh/uv/getting-started/installation/) and, to scan your own cloud, the [gcloud CLI](https://cloud.google.com/sdk/docs/install).

```
uv tool install git+https://github.com/ahmadjehad2000/gcpguard
gcpguard ui
```

**Only curious?** Choose “Look at an example first”. It needs no sign-in and no Google Cloud. Or open the [sample report](docs/sample-report/report.pdf).

- **No administrator needed.** It uses the account you already have, and shows what that account can read before it starts.
- **It cannot change anything.** It only reads, and it never runs a fix.
- **Your results stay on your computer.** No sign-up, no server, no telemetry.

## A green check should mean that somebody looked

A scan that is refused access to half of your projects can still end in a page full of green. gcpguard does not allow that.

| What happens | What gcpguard tells you |
|---|---|
| A project, a folder or an API could not be read | **Unknown**, with the reason and how to clear it. Never “passed” |
| A contractor may act as an account that may change the organization | **A takeover path**, step by step, with the one grant to remove |
| You use a service that has no check | **Not covered**, listed by name |
| A failure is gone because the access was lost | **Lost from view**, not “fixed” |

So the score is an honest range: *“22% proven safe, up to 27% if the unknowns clear”*.

## See the whole way in, and where to cut it

A list of roles does not tell you who can become an admin. gcpguard follows inherited roles, nested groups, custom roles, conditions, deny policies and impersonation for up to 4 steps, and marks the best place to cut.

![A contractor becomes the build account, then the deploy account, then the administrator of the organization. One grant is marked: cut here, it closes 2 paths](docs/images/takeover-path.svg)

## Fix it in jobs, not in hundreds of rows

The same change on 46 networks is one job. You choose the items, mark the rest as meant to be, and take the result with you.

![A job: Cloud Run services that are open to the internet. Nothing is chosen for you, because some of them may be websites](docs/images/job.svg)

| Take it as | What you get |
|---|---|
| **A script** | PowerShell or bash. It shows each command, asks before it runs, and ends at the first error. You start it, gcpguard never does |
| **A code change** | The Terraform setting for 75 of the 136 checks, each compared with the provider's own description |
| **A ticket** | What is wrong, where, what to know before you start, and how to check it, for a colleague who has never seen gcpguard |

Where a change could stop something that works today, such as a public website, **nothing is chosen for you**. And no box says “done”: only the next scan can.

## From the verdict to the fix with one key

![The first page: one sentence, the proven-safe range, what to do first, what changed and what could not be seen](docs/images/overview.svg)

| Key | What it does |
|---|---|
| `↑` `↓` | Choose |
| `←` `→` | Go between pages, list and details |
| `Enter` | Go deeper: from the verdict to the job, from a gap to its answers |
| `Space` | In a job: choose an item. `a` chooses all or none |
| `x` | Mark it as meant to be, with a reason, an owner and an end date |
| `Esc` | Go back |
| `/` | Search everything, from every page |
| `c` | Copy the fix, or take a whole job with you. It is never run for you |

The bottom line always shows what works right now.

## What you get

- **136 checks in 36 services:** IAM, GKE, Cloud Run, firewalls, Cloud SQL, Redis, BigQuery, organization policies and [more](docs/checks.md)
- **An action plan in jobs**, most useful first, with what to know before you start
- **A report for every reader:** [PDF](docs/sample-report/report.pdf) for the manager, HTML, JSON and CSV for the team, SARIF and JUnit for the build system
- **What changed since the last scan:** new, fixed, lost from view, back in view
- **Your own rules**, and accepted risks that end on a date
- **A second opinion**, if you like: [Prowler](https://github.com/prowler-cloud/prowler) runs as a separate program, and both answers are shown

## Is it safe to run?

- **It only reads.** One place talks to Google Cloud. It refuses every method that is not a read, and a test proves it for each one.
- **It respects refusals.** If a security policy blocks a read, gcpguard does not try another way.
- **It is careful with secrets.** It never sees your password, and it removes secret values that it finds before anything is saved. If you sign in with the browser, Google's own sign-in file stays in a private folder until you delete the connection.
- **You choose the identity.** There are [six ways to sign in](docs/permissions.md), also as a service account that can do nothing but read.

Found a hole? The [security policy](SECURITY.md) says how to report it in private.

## In a build system

```
gcpguard scan --scope projects/my-project --no-prowler --max-minutes 15
```

| Exit code | Meaning |
|---|---|
| 0 | Everything was read, and nothing failed |
| 1 | There are failures |
| 2 | No failures, but something could not be read |
| 3 | A problem with the tool itself |

<details>
<summary><b>All commands</b></summary>

| Command | What it does |
|---|---|
| `gcpguard doctor` | Shows what is missing for a complete scan |
| `gcpguard scan` | Reads, judges and saves a report. `--resume` continues, `--connection` uses a saved setup |
| `gcpguard ui` | Sets up scans, runs them and shows the results. `--ascii` for simple terminals |
| `gcpguard eval` | Judges a stored scan again, without any network |
| `gcpguard diff` | New, fixed, lost from view, back in view |
| `gcpguard since 30d` | Who gained or lost access to the organization, folders, projects and service accounts, for up to 35 days |
| `gcpguard export` | Writes the report files again |
| `gcpguard purge` | Deletes stored scans from this computer |

</details>

<details>
<summary><b>Your own rules, and risks that you accept for some time</b></summary>

```yaml
# rules.yaml
rules:
  - name: interns stay out of production
    cannot_control: {who: ["group:interns@example.com"], what: [projects/prod-shop]}
  - name: owners of production
    only_members: {role: roles/owner, on: projects/prod-shop, members: ["group:platform@example.com"]}
  - name: no new keys anywhere
    org_policy_enforced: {constraint: iam.disableServiceAccountKeyCreation, on: organizations/123456789}
```

An accepted risk needs a reason, an owner and an end within 365 days. Press `x` in the interface, for one item or for many, or write it by hand:

```yaml
# exceptions.yaml
exceptions:
  - check: redis.no_auth
    resource: "*/instances/cache"
    reason: Holds only public data
    owner: ann@example.com
    expires: 2027-06-30
```

Give the files with `--rules` and `--exceptions`, or put them into the configuration folder of your system. Mistakes are reported with their line number.

</details>

## Where it stands

**This is an alpha version.** It has been run against one small real project, and it reads 61 of 63 kinds of data without an administrator. Not proven yet: a real organization, and how it compares with other tools. The [benchmark](BENCHMARK.md) is ready but has not been run, so you will find no claim here that gcpguard beats anybody. Everything else that it cannot do is in the [known limits](docs/limits.md).

## Help it get better

- **Did it miss something, or call something wrong?** [Tell us](https://github.com/ahmadjehad2000/gcpguard/issues/new). A wrong “passed” is the most serious bug there is here.
- **Do you want to add a check?** It takes one entry and three test cases. [This is how](CONTRIBUTING.md).
- **Do you like the idea?** A star helps others to find it.

More to read: [how it works](docs/architecture.md), [sign-in and permissions](docs/permissions.md), [decisions](docs/decisions.md).

## Why a goose?

In the Roman legend, the watchdogs stayed silent and the geese raised the alarm. Ours is a G with a striped wing. In every report, stripes mark what could not be seen.

---

[Apache 2.0](LICENSE). Parts by others are listed in [THIRD_PARTY.md](THIRD_PARTY.md). gcpguard is not a product of Google and is not supported by Google.

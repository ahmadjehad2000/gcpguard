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

<p align="center">
  <a href="#try-it-on-one-project"><b>Try it on one project</b></a> &nbsp;|&nbsp;
  <a href="docs/sample-report/report.pdf"><b>See a sample report</b></a> &nbsp;|&nbsp;
  <a href="docs/checks.md"><b>Browse all 136 checks</b></a>
</p>

**gcpguard is a free, open-source security scanner for Google Cloud.** It runs on your computer, only reads, and answers three questions in plain words: who can take over your cloud, what to fix first, and what nobody has looked at yet.

![The overview: “The whole organization can be taken over in 2 ways”, a result bar, and what to do first](docs/images/overview.svg)

## A green check should mean that somebody looked

A scan that is refused access to half of your projects can still end in a page full of green. gcpguard does not allow that.

| What happens | What gcpguard tells you |
|---|---|
| A project, folder or API could not be read | **UNKNOWN**, with the reason and how to clear it. Never PASS |
| A contractor may act as a service account that may change the organization | **A takeover path**, step by step, with the one grant to remove |
| You run a service that has no check | **Not covered**, listed by name |
| A failure is missing from the next scan because access was lost | **Lost from view**, not “fixed” |

So the score is a range that you can defend in front of an auditor: *“94% proven safe, up to 97% if the unknowns clear”*.

## See the whole way in, and where to cut it

gcpguard follows inherited roles, nested groups, custom roles, conditions, deny policies and service account impersonation for up to 4 steps. Then it marks the best place to cut.

![A takeover path in two steps, with the grant to remove marked](docs/images/takeover-path.svg)

## Try it on one project

You need [uv](https://docs.astral.sh/uv/) and the [gcloud CLI](https://cloud.google.com/sdk/docs/install). You do not need an administrator.

```
uv tool install git+https://github.com/ahmadjehad2000/gcpguard
gcpguard ui
```

The interface takes you from the sign-in to the report: choose an account, pick an organization, a folder or a project from the list, see what your account can read, and start. Your settings are saved without any secret.

![Before a scan starts, gcpguard shows which kinds of data the account can read](docs/images/setup-access.svg)

There are six ways to [sign in](docs/permissions.md), from your current gcloud login to a service account without a key. On the command line it is one line:

```
gcpguard scan --scope projects/my-project --no-prowler
```

The scan ends with one sentence and a report folder in `~/gcpguard-reports`.

> **This is an alpha version.** It works against a real project, but only a small one has been tried so far. The [benchmark](BENCHMARK.md) against other tools is ready but has not been run, so you will find no claim here that gcpguard beats them. What it cannot do is written down in [known limits](docs/limits.md).

## What you get

- **136 checks in 36 services**, among them GKE, Cloud Run, IAM, firewalls, Cloud SQL, Redis, VPC Service Controls and organization policies. [See the list](docs/checks.md)
- **An action plan** that starts with the change that closes the most, with a warning about what it may break and, wherever one command is enough, that command for bash or PowerShell
- **A report for every reader**: [PDF](docs/sample-report/report.pdf) for the manager, HTML, JSON and CSV for the team, SARIF and JUnit for the build system
- **A terminal interface** with nine pages, for the keyboard and for screens from 80×24
- **Comparison of scans**: new, fixed, lost from view, back in view
- **Prowler next to it**, if you like. Without `--no-prowler`, gcpguard runs [Prowler](https://github.com/prowler-cloud/prowler) 5.55.0 as a separate program and shows both answers. One small project took about six minutes in our test

## Is it safe to run?

Yes, and you do not have to take our word for it:

- **It only reads.** The one place that talks to Google Cloud refuses every method that is not a read, and a test proves it for each one.
- **It changes nothing.** It never enables an API, grants a role or runs a fix. It shows commands, and you decide.
- **Your data stays with you.** There is no gcpguard server, no sign-up and no telemetry. Scans and reports are private to your user.
- **Secrets are not stored.** Known secret values are removed in memory before anything is saved. Only their place and kind are kept.
- **Key files are refused**, unless you insist with `--allow-key-file`.

## Commands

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

Exit codes: 0 clean, 1 failures, 2 no failures but incomplete, 3 a problem with the tool itself.

<details>
<summary><b>Write your own rules and accept risks for a limited time</b></summary>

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

An accepted risk needs a reason, an owner and an end within 365 days. Press `x` in the interface, or write it by hand:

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

## Why a goose?

In the Roman legend, the watchdogs stayed silent and the geese raised the alarm. Ours is a G with a striped wing. In every gcpguard report, stripes mark what could not be seen.

## Help it get better

- **Did it miss something, or call something wrong?** [Open an issue](https://github.com/ahmadjehad2000/gcpguard/issues/new). A wrong PASS is the most serious bug there is here.
- **Do you want to add a check?** It takes one entry and three test cases. [Contributing](CONTRIBUTING.md) shows how.
- **Do you find the idea useful?** A star helps others to find it.

More to read: [architecture](docs/architecture.md), [permissions](docs/permissions.md), [decisions](docs/decisions.md), [security policy](SECURITY.md).

## License

[Apache 2.0](LICENSE). Parts by others are listed in [THIRD_PARTY.md](THIRD_PARTY.md). gcpguard is not a product of Google and is not supported by Google.

# gcpguard

A security posture scanner for Google Cloud that runs on your computer. It reads your organization, folder or project, and tells you what is wrong, what to do first, and **what it could not see**.

![Overview page: a verdict in one sentence, the proven-safe range and what to do first](docs/images/overview.svg)

> **Status: alpha, nothing has been released.** The scanner works against a real project, but only a small one has been tried so far. The [benchmark](BENCHMARK.md) has not been run, so there is no claim here about any other tool. See [known limits](docs/limits.md).

## What is different

1. **It never says PASS about data it could not read.** Missing data is UNKNOWN, with the reason and how to clear it. The score is a range: “94% proven safe, up to 97% if the unknowns clear”.
2. **It follows access to the end.** Inherited roles, nested groups, custom roles, conditions, deny policies and impersonation chains of up to 4 steps. Each takeover path shows the best place to cut it.
3. **It says what it does not cover.** Every service that was found is listed. One without checks is “not covered”, and one that could not be read says so. Neither is ever clean.

![A takeover path in two steps, with the grant to remove marked](docs/images/takeover-path.svg)

## Start in 5 minutes

You need [uv](https://docs.astral.sh/uv/) and the [gcloud CLI](https://cloud.google.com/sdk/docs/install).

```
uv tool install git+https://github.com/ahmadjehad2000/gcpguard
gcloud auth application-default login
gcpguard doctor --scope projects/my-project
gcpguard scan --scope projects/my-project --no-prowler
gcpguard ui
```

`doctor` names each missing permission with the command that grants it. `scan` ends with a report in `~/gcpguard-reports`: PDF, HTML, JSON, CSV, SARIF, JUnit and a list of fixes with checksums. There is a [sample report](docs/sample-report) of an invented organization.

For a whole organization use `--scope organizations/123456789`. Without `--no-prowler`, gcpguard also runs [Prowler](https://github.com/prowler-cloud/prowler) 5.55.0 as a separate program and shows its findings next to its own. Allow for that: one small project took about six minutes in our test.

## Commands

| Command | What it does |
|---|---|
| `gcpguard doctor` | Shows what is missing for a complete scan |
| `gcpguard scan` | Reads, judges and saves a report. `--resume` continues, `--max-minutes` limits |
| `gcpguard ui` | Opens the terminal interface. `--ascii` for simple terminals |
| `gcpguard eval` | Judges a stored scan again, without any network |
| `gcpguard diff` | New, fixed, lost from view, back in view |
| `gcpguard since 30d` | Who gained or lost access to the organization, folders, projects and service accounts, for up to 35 days |
| `gcpguard export` | Writes the report files again |
| `gcpguard purge` | Deletes stored scans from this computer |

Exit codes: 0 clean, 1 failures, 2 no failures but incomplete, 3 a problem with the tool itself.

## Your own rules and accepted risks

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

## Is it safe to run?

- It only reads. The one place that talks to Google Cloud refuses every method that is not a read, and a test proves it for each one.
- It never enables an API, grants a role or goes around a policy that refused it.
- It never runs a fix. It shows and copies commands.
- Secret values are removed in memory before anything is saved. Only their place and kind are kept.
- There is no telemetry. Reports and scans are private to your user on your computer.
- Key files are refused unless you insist with `--allow-key-file`.

More: [architecture](docs/architecture.md), [permissions](docs/permissions.md), [all checks](docs/checks.md), [limits](docs/limits.md), [security policy](SECURITY.md).

## License

[Apache 2.0](LICENSE). Parts by others are listed in [THIRD_PARTY.md](THIRD_PARTY.md). gcpguard is not a product of Google and is not supported by Google.

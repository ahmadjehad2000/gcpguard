# gcpguard: build plan

## Context

Existing GCP scanners report PASS on data they never read, treat inherited IAM shallowly, and skip many services. gcpguard is a local, read-only, Apache-2.0 scanner that (1) never says PASS about unread data, (2) finds takeover paths through inheritance, groups, custom roles and impersonation, (3) covers the missing services, and (4) proves it with a published benchmark.

## B. Facts checked on 2026-12-22

| Fact | Effect on the build |
|---|---|
| ListAssets quota is 100/min per project, 800/min per organization; page size max 1000 | Our cap is 50/min. Rerouting splits only the failed unit, never the whole scan |
| `controlPlaneEndpointsConfig.ipEndpointsConfig.authorizedNetworksConfig` exists; `masterAuthorizedNetworksConfig` is deprecated; Run v2 has `invokerIamDisabled` | Used as specified |
| `projects.list` returns direct children only | The scanner walks folders itself |
| 680 asset types are listed, including Kubernetes RBAC, `iam/PolicyV2`, `orgpolicy/Policy`. Storage HMAC keys are **not** listed | HMAC uses the Storage API. Cluster-admin checks need no cluster access |
| Asset history accepts an organization or project parent, not a folder | `since` on a folder runs per project and marks folder-level IAM changes UNKNOWN |
| `searchTransitiveMemberships` needs a paid Workspace/Cloud Identity edition | Fallback: walk `memberships.list`; an unreadable group is UNKNOWN |
| Prowler 5.55.0: 118 GCP checks, one for GKE, none for Cloud Run. Exit code 3 means findings (`-z` turns it off). Python >=3.10,<3.14 | Prowler overlaps little with the native checks |
| CloudFox 2.0.5 has `privesc`, `hidden-admins`, `permissions` with inheritance, and a Windows build | It is a real rival on takeover paths; we may lose cases, and will publish them |
| ReportLab's right-to-left extra needs `rlbidi`, which is not on PyPI | Arabic uses `python-bidi` plus shaping; tested first in M0 |
| `gcpguard` is free on PyPI. One unrelated GitHub repo, `GCPGuard`, has 0 stars | Recheck before release |

**Not verified yet, settled in the task named:** full content of `PolicyV2` in Asset Inventory (2.6), asset client retry defaults (2.3), Prowler on Windows (0.3), `python-bidi` license (0.3).

## C. Design decisions

**Rules for every task**
- Python >=3.12. Textual pinned to 8.2.8. Other packages locked, and only releases at least 14 days old (Prowler is pinned by the spec).
- pathlib, UTF-8, argument lists only, Windows-valid names. Unit tests block sockets and use a fake clock.
- Cycle: failing test, code, passing test, commit.

**Results**
- Checks return evidence, not a status. Only `decide()` creates a `Result`, and it raises `UnprovenPass` if any input is not `COMPLETE`.
- Proven safe = PASS / (PASS+FAIL+UNKNOWN+EXCEPTED). Upper bound adds UNKNOWN to the top. Both round down. Accepted risks therefore never raise the score.
- Exit codes: a scan stopped by `--max-minutes` still exports, with unread units UNKNOWN (1 or 2). Expired sign-in and Ctrl+C save, print the resume command and exit 3.

**Scanner**
- A unit is `(data type, content, scope)`. Its state is pending, running, complete, partial, failed or blocked. Routes belong to the unit, so a policy block stops every route at once.
- Each unit pins `readTime`, so pages read after a resume match the first ones.
- Secrets are found and removed in memory before the page is saved. Prowler output goes through the same filter.

**Identity**
- "Takeover" means gaining `setIamPolicy` on a project, folder or organization. Existing direct admins are listed separately, not as paths. Google-managed service agents are listed separately.
- A condition on a grant or a deny rule makes the path UNKNOWN.

**Checks**
- One YAML entry per check, plus a fixture file with pass, fail and unknown cases. A meta-test fails if any case is missing.
- `tools/verify_schema.py` compares every field, enum and asset type with an index built from Google's discovery documents. Anything unmatched gets `verified: false` and appears in the final report.
- Tier 1 is anything that exposes data or allows takeover. Tier 2 is hardening.

**Interface:** the results list is a custom line-rendered widget, because loading 50,000 rows into a standard table is too slow.

**Processes:** Windows uses a Job Object; macOS and Linux use a process group. Both kill the full child tree.

## D. Files

```
src/gcpguard/
  model.py  store.py  redact.py  safetext.py  cli.py  doctor.py  procs.py
  scan/      units.py errors.py limiter.py engine.py routes.py hierarchy.py verify.py auth.py
  identity/  roles.py groups.py policy.py graph.py paths.py findings.py
  checks/    checks.yaml engine.py functions/<service>.py coverage.py
  prowler/   runner.py importer.py
  review/    plan.py rules.py exceptions.py diff.py history.py
  export/    bundle.py data.py sarif.py junit.py html.py pdf/ fonts/
  tui/       app.py theme.py widgets/ pages/
tests/  tools/  benchmark/terraform/  docs/  .github/workflows/
```

Core interfaces used everywhere:

```python
class Status(StrEnum): PASS; FAIL; UNKNOWN; NOT_APPLICABLE; EXCEPTED
class Completeness(StrEnum): COMPLETE; PARTIAL; MISSING
@dataclass(frozen=True) class Evidence: unit_id; completeness; missing: str; how_to_clear: str
def decide(check_id, resource, violated: bool | None, evidence: Sequence[Evidence]) -> Result
def score(results) -> Score                       # low, high (ints, rounded down)
def classify(exc: Exception) -> ErrorKind         # TEMPORARY RATE_LIMIT DENIED API_OFF POLICY_BLOCK AUTH_EXPIRED OTHER
class Route(Protocol): async def pages(self, unit, token) -> AsyncIterator[Page]
class Snapshot: save_page(unit, page, next_token); assets(type, scope) -> tuple[list[Asset], Evidence]
def access(principal, permission, resource) -> Access   # ALLOWED DENIED UNKNOWN, with the reason chain
def takeover_paths(graph, max_steps=4) -> list[Path]
```

## E. Tasks

### M0 Foundation and risk tests
- **0.1** Repo, uv project, license, linting, types, socket block, CI on three systems with actions pinned by commit. *Proof:* `gcpguard --version` passes on all three.
- **0.2** `procs.py`. *Proof:* a child that starts a grandchild is fully gone after a timeout, on each system.
- **0.3** Three quick experiments: Prowler 5.55.0 starts on Windows; mixed Arabic and English in a ReportLab PDF, checked as an image and as extracted text; 50,000-row filter speed. Results go in `docs/decisions.md`.

### M1 Result model and snapshot
- **1.1** `model.py`. *Proof:* property test over all input combinations: no PASS without complete evidence; FAIL > UNKNOWN > PASS; 94.99% shows 94.
- **1.2** `store.py`: page and next position in one transaction, schema version, private file permissions, lock file. *Proof:* a kill between any two writes leaves a valid snapshot; a second scan on the same snapshot is refused clearly.
- **1.3** `redact.py`, `safetext.py`. *Proof:* planted secrets never appear in the raw database bytes; control characters and markup are neutralized.

### M2 Scanner
- **2.1** `errors.py`: ErrorInfo reason, then type. *Proof:* table test per kind; changing the message text changes nothing.
- **2.2** `limiter.py`: 50% quota, 4 parallel units, halving, circuit breaker per API.
- **2.3** `engine.py`: attempts, waits, resume, `--max-minutes`, Ctrl+C, client retry off. *Proof:* a rate limit continues from the same page; a repeated token fails the unit; an expired page token restarts that unit cleanly.
- **2.4** `hierarchy.py`: folder walk with `projects.list`. *Proof:* a hidden project makes the scope partial; a project deleted or moved mid-scan is reported and does not crash the scan.
- **2.5** `routes.py`: scope, then folder/project, then direct API; reroutes logged; weaker routes give partial. *Proof:* zero calls on any route after a policy block.
- **2.6** Service read routes, including HMAC keys, deny policies, groups and roles.
- **2.7** `verify.py`: empty IAM listing is an error; 20 random nodes compared with direct reads.
- **2.8** `auth.py`, `doctor.py`: impersonation, key-file refusal, missing permissions with exact grant commands, warning if the identity can change IAM.
- **2.9** The 500-run random failure test. Most runs simulate kills at transaction points; 20 kill a real process. Runs in parallel shards.

### M3 Identity engine
- **3.1** Roles: predefined, custom, basic. An unreadable role is UNKNOWN.
- **3.2** Groups: nested, cycles, unreadable, deleted members.
- **3.3** `access()`: inheritance, `projectOwner:` style members, workload identity, deny rules with exceptions, conditions. *Proof:* one test per rule. A principal access boundary, which can also limit access, gives UNKNOWN rather than a wrong FAIL.
- **3.4** Graph edges for every permission in the spec, including actAs combined with Compute, Functions, Run and Cloud Build.
- **3.5** Shortest paths up to 4 steps, with the best place to cut. *Proof:* all benchmark identity cases as offline fixtures; compared with brute force on random small graphs.
- **3.6** External members, public access, basic roles, whole pools, cross-project impersonation, deleted users.

### M4 Tier 1 checks, then Prowler
- **4.1** Check engine, YAML schema, missing-field rule, `verify_schema.py`, meta-test for three cases.
- **4.2–4.7** Tier 1 checks, one task per group: GKE; Run and Functions; network, load balancing and Compute; storage and databases; keys, secrets, build and registry; organization policies, VPC Service Controls and logging.
- **4.8** `coverage.py`: every asset type found maps to checked or "not covered".
- **4.9** Prowler runner: batches of 20, 20-minute limit, splitting. *Proof:* one hanging project in 40 leaves 39 with full results.
- **4.10** Importer: status detail instead of title; Prowler PASS overruled by inherited access shows FAIL and both answers.

### M5 Action plan, rules, exceptions, changes
- **5.1** Group failures by the change that closes them; quoted commands for PowerShell and POSIX.
- **5.2** Rules with line numbers and spelling warnings.
- **5.3** Exceptions: reason, owner, expiry within 365 days. *Proof:* the failure returns on the expiry date.
- **5.4** Scan comparison. *Proof:* an unreadable failure becomes "lost from view", never "fixed".
- **5.5** `diff` and `since` (up to 35 days).

### M6 Export and PDF
- **6.1** JSON, CSV, SARIF, JUnit, fixes, checksums. JUnit maps UNKNOWN to error. *Proof:* formula cells neutralized; SARIF passes its schema.
- **6.2** `bundle.py`: temporary folder, then rename; never overwrite. *Proof:* a full disk, a locked file or a failed PDF keeps the data files and says so.
- **6.3** HTML: one file, no JavaScript, strict content policy.
- **6.4** PDF parts: fonts, colors, hatching, mark, header and footer, Arabic, `--label`, `--logo`.
- **6.5** PDF sections in the spec's order. *Proof:* 900-character names, 5,000 failures, Arabic; pages rendered to images and inspected.

### M7 Terminal interface
- **7.1** Theme, safe text widget, footer that shows only working keys, `NO_COLOR`, `--ascii`.
- **7.2** Results list and filter. *Proof:* 50,000 results filter in under 200 ms.
- **7.3** Overview, Action plan, Takeover paths.
- **7.4** Could not see, Changes, Exceptions, Frameworks, How it ran.
- **7.5** Live scan, export window, command palette, accept-risk form.
- **7.6** Snapshot tests of every page at 80x24, 110 and 160 columns, both themes, with hostile names. *Proof:* no widget other than ours becomes clickable.

### M8 Tier 2 checks
- **8.1–8.6** The remaining checks in the spec, in the same six groups as M4, plus App Engine, Composer, Dataproc, Dataflow, Vertex AI, Looker, Workstations, DNS, Binary Authorization and Private CA.
- **8.7** Audit: every check named in the spec maps to a check ID or a written gap.

### M9 Benchmark and release files
- **9.1** Terraform: at least 30 seeded problems in at least 12 services, one clean project, all identity cases, a cost estimate and teardown. `terraform validate` only.
- **9.2** Runner and scorer for the three tools, tested on recorded sample output. `BENCHMARK.md` says "not run" until `terraform apply` has been approved and run.
- **9.3** README, CONTRIBUTING, SECURITY, architecture, permissions, changelog, third-party licenses. Screenshots use invented data.
- **9.4** Release workflow: SBOM, signing, dependency and secret scanning. Prepared, not triggered.
- **9.5** Sample report folder, full review of the code, final report.

## G. Verification

1. `uv run pytest` in parallel shards on Windows and WSL Debian locally, and on all three systems in CI, plus lint and type checks.
2. End to end with a built-in fake organization: `scan`, kill, `--resume`, `eval`, `diff`, `export`, `purge`, checking files, checksums and exit codes 0 to 3.
3. Run the interface in a real terminal, and open the PDF and HTML to inspect every page.
4. Install the built wheel in a clean environment on each system and run it.
5. Live check, separately approved: `doctor`, then a scan of the benchmark folder.

## H. Limits known now

- "Beats Prowler and CloudFox" stays unproven until the benchmark has been run. No document will claim it before then.
- Until a live run, field names are proven against Google's schemas, not against real responses. The final report will say so.

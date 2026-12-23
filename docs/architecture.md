# Architecture

```
sign in ─► scan engine ─► snapshot (SQLite) ─► judge ─► report ─► terminal, PDF, HTML, data files
                │                                  │
                └─ routes: Asset Inventory,        ├─ identity engine: access and takeover paths
                   smaller scopes, direct APIs     ├─ checks.yaml and functions
                                                   ├─ rules, exceptions, comparison, jobs
                                                   └─ Prowler's findings
```

Reading and judging are separate. `gcpguard eval` judges a stored scan again without any network.

## Evidence

Every question to the snapshot returns the data together with evidence: which parts were read completely, partly or not at all, and how to clear a gap. A `Result` with the status PASS cannot be created when any of its evidence is incomplete. The class refuses it.

Each resource that was read is judged on its own data. If the listing had a gap, the same check also gets one UNKNOWN for “there may be more”.

## Scanning

- The work is split into units: one data type, one kind of content, one scope. Each unit succeeds, fails and resumes alone.
- A page and the position of the next one are saved in one transaction. The last page also decides the state of the unit, in the same transaction.
- All pages of a unit ask for the same moment, so a resumed listing does not mix two versions.
- Errors are sorted by Google's `ErrorInfo` reason, then by type, never by their words.

| Kind of error | What happens |
|---|---|
| Temporary | Up to 6 attempts with growing random waits, then another route |
| Rate limit | Wait as long as Google asks, halve the rate, continue with the same page |
| Permission denied, API off | No retry. Another route |
| Security policy, such as VPC Service Controls | Stop this unit on every route |
| Sign-in expired | Save, stop, offer to sign in again and continue |
| Anything else | Fail this unit only |

The routes are always tried in this order: Asset Inventory for the whole scope, Asset Inventory for each folder and project, then the service's own API. `scan/table.py` lists all direct routes. A direct listing is “complete” only when Google's description says that it covers every location and names the places that did not answer. All others are at best “partial”.

A service that is switched off in a project gets a state of its own, `off`. Its checks are NOT_APPLICABLE with a note. Any other check that needs its data stays UNKNOWN, because leftovers were not seen.

When the folders of an organization may not be listed, `scan/discover.py` searches for visible projects and asks for their ancestry. A saved position in a list of parents carries a fingerprint of that list. If something appeared or vanished since the stop, the unit starts again. Folders that nobody may open are part of the tree, so that their unread settings count as gaps.

At most half of the published quota of Asset Inventory is used, with 4 units at a time. Services that must be asked location by location are asked for 8 locations at once.

## Access

`identity/policy.py` answers one question: may this identity use this permission here? The answer is allowed, denied or unknown, with the reason. It knows inheritance, nested groups, custom roles, `projectOwner:` members, workload identity, conditions, deny policies and access boundaries.

`identity/paths.py` searches for the shortest way from every identity to the right to change the policy of a project, a folder or the organization. Certain paths are searched first. A condition or an unclear deny rule makes a path uncertain, and it is then UNKNOWN.

## Files of a scan

A scan is one SQLite file in the data folder of your user, for example `%LOCALAPPDATA%\gcpguard\scans` or `~/.local/share/gcpguard/scans`. `GCPGUARD_HOME` moves it.

Decisions and measurements are in [decisions.md](decisions.md).

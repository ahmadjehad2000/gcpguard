# Changelog

All notable changes. The format follows [Keep a Changelog](https://keepachangelog.com), the version numbers follow [Semantic Versioning](https://semver.org).

## Unreleased

First version, not released.

- Scanner with resume, polite limits, other routes and a result for everything that could not be read
- Identity engine with takeover paths of up to 4 steps
- 136 checks of settings and 7 of access, Prowler 5.55.0 as a separate program
- Action plan in jobs: choose the items, mark the rest as meant to be, and take the result along as a script that asks before each command, as a Terraform setting or as a ticket
- Own rules, accepted risks, comparison of scans, access history
- Reports as PDF, HTML, JSON, CSV, SARIF and JUnit
- Terminal interface, with a setup for signing in, choosing a scope and checking access
- Navigation with the arrow keys, Enter and Esc, links from every gap and control to its answers, and an example to look at before signing in
- The scan says each cause once and in plain words, with names instead of numbers. The technical log is one key away
- The check before the scan also looks at the folders and the organization above, and writes the text for an admin
- Quitting works at any moment and at once: during a scan, in every window, and when the terminal is closed. Nothing keeps running, and the scan can go on later
- Six ways to sign in, and saved connections that hold no secret
- 61 of 63 kinds of data without Asset Inventory, and organization scans without rights on the organization
- Logo: a goose in the shape of a G
- Benchmark, ready but not run

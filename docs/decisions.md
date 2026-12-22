# Decisions and measurements

Each entry says what was measured, where, and what it changed.

## Prowler 5.55.0 on Windows (2026-12-22, Windows 11, Python 3.12)

`prowler gcp --list-checks-json` works and lists 118 checks. One start takes about 32 seconds after installation. The first install fetched 246 packages and did not finish inside a 280-second limit together with its first start. No cloud call was made, so a real scan on Windows is still unproven.

- Install Prowler as its own step, outside the 20-minute batch limit.
- Prefer full batches of 20 projects: every extra start costs about half a minute.

## Arabic in PDF files (2026-12-22, ReportLab 5.1.3)

ReportLab's right-to-left extra needs `rlbidi`, which PyPI does not have. We join letters with `arabic-reshaper` (MIT) and order them with `python-bidi` (LGPL, used unmodified as a dependency). IBM Plex Sans Arabic has every glyph the tests needed.

`bidi.get_display` does not mirror brackets: `(2026)` appears as `)2026(`. `bidi.algorithm.get_display` does. Always use the second one.

Copying Arabic out of the PDF gives presentation forms in visual order. Pure Arabic lines match the source after NFKC normalization, mixed lines do not. The data files hold the exact text.

## Filtering 50,000 results (2026-12-22)

Three terms over prepared lowercase strings took 5.8 ms at worst in plain Python, against a limit of 200 ms. No search index is needed. Drawing is measured separately with the interface.

## Asset client retries (2026-12-22, google-cloud-asset 4.x)

`list_assets` retries only `DeadlineExceeded` and `ServiceUnavailable` by default. It never retries `ResourceExhausted`. We turn the client's retry off and use our own.

## What a missing answer means for a takeover path (2026-12-22)

- A grant that was seen is a FAIL, even when deny policies or access boundaries could not be read. Those can only take access away, so the result says that one of them may block the path.
- A deny rule or boundary that was seen and might apply makes the path UNKNOWN.
- A missing part of the hierarchy, a group, a role or an account outside the scan prevents a PASS.

## A resource that was read, in a listing that was not complete (2026-12-22)

Each resource that was read is judged on its own data. The missing part of the listing is one UNKNOWN result for the same check, so a partial listing can never look clean.

## Service agents (2026-12-22)

Anyone may name an account `service-123`. Only the 301 projects in Google's published list count as Google's own agents. A new Google service can therefore be reported as an outside account until the list is updated.

## Known flaw in Pillow (2026-12-22)

CVE-2026-137940 affects every Pillow version, and no fix is out. It needs the ImageMath module with a crafted TIFF. Neither gcpguard nor ReportLab uses ImageMath, and the only picture that is ever opened is the logo that the user names, which must be a PNG. The audit in CI ignores exactly this entry. Remove the exception when a fixed version is out.

## API descriptions

Google's Python client has no description for IAM v3, so `src/gcpguard/scan/apis/iam.v3.json` is Google's public one without its texts. Google refuses to serve the one for Memorystore for Valkey (HTTP 403); its two fields were checked on the reference page.

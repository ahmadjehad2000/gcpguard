# Contributing

Thank you for helping. The most useful contributions are new checks and reports of wrong answers.

## Set up

```
uv sync
uv run pytest -n auto
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

Tests never use the network, and the test setup blocks it. On Windows you can also run the suite in WSL with `tools/linux_test.sh`.

## A new check is one YAML entry and three tests

1. Add the entry to `src/gcpguard/checks/checks.yaml`:

   ```yaml
   - id: redis.no_auth
     tier: 1                 # 1 essential, 2 recommended
     severity: medium
     type: redis.googleapis.com/Instance
     field: authEnabled
     op: is_false
     missing: fail           # what it means when Google leaves the field out
     schema: ["redis.v1:Instance.authEnabled"]
     finding: The Redis instance asks for no password
     reason: Everything in the network can read and change the data.
     fix: gcloud redis instances update {name} --region={location} --project={project} --enable-auth
     warning: Clients that do not send the password lose access at once.
     job: Ask for a password in Redis
     choose_first: true
   ```

2. Add a pass, a fail and an unknown case to `tests/checks/cases.yaml`.
3. Give the check a `job`, a short instruction that fits one resource or fifty. Set `choose_first: true` when the change can stop something that works today. A test asks for both.
4. If one Terraform setting makes the change, name it under `terraform`, and run `tools/verify_terraform.py`.
5. Run `uv run python tools/verify_schema.py`. It compares your fields and values with Google's own API descriptions. If something cannot be verified, set `verified: false` and say why in `unverified_because`.
6. Run `uv run python tools/list_checks.py` to update `docs/checks.md`.

Think hard about `missing`. Google leaves out `false`, `0` and empty fields, so a missing field is an answer, and the wrong choice makes a wrong PASS.

When one field is not enough, write a function in `src/gcpguard/checks/functions/`. It returns `Seen(True)`, `Seen(False)`, or `Seen(None)` when the data cannot answer.

## Rules that are never broken

- No PASS without complete evidence. Pass the evidence of everything you read into the result.
- No writing to Google Cloud, in any form.
- Never decide by the words of an error message. Use Google's reason, then the type.
- Never guess a field name, an enum value or a permission. Verify it, or mark it.
- Text from Google Cloud is hostile. Show it with `Say` in the terminal, `Text` in the PDF, and `quote` in commands.
- CIS controls are named by number only. Their text is not ours to copy.

## Pull requests

One topic each, with a test that fails without your change. Say what you ran.

## The logo

Its shape lives in `src/gcpguard/mark.py`, for the reports and for the pictures. After a change, run `uv run --with fonttools python tools/brand.py docs/brand`.

## Pictures

`uv run python tools/demo_files.py docs/images docs/sample-report` makes the pictures, the sample report and the example that comes with gcpguard. `uv run python tools/demo_movie.py docs/images/demo.gif path/to/chrome` makes the film of the README. All data in them is invented.

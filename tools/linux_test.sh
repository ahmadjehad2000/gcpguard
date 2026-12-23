#!/usr/bin/env bash
# Run the test suite in a local Linux from a Windows checkout:
#   wsl -d Debian -- bash tools/linux_test.sh [pytest arguments]
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
src="$(cd "$(dirname "$0")/.." && pwd)"
work="$HOME/.cache/gcpguard-linux"
mkdir -p "$work"
# Copy to the Linux disk: file locks and permissions behave differently under /mnt/c.
find "$work" -mindepth 1 -maxdepth 1 ! -name .venv -exec rm -rf {} +
tar -C "$src" --exclude=.venv --exclude=.git --exclude=.tools --exclude=.hypothesis --exclude='.*_cache' -cf - . | tar -C "$work" -xf -
cd "$work"
export PYTHONWARNDEFAULTENCODING=1  # as strict as the tests on GitHub
uv sync --locked --quiet
uv run --locked pytest -n 2 "$@"

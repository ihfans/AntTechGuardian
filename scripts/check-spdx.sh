#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Fails if a tracked or new Go source file lacks an SPDX license header
# within its first three lines.
set -euo pipefail
cd "$(dirname "$0")/.."

missing=0
while IFS= read -r -d '' f; do
  if ! head -n 3 "$f" | grep -q 'SPDX-License-Identifier:'; then
    echo "missing SPDX header: $f" >&2
    missing=1
  fi
done < <(find . -name '*.go' -not -path './.worktrees/*' -not -path './vendor/*' -not -path './.git/*' -print0)

exit "$missing"

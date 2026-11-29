#!/usr/bin/env bash
# traceability-check.sh — refuses stale citations in TRACEABILITY.md.
#
# The matrix cites module file paths and test function names in backticks.
# Those citations rot silently when code moves or a test is renamed: the
# matrix still reads confidently while its evidence links point nowhere.
# This gate re-resolves every backticked path and every backticked Test*/Fuzz*
# name against the live tree and exits non-zero, listing each stale citation.
# Citations beginning with 04-projects/ resolve against the vault root;
# everything else resolves against the burrow module root (the directory
# above scripts/).
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
module_dir=$(dirname "$script_dir")
vault_root=$(cd "$module_dir/../.." && pwd)
spec="$vault_root/04-projects/burrow-specs/TRACEABILITY.md"

if [ ! -f "$spec" ]; then
	echo "traceability-check: missing $spec" >&2
	exit 1
fi

stale=0

# File citations: backticked spans shaped like a repo file path.
while IFS= read -r p; do
	case "$p" in
	04-projects/*) target="$vault_root/$p" ;;
	*) target="$module_dir/$p" ;;
	esac
	if [ ! -e "$target" ]; then
		echo "stale path citation: $p" >&2
		stale=1
	fi
done < <(grep -oE '`[^`]+`' "$spec" | tr -d '`' | sort -u |
	grep -E '^([A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(go|sh|md)$|^Makefile$' || true)

# Test citations: backticked spans named like a Go test, each of which must
# exist as a func in some *_test.go in the module.
while IFS= read -r f; do
	if ! grep -rqE "^func $f\(" --include='*_test.go' --exclude-dir=.git "$module_dir"; then
		echo "stale test citation: $f" >&2
		stale=1
	fi
done < <(grep -oE '`[^`]+`' "$spec" | tr -d '`' | sort -u |
	grep -E '^(Test|Fuzz)[A-Za-z0-9_]+$' || true)

if [ "$stale" -ne 0 ]; then
	echo "traceability-check: FAIL (stale citations listed above)" >&2
	exit 1
fi
echo "traceability-check: OK"

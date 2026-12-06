#!/usr/bin/env python3
# traceability-check.py — refuses stale citations in TRACEABILITY.md.
#
# The matrix cites module file paths and test function names in backticks.
# Those citations rot silently when code moves or a test is renamed: the
# matrix still reads confidently while its evidence links point nowhere.
# This gate re-resolves every backticked path and every backticked Test*/Fuzz*
# name against the live tree and exits non-zero, listing each stale citation.
# Citations beginning with 04-projects/ resolve against the vault root;
# everything else resolves against the burrow module root (the directory
# above scripts/).
#
# Scope honesty: this is a grep-level existence check, not a semantic proof.
# It proves that a cited file exists and that a cited test function exists in
# the package directory of the row's implemented-in file. It does NOT prove
# that a test asserts what the row claims — that is a human review, not a
# grep. Rows tagged #manual are honestly unverified by this gate.
#
# Two tiers of row, by design:
#   - NAMED_COVER_ROWS (the six rows closed by ruling D4) must carry a NAMED
#     covering test: at least one backticked Test*/Fuzz* function, existing in
#     the package directory of one of the row's implemented-in files. A row
#     whose only evidence is a dash or a file-level pointer is a failure for
#     these rows, and deleting or renaming one of their mapped tests reddens
#     the gate — as does deleting the row itself, which once passed silently.
#   - Every other row keeps the documented existence-only fallback: a
#     file-level witness, a gate command, a doc path, or #manual is accepted,
#     and any test it does name must exist.
# The implemented-in span is parsed to its closing `_` even when trailing
# annotations (mutation-witness notes) follow it, and its file citations are
# scanned as path-shaped tokens rather than by backtick pairing, so a doubled
# or dropped backtick (the SPEC-AA row) cannot silently drop a file from the
# existence check.
import os, re, sys

# The six rows closed by ruling D4 (per-row test-or-rescope): each must cite a
# NAMED covering test that exists in the package directory of one of the row's
# implemented-in files. Keep this list in sync with those rows; a row leaves
# the list only when the matrix is restructured.
NAMED_COVER_ROWS = {"D6", "G3", "G4", "T6", "U4", "Y7"}

script_dir = os.path.dirname(os.path.abspath(__file__))
module_dir = os.path.dirname(script_dir)
vault_root = os.path.dirname(os.path.dirname(module_dir))
spec = os.path.join(vault_root, "04-projects", "burrow-specs", "TRACEABILITY.md")

print("traceability-check: grep-level existence check — proves cited files exist and cited tests exist in the cited package; does NOT prove a test asserts its row's claim (human review). Rows tagged #manual are unverified by this gate. Named-cover rows (a mapped covering test is required): " + ", ".join(sorted(NAMED_COVER_ROWS)) + ".")

if not os.path.isfile(spec):
    print(f"traceability-check: missing {spec}", file=sys.stderr)
    sys.exit(1)

text = open(spec).read()
stale = 0

# File citations: backticked spans shaped like a repo file path, and
# `path.go (file-level)` witness citations. Spans are extracted per line:
# a span crossing a newline means an unbalanced backtick, which shifts
# every later citation and silently vacuums this whole leg, so an odd
# backtick count on any line is itself a gate failure.
path_re = re.compile(r"^([A-Za-z0-9_.-]+/)*[A-Za-z0-9_.@-]+\.(?:go|sh|md|service|yml|yaml)$|^Makefile$")
file_level_re = re.compile(r"^(.*?) \(file-level\)$")
for lineno, line in enumerate(text.splitlines(), 1):
    if line.count("`") % 2:
        print(f"unbalanced backticks on line {lineno} (shifts every later citation)", file=sys.stderr)
        stale = 1
    for p in sorted(set(re.findall(r"`([^`\n]+)`", line))):
        m = file_level_re.match(p)
        if m:
            p = m.group(1)
        if not path_re.match(p):
            continue
        target = os.path.join(vault_root, p) if p.startswith("04-projects/") else os.path.join(module_dir, p)
        if not os.path.exists(target):
            print(f"stale path citation: {p}", file=sys.stderr)
            stale = 1

# Test citations: per row, the named tests must exist in the package directory
# of the row's implemented-in file (or, for rows with no implemented-in,
# anywhere in the module). The implemented-in files themselves are existence-
# checked here too, token-scanned from the italic span, so a file the row
# names cannot hide behind a broken backtick pairing.
impl_re = re.compile(r"_implemented in:\s*(.*?)_(?=[^A-Za-z0-9_.]|$)")
# The italic span closes at its own `_`, whatever follows it: rows may append
# "— mutation witnesses: …" after the close; requiring the close to sit
# against the cell pipe used to lose those rows' implemented-in files and
# downgrade their test checks to a module-wide search.
impl_token_re = re.compile(
    r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.@-]+\.(?:go|sh|md|service|yml|yaml)|Makefile"
)
for line in text.splitlines():
    if not line.startswith("|"):
        continue
    m = impl_re.search(line)
    impl_tokens = []
    if m:
        impl_tokens = impl_token_re.findall(m.group(1).replace("`", ""))
    for f in impl_tokens:
        target = os.path.join(vault_root, f) if f.startswith("04-projects/") else os.path.join(module_dir, f)
        if not os.path.exists(target):
            print(f"stale path citation: {f}", file=sys.stderr)
            stale = 1
    tests = sorted(set(re.findall(r"`((?:Test|Fuzz)[A-Za-z0-9_]+)`", line)))
    if not tests:
        continue
    impl = [f for f in impl_tokens if not f.startswith("04-projects/")]
    for t in tests:
        found = False
        if impl:
            for f in impl:
                pkgdir = os.path.join(module_dir, os.path.dirname(f))
                if os.path.isdir(pkgdir):
                    for fname in os.listdir(pkgdir):
                        if fname.endswith("_test.go"):
                            src = open(os.path.join(pkgdir, fname)).read()
                            if re.search(rf"^func {re.escape(t)}\(", src, re.M):
                                found = True
                                break
                    if found:
                        break
            if not found:
                print(f"stale test citation: {t} (not in the package of any implemented-in file in the row)", file=sys.stderr)
                stale = 1
        else:
            found = False
            for root, dirs, files in os.walk(module_dir):
                if ".git" in root:
                    continue
                for fname in files:
                    if fname.endswith("_test.go"):
                        src = open(os.path.join(root, fname)).read()
                        if re.search(rf"^func {re.escape(t)}\(", src, re.M):
                            found = True
                            break
                    if found:
                        break
                if found:
                    break
            if not found:
                print(f"stale test citation: {t}", file=sys.stderr)
                stale = 1

# Named-cover rows: the six mapped rows must carry at least one named test
# citation (the loop above already proved any cited test exists in the right
# package). A dash marker or a file-level-only cell does not count for these
# rows; deleting or renaming their mapped test reddens this gate.
row_key_re = re.compile(r"^\|\s*\[([A-Za-z0-9_-]+)\]\(")
seen_named = set()
for line in text.splitlines():
    m = row_key_re.match(line)
    if not m or m.group(1) not in NAMED_COVER_ROWS:
        continue
    row_id = m.group(1)
    seen_named.add(row_id)
    # Second table column = the covered-by cell (criterion cell contains no pipe).
    cell = line.split("|", 2)[2]
    if re.match(r"\s*—", cell):
        print(f"named-cover row {row_id}: empty (dash) — a named covering test is required", file=sys.stderr)
        stale = 1
    elif not re.findall(r"`(?:Test|Fuzz)[A-Za-z0-9_]+`", cell):
        print(f"named-cover row {row_id}: no named covering test — a named Test*/Fuzz* citation is required", file=sys.stderr)
        stale = 1

# A named-cover row that is gone entirely passed this gate silently: the loop
# above only ever sees rows that are present. Every mapped row must exist.
for row_id in sorted(NAMED_COVER_ROWS - seen_named):
    print(f"named-cover row {row_id}: missing from the matrix — the row and its named covering test are required", file=sys.stderr)
    stale = 1

if stale:
    print("traceability-check: FAIL (stale citations listed above)", file=sys.stderr)
    sys.exit(1)
print("traceability-check: OK")

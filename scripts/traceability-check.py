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
import os, re, sys

script_dir = os.path.dirname(os.path.abspath(__file__))
module_dir = os.path.dirname(script_dir)
vault_root = os.path.dirname(os.path.dirname(module_dir))
spec = os.path.join(vault_root, "04-projects", "burrow-specs", "TRACEABILITY.md")

print("traceability-check: grep-level existence check — proves cited files exist and cited tests exist in the cited package; does NOT prove a test asserts its row's claim (human review). Rows tagged #manual are unverified by this gate.")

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
# anywhere in the module).
for line in text.splitlines():
    if not line.startswith("|"):
        continue
    tests = sorted(set(re.findall(r"`((?:Test|Fuzz)[A-Za-z0-9_]+)`", line)))
    if not tests:
        continue
    m = re.search(r"_implemented in:\s*(.*?)_\s*\|", line)
    impl = []
    if m:
        impl = re.findall(r"`([^`]+)`", m.group(1))
    impl = [f for f in impl if not f.startswith("04-projects/")]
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

if stale:
    print("traceability-check: FAIL (stale citations listed above)", file=sys.stderr)
    sys.exit(1)
print("traceability-check: OK")

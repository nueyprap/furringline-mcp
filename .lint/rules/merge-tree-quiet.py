"""Probe a merge with `git merge-tree --write-tree` and no `--quiet`.

On Apple Git-155 `--quiet` exits 0 even when the merge conflicts, so the probe says "clean" and a broken merge starts.

Catches:
- a shell `if` that probes a merge with merge-tree and adds the quiet flag on the same line, such as
  `if git ... --write-tree --quiet HEAD origin/main; then` (hit/probe.sh)
- the same as argv words on one line (hit/probe.py)

Does not see:
- the flag on a later line of the same call, such as a shell line continued with a backslash or an argv list
  split over lines; the rule reads one line at a time.
- the flag after a `)` or `]` inside the same command, such as a helper call among the arguments; the rule stops
  reading the command there.
- the flag held in a shell variable or a Python list built on another line and passed in by name.
- a command inside a string, which is as often a message about it.
- comment lines, and files under `tests/` and `fixtures/`, are skipped on purpose.
"""
import re

ID = "merge-tree-quiet"
LESSON = "lessons/2026-10-24-probe-a-merge-without-quiet-and-always-abort-your-own-merge.md"
SUMMARY = "Never probe a merge with git merge-tree --quiet; it exits 0 on a conflict on Apple git"
GLOBS = ["*.py", "*.sh", "*.bash", "*.mjs", "*.js", "*.ts"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

SHELL = re.compile(r"(^|[;&|(!]|\b(if|then|do|else|elif|while|until))\s*git\s+(-C\s+\S+\s+)?merge-tree\b[^;&|)]*--quiet\b")
ARGV = re.compile(r"[\"']merge-tree[\"'][^\])]*[\"']--quiet[\"']")
COMMENT = re.compile(r"^\s*(#|//|\*)")


def check(path, text):
    pattern = SHELL if path.endswith((".sh", ".bash")) else ARGV
    return [(n, "`git merge-tree --quiet` exits 0 on a conflicting merge (Apple Git-155); drop --quiet and test the exit code")
            for n, line in enumerate(text.splitlines(), 1) if pattern.search(line) and not COMMENT.match(line)]

"""Run `claude plugin test` through the one-run-per-Mac wrapper, never directly.

Each run starts about 8 heavy children; several at once took the mini to a load of 290.

Catches:
- a bare `claude plugin test`, with or without a path, where a shell command starts, also after `if` (hit/run.sh)
- a quoted command with a path, or its argv words on one line (hit/run.py)

Does not see:
- the command run through a full path or a wrapper of its own, such as `/usr/local/bin/claude plugin test ./x`
  or `npx claude plugin test ./x`, or built from a variable.
- a quoted command with no path or flag after `test`, which is as often a message, such as
  `subprocess.run("claude plugin test", shell=True)`.
- a line that also names `plugin-test`, `run-heavy` or `lockf` anywhere is taken as wrapped, even when the run
  itself is not.
- comment lines, tests, evals and fixtures are skipped on purpose.
"""
import re

ID = "no-direct-plugin-test"
LESSON = "lessons/2026-10-22-one-plugin-test-run-per-mac.md"
SUMMARY = "Run plugin tests through tools/plugin-test or spread-load run-heavy, not bare claude plugin test"
GLOBS = ["*.py", "*.sh", "*.bash", "*.mjs", "*.js", "*.ts", "automation-templates/*.toml", "package.json",
         "**/package.json"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**", "**/evals/**", "tools/plugin-test",
           "**/tools/plugin-test"]

# A command, not prose or a label: where a shell command starts, a quoted command with a path or flag, or an argv list.
SHELL = re.compile(r"(^|[;&|(!]|\b(if|then|do|else))\s*claude\s+plugin\s+test(?![\w-])")
COMMAND = re.compile(r"([\"']|[;&|(])\s*claude\s+plugin\s+test\s+([-.$]|\S*/)"
                     r"|[\"']claude[\"']\s*,\s*[\"']plugin[\"']\s*,\s*[\"']test[\"']")
WRAPPED = re.compile(r"plugin-test|run-heavy|lockf")
COMMENT = re.compile(r"^\s*(#|//|\*)")


def check(path, text):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if COMMENT.match(line) or WRAPPED.search(line):
            continue
        if COMMAND.search(line) or path.endswith((".sh", ".bash")) and SHELL.search(line):
            out.append((n, "runs `claude plugin test` directly; use tools/plugin-test (one run per Mac) or spread-load run-heavy"))
    return out

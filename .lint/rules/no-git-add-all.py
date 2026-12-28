"""Stage named files, never `git add -A`, in routines and cloud scripts.

A fresh cloud clone can start with someone else's staged deletions; `git add -A` commits them unread.

Catches:
- `git add -A`, `--all` or `.` in a shell line, with or without `git -C <dir>` (hit/save.sh, hit/later.sh)
- `git add -A` in a routine's prompt, as in `then git add -A the files you changed`
  (hit/automation-templates/refresh.toml)
- Python's argv form: `"git", "add", "-A"` (hit/save.py)

Does not see:
- a command built at run time, `git add -u` or `git commit -a`, or `git -C <dir>` as argv words
- a shell command inside a Python string
- on purpose: an add in the 20 lines after a script's own `git init`, `git clone` or `git worktree add` (in a prompt or a
  skill page, in the 5 lines after `git init`), as that folder holds only what the script wrote
- on purpose: `scratch/` folders, whose scripts work in a throwaway repository
- on purpose: `-A` with a path after it, a line that says never or not (or avoid, no, without, instead of), a comment,
  and tests and evals, which make a repository of their own
"""
import re

ID = "no-git-add-all"
LESSON = "lessons/2026-10-05-check-staged-changes-in-a-fresh-cloud-clone.md"
SUMMARY = "Stage named files, never git add -A, in routines and cloud scripts"
GLOBS = ["*.py", "*.sh", "*.bash", "automation-templates/*.toml", "**/SKILL.md"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/test-*.sh", "**/evals/**", "**/eval_*.py",
           "**/skill-eval/**", "**/scratch/**"]

GIT = r"\bgit\s+(-C\s+\S+\s+)?add\s+(-A|--all|\.)(\s+\.)?"
SHELL = re.compile(GIT + r"(?=[\"'`)]|\s*($|[;&|)#]|\d?>))")
PROSE = re.compile(GIT + r"(?=[\s\"'`;&|)]|$)(?!\s+(--\s|\S*/))")
ARGV = re.compile(r"""["']git["'],\s*["']add["'],\s*["'](-A|--all|\.)["'](?=\s*(,\s*)?(["']\.["']|\w+=|[\])]))""")
NEVER = re.compile(r"\b(never|not|don't)\b[^.]*\bgit\s|\b(avoid|no|without|instead of|rather than)\s+[\"'`]*git\s", re.I)
INIT = re.compile(r"\bgit[\"']?[\s,]+([\"']?-[cC][\"',\s]+\S+\s+)*[\"']?init\b")  # not `git commit -m init`
OWN = re.compile(r"\bgit\W{1,4}(-C\s+\S+\s+)?(clone|worktree\W{1,4}add)\b")


def check(path, text):
    lines = text.split("\n")
    if path.endswith(".py"):  # an argv list may go on over lines
        found = [text.count("\n", 0, m.start()) + 1 for m in ARGV.finditer(text)]
    else:
        pattern = SHELL if path.endswith((".sh", ".bash")) else PROSE
        found = [n for n, line in enumerate(lines, 1) if pattern.search(line) and not NEVER.search(line)]
    prose = path.endswith((".toml", ".md"))
    back = 5 if prose else 20
    return [(n, "stages everything with `git add -A`; read `git status` and add the files you changed by name")
            for n in found if (prose or not lines[n - 1].lstrip().startswith("#"))
            and not any(INIT.search(line) or not prose and OWN.search(line) for line in lines[max(n - 1 - back, 0):n])]

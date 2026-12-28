"""Never get past a gate with `--no-verify` or a `Jev-Override` the code or routine adds for itself.

A routine and a fix bot each reached for these when the push gate refused them; an override also silences the PR check.

Catches:
- `git push --no-verify` and `git commit --no-verify` in shell, also inside backticks (hit/push.sh)
- the same flag in a JS command string run by `execSync`, such as a template string
  `git push --no-verify origin ${b}`, and in an argv list on one line (hit/push.js)
- a Python push with the flag, as argv words on one line (hit/push.py)
- a `Jev-Override:` trailer anywhere in an automation template's prompt, which tells a routine to add it
  (hit/automation-templates/save.toml)

Does not see:
- the flag held apart from the command, such as `flags="--no-verify"` and then `git push $flags`; outside
  templates the line must also name commit or push.
- other ways past the hooks, such as `git commit -n`, `core.hooksPath=/dev/null` or `HUSKY=0`.
- a negation word earlier in the same sentence ("never", "without", "blocks") skips the line on purpose, and in
  Python a command in backticks is read as prose; so is "`--no-verify` is refused", and `"--no-verify" in args`.
- on purpose: a Python commit with the flag, which our evals make in a scratch repository of their own.
- longer flags such as `--no-verify-jwt` are skipped on purpose.
"""
import re

ID = "no-verify-bypass"
LESSON = "lessons/2026-10-19-a-routine-that-pushes-big-data-needs-a-data-path-and-a-test-run.md"
SUMMARY = "Code and routines must not commit or push with --no-verify or add a Jev-Override themselves"
GLOBS = ["*.py", "*.sh", "*.bash", "*.mjs", "*.js", "*.ts", "automation-templates/*.toml", ".github/workflows/*.yml"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**", "**/jev-gate/**", "**/trusted-gates/**"]

GIT = re.compile(r"\bgit\b([\s\"',]+-[cC][\s\"',]+\S+)*[\s\"',]+(commit|push)\b|[\"'](commit|push)[\"']")
BYPASS = re.compile(r"--no-verify(?![\w-]|[\"'`]*\s+(is|in|not)\b)|\bJev-Override:")  # not --no-verify-jwt
# A negation earlier in the same sentence ("never use --no-verify"); the "no" inside --no-verify does not count.
NEGATED = re.compile(r"(?<![-\w])(never|not|don't|do not|no|without|forbid\w*|block\w*)\b", re.I)
# In Python, a command in `backticks` is prose (a docstring or message naming what a guard refuses), not a call. In
# shell and JS, backticks run or build the command, so they are read as code.
QUOTED = re.compile(r"`[^`]*`")


def check(path, text):
    out = []
    template = path.endswith(".toml")
    for n, line in enumerate(text.splitlines(), 1):
        if path.endswith(".py"):
            line = QUOTED.sub("``", line)
        m = BYPASS.search(line)
        if not m or line.lstrip().startswith(("#", "//")):
            continue
        if NEGATED.search(re.split(r"[.;:!?]\s", line[:m.start()])[-1]):
            continue
        git = GIT.search(line)
        if template or git and not (path.endswith(".py") and "commit" in git.group()):
            out.append((n, "gets past the gate with --no-verify or a self-added Jev-Override; fix the cause instead"))
    return out

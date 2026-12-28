"""Link a second Claude login folder to the first; never copy ~/.claude whole.

A copied folder carries another account's sign-in and caches, and its settings drift the next time an installer runs.

Catches:
- a shell line that runs `cp -R` or `rsync -a` on `~/.claude` itself (hit/setup.sh)
- `shutil.copytree(Path.home() / ".claude", ...)` (hit/setup.py)

Does not see:
- the folder's path spelled another way or held in a name, or a copy of its contents (`~/.claude/*`)
- on purpose: a folder inside it, such as `~/.claude/skills`
"""
import re

ID = "no-copy-claude-dir"
LESSON = "lessons/2026-10-24-link-a-second-claude-login-folder-never-copy-it.md"
SUMMARY = "Never copy ~/.claude whole; link the shared parts with account-mirror"
GLOBS = ["*.py", "*.sh", "*.bash"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py"]

SHELL = re.compile(r"(^|[;&|(!]|\b(if|then|do|else))\s*(cp(\s+-\S+)*\s+-\w*[aRr]\w*(\s+-\S+)*|ditto|rsync(\s+-\S+)+)\s+"
                   r"[\"']?(~|\$HOME|\$\{HOME\})[\"']?/\.claude/?[\"']?\s")
PYTHON = re.compile(r"copytree\(\s*(pathlib\.)?Path\.home\(\)\s*/\s*[\"']\.claude[\"']\s*,")


def check(path, text):
    lines = text.split("\n")
    if path.endswith(".py"):  # the call may go on over lines
        found = [text.count("\n", 0, m.start()) + 1 for m in PYTHON.finditer(text)]
    else:
        found = [n for n, line in enumerate(lines, 1) if SHELL.search(line)]
    return [(n, "copies the whole ~/.claude folder; link the shared parts (account-mirror) and keep sign-in apart")
            for n in found if not lines[n - 1].lstrip().startswith("#")]

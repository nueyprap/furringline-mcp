"""Put the worktree or scratch folder of a headless `claude -p` edit run outside ~/.claude.

Claude Code treats files under ~/.claude as sensitive and silently refused the simplify check's edit, so the check
passed for the wrong reason.

Catches:
- A work folder under ~/.claude, such as `~/.claude/checks/work`, in a file that runs `claude -p` with
  `--permission-mode acceptEdits` or `bypassPermissions` (hit/check.py, hit/fix.sh)

Does not see:
- A folder built from a variable or on other lines, such as `CLAUDE_DIR / name`, or one with another name than
  work, worktrees, wt, scratch or tmp (such as `~/.claude/jobs/j-1`).
- A file that starts the run in another file: this file must hold both `-p` or `--print` and an edit mode.
- A run that allows edits another way, such as `--allowedTools Edit` or a permission mode held in a variable.
- on purpose: a `.claude/worktrees` that is not in the home folder, and prose in a docstring
"""
import re

ID = "headless-edit-outside-dot-claude"
LESSON = "lessons/2026-10-22-keep-headless-edit-runs-out-of-dot-claude.md"
SUMMARY = "A claude -p run that edits files works in a folder outside ~/.claude (edits there are refused silently)"
GLOBS = ["*.py", "*.sh", "*.bash"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

# The file starts a headless claude that may edit: -p/--print with an edit permission mode.
HEADLESS = re.compile(r"[\"'\s](-p|--print)[\"'\s]")
EDITS = re.compile(r"acceptEdits|bypassPermissions")
# A work folder under ~/.claude: ~/.claude/<x>/work, worktrees, wt, scratch or tmp.
UNDER = re.compile(r"\.claude[\"']?\s*(/|,)\s*[\"']?([\w.-]+[\"']?\s*(/|,)\s*[\"']?)*(work|worktrees?|wt|scratch|tmp)(?![\w.-])")
HOME = re.compile(r"~|home|/Users/", re.I)
QUOTED = re.compile(r"[\"'][^\"'\s]*\.claude")
MSG = "a headless claude edit run works under ~/.claude, where edits are refused; use ~/Library/Caches/<tool>"


def check(path, text):
    if not (HEADLESS.search(text) and EDITS.search(text) and "claude" in text):
        return []
    return [(n, MSG) for n, line in enumerate(text.splitlines(), 1)
            if UNDER.search(line) and HOME.search(line) and not line.lstrip().startswith("#")
            and (not path.endswith(".py") or QUOTED.search(line))]

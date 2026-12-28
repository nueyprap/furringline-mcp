"""Create a new personal repository with the personal `gh` login, not the GitHub App.

An app installation token cannot create a repository under a personal account ("Resource not accessible by integration").

Catches:
- `gh-app-token run -- gh repo create ...` on one line (hit/make.sh)

Does not see:
- The two on different lines: a line break with a trailing backslash, or a token exported first
  (`export GH_TOKEN=$(gh-app-token ...)`) and `gh repo create` run later.
- A repo made through the API with the app token, such as `gh api user/repos -X POST`.
- on purpose: a comment, and outside shell a line that says never, cannot or fails.
- A command built at run time, such as `gh "$cmd" create`.
"""
import re

ID = "gh-app-token-repo-create"
LESSON = "lessons/2026-10-19-create-new-repos-with-the-personal-gh-login.md"
SUMMARY = "gh repo create needs the personal gh login; the GitHub App token cannot create a personal repo"
GLOBS = ["*.py", "*.sh", "*.bash", "automation-templates/*.toml", "**/SKILL.md", "SKILL.md"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

PATTERN = re.compile(r"gh-app-token\b[^;&|`]*\bgh\b[\s\"',]+repo[\s\"',]+create\b")
NEVER = re.compile(r"\b(never|not|cannot|can't|don't|fail\w*|refus\w*)\b", re.I)


def check(path, text):
    return [(n, "the GitHub App cannot create a personal repo; run `gh repo create` with the personal login, then use the app")
            for n, line in enumerate(text.splitlines(), 1) if PATTERN.search(line) and not line.lstrip().startswith("#")
            and (path.endswith((".sh", ".bash")) or not NEVER.search(line))]

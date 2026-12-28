"""Land work with agent-merge: no hand merge, no --admin, no push to main.

Three pull requests merged unchecked while Actions could not run, and one merged 2 seconds after its checks started.

Catches:
- a shell line that runs `gh pr merge` with no `--auto` (hit/land.sh)
- a shell line that runs `git push origin main` or `HEAD:main` (hit/land.sh)
- the same two as Python argv words (hit/land.py)

Does not see:
- a command behind another word, such as `gh-app-token run -- gh pr merge 12` or `GH_TOKEN=x gh pr merge 12`
- a merge or push built from variables, a bare `git push` on main, a merge through the GitHub API
- a command inside a longer string, which is as often a message about the wrong move
- on purpose: a push in a file that makes the bare repository it pushes to (`git init --bare`), as a drill does
- on purpose: `probe/`, `proof/` and `scratch/` folders, whose drills push to a throwaway repository another file may make
- on purpose: agent-merge and the Night Shift gate, the two paths that wait for the checks first, and tests
"""
import re

ID = "no-manual-merge"
LESSON = "lessons/2026-10-18-wait-for-checks-before-merging.md"
SUMMARY = "Land work with agent-merge; never gh pr merge by hand or a push to main"
GLOBS = ["*.py", "*.sh", "*.bash"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/test-*.sh", "**/test_*.sh", "**/evals/**", "**/eval_*.py",
           "**/agent-merge/**", "**/night-shift/merge.py", ".night-shift/merge.py",
           "**/probe/**", "**/proof/**", "**/scratch/**"]

START = r"(^|[;&|(!]|\b(if|elif|while|until|then|do|else))\s*"  # where a shell command starts
SHELL = [
    (re.compile(START + r"gh\s+pr\s+merge\b(?!.*--(disable-)?auto\b)"), "merges a pull request by hand; land it with agent-merge"),
    (re.compile(START + r"git\s+(-C\s+\S+\s+)?push\s+(-\S+\s+)*origin\s+(HEAD:)?(refs/heads/)?(main|master)(?=[\s;&|)]|$)"),
     "pushes straight to the default branch; push a branch and run agent-merge"),
]
ARGV = [
    (re.compile(r"""["']gh["'],\s*["']pr["'],\s*["']merge["'](?!(.*|[^\]]*)["']--(disable-)?auto["'])"""), SHELL[0][1]),
    (re.compile(r"""["']push["'],\s*(["']-[^"']+["'],\s*)*["']origin["'],\s*["'](HEAD:)?(refs/heads/)?(main|master)["']"""),
     SHELL[1][1]),
]

OWN_ORIGIN = re.compile(r"\binit\b.*--bare\b")


def whole(lines, n):
    """Line n and, after a closing backslash, the lines its command goes on over."""
    said = lines[n]
    while said.endswith("\\") and n + 1 < len(lines):
        n += 1
        said = said[:-1] + lines[n]
    return said


def check(path, text):
    lines = text.split("\n")
    own = OWN_ORIGIN.search(text)
    if path.endswith(".py"):
        found = [(text.count("\n", 0, m.start()), why) for pattern, why in ARGV for m in pattern.finditer(text)]
    else:
        found = [(n, why) for n, line in enumerate(lines) for pattern, why in SHELL
                 if pattern.search(line) and pattern.search(whole(lines, n))]
    return [(n + 1, why) for n, why in sorted(found) if not lines[n].lstrip().startswith("#")
            and not (own and why == SHELL[1][1])]

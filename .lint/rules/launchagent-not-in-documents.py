"""A LaunchAgent never runs a script kept under ~/Documents.

Documents is a protected folder: launchd could not even start the script (exit 126).

Catches:
- A plist whose program list runs a script under `/Users/<name>/Documents/`, such as
  `<string>/Users/someone/Documents/nuey-skills/scripts/job/job.py</string>` (hit/com.example.job.plist)
- The same as the plist's one `Program` (hit/com.example.tool.plist)
- A `ProgramArguments` list written in Python or shell that names a path under ~/Documents (hit/install.py, hit/install.sh)

Does not see:
- In Python and shell, a Documents path more than 8 lines after the program list key or after the first `]` there, or
  one set in a variable earlier in the file.
- on purpose: a folder given to the option before it, such as `--repo` and then `/Users/<name>/Documents/nuey-skills`
- A path written another way, such as `os.path.join(HOME, "Documents", name)` or `$REPO/scripts/job.py`.
- A program outside Documents that then runs a script kept there, such as a launcher that reads the path from config.
"""
# login-item: allow lint rule source, only pattern text
import re

ID = "launchagent-not-in-documents"
LESSON = "lessons/2026-10-18-run-mac-background-jobs-through-a-signed-app.md"
SUMMARY = "LaunchAgents run copies in ~/.local/bin, never a script under ~/Documents (launchd exits 126)"
GLOBS = ["*.plist", "*.plist.template", "*.py", "*.sh"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

DOCUMENTS = re.compile(r"~/Documents/|/Users/[^/\s<\"']+/Documents/|\$HOME/Documents/|"
                       r"home\(\)\s*/\s*[\"']Documents[\"']|expanduser\([\"']~/Documents")

NEAR = 8  # lines from a ProgramArguments in Python or shell that hold its items; its list may never close
ITEMS = re.compile(r"<key>Program</key>\s*<string>[^<]*|ProgramArguments[\"'\]]*.*?(?:\]|</array>|\Z)", re.S)
OPTION = re.compile(r"--[\w-]+(=|</string>\s*<string>|[\"'],\s*[\w.(]*[\"']?)$")  # the option a path belongs to


def check(path, text):
    lines = text.split("\n")
    near = len(lines) if path.endswith((".plist", ".plist.template")) else NEAR
    out = []
    for m in ITEMS.finditer(text):
        for d in DOCUMENTS.finditer(m.group()):
            before = m.group()[:d.start()]
            n = text.count("\n", 0, m.start()) + before.count("\n")
            if before.count("\n") < near and not OPTION.search(before) and not lines[n].lstrip().startswith("#"):
                out.append((n + 1, "a LaunchAgent runs a program under ~/Documents, which launchd cannot start; install a copy "
                                   "to ~/.local/bin and run that"))
    return out

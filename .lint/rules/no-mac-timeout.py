"""Do not use `timeout N` in shell that runs on a Mac: macOS has no `timeout` command.

A `timeout 8 op whoami` probe "did not answer" only because the command did not exist.

Catches:
- `timeout N` where a shell command starts: at the start of a line, after `if`, `!`, `&&` or `|`, or in `$(...)`,
  such as `if timeout 8 op whoami >/dev/null 2>&1; then` (hit/probe.sh)

Does not see:
- a flag between `timeout` and its number, such as `timeout -s KILL 8 cmd` or `timeout --kill-after=2 8 cmd`.
- `timeout` after another command word, such as `sudo timeout 8 cmd`, `env X=1 timeout 8 cmd` or `nohup timeout 8`.
- any `command -v timeout`, `type timeout`, `which timeout` or `gtimeout` in the file clears the whole file, even
  calls the check does not guard.
- on purpose: a file that names `systemctl`, `systemd-run`, `apt-get` or `pacman`, which runs on Linux.
- only `.sh`, `.bash` and `.command` files are read; `.github`, `ci` and `linux` folders are skipped on purpose.
"""
import re

ID = "no-mac-timeout"
LESSON = "lessons/2026-10-23-give-every-op-call-a-time-limit-and-kill-its-whole-tree.md"
SUMMARY = "macOS has no timeout command; use a Python time limit or perl alarm in Mac shell scripts"
GLOBS = ["*.sh", "*.bash", "*.command"]
EXCLUDE = ["**/tests/**", "**/fixtures/**", ".github/**", "**/ci/**", "**/linux/**"]

TIMEOUT = re.compile(r"(^|[;&|(`!]|\$\(|\b(then|do|exec|if|elif|while|until))\s*timeout\s+-?[0-9]")
ELSEWHERE = re.compile(r"command\s+-v\s+g?timeout|gtimeout|type\s+timeout|which\s+timeout"
                       r"|\b(systemctl|systemd-run|apt-get|pacman)\b")  # a file that checks for it, or runs on Linux


def check(path, text):
    if ELSEWHERE.search(text):
        return []
    return [(n, "`timeout` does not exist on macOS; bound the call another way (python subprocess timeout, perl alarm)")
            for n, line in enumerate(text.splitlines(), 1)
            if not line.lstrip().startswith("#") and TIMEOUT.search(line)]

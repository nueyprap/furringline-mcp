"""Call the screen locked only from IOConsoleLocked, never from CGSSessionScreenIsLocked alone.

CGSSessionScreenIsLocked turns Yes while the display only sleeps; a false "locked" stopped agents for nothing.

Catches:
- a file that reads `CGSSessionScreenIsLocked` and never names `IOConsoleLocked`, such as
  `'"CGSSessionScreenIsLocked" = Yes' in ioreg` (hit/locked.py)

Does not see:
- a file that names `IOConsoleLocked` anywhere, even only in a comment, while it still decides on the other flag
- the flag read through a helper in another file, or its name built from pieces
- a comment line that names the flag, on purpose
- more than the first such line in a file: it reports one finding per file
"""
ID = "screen-lock-flag"
LESSON = "lessons/2026-10-23-sleeping-display-is-not-a-locked-screen.md"
SUMMARY = "CGSSessionScreenIsLocked is set by a sleeping display; read IOConsoleLocked for a real lock"
GLOBS = ["*.py", "*.sh", "*.bash", "*.mjs", "*.js", "*.ts", "*.swift", "*.c", "*.m"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]


def check(path, text):
    if "IOConsoleLocked" in text:
        return []
    for n, line in enumerate(text.splitlines(), 1):
        if "CGSSessionScreenIsLocked" in line and not line.lstrip().startswith(("#", "//", "*")):
            return [(n, "reads CGSSessionScreenIsLocked without IOConsoleLocked; a sleeping display is not a lock")]
    return []

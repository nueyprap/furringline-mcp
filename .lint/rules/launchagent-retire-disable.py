"""Retire a LaunchAgent by unloading it and disabling its plist, never by unloading alone.

An unloaded relay came back at the next login, raced the Worker and sent alerts in the old format.

Catches:
- A function named uninstall that runs `launchctl bootout` and never moves, renames or deletes the plist, such as
  `def uninstall(label)` (hit/relay.py)

Does not see:
- A retire step in a function with another name (`stop_relay`), at module level, or in a shell script.
- A function that names rename, unlink, `replace(`, `remove(`, `launchctl disable`, `rm` or `mv` anywhere, even on
  something else such as `name.replace("-", "_")`.
- An unload done in a helper, such as `_unload(label)`, called from the retire function.
"""
import ast
import re

ID = "launchagent-retire-disable"
LESSON = "lessons/2026-10-18-retire-a-launchagent-by-disabling-its-plist.md"
SUMMARY = "A retire or uninstall step must rename the plist to .plist.disabled or move it, not only unload it"
GLOBS = ["*.py"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

RETIRE = re.compile(r"uninstall|retire|remove|disable|teardown", re.I)
UNLOAD = re.compile(r"[\"'](bootout|unload)[\"']|launchctl\s+(bootout|unload)")
GONE = re.compile(r"\.disabled|unlink|os\.remove|remove\(|rename|shutil\.move|replace\(|rmtree"
                  r"|[\"'](disable|rm|mv)[\"']|launchctl\s+disable|\b(rm|mv)\s")


def check(path, text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):  # 3.9 raises ValueError on a NUL byte
        return []
    lines = text.split("\n")
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and RETIRE.search(node.name):
            body = "\n".join(lines[node.lineno - 1:node.end_lineno])
            if UNLOAD.search(body) and not GONE.search(body):
                out.append((node.lineno, f"`{node.name}` unloads a LaunchAgent but leaves its plist; it loads again at login"))
    return out

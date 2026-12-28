"""Write lock and pid files whole (temp file, then rename), never in place.

A kill between creating and writing a lock left it empty, and every later start threw on it for hours.

Catches:
- `open(<lock path>, "w")` in a function, where the path's own text says lock, such as `open(lock_path, "w")` or
  `open(lockfile, "w")` (hit/tool.py, hit/lockfile.py)
- The same with `<path>.write_text(...)` or `.write_bytes(...)`, also for a `.pid` path (hit/pid.py)
- The same in a function that also calls `str.replace(a, b)`, which is not a rename (hit/tool.py)

Does not see:
- A path whose text does not say lock or pid, such as `open(target, "w")` where `target` holds the lock path.
- A whole function that names `os.replace`, `os.rename`, `O_EXCL`, `fcntl` or `flock`, or calls a one-argument
  `.replace()` or `.rename()`, even when its lock write is still in place.
- A write at module level, outside any function, or one with append mode or a mode held in a variable.
"""
import ast
import re

ID = "atomic-lock-write"
LESSON = "lessons/2026-10-22-a-watcher-must-not-restart-a-service-that-is-still-starting.md"
SUMMARY = "Write a lock or pid file to a temp name and rename it; an in-place write can leave it empty"
GLOBS = ["*.py"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

LOCKY = re.compile(r"(^|[^a-z])lock|\.pid\b|pid_?file", re.I)  # lock_path, .lock; not block or unlock
ATOMIC = re.compile(r"\bos\.(replace|rename|link)\b|\bO_EXCL\b|\bfcntl\b|\bflock\b|\blockf\b")  # not lockfile


def _path_move(fn):
    """A Path.replace(target) or Path.rename(target) call: one argument (str.replace takes two)."""
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("replace", "rename")
               and len(n.args) == 1 and not n.keywords for n in ast.walk(fn))


def _write_target(call):
    """The path expression of open(p, 'w'...) or p.write_text(...), else None."""
    f = call.func
    if isinstance(f, ast.Name) and f.id == "open" and call.args:
        mode = call.args[1] if len(call.args) > 1 else next((k.value for k in call.keywords if k.arg == "mode"), None)
        if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and "w" in mode.value:
            return call.args[0]
    if isinstance(f, ast.Attribute) and f.attr in ("write_text", "write_bytes"):
        return f.value
    return None


def check(path, text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):  # 3.9 raises ValueError on a NUL byte
        return []
    lines = text.split("\n")
    out = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = "\n".join(lines[fn.lineno - 1:fn.end_lineno])
        if ATOMIC.search(body) or _path_move(fn):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                target = _write_target(node)
                if target is not None and LOCKY.search(ast.unparse(target)):
                    out.append((node.lineno, "writes a lock or pid file in place; write a temp file and os.replace it"))
    return sorted(set(out))

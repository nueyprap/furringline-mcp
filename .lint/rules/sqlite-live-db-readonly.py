"""Open a live app database (Hermes state.db, TCC.db, Messages, Things) read-only or immutable.

A normal sqlite3.connect() checkpoints and deletes the live WAL; Hermes halted twice.

Catches:
- `sqlite3.connect(...)` whose own argument names a live database (hit/hermes.py)
- `sqlite3.connect(DB)` where every value this file gives `DB` names one (hit/hermes.py)

Does not see:
- on purpose: a call or a name it cannot follow in one step, such as a helper that returns the path
- `sqlite3` imported under another name, or a path that comes from config, an argument or the environment
"""
import ast
import re

ID = "sqlite-live-db-readonly"
LESSON = "lessons/2026-09-14-read-hermes-state-db-only-in-immutable-mode.md"
SUMMARY = "sqlite3.connect on a live app database needs a file: URI with immutable=1 or mode=ro"
GLOBS = ["*.py"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py"]

LIVE = re.compile(r"\.hermes/state\.db|TCC\.db|Messages/chat\.db|ThingsData-|Things Database\.thingsdatabase")
READ_ONLY = re.compile(r"immutable=1|mode=(?!rw)")


def words(node):
    """The strings in an expression as one path: `Path.home() / ".hermes" / "state.db"` is .hermes/state.db."""
    parts = [n for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    return re.sub("/+", "/", "/".join(n.value for n in sorted(parts, key=lambda n: (n.lineno, n.col_offset))))


def check(path, text):
    if "sqlite3.connect" not in text:
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    values: dict = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            values.setdefault(node.targets[0].id, []).append(words(node.value))
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "connect" and getattr(node.func.value, "id", None) == "sqlite3":
            arg = node.args[0]
            given = values.get(arg.id, [""]) if isinstance(arg, ast.Name) else [words(arg)]
            if all(LIVE.search(v) and not READ_ONLY.search(v) for v in given):
                out.append((node.lineno, "opens a live app database for writing; use sqlite3.connect(f\"file:{path}?immutable=1\", "
                                         "uri=True)"))
    return out

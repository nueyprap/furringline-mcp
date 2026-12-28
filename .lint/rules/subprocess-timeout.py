"""Give every op, claude, ssh and gh call a time limit.

An `op run` started with no limit outlived its caller; about 30 piled up and the MacBook reached a load of 700.

Catches:
- `subprocess.run(["gh", ...])` or `subprocess.call(["op-<agent>", ...])` with no `timeout=` (hit/repos.py)
- the same as a string that starts with the program, `subprocess.check_call("gh pr list", shell=True)` (hit/repos.py)
- an argv held in a name, `CMD = ["ssh", "mini", "uptime"]` then `subprocess.check_output(CMD)` (hit/repos.py)
- `subprocess.Popen(["op", ...])` in a file that never uses `op_guard` (hit/repos.py)
- a local argv name judged by its own function's value, not by a name reused in another function (hit/reuse.py)
- `from subprocess import run as invoke` then `invoke(["gh", ...])` (hit/alias.py)

Does not see:
- an argv built by a function, a comprehension, `list(...)` or `.append()`, or a shell string whose first word is
  another program (`cd x && gh ...`) or that is an f-string
- other ways to start a program: `os.system`, `asyncio.create_subprocess_exec`, `pexpect`
- a call with `**kwargs`, which counts as having a timeout
- `Popen` of `claude`, `ssh` or `gh`, or of `op` in a file that names `op_guard` anywhere
"""
import ast
import os

ID = "subprocess-timeout"
LESSON = "lessons/2026-10-23-give-every-op-call-a-time-limit-and-kill-its-whole-tree.md"
SUMMARY = "subprocess calls that run op, claude, ssh or gh need timeout=; op Popen goes through op_guard"
GLOBS = ["*.py"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

WAITS = {"run", "call", "check_output", "check_call"}
SLOW = {"op", "claude", "ssh", "gh"}


def _slow(prog):
    prog = os.path.basename(prog)
    return prog in SLOW or prog.startswith("op-")


def _first_word(node, lists):
    """The program an argv expression starts, when it is written out in this file."""
    while isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        node = node.left
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        first = node.elts[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.split():
        return node.value.split()[0]
    if isinstance(node, ast.Name) and node.id in lists:
        return _first_word(lists[node.id], {})
    return ""


def _scopes(tree):
    """{id(node): the function it sits in, or None at module level}."""
    out: dict = {}
    todo: list = [(tree, None)]
    while todo:
        node, fn = todo.pop()
        for child in ast.iter_child_nodes(node):
            out[id(child)] = fn
            todo.append((child, child if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) else fn))
    return out


def _resolve(lists, fn, name, line):
    """The argv a name holds at a call: its latest assignment above the call in the same function, else the
    module's; None when it is no list written in this file (an argument, or a name reused in another function)."""
    local = [(n, v) for n, v in lists.get((fn, name), []) if n < line]
    if local:
        return max(local, key=lambda x: x[0])[1]
    if fn is not None and any(isinstance(a, ast.arg) and a.arg == name for a in ast.walk(fn.args)):
        return None
    if fn is not None and lists.get((None, name)):
        return max(lists[(None, name)], key=lambda x: x[0])[1]
    return None


def check(path, text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):  # 3.9 raises ValueError on a NUL byte
        return []
    names = {"subprocess", "sp"}
    bare: dict = {}  # name in this file -> subprocess function (from subprocess import run as invoke)
    scope = _scopes(tree)
    lists: dict = {}  # (function or None, name) -> [(line, argv)]
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            bare.update({a.asname or a.name: a.name for a in node.names})
        elif isinstance(node, ast.Import):
            names.update(a.asname for a in node.names if a.name == "subprocess" and a.asname)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            argv = node.value if isinstance(node.value, (ast.List, ast.Tuple, ast.BinOp)) else None
            lists.setdefault((scope.get(id(node)), node.targets[0].id), []).append((node.lineno, argv))
    guarded = "op_guard" in text
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        f = node.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in names:
            fn = f.attr
        elif isinstance(f, ast.Name) and f.id in bare:
            fn = bare[f.id]
        else:
            continue
        here = {n.id: v for n in ast.walk(node.args[0]) if isinstance(n, ast.Name)
                for v in [_resolve(lists, scope.get(id(node)), n.id, node.lineno)] if v is not None}
        prog = _first_word(node.args[0], here)
        if not prog or not _slow(prog):
            continue
        if any(k.arg == "timeout" or k.arg is None for k in node.keywords):
            continue
        name = os.path.basename(prog)
        if fn in WAITS:
            out.append((node.lineno, f"`{name}` runs with no timeout=; a hung call outlives its caller"))
        elif fn == "Popen" and (name == "op" or name.startswith("op-")) and not guarded:
            out.append((node.lineno, f"`{name}` started with Popen outside op_guard; it can outlive its caller"))
    return out

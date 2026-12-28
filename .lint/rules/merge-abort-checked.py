"""Check the result of a `git merge --abort` you run to undo your own merge.

An unchecked abort failed while another process wrote a tracked file; MERGE_HEAD stayed and a half-done merge sat in the
checkout until Narathip aborted it by hand, twice.

Catches:
- a shell line that is only `git merge --abort`, with or without redirects or `|| true` (hit/sync.sh); under `set -e`
  only with `|| true` (hit/strict.sh)
- a bare Python call of the argv words "merge", "--abort" that raises nothing when it fails: no `check=True`, and no
  helper in the file that raises by itself; also such a helper told `check=False` (hit/sync.py, hit/helper.py)

Does not see:
- on purpose: an abort followed by a line that looks at MERGE_HEAD or `$?`, or one inside a longer command
- a Python result that is kept but never read
"""
import ast
import re

ID = "merge-abort-checked"
LESSON = "lessons/2026-10-24-probe-a-merge-without-quiet-and-always-abort-your-own-merge.md"
SUMMARY = "Check git merge --abort's result (retry, reset --merge, confirm MERGE_HEAD is gone)"
GLOBS = ["*.py", "*.sh", "*.bash"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/test-*.sh"]

ALONE = re.compile(r"^\s*git\s+(-C\s+\S+\s+)?merge\s+--abort(\s*[\d&]?>{1,2}\s*&?\S+)*\s*(\|\|\s*(true|:)\s*)?(#.*)?$")
SET_E = re.compile(r"^\s*set\s+-\w*e", re.M)
WHY = "the result of `git merge --abort` is not checked; if it fails the half-done merge stays (then: git reset --merge)"


def raises(fn):
    """Whether a helper raises when its command fails: by the default of its own `check`, else by what it does."""
    given = [*zip(reversed(fn.args.args), reversed(fn.args.defaults)), *zip(fn.args.kwonlyargs, fn.args.kw_defaults)]
    said = [getattr(d, "value", None) for a, d in given if a.arg == "check"]
    return said == [True] if said else any(
        isinstance(n, ast.Raise) or isinstance(n, ast.keyword) and n.arg == "check" and getattr(n.value, "value", None) is True
        for n in ast.walk(fn))


def check(path, text):
    if "--abort" not in text:
        return []
    if not path.endswith(".py"):
        lines = text.splitlines()
        stops = SET_E.search(text)
        return [(n, WHY) for n, line in enumerate(lines, 1) if ALONE.match(line) and not (stops and "||" not in line)
                and not re.search(r"MERGE_HEAD|\$\?", "".join(lines[n:n + 1]))]
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    helpers = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and raises(n)}
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            said = [n.value for a in node.value.args for n in ast.walk(a) if isinstance(n, ast.Constant)]
            if "merge" not in said or "--abort" not in said:
                continue
            func = ast.unparse(node.value.func)
            given = {k.arg: getattr(k.value, "value", None) for k in node.value.keywords}
            if given.get("check") is not True and "check_" not in func and (func not in helpers or False in given.values()):
                out.append((node.lineno, WHY))
    return out

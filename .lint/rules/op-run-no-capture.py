"""Never read a secret back from `op run` output: op masks it.

The check runner captured a token printed under `op run` and got the mask text; every call failed with 401.

Catches:
- `subprocess.check_output([...])`, or a call with `capture_output=True` or `stdout=PIPE`, of a written-out `op run ... --
  printenv <NAME>`, also through an `op-<agent>` helper (hit/token.py)

Does not see:
- on purpose: any other program under `op run`, which may print a result of its own, and `op run --no-masking`
- an argv held in a name, a shell string, or output caught in a file
"""
import ast
import os

ID = "op-run-no-capture"
LESSON = "lessons/2026-10-22-run-the-secret-consumer-under-op-run.md"
SUMMARY = "Run the secret's consumer under op run; captured op run output holds the mask, not the secret"
GLOBS = ["*.py"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py"]


def captures(call):
    return ast.unparse(call.func).endswith("check_output") or any(
        k.arg == "capture_output" and getattr(k.value, "value", None) is True
        or k.arg == "stdout" and ast.unparse(k.value).endswith("PIPE") for k in call.keywords)


def check(path, text):
    if "printenv" not in text:
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return []
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.List) and captures(node):
            argv = [getattr(e, "value", None) for e in node.args[0].elts]
            program = os.path.basename(argv[0]) if argv and isinstance(argv[0], str) else ""
            if (program == "op" or program.startswith("op-")) and "run" in argv and "--no-masking" not in argv \
                    and argv[argv.index("run"):].count("--") \
                    and argv[argv.index("--") + 1:][:1] == ["printenv"]:
                out.append((node.lineno, "reads a secret back from `op run`, which prints a mask; run its consumer under op run"))
    return out

"""A background `claude` takes its account from scripts/accounts/background.py, nowhere else.

Callers that fetched the plan token themselves billed the personal plan about $80 a day.

Catches:
- The line `op-claude run --env-file ~/.config/jobq.env` in a shell file that starts `claude` (hit/run.sh)
- A Python `subprocess.run(["claude", ...])` with no `env=` (hit/runner.py)

Does not see:
- Any file that calls `background.apply(` or `background.work_login_dir(` anywhere: it is skipped whole, even when
  another claude call in it still lacks the env.
- A Python spawn whose command is a variable or a string, such as `subprocess.run(cmd)`, `shell=True` or
  `os.system`; and any `env=` or `**kwargs` passes, even `env=os.environ`.
- on purpose: a call that asks no model, such as `claude --version` or `claude mcp list`
- A shell `claude` started by a full path or a variable, or a plan token read another way (`op read`, a sourced file).
"""
import ast
import os
import re

ID = "claude-background-account"
LESSON = "lessons/2026-10-25-plan-token-beats-the-work-login.md"
SUMMARY = "Start background claude with an env from accounts/background.py apply(), never a fetched plan token"
GLOBS = ["*.py", "*.sh", "*.bash"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**", "scripts/accounts/background.py"]

TOKEN_ENV = re.compile(r"op-claude\s+run\s+--env-file[=\s]+\S*\b(jobq|checks|heavy)\.env")
NO_MODEL = {"--version", "-v", "--help", "mcp", "plugin", "doctor", "update"}
SPAWNS = {"run", "call", "check_output", "check_call", "Popen"}
# apply() drops any plan token from the env it hands claude, so a caller that uses it may run under jobq.env.
USES_BACKGROUND = re.compile(r"\bbackground\.(apply|work_login_dir)\(|background\.py\W+sh\b")
# A shell line that starts claude (at the line start, after ; | & $( or an op-claude `--`). A file that starts no
# claude itself (an eval that only needs the Jev key from the same env file) bills no plan.
SHELL_CLAUDE = re.compile(r"(^\s*|[;|&]\s*|\$\(\s*|\s--\s+)(exec\s+)?claude\s", re.M)


def _argv0(node):
    while isinstance(node, ast.BinOp):
        node = node.left
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        first = node.elts[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return os.path.basename(first.value)
    return ""


def _spawns(tree):
    """The subprocess calls in a parsed Python file that start claude."""
    return [node for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in SPAWNS
            and node.args and isinstance(node.args[0], (ast.List, ast.BinOp)) and _argv0(node.args[0]) == "claude"
            and not any(getattr(e, "value", None) in NO_MODEL for e in getattr(node.args[0], "elts", [])[1:2])]


def check(path, text):
    if USES_BACKGROUND.search(text):
        return []
    if path.endswith(".py"):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):  # 3.9 raises ValueError on a NUL byte
            return []
        return [(node.lineno, "starts claude with the inherited environment; pass env=background.apply(...)")
                for node in _spawns(tree) if not any(k.arg in ("env", None) for k in node.keywords)]
    if not SHELL_CLAUDE.search(text):
        return []
    return [(n, "fetches the personal plan token for claude; take the account from accounts/background.py")
            for n, line in enumerate(text.splitlines(), 1)
            if TOKEN_ENV.search(line) and not line.lstrip().startswith("#")]

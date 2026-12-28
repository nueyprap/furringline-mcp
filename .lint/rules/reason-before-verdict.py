"""Ask a model for its reason before its verdict.

With the verdict first, Haiku committed to `must_wait` and then wrote a reason that said the opposite.

Catches:
- a JSON schema whose `properties` list `"verdict"` before `"reason"` (hit/judge.py)
- a prompt string whose JSON example reads `{"verdict": "pass", "reason": "..."}` (hit/judge.py)

Does not see:
- a verdict field with another name, such as `decision`, `answer` or `label`
- a schema built with `dict(...)` calls, a Pydantic model or a dataclass, whose field order it does not read
- a JSON example with a nested `{...}` between the verdict and the reason, or split over strings joined with `+`
- on purpose: a docstring, which describes a record and asks nobody
- prompts kept outside Python files (Markdown or text templates)
"""
import ast
import re

ID = "reason-before-verdict"
LESSON = "lessons/2026-10-21-ask-a-small-model-for-its-reason-before-its-verdict.md"
SUMMARY = "In a model's answer schema or JSON example, the reason field comes before the verdict"
GLOBS = ["*.py"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

REASONS = ("reason", "note", "why", "rationale", "reasoning")
# A JSON example in a prompt: {"verdict": ..., "reason": ...}
EXAMPLE = re.compile(r"\{\s*\\?[\"']verdict\\?[\"']\s*:[^{}]*?\\?[\"'](%s)\\?[\"']\s*:" % "|".join(REASONS))


def _keys(d):
    return [k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None for k in d.keys]


def _verdict_first(keys):
    if "verdict" not in keys:
        return False
    reasons = [keys.index(r) for r in REASONS if r in keys]
    return bool(reasons) and keys.index("verdict") < min(reasons)


def check(path, text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):  # 3.9 raises ValueError on a NUL byte
        return []
    docstrings = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(_keys(node), node.values):
                # a JSON schema: {"properties": {"verdict": ..., "reason": ...}}
                if k == "properties" and isinstance(v, ast.Dict) and _verdict_first(_keys(v)):
                    out.append((v.lineno, "the answer schema asks for the verdict before its reason; put the reason first"))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings \
                and EXAMPLE.search(node.value):
            out.append((node.lineno, "the prompt's JSON example puts the verdict before its reason; put the reason first"))
    return out

"""Write alert texts in the lock-screen shape: a type word first, short, plain text.

A review of 93 agent texts found alerts of 500 to 1,160 characters with raw markdown and no clear action.
imessage-send refuses a bad shape at send time; this catches the text where the code builds it.

Catches:
- A Python alert dict whose type is not broken, fixed, needs-you or done, such as `{"type": "error", ...}`
  (hit/report.py)
- A `what` over 70 characters, in a Python alert dict or a shell `imessage-send ... --what "..."` line
  (hit/report.py, hit/notify.sh)
- A `means` or `do` over 120 characters in a Python alert dict (hit/long.py)
- A `title` over 82 characters, in Python or JS (hit/long.py, hit/alert.mjs)
- Markdown such as `**bold**` in a Python `what`, `means`, `do`, `title` or `message`, a shell `--what` or a JS
  `title:` (hit/report.py, hit/markdown.py, hit/notify.sh, hit/alert.mjs)
- An older `{title, message}` alert whose title does not start with its type word and a colon, such as `Broken:`,
  in Python or JS (hit/report.py, hit/alert.mjs)

Does not see:
- Text built at run time, such as a variable or `"%s" % x`; of an f-string only the literal parts count, so a long
  value put in at run time passes.
- In shell and JS, anything but a `--what` on the `imessage-send` line and the `title:` of a `{title, message}`
  object: `--means`, `--do`, `--type`, a JS `{type, what}` body, a quoted `"title":` key and a title in backticks
  are not checked.
- A Python argv such as `["imessage-send", "--what", ...]`, and a `{type, what}` dict of another type with no `means`
  or `do`, which may be a GitHub event.
- A Python alert dict in a file that never names `/alert` or imessage, such as one sent through a helper elsewhere.
"""
import ast
import re

ID = "alert-text-shape"
LESSON = "lessons/2026-10-18-write-imessages-for-the-lock-screen.md"
SUMMARY = "Alerts to the hub or imessage-send: type broken/fixed/needs-you/done, what <= 70 chars, plain text"
GLOBS = ["*.py", "*.sh", "*.bash", "*.mjs", "*.js", "*.ts", ".github/workflows/*.yml", ".github/workflows/*.yaml"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/*.test.ts", "**/fixtures/**", "**/evals/**"]

# The limits imessage-send checks (scripts/imessage-send/imessage_send.py LIMITS).
LIMITS = {"what": 70, "means": 120, "do": 120}
# One string, split: need_first.py takes a file that holds the needs-you type as a string of its own for a sender.
TYPES = "broken fixed needs-you done".split()
# An older alert's title starts with its type as words: `Broken: `.
TITLE = re.compile("^(%s|⏳ Waiting for you): " % "|".join(t.replace("-", " ").capitalize() for t in TYPES))
MARKDOWN = re.compile(r"\*\*|`|^#|^\s*[-*]\s", re.M)
# Shell and JS: imessage-send --what "<text>" and a hub alert's literal title.
SH_WHAT = re.compile(r"""imessage-send\b.*?--what[= ]+(["'])(.*?)(?<!\\)\1""")
JS_TITLE = re.compile(r"""\btitle\s*:\s*(["'])(.*?)(?<!\\)\1""")


def _text(node):
    """A string constant, or the literal parts of an f-string (their length is a lower bound)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, True
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)), False
    return None, False


def _field(key, node):
    text, whole = _text(node)
    if text is None:
        return []
    bad = []
    if key == "type" and whole and text not in TYPES:
        bad.append(f"alert type {text!r} is not broken, fixed, needs-you or done")
    if key == "title" and whole and not TITLE.match(text):
        bad.append("alert title must start with its type word and a colon, such as Broken: or Fixed:")
    lim = LIMITS.get(key) or (LIMITS["what"] + 12 if key == "title" else 0)
    if lim and len(text) > lim:
        bad.append(f"alert {key} is {len(text)} characters, at most {lim}; it must fit the lock screen")
    if key in LIMITS or key in ("title", "message"):
        if MARKDOWN.search(text):
            bad.append(f"alert {key} has markdown; iMessage shows it raw")
    return bad


def _python(text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):  # 3.9 raises ValueError on a NUL byte
        return []
    hub = "/alert" in text or "imessage" in text
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)}
        # The hub's alert body: {type, what, means, do} or the older {title, message}, in a file that sends alerts.
        # A {type, what} dict counts when its type is an alert type or it carries means/do (not a GitHub event).
        kind = keys.get("type")
        alert_type = isinstance(kind, ast.Constant) and kind.value in TYPES
        new = {"type", "what"} <= set(keys) and (alert_type or bool({"means", "do"} & set(keys)))
        if not hub or not (new or {"title", "message"} <= set(keys)):
            continue
        for key in ("type", "what", "means", "do", "title", "message"):
            if key in keys:
                out += [(keys[key].lineno, msg) for msg in _field(key, keys[key])]
    return out


def _alert_object(text, pos):
    """Whether the `title:` at pos sits in an object literal that also has a `message:` key, the older hub alert
    body {title, message}, as the Python side reads it; a YAML key or an issue's { title, body } is not an alert."""
    depth, start = 0, -1
    for k in range(pos - 1, -1, -1):
        if text[k] == "}":
            depth += 1
        elif text[k] == "{":
            if not depth:
                start = k
                break
            depth -= 1
    if start < 0:
        return False
    depth, end = 0, len(text)
    for k in range(start + 1, len(text)):
        if text[k] == "{":
            depth += 1
        elif text[k] == "}":
            if not depth:
                end = k
                break
            depth -= 1
    return re.search(r"""(?<![\w$])["']?message["']?\s*:""", text[start:end]) is not None


def check(path, text):
    if path.endswith(".py"):
        return _python(text)
    out = []
    hub = "/alert" in text
    offset = 0
    for n, line in enumerate(text.splitlines(True), 1):
        start, offset = offset, offset + len(line)
        if line.lstrip().startswith(("#", "//")):
            continue
        m = SH_WHAT.search(line)
        if m:
            out += [(n, msg) for msg in _field("what", ast.Constant(m.group(2)))]
        t = JS_TITLE.search(line) if hub else None
        if t and _alert_object(text, start + t.start()):
            out += [(n, msg) for msg in _field("title", ast.Constant(t.group(2)))]
    return out

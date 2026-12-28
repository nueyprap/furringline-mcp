"""Send a User-Agent on every outbound HTTP call.

The alert hub and mcp.furringline.com refuse Python's default User-Agent (403), which caused false Broken alerts.

Catches:
- `urllib.request.Request(...)` in a file that names one of our hosts (here a workers.dev URL) and sets no
  User-Agent (hit/beat.py)
- `urlopen(...)` in such a file that builds no `Request` (hit/open.py)

Does not see:
- A file that says user-agent or user_agent anywhere, even in a comment or on only one of its calls.
- A host not written in the file (a URL from env or config), or one outside workers.dev, pages.dev,
  furringline.com and the alert hub.
- on purpose: a call whose own first argument spells a URL on another host, such as `http://127.0.0.1:8080/healthz`.
- Other HTTP clients, such as `requests`, `httpx` or `http.client`: only `Request` and `urlopen` calls count.
"""
import ast
import re

ID = "http-user-agent"
LESSON = "lessons/2026-10-18-drill-a-ci-fix-agent-end-to-end.md"
SUMMARY = "urllib requests need a User-Agent header; our services answer 403 without one"
GLOBS = ["*.py"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

HAS_UA = re.compile(r"user[-_]agent", re.I)
# Our hosts: the alert hub and other Workers, Pages sites and furringline.com services. Others accept the default.
OURS = re.compile(r"https?://[^\s\"']*(workers\.dev|pages\.dev|furringline\.com)|ALERT_HUB|[\"']/alert/")


def _elsewhere(text, call):
    """Whether the call's first argument spells a URL that is not on one of our hosts."""
    url = ast.get_source_segment(text, call.args[0]) or "" if call.args else ""
    return re.search(r"https?://\w", url) is not None and not OURS.search(url)


def check(path, text):
    if HAS_UA.search(text) or not OURS.search(text):
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):  # 3.9 raises ValueError on a NUL byte
        return []
    calls: dict = {"urlopen": [], "Request": []}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and (node.args or node.keywords):  # not google.auth's bare Request()
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            if name in calls:
                calls[name].append(node)
    # Where the file builds Requests, those are the calls to fix; urlopen(req) only sends them.
    return [(n, "HTTP request to our services with no User-Agent; the hub and Workers answer 403 to Python's default")
            for n in sorted(c.lineno for c in calls["Request"] or calls["urlopen"] if not _elsewhere(text, c))]

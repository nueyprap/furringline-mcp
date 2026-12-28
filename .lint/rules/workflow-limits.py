"""Every workflow job has a time limit, and a pull request workflow cancels its stale runs.

GitHub Actions ran out of budget twice; a hung job bills up to 6 hours, and each push to a pull request ran again
beside the run it replaced.

Catches:
- a job with no `timeout-minutes` of its own (hit/.github/workflows/build.yml)
- a `pull_request` workflow with no `concurrency` group on the workflow or on a job (hit/.github/workflows/build.yml)

Does not see:
- YAML in flow style (`jobs: {build: {...}}`) or tabs: it reads keys by their indent
- whether the concurrency group cancels anything, or whether a push to main runs for unrelated files
- on purpose: a job that calls another workflow (`uses:`), which has limits of its own; its workflow counts as grouped
"""
import re

ID = "workflow-limits"
LESSON = "lessons/2026-10-18-watch-the-actions-budget.md"
SUMMARY = "Workflows need timeout-minutes on every job, and a concurrency group when a pull request starts them"
GLOBS = [".github/workflows/*.yml", ".github/workflows/*.yaml"]

KEY = re.compile(r"^( *)(?:'|\")?([\w-]+)(?:'|\")?\s*:(.*)$")


def keys(lines, start, indent=None):
    """[(line index, key, rest)] of the mapping that starts at `start`, at its first key's own indent."""
    out = []
    for i in range(start, len(lines)):
        m = KEY.match(lines[i])
        if not lines[i].strip() or lines[i].lstrip().startswith("#"):
            continue
        depth = len(lines[i]) - len(lines[i].lstrip())
        indent = depth if indent is None else indent
        if depth < indent:
            break
        if m and depth == indent:
            out.append((i, m.group(2), m.group(3)))
    return out


def check(path, text):
    lines = text.splitlines()
    top = {k: (i, rest) for i, k, rest in keys(lines, 0, 0)}
    if "jobs" not in top or "on" not in top:
        return []
    out, grouped = [], "concurrency" in top
    for i, name, _ in keys(lines, top["jobs"][0] + 1):
        own = {k for _, k, _ in keys(lines, i + 1)}
        grouped = grouped or bool(own & {"concurrency", "uses"})
        if not own & {"timeout-minutes", "uses"}:
            out.append((i + 1, f"job `{name}` has no timeout-minutes; a hung run bills up to 6 hours"))
    at, rest = top["on"]
    events = rest.split("#")[0]
    if not events.strip():
        end = min((i for i, _ in top.values() if i > at), default=len(lines))
        block = lines[at + 1:end]  # keys, or a list of `- push` lines
        events = " ".join(k for _, k, _ in keys(block, 0)) or " ".join(line.split("#")[0] for line in block)
    if re.search(r"\bpull_request(_target)?\b", events) and not grouped:
        out.append((at + 1, "pull_request workflow with no concurrency group; stale runs keep billing"))
    return out

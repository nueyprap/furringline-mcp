"""A mod passes timeoutMs to `$.process.run` for anything that can take over 30 seconds.

`$.process.run` kills a command after 30 s by default; the month's usage scan never finished and never filled its cache.

Catches:
- a call to `$.process.run` whose parentheses hold no `timeoutMs`, such as one that passes only the command
  list `["node", "scan-month.mjs"]` (hit/hooks/usage.ts)

Does not see:
- a call through another name, such as `const { run } = $.process` and then `run(cmd)`.
- a time limit that is still too short: any `timeoutMs` text inside the parentheses passes, even `timeoutMs: 5000`.
- a call with a lone bracket inside a string, such as `"echo ("`.
- on purpose: a literal argv that starts with mkdir, open, echo, cp, mv, rm, ls, cat or touch, which ends at once, and
  one such command alone in `sh -c` or `bash -c`.
- options held in a name, `$.process.run(cmd, opts)`, and comments, are skipped on purpose.
- files other than `.ts`, `.tsx`, `.mjs` and `.js`; test files, fixtures and `node_modules` are skipped on purpose.
"""
import re

ID = "mod-process-run-timeout"
LESSON = "lessons/2026-10-22-a-mod-reads-plan-usage-from-the-desktop-usage-card.md"
SUMMARY = "Give $.process.run a timeoutMs; the 30 s default kills long scans before they save anything"
GLOBS = ["*.ts", "*.tsx", "*.mjs", "*.js"]
EXCLUDE = ["**/*.test.ts", "**/*.test.tsx", "**/*_test.ts", "**/tests/**", "**/fixtures/**", "**/node_modules/**"]

ARGS = r"\s*\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)"  # what the call's parentheses hold, with two more pairs inside
CALL = re.compile(r"\$\.process\.run" + ARGS)
COMMENT = re.compile(r"(^|\s)//|^\s*/?\*")
HAS_LIMIT = re.compile(r"timeoutMs|,\s*\w+\s*,?\s*$")  # or options in a name, which may hold one
WORD = r"(?:mkdir|open|echo|cp|mv|rm|ls|cat|touch)"
# The word alone, or `sh -c` with a script of that one command: no `;`, `&`, `|`, `$(` or backtick starts another.
QUICK = re.compile(r"\s*\[\s*(?:[\"'`]" + WORD + r"[\"'`]|[\"'`](?:ba)?sh[\"'`]\s*,\s*[\"'`]-c[\"'`]\s*,\s*"
                   r"([\"'`])" + WORD + r"\b(?:(?!\1|\$\()[^;&|`\n])*\1)")


def check(path, text):
    return [(text.count("\n", 0, m.start()) + 1,
             "$.process.run with no timeoutMs is killed after 30 s; pass { timeoutMs } for long commands")
            for m in CALL.finditer(text) if not HAS_LIMIT.search(m.group(1)) and not QUICK.match(m.group(1))
            and not COMMENT.search(text[text.rfind("\n", 0, m.start()) + 1:m.start()])]

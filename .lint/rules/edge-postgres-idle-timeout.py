"""An Edge Function opens one database connection and closes it when idle.

`postgres(url, { max: 2 })` with no idle_timeout kept 51 idle connections and filled the database's slots.

Catches:
- `postgres(url, { max: 2 })` with no `idle_timeout` in an Edge Function (hit/supabase/functions/load/index.ts)
- `max` above 1, also with an `idle_timeout` (hit/supabase/functions/load/index.ts)

Does not see:
- Options passed as a variable, `postgres(url, opts)`: only the call's own text is read.
- Any `idle_timeout` counts, even `idle_timeout: 0` or the word in a comment inside the call.
- A call with a lone bracket inside a string.
- Another client, such as `new Pool()` from pg, or postgres imported under another name (`pg(url)`).
"""
import re

ID = "edge-postgres-idle-timeout"
LESSON = "lessons/2026-10-19-batch-bulk-loads-into-an-edge-function.md"
SUMMARY = "postgres() in an Edge Function needs max: 1 and idle_timeout"
GLOBS = ["supabase/functions/*.ts", "**/supabase/functions/*.ts", "supabase/functions/*.js", "**/supabase/functions/*.js"]
EXCLUDE = ["**/*.test.ts", "**/*_test.ts", "**/tests/**", "**/fixtures/**"]

ARGS = r"\s*\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)"  # what the call's parentheses hold, with two more pairs inside
CALL = re.compile(r"\bpostgres" + ARGS)
COMMENT = re.compile(r"(^|\s)//|^\s*/?\*")
OPTIONS_BY_NAME = re.compile(r",\s*\w+\s*,?\s*$")
MAX = re.compile(r"\bmax\s*:\s*(\d+)")


def check(path, text):
    out = []
    for m in CALL.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        args = m.group(1)
        if COMMENT.search(text[text.rfind("\n", 0, m.start()) + 1:m.start()]) or OPTIONS_BY_NAME.search(args):
            continue
        if "idle_timeout" not in args:
            out.append((line, "postgres() with no idle_timeout; each worker keeps its connections (use max: 1, idle_timeout: 20)"))
        else:
            mx = MAX.search(args)
            if mx and int(mx.group(1)) > 1:
                out.append((line, "postgres() with max above 1 in an Edge Function; one connection per worker"))
    return out

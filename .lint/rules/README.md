# Lesson rules

One file here is one lint rule, made from one of our lessons. The driver finds it by itself, and every repository gets it at the next sync. To add one:

1. Copy a small rule, such as `no-copy-claude-dir.py`, to `<id>.py`. Set `ID` (the file name), `LESSON`, `SUMMARY` and `GLOBS` (optional `EXCLUDE`). The docstring says what happened, lists what it `Catches:` (each form with its fixture) and what it `Does not see:`. `check(path, text)` returns `(line, message)` pairs. A rule about the whole repository sets `GLOBS = []` and has `check_repo(repo)`, which returns `(path, line, message)`; `repo.paths` lists the tracked files and `repo.read(path)` reads one.
2. Add `scripts/lint/tests/fixtures/rules/<id>/hit/<path>`, with a comment that says HIT on each line it must report, and `.../clean/<path>`. Run `python3 -m unittest discover -s scripts/lint/tests -p 'test_rules.py'`.
3. Commit the rule, as `lint.py all` reads the last commit. Then run `python3 scripts/lint/kit/lint.py all` and read what the rule reports in today's files. Narrow it and commit again until every finding is right.

Keep a rule to the plain form of what went wrong. A form it cannot be sure of goes under `Does not see:`, not into more code: a missed line costs less than a false one, and a rule that grows a parser never stops drawing fixes.

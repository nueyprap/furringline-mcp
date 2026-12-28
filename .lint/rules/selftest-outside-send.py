"""A selftest turns off every outside sender its code can reach.

A jobq selftest guarded Things but not iMessage, and a test sent Narathip a real text that asked him to act.

Catches:
- a `def selftest` in a file that calls `imessage-send` with no `_NO_IMESSAGE`, `_NO_SEND` or `_NO_ALERT` guard
  (hit/jobq.py)
- the same with `things-task` and no `_NO_THINGS` guard (hit/tasks.py)
- the same with the alert hub's `/alert` route and no `_NO_ALERT`, `_NO_HUB`, `_NO_SEND` or `_NO_IMESSAGE` guard
  (hit/hub.py)

Does not see:
- a sender reached through a helper imported from another file, such as a shared `notify()`
- a guard that is only named: any such text, or `NUEY_TEST` (which imessage-send and things-task obey), counts, even if
  no code path checks it
- senders other than iMessage, Things and the alert hub (email, Slack, LINE)
- a selftest named another way, such as `def test_send` or a `--self-test` flag
"""
import re

ID = "selftest-outside-send"
LESSON = "lessons/2026-10-22-turn-off-every-outside-send-in-a-selftest.md"
SUMMARY = "A file with a selftest that can send iMessages, Things updates or hub alerts needs a *_NO_* guard for each"
GLOBS = ["*.py", "scripts/*/*"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**", "*.md", "*.json", "*.txt"]

SELFTEST = re.compile(r"^def selftest\b", re.M)
# (what it reaches, how the code reaches it, the guard name part that turns it off)
SENDERS = [
    ("iMessage", re.compile(r"[\"'/]imessage-send(?![\w/-])|imessage_send\.py"), re.compile(r"_NO_(IMESSAGE|SEND|ALERT)|NUEY_TEST")),
    ("Things", re.compile(r"[\"'/]things-task(?![\w/-])|things_task\.py"), re.compile(r"_NO_THINGS|NUEY_TEST")),
    # The hub's send route; /alert/beat (heartbeat) and /alert/health (read) reach nobody.
    ("alert hub", re.compile(r"/alert[\"']"), re.compile(r"_NO_(ALERT|HUB|SEND|IMESSAGE)")),
]


def check(path, text):
    m = SELFTEST.search(text)
    if not m:
        return []
    line = text.count("\n", 0, m.start()) + 1
    return [(line, f"selftest in a file that can reach {what} with no *_NO_* guard for it; turn every sender off in tests")
            for what, sends, guard in SENDERS if sends.search(text) and not guard.search(text)]

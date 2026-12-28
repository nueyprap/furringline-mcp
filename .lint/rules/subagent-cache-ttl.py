"""Keep "subagentPromptCacheTtl": "1h" in Claude Code user settings.

Without it subagents get the 5-minute cache, and every wait over 5 minutes re-wrote their whole context: about $317 a
day on 2026-10-22. The rule reads the saved copies of ~/.claude/settings.json (agent-home keeps one per Mac).

Catches:
- a saved user settings copy with no `"subagentPromptCacheTtl"` key (hit/claude/settings.json)
- a saved copy with another value, such as `"subagentPromptCacheTtl": "5m"` (hit/mini/claude/settings.json)

Does not see:
- the live `~/.claude/settings.json` on each Mac: only the copies saved in the repo, until agent-home saves again
- a settings file that is not valid JSON (a comment, a trailing comma), or whose top level is not an object
- a value set in `settings.local.json`, managed settings or the environment
- on purpose: a project's own `.claude/settings.json`, which is not the user file
"""
import json
import re

ID = "subagent-cache-ttl"
LESSON = "lessons/2026-10-23-give-subagents-the-one-hour-prompt-cache.md"
SUMMARY = 'Claude Code user settings keep "subagentPromptCacheTtl": "1h" (the 5-minute default re-writes subagent context)'
# Copies of the user settings file, as agent-home saves them (<mac>/claude/settings.json). A project's own
# .claude/settings.json is not the user file and does not match.
GLOBS = ["**/claude/settings.json"]
EXCLUDE = ["**/tests/**", "**/fixtures/**"]

KEY = re.compile(r'"subagentPromptCacheTtl"')


def check(path, text):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict) or data.get("subagentPromptCacheTtl") == "1h":
        return []
    line = next((n for n, s in enumerate(text.splitlines(), 1) if KEY.search(s)), 1)
    return [(line, 'subagentPromptCacheTtl is not "1h"; subagents re-write their whole context after a 5-minute wait')]

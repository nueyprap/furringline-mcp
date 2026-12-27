#!/usr/bin/env python3
"""jev-gate: a Jev (TypeSafe System One) pass/fail check for code changes.

One script: the CI job (--mode ci) and the git pre-push hook (--mode pre-push).
--mode pre-push-setup is Cursor's beforeShellExecution hook (2026-12-01): it makes
a clone's pushes run that pre-push, as Claude Code's SessionStart hook does.
--mode stop is the manual readiness probe (the Claude Code and Codex Stop hooks
were retired 2026-11-18, Cursor's on 2026-12-01). --mode key-check (0.1.17,
2026-12-04) prints one JSON line saying whether a key is ready, with no review.
--mode cloud-setup --all <folder> [--check] (0.1.18, 2026-12-12) is a cloud
environment's install line: it switches the push checks on in every checkout
it holds (--check reads them and writes nothing).
A review collects the diff, runs an exact regex secret scan in code, asks Jev a
few narrow yes/no (Noul) questions about the change, and turns the
probabilities into a verdict:

  fail  a BLOCK question >= BLOCK_T, or the regex found a secret
  warn  a WARN question >= WARN_T, or a BLOCK question in [WARN_T, BLOCK_T)
  pass  otherwise

A commit trailer "Jev-Override: <reason>" in the range lets a fail through
(reported as OVERRIDDEN). Jev errors fail open. Python 3.9+, stdlib only.
Source of truth: scripts/jev-gate/ in nueyprap/nuey-skills; repositories carry
a copy in .jev/jev_gate.py that install.py keeps up to date.
"""
from __future__ import annotations

VERSION = "0.1.22"

import argparse
import concurrent.futures
import hashlib
import fnmatch
import hmac
import json
import os
import re
import shlex
import stat
import subprocess
import tempfile
import sys
import time
import urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

MODEL = "jev-1.13.0"
ENDPOINT = "https://api.typesafe.ai/v1/systemone"

BLOCK_T = 0.85          # a BLOCK question at or above this fails the change
WARN_T = 0.50           # a WARN question (or a BLOCK one below BLOCK_T) at or above this warns
# A state near 70 KB is rejected live with max_tokens_exceeded (2026-10-19, the
# purchases CSV). Stay well under that. Questions and rules already use ~3k tokens.
STATE_BYTES = 12_000
MIN_CHUNK_BYTES = 4_000
# Keep small provider-safe requests, but allow complete review of a large repair.
# Deadlines, concurrency and fail-closed coverage checks remain unchanged.
MAX_CHUNKS = 512        # chunks past this many are only regex-scanned; a required review of such a diff makes no Jev call
BIGGEST_FILES = 5       # a change past MAX_CHUNKS names this many of its biggest files in the refusal (size_fix)
RULES_CHARS = 6_000
TASK_CHARS = 4_000
FILES_LIST_CHARS = 12_000
CALL_TIMEOUT_S = 10.0
RETRIES = 1
MAX_WORKERS = 4
MAX_RESPONSE_BYTES = 256 * 1024
# stop stays under Claude/Codex Stop hook timeout (30s) so a slow review
# still returns a handled block instead of being killed with no verdict.
# Cursor Stop (--cursor) uses CURSOR_STOP_BUDGET_S; pre-push has no outer timeout.
BUDGET_S = {"ci": 180.0, "pre-push": 180.0, "stop": 25.0}
CURSOR_STOP_BUDGET_S = 180.0
MAX_UNTRACKED_FILES = 200
MAX_UNTRACKED_BYTES = 2_000_000
CACHE_ENTRIES = 100
REPEAT_TTL_S = 6 * 3600   # a repeated identical refusal within this window is one line

LOCKFILES = {"pnpm-lock.yaml", "package-lock.json", "yarn.lock", "poetry.lock", "uv.lock", "Cargo.lock"}
MINIFIED_SUFFIXES = (".min.js", ".min.mjs", ".min.cjs", ".min.css")
OVERRIDE_RE = re.compile(r"(?mi)^Jev-Override:[ \t]*(\S.*?)\s*$")
NOISE_TRAILER_RE = re.compile(r"(?mi)^(Co-Authored-By|Signed-off-by|Claude-Session):.*$\n?")

MISSING_KEY_CI = ("TYPESAFE_API_KEY secret is not set for this repo. Setup, not a code problem: "
                  "use authorized environment injection and scripts/jev-gate/set-secrets.sh REPO from nuey-skills. "
                  "Do not change code to fix this.")

# ---------------------------------------------------------------------------
# Questions. Each text stands alone: question ids are never shown to Jev.
# State fields: `diff`, `diff_scope`, `changed_files`, `rules`, `task`, `repository`.
# ---------------------------------------------------------------------------

DIFF_HOW_TO_READ = ("`diff` is a unified diff: lines starting with a single + are added, lines "
                    "starting with a single - are removed, other lines are unchanged context. ")

QUESTIONS = {
    "secret_added": {
        "meaning": "added lines contain a real secret (key, token, password, private key)",
        "fix": "remove the secret value and load it from the environment or a secret store",
        "instructions": (
            DIFF_HOW_TO_READ + "Look only at the added lines. Does any added line contain a real "
            "secret value written out in plain text, such as an API key, an access token, a "
            "password, a private key, a webhook or sign-in URL that carries its own secret, or a connection "
            "string that includes a password?"),
        "criteria": {
            "true": "At least one added line contains what looks like a real, usable secret value in plain text.",
            "false": ("No added line contains a real secret value. Placeholders (such as xxx, <your-key>, "
                      "changeme), environment variable names, references to a secret store (such as "
                      "${{ secrets.NAME }} or process.env.NAME), text marked [REDACTED], and obviously fake "
                      "example values do not count."),
        },
    },
    "task_unmet": {
        "meaning": "the change does not do what the task asks, or only part of it",
        "fix": "finish what the task asks, or say in the commit or PR text what is left for later",
        "instructions": (
            "`task` says what this change is meant to do (a pull request title and description, or "
            "commit messages). " + DIFF_HOW_TO_READ + "`changed_files` lists every changed file with "
            "its added and removed line counts. `diff_scope` says whether `diff` shows the whole change "
            "or only part of it; when it shows only part, work in a listed file that is not shown may "
            "still be done, so do not count work as missing only because it is not shown. Does the "
            "change clearly fail to do what `task` asks?"),
        "criteria": {
            "true": ("The change clearly does not do what `task` asks, or it does only part of what "
                     "`task` asks and `task` does not say that the rest is left for later."),
            "false": ("The change does what `task` asks, or plausibly does and nothing clearly shows "
                      "otherwise. Extra cleanup, small differences in wording, parts that `task` says are "
                      "left for later, and a `task` too vague to check do not count."),
        },
    },
    "breaks_rule": {
        "meaning": "added lines break a written rule of this repository (AGENTS.md / CLAUDE.md)",
        "fix": "re-read the repository rules and change the lines that break them",
        "instructions": (
            "`rules` holds the written rules for this repository. " + DIFF_HOW_TO_READ +
            "Do the added lines clearly break a specific rule written in `rules`?"),
        "criteria": {
            "true": ("An added line clearly does something a specific rule in `rules` forbids, or the "
                     "change clearly leaves out something a rule requires for this kind of change."),
            "false": ("No added line clearly breaks a rule in `rules`. Rules that do not apply to this "
                      "change, rules about how agents should work or talk rather than about file "
                      "contents, and unclear or debatable cases do not count."),
        },
    },
    "missing_test": {
        "meaning": "code behavior changes but no test was added or updated",
        "fix": "add or update a test for the changed behavior",
        "instructions": (
            DIFF_HOW_TO_READ + "`changed_files` lists every changed file. Does this change alter "
            "how the program behaves (a new feature, changed logic, a bug fix) without adding or "
            "updating any automated test?"),
        "criteria": {
            "true": "The change alters program behavior and no file in `changed_files` is a test file that was added or changed.",
            "false": ("At least one test file was added or changed, or the change does not alter program "
                      "behavior (for example it only changes documentation, comments, formatting, text, "
                      "or configuration values)."),
        },
    },
    "sensitive_area": {
        "meaning": "touches sign-in, permissions, secret handling, payments, deploy/CI config or DB migrations",
        "fix": "review these parts by hand before merging",
        "instructions": (
            DIFF_HOW_TO_READ + "`changed_files` lists every changed file. Does this change touch a "
            "sensitive area: sign-in or authentication, permissions or access control, the handling "
            "of secrets or keys, payments or money, deployment or CI configuration (such as GitHub "
            "Actions workflows, Dockerfiles or deploy scripts), or database migrations or schema?"),
        "criteria": {
            "true": "The change edits code or configuration in at least one of those sensitive areas.",
            "false": "The change does not touch any of those areas.",
        },
    },
    "debug_leftover": {
        "meaning": "debug prints, commented-out code or temporary hacks left in",
        "fix": "remove debug output, commented-out code and temporary hacks",
        "instructions": (
            DIFF_HOW_TO_READ + "Look only at the added lines. Do they leave behind debugging or "
            "temporary code, such as debug print or console.log statements left in by mistake, "
            "blocks of commented-out code, or hacks marked as temporary (for example 'TODO remove', "
            "'HACK', 'temporary')?"),
        "criteria": {
            "true": "At least one added line is leftover debug output, commented-out code, or a temporary hack not meant for the final version.",
            "false": ("No added line is leftover debugging or temporary code. Intended logging, output "
                      "that is part of the feature, and normal explanatory comments do not count."),
        },
    },
    "private_data": {
        "meaning": "added lines contain private personal data (bank/card numbers, passwords, codes, ID numbers)",
        "fix": "remove or mask the private data",
        "instructions": (
            DIFF_HOW_TO_READ + "Look only at the added lines. Do they add private personal data "
            "written out in full, such as a full bank account or card number, a password, a one-time "
            "or recovery code, or a person's national ID, passport or tax ID number?"),
        "criteria": {
            "true": "At least one added line contains such private data in full.",
            "false": ("No added line contains such private data. Business email addresses, company names, "
                      "folder paths, links, non-secret IDs, and masked or partial numbers (such as the last "
                      "four digits) do not count."),
        },
    },
    "rewrites_history": {
        "meaning": "rewrites or deletes existing passages instead of adding dated notes",
        "fix": "keep earlier passages and add new material as dated notes",
        "instructions": (
            DIFF_HOW_TO_READ + "Does the change rewrite or delete existing passages of the documents "
            "(removed lines replaced by different text, or removed without replacement), instead of "
            "adding new dated notes at the end of a section?"),
        "criteria": {
            "true": "The change removes or rewrites whole sentences or paragraphs of earlier content, beyond small fixes.",
            "false": ("The change mostly adds new text, or only makes small fixes such as typos, links, "
                      "dates or status lines. Updating a current-state snapshot file such as "
                      "CURRENT_STATE.md does not count."),
        },
    },
}

# profile -> list of (question id, class)
PROFILES = {
    "code": [("secret_added", "block"), ("task_unmet", "block"), ("breaks_rule", "block"),
             ("missing_test", "warn"), ("sensitive_area", "warn"), ("debug_leftover", "warn")],
    "knowledge": [("secret_added", "block"), ("private_data", "block"),
                  # app_code removed 2026-11-15: where new code belongs is decided by
                  # nuey-skills scripts/code-homes/homes.json at commit and in CI, not by Jev on every run.
                  ("rewrites_history", "warn"), ("breaks_rule", "warn")],
}
TASK_QUESTION = "task_unmet"   # asked once per run, not once per chunk

PLACEHOLDER_WORDS = ("xxxx", "example", "placeholder", "your", "dummy", "changeme", "redacted", "sample",
                     "fake", "test", "mock", "stub", "fixture", "synthetic", "generated", "not-a", "not_a",
                     "notreal", "0000000000", "aaaaaaaaaa")
GENERIC_KIND = "hard-coded credential"
TEST_PATH_RE = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?)/|(^|/)test_[^/]*$|[._-](test|spec)\.[^/]+$")

# Exact checks stay in code. Group `v` is the secret value (redacted before Jev sees the diff).
SECRET_PATTERNS = [
    ("AWS access key id", re.compile(r"\b(?P<v>AKIA[0-9A-Z]{16})\b")),
    ("GitHub token", re.compile(r"\b(?P<v>gh[pousr]_[A-Za-z0-9]{30,})")),
    ("GitHub token", re.compile(r"\b(?P<v>github_pat_[A-Za-z0-9_]{30,})")),
    ("sk- API key", re.compile(r"(?<![A-Za-z0-9_-])(?P<v>sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,})")),
    ("Slack token", re.compile(r"\b(?P<v>xox[bp]-[A-Za-z0-9-]{10,})")),
    # a header alone is not a key: it must end the line or be followed by key data
    ("private key", re.compile(r"(?P<v>-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)(?:\s*$|(?:\\n|\s)+[A-Za-z0-9+/=]{20,})")),
    (GENERIC_KIND, re.compile(
        r"(?i)(?:api[_-]?key|secret|token|password)[\"']?\s*[:=]\s*[\"'](?P<v>[A-Za-z0-9_\-]{16,})[\"']")),
]


class JevError(Exception):
    """A Jev call failed. Messages never contain the key or request text."""


# ---------------------------------------------------------------------------
# Git helpers
# ---------------------------------------------------------------------------

def git(repo, *args, check=True):
    proc = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=off", *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {proc.stderr.strip()[:200]}")
    return proc.stdout


def git_try(repo, *args):
    """Run git; return stdout, or None on a non-zero exit."""
    proc = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=off", *args],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    return proc.stdout if proc.returncode == 0 else None


PRE_PUSH_MARK = "# >>> jev-gate >>>"


def pre_push_runs_gate(repo, whole=False):
    """True when a push from this clone runs the Jev pre-push review (0.1.14, 2026-11-18): git's hooks folder
    (core.hooksPath, else .git/hooks) holds an executable pre-push with the jev-gate block or one that runs
    .githooks/pre-push, itself or in the folder Cursor's hook runner chains to (.cursor-original-hooks-path). A
    line that names .githooks/pre-push counts only when it is not a comment. whole (cloud-setup, 0.1.18): a hook with
    the gate's block but no call to .githooks/pre-push counts only when it also holds the secret scan's block."""
    def calls_githooks(text):
        return any(".githooks/pre-push" in ln and not ln.lstrip().startswith("#") for ln in text.splitlines())

    def runs(folder):
        hook = os.path.join(folder, "pre-push")
        try:
            with open(hook, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            return False
        marks = PRE_PUSH_MARK in text and (not whole or SECRET_SCAN_MARK in text)
        return os.access(hook, os.X_OK) and (marks or calls_githooks(text))

    hooks = (git_try(repo, "rev-parse", "--git-path", "hooks") or "").strip()
    if not hooks:
        return False
    folder = os.path.join(repo, hooks)  # an absolute hooks path stays as it is
    if runs(folder):
        return True
    if os.path.basename(os.path.normpath(folder)) == "_" and os.path.isfile(os.path.join(folder, "h")):
        # Husky v9 (core.hooksPath .husky/_): its stub runs .husky/pre-push, where .githooks/pre-push is chained by hand
        hook = os.path.join(os.path.dirname(os.path.normpath(folder)), "pre-push")
        try:
            with open(hook, encoding="utf-8", errors="replace") as fh:
                return calls_githooks(fh.read())
        except OSError:
            return False
    try:
        with open(os.path.join(folder, ".cursor-original-hooks-path"), encoding="utf-8") as fh:
            chained = fh.read().strip()
    except OSError:
        return False
    return bool(chained) and runs(os.path.join(repo, chained))


# Cursor's beforeShellExecution hook (--mode pre-push-setup, 0.1.16, 2026-12-01). Cursor ran the Jev review at the
# turn's end in a clone whose pushes do not run the Jev pre-push, after Narathip may have read the reply (decision
# 46050cfb). Now, before any shell command, the hook makes such a clone run .githooks/pre-push on every push, the way
# Claude Code's SessionStart hook does (`core.hooksPath .githooks`): the real pre-push then reviews exactly what each
# push sends, however the push is started. It only adds a pre-push where none is: it never changes core.hooksPath and
# never replaces another tool's hook. Where it cannot, a shell command that pushes is held with the one-time fix.
SHIM_MARK = "# >>> jev-gate pre-push shim >>>"
SHIM = f"""#!/bin/sh
{SHIM_MARK}
# Written by .jev/jev_gate.py --mode pre-push-setup (Cursor's hook, 2026-12-01; scripts/jev-gate/README.md in
# nueyprap/nuey-skills). It runs this repository's .githooks/pre-push: no force push, the secret scan and the Jev
# review of what the push adds.
repo=$(git rev-parse --show-toplevel) || exit 1
[ -x "$repo/.githooks/pre-push" ] || exit 0
exec "$repo/.githooks/pre-push" "$@"
"""


def _inside(path, folder):
    path, folder = os.path.realpath(path), os.path.realpath(folder)
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def ensure_pre_push(repo):
    """Make this clone's pushes run the Jev pre-push. Returns (ok, what was done or why it cannot be done); ok is
    True also for a repository with no Jev pre-push of its own (nothing to set up)."""
    if pre_push_runs_gate(repo):
        return True, ""
    try:
        with open(os.path.join(repo, ".githooks", "pre-push"), encoding="utf-8", errors="replace") as fh:
            if PRE_PUSH_MARK not in fh.read():
                return True, ""
    except OSError:
        return True, ""
    hooks = (git_try(repo, "rev-parse", "--git-path", "hooks") or "").strip()
    common = (git_try(repo, "rev-parse", "--git-common-dir") or "").strip()
    if not hooks or not common:
        return False, "git did not name this clone's hooks folder"
    folder = os.path.join(repo, hooks)
    try:
        with open(os.path.join(folder, ".cursor-original-hooks-path"), encoding="utf-8") as fh:
            chained = fh.read().strip()
    except OSError:
        chained = ""
    if chained:
        folder = os.path.join(repo, chained)   # Cursor's hook runner runs this folder's hooks too
    else:   # no chain (an empty marker is none, as in pre_push_runs_gate and .cursor/setup-hooks.sh)
        setting = (git_try(repo, "config", "--get", "core.hooksPath") or "").strip()
        if setting:
            return False, f"core.hooksPath is {setting}, set by another tool"
    if not _inside(folder, os.path.join(repo, common)):   # only inside the clone's own git folder (.git/hooks)
        return False, f"the hooks folder {folder} is not this clone's own"
    hook = os.path.join(folder, "pre-push")
    if os.path.lexists(hook):
        return False, f"{hook} is another tool's pre-push"
    try:
        os.makedirs(folder, exist_ok=True)
        with open(hook, "x", encoding="utf-8") as fh:
            fh.write(SHIM)
        os.chmod(hook, 0o755)
    except OSError as exc:
        return False, f"could not write {hook} ({exc.strerror or type(exc).__name__})"
    return pre_push_runs_gate(repo), f"wrote {os.path.relpath(hook, repo)}, which runs .githooks/pre-push"


# A shell command that pushes, and the folder it pushes from: only for a clone where the pre-push cannot be set up.
GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
                  "--exec-path", "--list-cmds"}
WRAPPERS = {"command", "env", "nohup", "time", "exec", "builtin", "nice", "sudo", "xargs", "timeout"}
SHELLS = {"sh", "bash", "zsh", "dash"}
SEPARATORS = set(";&|()\n")


def _words(command):
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()\n")
    lex.whitespace = " \t\r"   # a newline ends a command, like ; does
    lex.whitespace_split = True
    items, words = [], []   # each simple command's words, and the separators between them (as strings)
    for tok in lex:
        if tok and set(tok) <= SEPARATORS:
            if words:
                items.append(words)
            items.append(tok)
            words = []
        else:
            words.append(tok)
    if words:
        items.append(words)
    return items


def _folder(base, word):
    """A folder named in the command; a word git or the shell would expand ($X, ~user, `...`) keeps the base."""
    word = os.path.expanduser(word)
    return base if any(c in word for c in "$`~*?") else os.path.join(base, word)


def _git_push_dir(argv, cwd):
    """(True, folder) when argv runs `git push` that sends commits (not a dry run or a delete)."""
    i, folder = 1, cwd
    while i < len(argv):
        w = argv[i]
        if w in GIT_VALUE_OPTS:
            if w == "-C" and i + 1 < len(argv):
                folder = _folder(folder, argv[i + 1])
            i += 2
            continue
        if w.startswith("-"):
            i += 1
            continue
        break
    if i >= len(argv) or argv[i] != "push":
        return False, folder
    rest = argv[i + 1:]
    if any(a in ("-n", "--dry-run", "-d", "--delete") for a in rest):
        return False, folder
    refspecs = [a for a in rest if not a.startswith("-")][1:]
    if refspecs and all(len(r) > 1 and r.startswith(":") for r in refspecs):  # only deletes (`:` alone pushes)
        return False, folder
    return True, folder


ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.S)
WRAPPER_VALUE_OPTS = {"-u", "-g", "-k", "-s", "-n", "-C"}   # env -u X, sudo -u U, timeout -k 5, nice -n 5


def _unwrap(argv):
    """argv without leading VAR=value words and wrappers (env, timeout 120, nice -n 5, sudo -u u, ...)."""
    while argv:
        if ASSIGNMENT.fullmatch(argv[0]):
            argv = argv[1:]
        elif os.path.basename(argv[0]) in WRAPPERS:
            argv = argv[1:]
            while argv and (argv[0].startswith("-") or ASSIGNMENT.fullmatch(argv[0])
                            or re.fullmatch(r"\d+(\.\d+)?[smhd]?", argv[0])):
                argv = argv[2:] if argv[0] in WRAPPER_VALUE_OPTS else argv[1:]
        else:
            return argv
    return argv


def push_in_command(command, cwd, depth=0):
    """The folder a shell command pushes from (a `git push` or `agent-merge`), else None. A `cd` earlier in the same
    command line moves the folder; `bash -c '...'` is read too; a command we cannot read counts when it names a push."""
    cwd = cwd or os.getcwd()
    try:
        simple = _words(command or "")
    except ValueError:
        return cwd if re.search(r"\bgit\b[^;&|\n]*\bpush\b|\bagent[-_]merge\b", command or "") else None
    folder, outer = cwd, []
    for argv in simple:
        if isinstance(argv, str):   # a separator: `( ... )` keeps its `cd` inside
            for ch in argv:
                if ch == "(":
                    outer.append(folder)
                elif ch == ")" and outer:
                    folder = outer.pop()
            continue
        argv = _unwrap(argv)
        if not argv:
            continue
        name = os.path.basename(argv[0])
        if name in ("python", "python3") and len(argv) > 1:
            name = os.path.basename(argv[1])
        if name == "cd" and len(argv) > 1:
            folder = _folder(folder, argv[1])
        elif name == "git":
            pushes, where = _git_push_dir(argv, folder)
            if pushes:
                return where
        elif name in ("agent-merge", "agent_merge.py"):
            if not any(a in ("-h", "--help", "--sweep-followups") for a in argv):
                return folder
        elif name in SHELLS and depth < 3:
            flag = next((k for k, a in enumerate(argv[1:], 1) if re.fullmatch(r"-[a-z]*c[a-z]*", a)), None)
            if flag is not None and flag + 1 < len(argv):
                inner = push_in_command(argv[flag + 1], folder, depth + 1)
                if inner:
                    return inner
    return None


def is_commit(repo, ref):
    return bool(ref) and git_try(repo, "rev-parse", "--verify", "-q", f"{ref}^{{commit}}") is not None


def default_remote_ref(repo):
    out = git_try(repo, "symbolic-ref", "-q", "refs/remotes/origin/HEAD")
    if out and out.strip():
        return out.strip().replace("refs/remotes/", "", 1)
    for candidate in ("origin/main", "origin/master"):
        if is_commit(repo, candidate):
            return candidate
    return None


def merge_base(repo, a, b):
    out = git_try(repo, "merge-base", a, b)
    return out.strip() if out else None


def repo_name(repo):
    url = (git_try(repo, "remote", "get-url", "origin") or "").strip()
    name = url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1] if url else Path(repo).name
    return name[:-4] if name.endswith(".git") else name


DIFF_FLAGS = ("diff", "--no-color", "--no-ext-diff", "--no-textconv", "-M")


def untracked_diff(repo, strict=False):
    out = git_try(repo, "ls-files", "--others", "--exclude-standard", "-z")
    if out is None and strict:
        raise RuntimeError("cannot enumerate untracked changes")
    paths = [p for p in (out or "").split("\0") if p]
    if strict and any(exclusion_reason(p) is None for p in paths[MAX_UNTRACKED_FILES:]):
        raise RuntimeError("untracked change count exceeds review limit")
    parts = []
    for path in paths[:MAX_UNTRACKED_FILES]:
        full = Path(repo) / path
        try:
            if not full.is_file() or full.stat().st_size > MAX_UNTRACKED_BYTES:
                if strict and exclusion_reason(path) is None:
                    raise RuntimeError("untracked change cannot be fully collected")
                continue
        except OSError:
            if strict:
                raise RuntimeError("untracked change cannot be read") from None
            continue
        proc = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=off", *DIFF_FLAGS,
                               "--no-index", "--", "/dev/null", path],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        if strict and proc.returncode not in (0, 1):
            raise RuntimeError("untracked diff collection failed")
        parts.append(proc.stdout)
    return "".join(parts)


# ---------------------------------------------------------------------------
# Collecting the change: returns (diff text, commit log text, base ref or None)
# ---------------------------------------------------------------------------

def collect_ci(repo, base):
    if not is_commit(repo, base):
        raise RuntimeError(f"base ref {base!r} not found (fetch-depth 0 needed)")
    diff = git(repo, *DIFF_FLAGS, f"{base}...HEAD")
    log = git(repo, "log", "--format=%B%n", f"{base}..HEAD")
    return diff, log, base


def is_ancestor(repo, a, b):
    return git_try(repo, "merge-base", "--is-ancestor", a, b) is not None


def push_base(repo, remote_sha, local_sha):
    """Diff base and log exclusions for one pushed ref.

    Starts from the remote tip, but leaves out commits already reachable from the
    default branch (origin/main): a tool branch that merged main is not re-reviewed
    for other agents' merged work. When the remote tip and main diverge, the base is
    their clean merge tree; a conflicted merge is reviewed against main (what lands, 0.1.12).
    """
    remote = remote_sha if set(remote_sha) != {"0"} and is_commit(repo, remote_sha) else None
    if remote:
        remote = merge_base(repo, remote, local_sha)   # same base as `remote...local`
    default = default_remote_ref(repo)
    main = merge_base(repo, default, local_sha) if default else None
    if not remote or not main:
        base = remote or main
        return base, base, [base] if base else []
    if is_ancestor(repo, remote, main):
        return main, main, [main]
    if is_ancestor(repo, main, remote):
        return remote, remote, [remote]
    tree = git_try(repo, "merge-tree", "--write-tree", "--no-messages", remote, main)
    if tree and tree.strip():
        return tree.split()[0], remote, [remote, main]
    return main, main, [remote, main]   # log: only what this push adds, so an earlier override never counts


FETCH_TIMEOUT_S = 8


def refresh_default_remote(repo, timeout=FETCH_TIMEOUT_S):
    """Fetch the remote default branch so origin/<default> is current; ignore any failure.

    A stale origin/main makes `log local --not <merge base>` list main's newer commits (and their
    Jev-Override trailers) as if this push added them. Offline, slow or no remote: carry on with what we have.
    """
    ref = default_remote_ref(repo)
    if not ref or "/" not in ref:
        return False
    remote, branch = ref.split("/", 1)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0",
           "GIT_SSH_COMMAND": os.environ.get("GIT_SSH_COMMAND", "ssh") + " -o BatchMode=yes -o ConnectTimeout=5"}
    try:
        proc = subprocess.run(["git", "-C", str(repo), "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                               remote, f"+refs/heads/{branch}:refs/remotes/{remote}/{branch}"],
                              capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def collect_pre_push(repo, stdin_text, base_override=None, strict=False):
    if not base_override:
        refresh_default_remote(repo)
    ranges = []   # (diff base, head, rules base, log exclusions)
    for line in stdin_text.splitlines():
        parts = line.split()
        if len(parts) != 4:
            if strict and line.strip():
                raise RuntimeError("invalid pre-push ref input")
            continue
        local_ref, local_sha, _remote_ref, remote_sha = parts
        if set(local_sha) == {"0"} or local_ref.startswith("refs/tags/"):
            continue  # branch deletion or tag
        if base_override:
            base = merge_base(repo, base_override, local_sha)
            diff_base, rules_base, exclude = base, base, [base]
        else:
            diff_base, rules_base, exclude = push_base(repo, remote_sha, local_sha)
        entry = (diff_base, local_sha, rules_base, tuple(exclude))
        if diff_base and entry not in ranges:
            ranges.append(entry)
        elif strict and not diff_base:
            raise RuntimeError("cannot establish pushed change base")
    diff = "".join(git(repo, *DIFF_FLAGS, b, h) for b, h, _r, _x in ranges)
    log = "".join(git(repo, "log", "--format=%B%n", h, "--not", *x) for _b, h, _r, x in ranges)
    return diff, log, (ranges[0][2] if ranges else None)


def collect_stop(repo, base_override=None, strict=False):
    if not is_commit(repo, "HEAD"):
        if strict:
            raise RuntimeError("cannot establish Stop change base")
        return untracked_diff(repo), "", None
    ref = base_override or default_remote_ref(repo)
    mb = merge_base(repo, ref, "HEAD") if ref else None
    if strict and not mb:
        raise RuntimeError("cannot establish Stop change base")
    if mb:
        diff = git(repo, *DIFF_FLAGS, mb)          # merge-base -> working tree (committed + uncommitted)
        log = git(repo, "log", "--format=%B%n", f"{mb}..HEAD")
    else:
        diff, log = git(repo, *DIFF_FLAGS, "HEAD"), ""
    return diff + untracked_diff(repo, strict=strict), log, mb


# ---------------------------------------------------------------------------
# Diff parsing, filtering, secret scan, chunking
# ---------------------------------------------------------------------------

class FileDiff:
    def __init__(self, text):
        self.text = text
        self.path = _diff_path(text)
        self.data = False       # set by evaluate() for a configured data path (regex-scanned only)
        self.binary = bool(re.search(r"(?m)^(Binary files .* differ|GIT binary patch)$", text))
        self.added, self.removed = 0, 0
        self.added_lines = []   # (new line number, content)
        in_hunk, new_line = False, 0
        for line in text.splitlines():
            if line.startswith("@@"):
                m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", line)
                new_line = int(m.group(1)) if m else 0
                in_hunk = True
            elif not in_hunk:
                continue
            elif line.startswith("+"):
                self.added += 1
                self.added_lines.append((new_line, line[1:]))
                new_line += 1
            elif line.startswith("-"):
                self.removed += 1
            elif not line.startswith("\\"):
                new_line += 1

    @property
    def excluded(self):
        return exclusion_reason(self.path) is not None


def _unquote(path):
    path = path.strip()
    if len(path) >= 2 and path[0] == path[-1] == '"':
        path = path[1:-1]
    return path


def _diff_path(text):
    new = re.search(r"(?m)^\+\+\+ (.+)$", text)
    if new and _unquote(new.group(1)) != "/dev/null":
        return re.sub(r"^b/", "", _unquote(new.group(1)))
    old = re.search(r"(?m)^--- (.+)$", text)
    if old and _unquote(old.group(1)) != "/dev/null":
        return re.sub(r"^a/", "", _unquote(old.group(1)))
    renamed = re.search(r"(?m)^rename to (.+)$", text)
    if renamed:
        return _unquote(renamed.group(1))
    header = text.splitlines()[0] if text else ""
    return _unquote(header.rsplit(" b/", 1)[-1]) if " b/" in header else header


def exclusion_reason(path):
    name = path.rsplit("/", 1)[-1]
    if name in LOCKFILES:
        return "lockfile"
    if path.startswith("dist/") or "/dist/" in path:
        return "build output"
    if name.endswith(MINIFIED_SUFFIXES):
        return "minified"
    if path.startswith(".jev/"):
        return "jev-gate itself"
    return None


def split_diff(text):
    return [FileDiff(part) for part in re.split(r"(?m)^(?=diff --git )", text) if part.strip()]


def _real_secret(kind, value, path):
    """Filter obvious non-secrets. Format-specific patterns stay strict; the generic one is looser."""
    if any(word in value.lower() for word in PLACEHOLDER_WORDS):
        return False
    if kind == GENERIC_KIND:
        if TEST_PATH_RE.search(path):
            return False  # test fixtures; Jev's secret_added question still reads them
        if not (re.search(r"[0-9]", value) and re.search(r"[A-Za-z]", value)):
            return False  # words like "dropbox-access-token", not a random value
        if re.fullmatch(r"[A-Z0-9_]+", value) and "_" in value:
            return False  # an environment variable name
    return True


def scan_secrets(files):
    hits = []
    for f in files:
        if f.binary:
            continue
        for line_no, content in f.added_lines:
            for kind, pattern in SECRET_PATTERNS:
                for m in pattern.finditer(content):
                    if _real_secret(kind, m.group("v"), f.path):
                        hits.append({"file": f.path, "line": line_no, "kind": kind,
                                     "hint": m.group("v")[:4] + "..."})
    return hits


def redact(text):
    for kind, pattern in SECRET_PATTERNS:
        text = pattern.sub(lambda m: m.group(0).replace(m.group("v"), f"[REDACTED {kind}]"), text)
    return text


# 1Password item ids (0.1.15, 2026-11-24, Narathip: hillclimb Jev on them, keep it the second reviewer).
# An item id is 26 lowercase letters and digits; it names an item, it is not the secret. Jev read
# rows full of them as keys (19 of 19 real secret_added fails, 2026-11-13 to 24). An id the change itself
# shows in a 1Password place (inside an op:// path, after "item" or "item id", as the value of a
# *_item / item_id / "id" field, or after its 1Password category and a middle dot) is written as
# ITEM_ID_LABEL in what Jev reads, but only on a line where nothing else looks random (RANDOM_RUN):
# a line that also holds a possible key is shown exactly as it is. The regex scan and TruffleHog still
# read the raw diff. Eval: scripts/jev-gate/evals/secret-added (README there).
ITEM_ID_LABEL = "[1Password item id]"
_ID = r"(?P<id>[a-z0-9]{26})(?![A-Za-z0-9])"
ITEM_ID_PLACES = (
    re.compile(r"op://[^/\s`'\"|]{1,40}(?: [^/\s`'\"|]{1,40}){0,3}/" + _ID),
    re.compile(r"(?i)(?<![A-Za-z0-9])items?(?:[ _-]?ids?)?[\"'`]?(?:[ \t]*[:=])?[ \t]*[\"'`]?" + _ID),
    re.compile(r"(?i)[A-Za-z0-9]_item[\"'`]?[ \t]*[:=][ \t]*[\"'`]" + _ID),
    re.compile(r"[\"']id[\"'][ \t]*:[ \t]*[\"']" + _ID),        # a vault-items row: {"id": "<item id>"}
    # the registry's item cell: its 1Password category, a middle dot, the id ("api credential · `id`")
    re.compile(r"(?i)\b(?:api credential|login|password|secure note|server|database|ssh key|document)"
               r"[ \t]*·[ \t]*`?" + _ID),
)


def item_ids(texts):
    """1Password item ids that `texts` shows in a 1Password place (ITEM_ID_PLACES)."""
    found = set()
    for text in texts:
        for pattern in ITEM_ID_PLACES:
            found.update(m.group("id") for m in pattern.finditer(text))
    # a real id is all lowercase: a mixed-case value in the same place may be a key (the places match words in any case)
    return {i for i in found if re.fullmatch(r"[a-z0-9]{26}", i) and re.search(r"[0-9]", i) and re.search(r"[a-z]", i)}


# A run of 16+ letters and digits with both in it, other than an item-id shape: a value that may be a
# key. A line holding one is left exactly as it is, so Jev still reads a key next to a reference.
# (An id-shaped value the change does not show in a 1Password place stays as it is too.)
RANDOM_RUN = re.compile(r"(?<![A-Za-z0-9])(?![a-z0-9]{26}(?![A-Za-z0-9]))(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])"
                        r"[A-Za-z0-9]{16,}(?![A-Za-z0-9])")


def label_item_ids(text, ids):
    """`text` with each id in `ids` written as ITEM_ID_LABEL, only on lines where nothing else looks random."""
    if not ids:
        return text
    one = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(sorted(ids)) + r")(?![A-Za-z0-9])")
    out = []
    for line in text.splitlines(keepends=True):
        labelled = one.sub(ITEM_ID_LABEL, line)
        out.append(line if labelled == line or RANDOM_RUN.search(labelled) else labelled)
    return "".join(out)


def files_summary(files):
    lines, size = [], 0
    for f in files:
        if f.binary:
            note = " (binary, not shown)"
        elif f.data:
            note = " (data export, secret-scanned only, not shown)"
        elif f.excluded:
            note = f" ({exclusion_reason(f.path)}, not shown)"
        else:
            note = ""
        entry = f"{f.path} (+{f.added} -{f.removed}){note}"
        if size + len(entry) > FILES_LIST_CHARS:
            lines.append(f"... and {len(files) - len(lines)} more files")
            break
        lines.append(entry)
        size += len(entry) + 1
    return lines


def _pieces(text, limit):
    """Split one diff into pieces of at most `limit` bytes. Prefer line breaks so one row stays whole."""
    if len(text.encode("utf-8")) <= limit:
        return [text]
    pieces, buf, size = [], [], 0
    for line in text.splitlines(keepends=True):
        raw = line.encode("utf-8")
        n = len(raw)
        if n > limit:
            if buf:
                pieces.append("".join(buf))
                buf, size = [], 0
            start = 0
            while start < n:
                end = min(n, start + limit)
                while end > start and (raw[end - 1] & 0xC0) == 0x80:
                    end -= 1
                if end == start:
                    end = min(n, start + limit)
                pieces.append(raw[start:end].decode("utf-8", errors="ignore"))
                start = end
            continue
        if buf and size + n > limit:
            pieces.append("".join(buf))
            buf, size = [], 0
        buf.append(line)
        size += n
    if buf:
        pieces.append("".join(buf))
    return pieces


def make_chunks(texts, limit):
    """Pack diff texts into chunks of at most `limit` bytes, in order.

    A single file larger than `limit` is split across chunks so the review can
    still see every line. Nothing is dropped here; the caller drops only the
    chunks past MAX_CHUNKS.
    """
    pieces = []
    for text in texts:
        pieces.extend(_pieces(text, limit))
    chunks, current, size = [], [], 0
    for text in pieces:
        n = len(text.encode("utf-8"))
        if current and size + n > limit:
            chunks.append("".join(current))
            current, size = [], 0
        current.append(text)
        size += n
    if current:
        chunks.append("".join(current))
    return chunks


# ---------------------------------------------------------------------------
# Jev API
# ---------------------------------------------------------------------------

def valid_key(key):
    """Accept resolved HTTP-header credentials only; never echo a rejected value."""
    return (isinstance(key, str) and bool(key) and not key.lower().startswith("op://")
            and key.isascii() and all(32 < ord(c) < 127 for c in key))


STOP_ALERT = " Tell Narathip by iMessage once (critical-blocker workflow) and stop; do not push."
# Claude Code cloud adds the Authorization header for api.typesafe.ai itself (a "network
# secret"); the session never sees the value. This marker means "send no header of our own".
NETWORK_SECRET = "claude-cloud-network-secret"


def claude_cloud():
    return os.environ.get("CLAUDE_CODE_REMOTE", "").lower() == "true"


def is_macos():
    """The Macs keep the key in the Keychain; cloud agent sessions run on Linux."""
    return sys.platform == "darwin"


KEYCHAIN_LOCKED = "keychain-locked"
# One read of the Jev key's Keychain copy (0.1.17, 2026-12-04, Narathip: "if we cant use keychain through ssh, why do
# we allow the agents to go through it and hit the wall?"): typesafe_key.keychain_lookup, which jev-key and
# with-typesafe-key.py use too. macOS never lets an SSH login read the login Keychain (`security` exit 36); the
# lookup then gets the key through the Mac's logged-in session (login_session.py, a one-shot job there). This file
# has no Keychain read of its own: on a Mac, with no TYPESAFE_API_KEY in the environment, it loads typesafe_key.py by
# path: the machine's install first (`jev-key install`), then the copy install.py puts beside this file in every
# other repository (.jev/typesafe_key.py), then nuey-skills' own. So the gate brings its lookup with it, and a Mac
# without the install still reads the key (a desktop login directly; an SSH login when the 1Password helper's
# login_session.py is installed, as on every Mac). CI, cloud and Linux never load it.
# Old-Way: until 0.1.17 the gate ran `security` itself, and a run started over SSH got no Jev review (keychain-locked)
# unless it was given TYPESAFE_API_KEY.
TYPESAFE_KEY_INSTALLED = ".local/share/jev-key/typesafe_key.py"   # under the home folder
TYPESAFE_KEY_BESIDE = "typesafe_key.py"                           # beside this file: install.py's copy in .jev/
TYPESAFE_KEY_IN_REPO = "scripts/typesafe-key/typesafe_key.py"     # under nuey-skills' root
TYPESAFE_KEY_MISSING = "typesafe-key-not-found"
# A lookup that ends with no key for a reason that is not the key -> its credential source. Each behaves like
# keychain-locked since 0.1.8: never "rejected", never the revoked legacy file, a block only where a review is required.
KEYCHAIN_UNAVAILABLE = {"locked": KEYCHAIN_LOCKED, "slow": "keychain-slow", "failed": "keychain-failed",
                        "unrouted": "keychain-unrouted"}
KEYCHAIN_STATE = {"unavailable": "", "read_through": None}   # read_through: 'direct' or 'session', never the value
NOT_REJECTED = " The key was not tested and is not rejected; do not replace it."
# Said as a fact, never as a step: over SSH the key is not piped to a Mac that holds it (reach-other-mac).
ENVIRONMENT_WORKS = (" A run that already has TYPESAFE_API_KEY in its environment reads no Keychain; do not send "
                     "the key over SSH to get there.")
KEYCHAIN_LOCKED_MESSAGE = (
    "jev-gate: neither this login nor this Mac's logged-in session could read the Keychain (nobody is logged in at "
    "the Mac, or its Keychain is locked there), so the Jev key was not read." + NOT_REJECTED +
    " It works once someone has logged in at the Mac, there or through Screen Sharing." + ENVIRONMENT_WORKS)
UNAVAILABLE_MESSAGES = {
    KEYCHAIN_LOCKED: KEYCHAIN_LOCKED_MESSAGE,
    "keychain-slow": ("jev-gate: this Mac's logged-in session did not answer the Jev key read in time." +
                      NOT_REJECTED + " Run it again." + ENVIRONMENT_WORKS),
    "keychain-failed": ("jev-gate: the Jev key read failed in this Mac's logged-in session for a reason other than a "
                        "locked Keychain." + NOT_REJECTED + " The reason is in "
                        "~/.local/state/jev-key/session-read/reads.log on this Mac." + ENVIRONMENT_WORKS),
    "keychain-unrouted": ("jev-gate: this login cannot read the Keychain and this Mac lacks an installed part to pass "
                          "the read to its logged-in session: login_session.py or the Jev key lookup." +
                          NOT_REJECTED + " Run `jev-key install` and "
                          ".agents/skills/1password-agent-access/scripts/install_local.py from nuey-skills main "
                          "(neither changes this repository)."),
    # The fix named first changes no repository. A repository's own gate files are brought up to date only through a
    # pull request (rollout.py lands it with agent-merge), never by running install.py on it by hand.
    TYPESAFE_KEY_MISSING: ("jev-gate: no typesafe_key.py (the one Jev key lookup) was found on this Mac or beside the "
                           "gate, so the Keychain copy was not read." + NOT_REJECTED + " Run `jev-key install` from "
                           "nuey-skills main (it changes no repository). To put the lookup beside this repository's "
                           "gate, use `python3 scripts/jev-gate/rollout.py <repository> --message-file MSG` there, "
                           "which lands it through a pull request."),
}


def key_setup_message(credential_source, failure_kind):
    """One line naming where the key is missing or rejected and the fix. Never the value.

    A missing or rejected key blocks everywhere (Narathip, 2026-10-18), so a key that
    silently stops working cannot hide behind autonomous work. A Keychain that cannot be read
    is not a key problem and never says "rejected" (2026-11-01; every such case since 0.1.17)."""
    if credential_source in UNAVAILABLE_MESSAGES:
        return UNAVAILABLE_MESSAGES[credential_source]
    rejected = failure_kind in ("credential_rejected", "legacy_source_revoked")
    if credential_source == NETWORK_SECRET:
        return ("jev-gate: Jev key missing or rejected in this Claude Code cloud environment: add or "
                "update the api.typesafe.ai network secret (header Authorization) in its settings.")
    if is_macos():
        return ("jev-gate: Jev key rejected on this Mac: save the new key in 1Password, then run "
                "jev-key update-all." if rejected else
                "jev-gate: Jev key missing in this Mac's Keychain: run jev-key refresh.")
    if credential_source in LINUX_FILE_SOURCES:
        return ("jev-gate: Jev key rejected on this machine: save the new key in 1Password, then run "
                "jev-key update-all on MacBook Pro M1 (or jev-key refresh --owner <you> here)." if rejected else
                "jev-gate: Jev key file ~/.config/jev-key/credential is missing, unreadable or not mode 600 on "
                "this machine: run jev-key refresh --owner <you> (typesafe-local-access skill).")
    return ("jev-gate: Jev key rejected in this environment: replace TYPESAFE_API_KEY in its secrets "
            "settings." if rejected else
            "jev-gate: Jev key missing in this environment: add TYPESAFE_API_KEY to its secrets settings "
            "(Cursor cloud agent secrets, Codex cloud environment secrets, Hermes Cloud).")


def typesafe_key_module():
    """typesafe_key.py, the one Jev key lookup, loaded by path (this file runs alone, under `python -I` too): the
    machine's install, else the copy beside this file (install.py puts one in another repository's .jev/), else
    nuey-skills' own, its root worked out from this file's place (scripts/jev-gate/ or .jev/). None when none
    loads or knows keychain_lookup (an install from before 0.1.17 is passed over for the next place)."""
    import importlib.util
    here = Path(__file__).resolve().parent
    root = here.parent if here.name == ".jev" else here.parent.parent
    for path in (Path.home() / TYPESAFE_KEY_INSTALLED, here / TYPESAFE_KEY_BESIDE, root / TYPESAFE_KEY_IN_REPO):
        try:
            spec = importlib.util.spec_from_file_location("_jev_typesafe_key", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception:  # missing, unreadable or broken: try the next place
            continue
        if callable(getattr(module, "keychain_lookup", None)):
            return module
    return None


def keychain_key():
    """The copy jev-key keeps in this Mac's login Keychain, read through typesafe_key.keychain_lookup (an SSH login
    gets it through the logged-in session); never printed. Sets KEYCHAIN_STATE["read_through"] when a key was read.

    When the copy is missing, ask jev-key to restore it from 1Password once, then look again. A lookup that cannot
    read (KEYCHAIN_UNAVAILABLE), or no typesafe_key.py, sets KEYCHAIN_STATE["unavailable"]; a heal cannot help then."""
    KEYCHAIN_STATE.update(unavailable="", read_through=None)
    if os.environ.get("TYPESAFE_KEYCHAIN", "on") == "off" or sys.platform != "darwin":
        return ""
    lookup = typesafe_key_module()
    if lookup is None:
        KEYCHAIN_STATE["unavailable"] = TYPESAFE_KEY_MISSING
        return ""
    helper = Path.home() / ".local/bin/jev-key"
    for attempt in (0, 1):
        try:
            key, state = lookup.keychain_lookup(timeout=10)
        except Exception:  # it fails open by design; a raise is a bug there: say so, never the legacy file
            key, state = "", "failed"
        if state in ("direct", "session"):
            if not valid_key(key):
                return ""
            KEYCHAIN_STATE["read_through"] = state
            return key
        if state in KEYCHAIN_UNAVAILABLE:
            KEYCHAIN_STATE["unavailable"] = KEYCHAIN_UNAVAILABLE[state]
            return ""
        if state != "missing" or attempt or not os.access(helper, os.X_OK):
            return ""
        try:
            subprocess.run([str(helper), "heal"], capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            return ""
    return ""


# Linux local copy (2026-11-16, the Dell XPS 13): one line, the key only, mode 600, written by
# jev-key from 1Password. Where jev-key is installed, the legacy ~/.config/typesafe/.env is never read.
LINUX_KEY_FILE = ".config/jev-key/credential"
LINUX_FILE_SOURCES = ("linux-file", "linux-file-missing", "linux-file-unsafe", "linux-file-invalid")


def linux_file_key():
    """(key, source) from the Linux key file kept by jev-key, or ("", None) when this machine has no
    jev-key (cloud sessions, Hermes Cloud: they keep the environment and legacy-file route).

    A missing file is healed once with `jev-key heal`. A file that is not ours, not a plain file, or
    readable by group or others is refused, never read. Never printed."""
    if os.environ.get("TYPESAFE_KEYCHAIN", "on") == "off" or sys.platform == "darwin":
        return "", None
    path = Path.home() / LINUX_KEY_FILE
    helper = Path.home() / ".local/bin/jev-key"
    for attempt in (0, 1):
        try:
            st = os.lstat(path)
        except OSError:
            st = None
        if st is not None:
            break
        if not os.access(helper, os.X_OK):
            return "", None
        if attempt:
            return "", "linux-file-missing"
        try:
            subprocess.run([str(helper), "heal"], capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            return "", "linux-file-missing"
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        return "", "linux-file-unsafe"
    try:
        key = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return "", "linux-file-invalid"
    return (key, "linux-file") if valid_key(key) else ("", "linux-file-invalid")


def load_credential():
    """Environment wins, including explicit invalid/empty values; no silent fallback.
    Then the Keychain copy (jev-key, Mac) or the key file (jev-key, Linux); then the legacy
    file unless marked revoked, only where jev-key is not installed."""
    KEYCHAIN_STATE.update(unavailable="", read_through=None)
    policy = os.environ.get("TYPESAFE_KEY_SOURCE", "auto")
    if policy not in ("auto", "environment"):
        return "", "invalid-policy"
    if "TYPESAFE_API_KEY" in os.environ:
        key = os.environ["TYPESAFE_API_KEY"]
        return (key, "environment") if valid_key(key) else ("", "invalid-environment")
    if policy == "environment":
        return "", "missing-environment"
    key = keychain_key()
    if key:
        return key, "keychain"
    if KEYCHAIN_STATE["unavailable"]:
        return "", KEYCHAIN_STATE["unavailable"]  # never fall through to the revoked file and call it "rejected"
    key, source = linux_file_key()
    if source:
        return key, source
    if (Path.home() / ".config/typesafe/legacy-source-revoked.json").exists():
        return "", "revoked-legacy-file"
    env_file = Path.home() / ".config/typesafe/.env"
    try:
        text = env_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return "", "missing-file"
    values = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].strip()
        name, sep, value = line.partition("=")
        if sep and name.strip() == "TYPESAFE_API_KEY":
            value = value.strip()
            if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
                value = value[1:-1]
            values.append(value)
    if len(values) == 1 and valid_key(values[0]):
        return values[0], "legacy-file"
    return "", "invalid-file"


def load_key():
    return load_credential()[0]


def read_through(credential_source):
    """How the Keychain copy was read ('direct' or 'session') for a key from the Keychain, else None."""
    return KEYCHAIN_STATE["read_through"] if credential_source == "keychain" else None


def key_check():
    """--mode key-check (0.1.17): load the key as a review would, with no network call and no review, and print one
    JSON line, never the value. Exit 0 when a key was loaded, else 1. The 6-hourly replay runs it on each Mac over
    SSH, so keep the shape."""
    key, source = load_credential()
    if not key and claude_cloud():
        key, source = NETWORK_SECRET, NETWORK_SECRET  # as run(): the platform adds the header
    print(json.dumps({"credential_ready": bool(key), "credential_source": source,
                      "read_through": read_through(source)}))
    return 0 if key else 1


def question_payload(qid):
    q = QUESTIONS[qid]
    return {"type": "noul", "instructions": q["instructions"], "criteria": dict(q["criteria"])}


def ask_jev(key, state, qids, deadline):
    """One request. Returns {"answers": {qid: p}, "model", "input_tokens", "output_tokens"}."""
    body = json.dumps({"model": MODEL, "state": state,
                       "questions": {q: question_payload(q) for q in qids}},
                      ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": f"jev-gate/{VERSION}"}
    if key != NETWORK_SECRET:  # network secret: the platform proxy adds the header
        headers["Authorization"] = f"Bearer {key}"
    last = "no attempt made"
    for _attempt in range(1 + RETRIES):
        remaining = deadline - time.monotonic()
        if remaining < 1.0:
            raise JevError(f"time budget used up ({last})")
        try:
            with urlopen(Request(ENDPOINT, data=body, headers=headers, method="POST"),
                         timeout=min(CALL_TIMEOUT_S, remaining)) as resp:
                data = json.loads(resp.read(MAX_RESPONSE_BYTES).decode("utf-8"))
            return _parse_answers(data, qids)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read(200).decode("utf-8", "replace").replace("\n", " ")
            except (OSError, AttributeError, UnicodeError, KeyError):
                detail = ""
            last = f"HTTP {exc.code}" + (f" {detail}" if detail else "")
            if exc.code < 500 and exc.code != 429:
                raise JevError(last) from None
        except JevError:
            raise
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last = type(exc).__name__
    raise JevError(last)


def _parse_answers(data, qids):
    try:
        if data.get("model") != MODEL:
            raise ValueError
        answers = {}
        for q in qids:
            p = data["answers"][q]["noul"]
            if isinstance(p, bool) or not isinstance(p, (int, float)) or not 0 <= p <= 1:
                raise ValueError
            answers[q] = float(p)
        usage = data.get("usage") or {}
        return {"answers": answers, "model": str(data.get("model", "")),
                "input_tokens": int(usage.get("input_tokens", 0) or 0),
                "output_tokens": int(usage.get("output_tokens", 0) or 0)}
    except (KeyError, TypeError, ValueError, AttributeError):
        raise JevError("unexpected response shape") from None


# ---------------------------------------------------------------------------
# Cache (local modes): unchanged diff + task + rules -> reuse Jev answers
# ---------------------------------------------------------------------------

def cache_path(repo):
    out = git_try(repo, "rev-parse", "--git-common-dir")
    if not out:
        return None
    path = Path(out.strip())
    return (path if path.is_absolute() else Path(repo) / path) / "jev-gate-cache"


def _cache_load(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _cache_store(path, key, value):
    data = _cache_load(path)
    data[key] = value
    if len(data) > CACHE_ENTRIES:
        data = dict(list(data.items())[-CACHE_ENTRIES:])
    try:
        path.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass


JUDGED_ENTRIES = 500


def judged_path():
    """Machine-wide record of verdicts a fresh complete review already gave (0.1.19, 2026-12-15).

    Not the advisory answer cache: that one is switched off by --require-review, so the pre-push hook called Jev again
    for a commit it had already judged (hetzner, 4 Dec: one commit 57 times in 61 minutes). Entries are written only
    after a fresh, complete, model-verified review, and read only by the pre-push gate."""
    return Path.home() / ".local/share/jev-gate/judged.json"


def _judged_store(path, key, value):
    data = _cache_load(path)
    data[key] = value
    if len(data) > JUDGED_ENTRIES:
        data = dict(list(data.items())[-JUDGED_ENTRIES:])
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, path)   # a second push at the same time never reads a half-written file
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def evaluate(diff_text, *, task, rules, profile, key, deadline, cache_file=None, repository="", data_paths=(),
             judged_file=None, known=None, refuse_too_big=False):
    """Run the regex scan and the Jev questions. Returns a result dict (no diff or task text).

    A file under a data path (data_paths_for) is secret-scanned like every file but is not sent to Jev.
    refuse_too_big (a required review): a diff past MAX_CHUNKS can never be verified, so nothing is sent to Jev."""
    files = split_diff(diff_text)
    for f in files:
        f.data = (not f.binary) and any(fnmatch.fnmatchcase(f.path, pat) for pat in data_paths)
    shown = [f for f in files if not f.binary and not f.excluded and not f.data]
    hits = scan_secrets(files)
    result = {"profile": profile, "model": "", "checks": [], "regex_hits": hits,
              "jev_status": "ok", "error": "", "calls": 0, "chunks": 0, "unchecked_chunks": 0, "reused_chunks": 0,
              "input_tokens": 0, "output_tokens": 0, "files": len(files), "data_files": sum(f.data for f in files),
              "diff_bytes": len(diff_text.encode("utf-8"))}
    classes = [(q, c) for q, c in PROFILES[profile]
               if not (q == TASK_QUESTION and not task) and not (q == "breaks_rule" and not rules)]
    if not shown and not hits:
        result["jev_status"] = "empty"
        return _finish(result, {}, classes)
    if not key:
        result["jev_status"] = "no-key"
        return _finish(result, {}, classes)
    if not shown:
        result["jev_status"] = "nothing to ask"
        return _finish(result, {}, classes)

    base_state = {"repository": repository, "changed_files": files_summary(files)}
    if rules:
        base_state["rules"] = rules
    if task:
        base_state["task"] = task
    # The task is sent only with the first part. Do not let a long PR body shrink every part.
    sizing = {k: v for k, v in base_state.items() if k != "task"}
    overhead = len(json.dumps(sizing, ensure_ascii=False).encode("utf-8"))
    limit = max(MIN_CHUNK_BYTES, STATE_BYTES - overhead)
    texts = [redact(f.text) for f in shown]
    all_chunks = make_chunks(texts, limit)
    result["unchecked_chunks"] = max(0, len(all_chunks) - MAX_CHUNKS)
    if result["unchecked_chunks"]:
        # Too big to review whole: the refusal names the files that make it so (0.1.20, size_fix). Paths and sizes only.
        sizes = sorted(((len(t.encode("utf-8")), f.path) for f, t in zip(shown, texts)), key=lambda x: (-x[0], x[1]))
        result["biggest_files"] = [{"file": path, "bytes": n} for n, path in sizes[:BIGGEST_FILES]]
        if refuse_too_big:
            result.update(jev_status="too-big", unchecked_chunks=len(all_chunks))
            return _finish(result, {}, classes)
    chunks = all_chunks[:MAX_CHUNKS]
    result["chunks"] = len(chunks)
    # A file is partly reviewed only when some of its diff sits in a dropped chunk.
    covered = len("".join(chunks).encode("utf-8"))
    used, partial = 0, 0
    if result["unchecked_chunks"]:
        for text in texts:
            n = len(text.encode("utf-8"))
            if used + n > covered:
                partial += 1
            used += n
    result["truncated_files"] = partial
    ids = item_ids(texts)   # labelled after chunking, so the chunks and coverage above stay as they were
    chunks = [label_item_ids(c, ids) for c in chunks]

    diff_qids = [q for q, _ in classes if q != TASK_QUESTION]
    requests = []
    for i, chunk in enumerate(chunks):
        state = dict(base_state, diff=chunk, diff_scope=(
            "whole change" if len(chunks) == 1 and not result["unchecked_chunks"] else
            f"part {i + 1} of {len(chunks) + result['unchecked_chunks']}: `diff` shows only some files "
            "of the change; `changed_files` lists all of them"))
        qids = list(diff_qids)
        if i == 0 and any(q == TASK_QUESTION for q, _ in classes):
            qids.append(TASK_QUESTION)
        if i > 0:
            state.pop("task", None)  # only the task question needs it
        requests.append((state, qids))

    # Bind cache entries to the resolved credential without persisting its value or
    # a reusable standalone credential fingerprint. Rotation cannot reuse an old PASS.
    cache_key = hmac.new(key.encode("utf-8"),
                         json.dumps([VERSION, MODEL, requests]).encode("utf-8"),
                         hashlib.sha256).hexdigest()
    if cache_file:
        cached = _cache_load(cache_file).get(cache_key)
        if isinstance(cached, dict) and isinstance(cached.get("answers"), dict):
            result.update(model=cached.get("model", ""), jev_status="cached")
            return _finish(result, cached["answers"], classes)
    task_only = None
    if known and not known.get("task_only"):
        # CI, an edit of the pull request (earlier_verdict): this commit, diff, rules and task were already judged by a
        # fresh complete review; the secret scan above ran again, the Jev answers stand and no call is made.
        result.update(model=known.get("model", ""), jev_status="reused", chunks=len(chunks))
        return _finish(result, known["answers"], classes)
    if known:
        # Only the pull request text changed: the answers about the diff stand, and task_unmet alone is asked again, on
        # the first part (a title or body edit must not keep the pass or fail the old text earned).
        task_only = known
        requests = [(requests[0][0], [TASK_QUESTION])] if any(q == TASK_QUESTION for q, _ in classes) else []
        if not requests:
            result.update(model=known.get("model", ""), jev_status="reused", chunks=len(chunks))
            return _finish(result, known["answers"], classes)
    if judged_file:
        judged = _cache_load(judged_file).get("judged:" + cache_key)
        if isinstance(judged, dict) and isinstance(judged.get("answers"), dict):
            # Same diff, task, rules, gate version, model and credential as a review that was fresh and complete:
            # its answers stand, so the verdict is the same (a fail still blocks). No Jev call.
            result.update(model=judged.get("model", ""), jev_status="reused", chunks=len(chunks))
            return _finish(result, judged["answers"], classes)

    answers, models, errors = {}, set(), []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        futures = [pool.submit(ask_jev, key, state, qids, deadline) for state, qids in requests]
        for fut in futures:
            try:
                got = fut.result()
            except JevError as exc:
                errors.append(str(exc))
                continue
            result["calls"] += 1
            result["input_tokens"] += got["input_tokens"]
            result["output_tokens"] += got["output_tokens"]
            models.add(got["model"])
            for q, p in got["answers"].items():
                answers[q] = max(p, answers.get(q, 0.0))
    result["model"] = ",".join(sorted(m for m in models if m))
    if task_only and not errors:
        answers = dict(task_only["answers"], **{q: p for q, p in answers.items()})
        result["reused_chunks"] = len(chunks) - 1 if chunks else 0   # their answers are the earlier run's
        result["model"] = result["model"] or task_only.get("model", "")
    if errors:
        result["jev_status"] = "unavailable"
        result["error"] = "; ".join(sorted(set(errors)))
    else:
        stored = {"answers": answers, "model": result["model"], "time": int(time.time())}
        if cache_file:
            _cache_store(cache_file, cache_key, stored)
        result = _finish(result, answers, classes)
        if judged_file and result["model_verified"]:
            _judged_store(judged_file, "judged:" + cache_key, stored)
        return result
    return _finish(result, answers, classes)


def _finish(result, answers, classes):
    checks, verdict = [], "pass"
    jev_ok = result["jev_status"] in ("ok", "cached", "reused")
    for qid, cls in classes:
        p = answers.get(qid)
        if p is None:
            status = "not asked"
        elif cls == "block" and p >= BLOCK_T:
            status = "fail" if jev_ok else "warn"   # Jev partly unavailable: never block on it
        elif p >= WARN_T:
            status = "warn"
        else:
            status = "ok"
        checks.append({"id": qid, "class": cls, "p": None if p is None else round(p, 4),
                       "status": status, "meaning": QUESTIONS[qid]["meaning"]})
        if status == "fail":
            verdict = "fail"
        elif status == "warn" and verdict == "pass":
            verdict = "warn"
    if result["regex_hits"]:
        verdict = "fail"
    # "reused": the same input was reviewed fresh and complete before (judged_path), so it counts as verified.
    result["model_verified"] = (result["jev_status"] == "reused" or
                                (result["jev_status"] == "ok" and result["calls"] > 0
                                 and result["calls"] + result.get("reused_chunks", 0) == result["chunks"]
                                 and result["unchecked_chunks"] == 0
                                 and result.get("truncated_files", 0) == 0))
    result["failure_kind"] = ("credential_rejected" if any(code in result.get("error", "")
                              for code in ("HTTP 401", "HTTP 403")) else
                              "no_credentials" if result["jev_status"] == "no-key" else
                              "provider_unavailable" if result["jev_status"] == "unavailable" else "")
    result["replacement_needed"] = result["failure_kind"] == "credential_rejected"
    result["review_status"] = ("reused" if result["jev_status"] == "reused" else
                               "verified" if result["model_verified"] else
                               "cached" if result["jev_status"] == "cached" else
                               "no-change" if result["jev_status"] == "empty" else "incomplete")
    result["checks"] = checks
    result["answers"] = dict(answers)
    result["verdict"] = verdict
    return result


# ---------------------------------------------------------------------------
# Inputs: task text, rules, profile, override
# ---------------------------------------------------------------------------

def task_text(explicit, commit_log):
    if explicit:
        text = explicit
    else:
        title, body = os.environ.get("PR_TITLE", "").strip(), os.environ.get("PR_BODY", "").strip()
        text = f"{title}\n\n{body}".strip() if (title or body) else NOISE_TRAILER_RE.sub("", commit_log)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text[:TASK_CHARS]


def read_rules(repo, base=None):
    for name in ("AGENTS.md", "CLAUDE.md"):
        text = git_try(repo, "show", f"{base}:{name}") if base else None   # rules as they were before the change
        if text is None:
            try:
                text = (Path(repo) / name).read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = None
        if text and text.strip():
            return text[:RULES_CHARS]
    return ""


DATA_PATH_RE = re.compile(r"^\.?[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.*-]+)*/[A-Za-z0-9_.*-]*\.(?:json|jsonl|csv)$")
NEVER_DATA_BRANCHES = ("main", "master")


def pushed_refs(stdin_text):
    """The pre-push hook's stdin lines that push something, as [local ref, local sha, remote ref, remote sha]."""
    refs = [line.split() for line in stdin_text.splitlines()]
    return [r for r in refs if len(r) == 4 and set(r[1]) != {"0"}]   # all zeros: a deleted branch


def data_paths_for(repo, base, mode, stdin_text=""):
    """Paths whose changes are data exports, not code (backup exports such as saas/*.json).

    Narrow on purpose: the patterns come from `data_paths` in .jev/config.json as it is on the BASE
    (the default branch), so a change cannot grant itself the exemption; each pattern must sit under a
    literal directory and end in .json, .jsonl or .csv; never in ci mode; never when a push or the
    current branch is the default branch. Files matched are still secret-scanned, only the model skips them."""
    if mode == "ci" or not base:
        return ()
    raw = git_try(repo, "show", f"{base}:.jev/config.json")
    try:
        listed = json.loads(raw).get("data_paths", []) if raw else []
    except (ValueError, AttributeError):
        return ()
    patterns = tuple(p for p in listed if isinstance(p, str) and DATA_PATH_RE.match(p) and ".." not in p) \
        if isinstance(listed, list) else ()
    if not patterns:
        return ()
    default = default_remote_ref(repo)
    protected = set(NEVER_DATA_BRANCHES) | ({default.split("/", 1)[-1]} if default else set())
    if mode == "pre-push":
        refs = pushed_refs(stdin_text)
        branches = [r[2][len("refs/heads/"):] for r in refs if r[2].startswith("refs/heads/")]
        if not branches or len(branches) != len(refs):
            return ()
    else:
        head = (git_try(repo, "symbolic-ref", "-q", "--short", "HEAD") or "").strip()
        branches = [head] if head else []
        if not branches:
            return ()
    return patterns if not any(b in protected for b in branches) else ()


def default_profile(repo):
    try:
        data = json.loads((Path(repo) / ".jev/config.json").read_text(encoding="utf-8"))
        if data.get("profile") in PROFILES:
            return data["profile"]
    except (OSError, ValueError, AttributeError):
        pass
    return "code"


def find_override(commit_log):
    m = OVERRIDE_RE.search(commit_log or "")
    return m.group(1)[:300] if m else ""


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _fmt_p(p):
    return "  -  " if p is None else f"{p:.2f}"


def human_report(rec, full=True, hints=None):
    """Verdict first, then each question. full=False lists only questions that flagged. A failing check also
    gets its fix line (with this repo's fix_hints), so commit, push and CI refusals say what to do too."""
    hints = hints or {}
    head = f"Jev gate: {rec['verdict'].upper()}"
    if rec.get("review_status") == "incomplete":
        head = f"Jev gate: INCOMPLETE (available checks: {rec['verdict'].upper()})"
    elif rec.get("review_status") == "cached":
        head += " (CACHED; authentication not rechecked)"
    elif rec.get("review_status") == "reused":
        head += " (SAME CHANGE ALREADY REVIEWED)"
    if rec.get("overridden"):
        head += f"  (OVERRIDDEN: {rec['override_reason']})"
    lines = [f"{head}   [profile {rec['profile']}, model {rec['model'] or '-'}, "
             f"{rec['latency_ms'] / 1000:.1f} s, jev-gate {VERSION}]"]
    status = rec["jev_status"]
    if rec.get("replacement_needed"):
        lines.append("  ACTION REQUIRED: credential rejected or legacy source revoked; replacement activation needed. Required check blocked.")
    if status == "unavailable":
        lines.append(f"  WARNING: Jev unavailable ({rec['error']}); model review is incomplete.")
    elif status == "no-key":
        lines.append("  WARNING: no resolved credential; model authentication was not verified.")
    elif status == "empty":
        lines.append("  No reviewable changes.")
    elif status == "cached":
        lines.append("  (answers reused from cache: diff and credential unchanged; not a fresh authentication test)")
    elif status == "reused":
        redo = ("amend the commit message or add a commit to re-judge" if rec.get("mode") != "ci" else
                "After editing the pull request text to fix a task_unmet, push a commit, even an empty one, to re-judge")
        lines.append("  (this exact change was already reviewed here by a fresh complete review; its answers are reused, no new Jev call. "
                     + redo + ")")
    for c in rec["checks"]:
        if not full and c["status"] in ("ok", "not asked"):
            continue
        label = {"fail": "FAIL", "warn": "warn", "ok": "ok", "not asked": "-"}[c["status"]]
        lines.append(f"  {label:<5} {c['id']:<17} {_fmt_p(c['p'])}  {c['meaning']}")
        if c["status"] == "fail" and c["id"] in QUESTIONS:
            lines.append("        fix: " + QUESTIONS[c["id"]]["fix"] + (f"; {hints[c['id']]}" if c["id"] in hints else ""))
    for h in rec["regex_hits"]:
        lines.append(f"  FAIL  regex secret scan   {h['file']}:{h['line']} looks like a {h['kind']} ({h['hint']})")
    if status == "too-big":
        lines.append(f"  Note: diff too large; no part was sent to Jev, all {rec['unchecked_chunks']} were only regex-scanned.")
    elif rec.get("unchecked_chunks"):
        lines.append(f"  Note: diff too large; {rec['unchecked_chunks']} part(s) were only regex-scanned.")
    if rec.get("truncated_files"):
        lines.append(f"  Note: diff too large; {rec['truncated_files']} file(s) were only partly reviewed.")
    if rec.get("unchecked_chunks"):
        lines.append(size_fix(rec))
    if rec["verdict"] == "fail" and not rec.get("overridden"):
        lines.append("  If Jev misread the change, add a trailer line 'Jev-Override: <reason>' to a commit in this change "
                     "(never to keep files that belong somewhere else).")
    return "\n".join(lines)


def _size(n):
    return f"{n / 1_000_000:.1f} MB" if n >= 1_000_000 else f"{max(1, round(n / 1000))} KB"


def size_fix(rec):
    """The fix of a change too big to review whole, said in the refusal itself (0.1.20, 2026-12-16).

    A job branch on the hetzner server grew to 3.2 MB (2.8 MB of raw test rows); every push ended INCOMPLETE with only
    "diff too large", which names no file and no way out, and 36 commits stayed in the job's clone. The limit and the
    block are unchanged: this only says which files make the change too big and where such rows belong. The way out
    (split it first) comes before the file names: a job's push note keeps only the line's first 700 characters."""
    big = ", ".join(f"{b['file']} ({_size(b['bytes'])})" for b in rec.get("biggest_files") or [])
    return (f"  Fix: this change is {_size(rec.get('diff_bytes', 0))}, more than the review reads ({MAX_CHUNKS} parts), "
            "so no push of it can pass as it is. Split the change first: smaller parts, each committed, pushed and "
            "landed on its own (commits not pushed yet may be rebuilt)."
            + (f" Biggest files in it: {big}." if big else "")
            + " Raw rows and saved output are data, not code to review: keep them under a data path (`data_paths` in "
            ".jev/config.json on the default branch), or out of Git with a slim result committed in their place. "
            "Never --no-verify.")


def cannot_pass_lines(rec, real_fail, stdin_text):
    """What a pre-push refusal says when the pushed commits can never pass as they are (too big, or a real fail): one
    line per pushed commit. Git passes on no hook exit code, so this line is how the job workers' push loops know not
    to push the same commit again (scripts/router/worker.py final_shas reads it: keep the wording the same there).
    [] for a refusal a later push of the same commit may clear (Jev or the key unavailable, an incomplete review)."""
    steps = (["split the change first, into smaller parts that each land on their own"]
             if rec["jev_status"] == "too-big" else []) + (["fix what the check names"] if real_fail else [])
    if not steps:
        return []
    todo = ", and ".join(steps)
    shas = dict.fromkeys(r[1] for r in pushed_refs(stdin_text))
    return [f"jev-gate: cannot pass as it is: commit {sha}. {todo.capitalize()}; then push the new commit."
            for sha in shas]


def fix_hints(repo):
    """Per-repo fix pointers from `fix_hints` in .jev/config.json ({question id: text}), so a refusal names the
    exact place to move things to in this repo (2026-11-15: Cursor's app_code refusal said "its product
    repository" without saying which one, and the agent overrode instead of moving the files)."""
    try:
        data = json.loads((Path(repo) / ".jev/config.json").read_text(encoding="utf-8"))
        hints = data.get("fix_hints") or {}
        return {k: str(v) for k, v in hints.items() if isinstance(v, str)} if isinstance(hints, dict) else {}
    except (OSError, ValueError, AttributeError):
        return {}


def failing_reason(rec, hints=None):
    hints = hints or {}
    parts = [f"{c['id']} {c['p']:.2f} ({c['meaning']}: {QUESTIONS[c['id']]['fix']}"
             + (f"; {hints[c['id']]}" if c['id'] in hints else "") + ")"
             for c in rec["checks"] if c["status"] == "fail"]
    parts += [f"possible {h['kind']} in {h['file']}:{h['line']} (remove the secret value)"
              for h in rec["regex_hits"]]
    return ("Jev gate: " + "; ".join(parts) +
            ". Fix it, or add a 'Jev-Override: <reason>' trailer only if Jev misread the change "
            "(never to keep files that belong somewhere else).")


REPEAT_LINE = ("Jev: same refusal as before for this unchanged change ({reason}); change the diff or add a "
               "Jev-Override with a reason before retrying.")


def short_reason(rec):
    """The failing checks in a few words, for the one-line repeat."""
    parts = [f"{c['id']} {c['p']:.2f}" for c in rec["checks"] if c["status"] == "fail"]
    parts += [f"possible {h['kind']} in {h['file']}:{h['line']}" for h in rec["regex_hits"]]
    return ", ".join(parts)


def repeated_refusal(repo, label, diff_text, rec, now=None):
    """True when this exact refusal was already printed in full for this unchanged diff.

    Remembered in the local result cache file (never in CI). The key is the mode, the repo, the
    diff's hash and which checks failed, so a changed diff, another mode or another failure
    still gets the full report. Only the printed text changes; the block decision does not."""
    path = cache_path(repo)
    if not path:
        return False
    signature = sorted([c["id"] for c in rec["checks"] if c["status"] == "fail"] +
                       [f"{h['kind']}@{h['file']}:{h['line']}" for h in rec["regex_hits"]])
    key = "refusal:" + hashlib.sha256(json.dumps(
        [VERSION, label, rec.get("repo", ""), hashlib.sha256(diff_text.encode("utf-8")).hexdigest(),
         signature]).encode("utf-8")).hexdigest()
    now = time.time() if now is None else now
    told = _cache_load(path).get(key)
    if isinstance(told, dict) and isinstance(told.get("time"), (int, float)) and now - told["time"] < REPEAT_TTL_S:
        return True
    _cache_store(path, key, {"time": int(now)})
    return False


def github_outputs(rec):
    for h in rec["regex_hits"]:
        print(f"::error file={h['file']},line={h['line']},title=Jev gate::Possible {h['kind']} added")
    for c in rec["checks"]:
        if c["status"] == "fail":
            print(f"::error title=Jev gate::{c['id']} {c['p']:.2f}: {c['meaning']}")
        elif c["status"] == "warn":
            print(f"::warning title=Jev gate::{c['id']} {c['p']:.2f}: {c['meaning']}")
    if rec.get("review_enforcement") == "blocked" and not rec.get("model_verified"):
        print("::error title=Jev gate::Required model review is incomplete; blocked")
    elif rec["jev_status"] == "unavailable":
        print(f"::warning title=Jev gate::Jev unavailable ({rec['error']}); advisory review incomplete")
    if rec.get("overridden"):
        print(f"::warning title=Jev gate::fail OVERRIDDEN: {rec['override_reason']}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary:
        return
    heading = "INCOMPLETE" if rec.get("review_status") == "incomplete" else rec['verdict'].upper()
    md = [f"### Jev gate: {heading}" + (" (OVERRIDDEN)" if rec.get("overridden") else ""), "",
          "| Check | Class | P(yes) | Result | Meaning |", "|---|---|---|---|---|"]
    for c in rec["checks"]:
        md.append(f"| `{c['id']}` | {c['class']} | {_fmt_p(c['p'])} | {c['status']} | {c['meaning']} |")
    for h in rec["regex_hits"]:
        md.append(f"| regex | block | - | fail | possible {h['kind']} in `{h['file']}:{h['line']}` |")
    md += ["", f"Enforcement: {rec.get('review_enforcement', 'not-required')}; "
           f"model verified: {str(rec.get('model_verified', False)).lower()}.", "",
           f"Model `{rec['model'] or '-'}`, jev-gate {VERSION}, Jev status: {rec['jev_status']}, "
           f"{rec['latency_ms']} ms, {rec['input_tokens']} input tokens.", ""]
    if rec.get("overridden"):
        md.insert(1, f"\nOverride reason: {rec['override_reason']}\n")
    try:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(md) + "\n")
    except OSError:
        pass


REUSE_EVENTS = ("edited", "reopened", "ready_for_review")   # a pull request event that brings no new commit
EARLIER_RUNS = 20


def earlier_verdict(rows, commit, diff_sha, rules_sha="", task_sha=""):
    """The answers of the last CI run that judged this very commit (the pull request's head: pr_head, else head) and diff,
    under the same rules, gate version and model, fresh and complete (model_verified, not itself reused); None when there
    is none. `task_only` says the pull request text (the task) is not the one that run judged, so the caller asks
    task_unmet again and keeps the rest. Usage audit, 15 Dec 2026: 854 CI runs
    judged a commit again after a title or body edit."""
    for row in reversed(rows):
        if (isinstance(row, dict) and row.get("mode") == "ci" and commit
                and (row.get("pr_head") or row.get("head")) == commit
                and row.get("rules_sha", "") == rules_sha and row.get("diff_sha") == diff_sha and row.get("version") == VERSION and row.get("model") == MODEL
                and row.get("jev_status") == "ok" and row.get("model_verified") is True
                and isinstance(row.get("answers"), dict) and row["answers"]):
            # same task text: every answer stands; another title or body: only task_unmet is asked again
            return {"answers": row["answers"], "model": row["model"], "task_only": row.get("task_sha", "") != task_sha}
    return None


EARLIER_FETCH_S = 45   # the whole search for an earlier run; the Jev call's time grows by at most this


def fetch_earlier_rows(head, workdir, runner=None, stop=None, budget=EARLIER_FETCH_S):
    """Log rows of the finished jev-gate runs of this commit, from their uploaded artifact `jev-gate-log`. Any failure
    gives fewer rows, so the gate asks Jev as it did before."""
    runner = runner or (lambda *a: subprocess.run(a, capture_output=True, text=True, timeout=30, check=False))
    rows = []
    t0 = time.monotonic()
    try:
        listed = runner("gh", "run", "list", "--workflow", "jev-gate.yml", "--commit", head, "--status", "completed",
                        "--limit", str(EARLIER_RUNS), "--json", "databaseId")
        ids = [r["databaseId"] for r in json.loads(listed.stdout or "[]")] if listed.returncode == 0 else []
        for run_id in ids:
            if time.monotonic() - t0 > budget:
                break   # a slow GitHub gives fewer rows, so a fresh call
            dest = Path(workdir) / f"earlier-{run_id}"
            got = runner("gh", "run", "download", str(run_id), "--name", "jev-gate-log", "--dir", str(dest))
            if got.returncode != 0:
                continue
            for line in (dest / "jev-gate-log.jsonl").read_text(encoding="utf-8").splitlines():
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    pass
            if stop and stop(rows):   # the newest run first: one that holds a usable verdict ends the search
                break
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    return rows


def write_log(rec, mode):
    entry = {
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "version": VERSION,
        "repo": rec["repo"], "head": rec["head"], "mode": mode, "profile": rec["profile"],
        "model": rec["model"], "p": {c["id"]: c["p"] for c in rec["checks"]},
        "regex_hits": len(rec["regex_hits"]), "verdict": rec["verdict"],
        "override": bool(rec.get("overridden")), "jev_status": rec["jev_status"],
        "latency_ms": rec["latency_ms"], "input_tokens": rec["input_tokens"],
        "output_tokens": rec["output_tokens"], "diff_bytes": rec["diff_bytes"], "chunks": rec["chunks"],
        "model_verified": rec["model_verified"], "review_status": rec["review_status"],
        "review_requirement": rec["review_requirement"], "review_enforcement": rec["review_enforcement"],
        "unchecked_chunks": rec["unchecked_chunks"], "truncated_files": rec.get("truncated_files", 0),
        "key_read_through": rec.get("key_read_through"), "diff_sha": rec.get("diff_sha", ""),
        "pr_head": rec.get("pr_head", ""), "rules_sha": rec.get("rules_sha", ""), "task_sha": rec.get("task_sha", ""),
    }
    if rec["jev_status"] == "ok" and rec.get("answers"):
        entry["answers"] = rec["answers"]   # full precision: a later CI run on an edit reuses them (earlier_verdict)
    if mode == "ci":
        path = Path(os.environ.get("GITHUB_WORKSPACE") or os.getcwd()) / "jev-gate-log.jsonl"
    else:
        path = Path.home() / ".local/share/jev-gate/log.jsonl"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def record_model_health(rec, repo):
    """Local alert state contains metadata only; cached/fallback results never clear it."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return  # Cloud alert ownership belongs to the remote integration.
    if rec.get("jev_status") == "reused":
        return  # no model call was made (0.1.19): only a fresh model success may record the model healthy
    failure = rec.get("failure_kind", "")
    if not failure and not rec.get("model_verified"):
        return
    module_path = Path.home() / ".local/share/typesafe/typesafe-health.py"
    if not is_macos() and not module_path.exists():
        return  # cloud hosts have no health record; the setup message already says what to fix
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("_typesafe_health", module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.record_model(owner=os.environ.get("TYPESAFE_RUNTIME_OWNER", "unassigned"),
                            consumer=os.environ.get("TYPESAFE_RUNTIME_CONSUMER", "gate/" + rec["mode"] + "/" + str(repo)),
                            status="healthy" if rec.get("model_verified") else "degraded",
                            failure_kind=failure,
                            generation=os.environ.get("TYPESAFE_CREDENTIAL_GENERATION", rec.get("credential_source", "unknown")),
                            model_verified=rec.get("model_verified", False))
    except Exception:
        if failure:
            print("TypeSafe health record unavailable; required check is degraded. Notify the user in the current task; external alert delivery is not configured.", file=sys.stderr)


def parse_args(argv):
    ap = argparse.ArgumentParser(description="Jev pass/fail check for code changes.")
    ap.add_argument("--mode", choices=["ci", "pre-push", "stop", "pre-push-setup", "key-check", "cloud-setup"],
                    required=True,
                    help="pre-push-setup: Cursor beforeShellExecution; makes this clone's pushes run the Jev pre-push. "
                         "key-check: one JSON line, is a key ready (no network call, no review). "
                         "cloud-setup --all FOLDER [--check]: a cloud environment's install line; switches the push "
                         "checks on in every checkout up to two folders down")
    ap.add_argument("--all", dest="all_folder", metavar="FOLDER", help="cloud-setup: the folder that holds the checkouts")
    ap.add_argument("--check", action="store_true", help="cloud-setup: write nothing; fail unless every checkout "
                                                         "already has its hook and its base")
    ap.add_argument("--base", help="base ref (ci: required; others: override the default)")
    ap.add_argument("--task", help="what the change is meant to do")
    ap.add_argument("--profile", choices=sorted(PROFILES), help="default: .jev/config.json, else code")
    ap.add_argument("--json", action="store_true", help="print a machine-readable record")
    ap.add_argument("--no-cache", action="store_true", help="make fresh model calls")
    ap.add_argument("--require-model", action="store_true",
                    help="require fresh complete model evaluation; implies --no-cache")
    ap.add_argument("--require-review", action="store_true",
                    help="require fresh complete review of applicable changes; empty/excluded-only changes are not applicable; implies --no-cache")
    ap.add_argument("--reuse-earlier", action="store_true",
                    help="ci mode: when a pull request event brings no new commit (EVENT_ACTION edited, reopened or "
                         "ready_for_review, first attempt), reuse the answers of the earlier run that judged this commit")
    ap.add_argument("--cursor", action="store_true", help="stop mode: Cursor hook output format")
    ap.add_argument("--only-without-pre-push", action="store_true",
                    help="stop mode: skip when this clone's pushes already run the Jev pre-push review")
    ap.add_argument("--repo", help="repository directory (default: current directory)")
    ap.add_argument("hook_args", nargs="*", help=argparse.SUPPRESS)  # pre-push passes remote name/url
    return ap.parse_args(argv)


def _read_stdin():
    try:
        return "" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read()
    except (OSError, ValueError):
        return ""


def pull_request_head():
    """The head commit of the pull request this CI run belongs to ('' when unknown)."""
    given = (os.environ.get("PR_HEAD_SHA") or "").strip()
    if given:
        return given
    path = os.environ.get("GITHUB_EVENT_PATH")
    try:
        with open(path, encoding="utf-8") as fh:
            head = ((json.load(fh).get("pull_request") or {}).get("head") or {}).get("sha")
    except (TypeError, OSError, ValueError, AttributeError):
        return ""
    return head.strip() if isinstance(head, str) else ""


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.mode == "pre-push-setup":
        try:
            return pre_push_setup(_read_stdin(), args)
        except Exception as exc:  # runs before every shell command: a bug here must never block them all
            print(f"jev-gate: pre-push setup error ({type(exc).__name__}); command allowed.", file=sys.stderr)
            print(json.dumps(ALLOW))
            return 0
    if args.mode == "key-check":
        return key_check()
    if args.mode == "cloud-setup":
        try:
            return cloud_setup(args.all_folder, check=args.check)
        except Exception as exc:   # an error is never a pass
            print(f"{CLOUD_SETUP_TAG}: FAIL: internal error ({type(exc).__name__}: {str(exc)[:160]})")
            return 1
    try:
        return run(args)
    except Exception as exc:  # required review must not turn a crash into permission
        print(f"jev-gate: internal error ({type(exc).__name__}); model evaluation not verified.",
              file=sys.stderr)
        if args.mode == "stop":
            print(json.dumps({"followup_message": "Fresh Jev evaluation required."} if args.cursor else
                             {"decision": "block", "reason": "Fresh Jev evaluation required."})
                  if args.require_model or args.require_review else "{}")
            return 0  # Hook decision is JSON; a Unix failure can discard it in clients.
        return 1 if args.require_model or args.require_review else 0


ALLOW = {"permission": "allow"}
SETUP_HELD = ("Push held: pushes from {repo} do not run the Jev pre-push, and Cursor's hook could not set it up ({why}). "
              "Chain it into that tool's hook: make the hook also run this repository's .githooks/pre-push with the "
              "same arguments and stdin, keeping its own lines, then push again. Do not switch core.hooksPath to "
              ".githooks instead: that turns the other tool's hooks off (git-lfs would stop uploading files). "
              "Details: scripts/jev-gate/README.md, last section.")


def pre_push_setup(stdin_text, args):
    """Cursor beforeShellExecution: before any shell command, make the clone's pushes run the Jev pre-push. Cursor
    sends the command and its folder (`cwd`, else the first workspace root). Always allows, except a command that
    pushes from a clone where the pre-push cannot be set up."""
    try:
        hook = json.loads(stdin_text) if stdin_text.strip() else {}
    except ValueError:
        hook = {}
    hook = hook if isinstance(hook, dict) else {}
    roots = hook.get("workspace_roots")
    root = roots[0] if isinstance(roots, list) and roots and isinstance(roots[0], str) else ""
    cwd = args.repo or hook.get("cwd") or root or os.getcwd()
    pushed_from = push_in_command(str(hook.get("command") or ""), cwd)
    top = ""
    for folder in ([pushed_from] if pushed_from else []) + [cwd]:
        top = (git_try(folder, "rev-parse", "--show-toplevel") or "").strip() if os.path.isdir(folder) else ""
        if top:
            break
    out = dict(ALLOW)
    if top:
        runs, what = ensure_pre_push(top)
        if runs and what:
            print(f"jev-gate: {what}.", file=sys.stderr)
            out["agent_message"] = (f"jev-gate: {what}, so every push from this clone now gets the Jev review "
                                    "(Cursor's Jev check moved there from the turn's end on 2026-12-01).")
        elif not runs and pushed_from:
            reason = SETUP_HELD.format(repo=top, why=what)
            out = {"permission": "deny", "user_message": reason, "agent_message": reason}
    print(json.dumps(out))
    return 0


# ---------------------------------------------------------------------------
# --mode cloud-setup (0.1.18, 2026-12-12): a cloud environment's install script switches the push checks on in every
# checkout it holds (Codex cloud plan, projects/agent-system-rebuild/land-finished-work/codex-cloud/PLAN.md part 2).
# ---------------------------------------------------------------------------

SECRET_SCAN_MARK = "# >>> secret-scan >>>"
REPOS_MD_PATH = os.path.join(".agents", "skills", "checks-before-main", "references", "REPOS.md")
CLOUD_FETCH_TIMEOUT_S = 180
CLOUD_SETUP_TAG = "jev-gate cloud-setup"
CHAIN_LINE = ("chain it: make that hook also run this repository's .githooks/pre-push with the same arguments and "
              "stdin, keeping its own lines (never switch core.hooksPath; scripts/jev-gate/README.md)")


def find_checkouts(folder):
    """Every git checkout at the folder itself or up to two folders down (<folder>/<owner>/<repository>, where Codex
    cloud puts them), sorted; nothing inside a checkout is searched."""
    found = []

    def walk(path, depth):
        if os.path.lexists(os.path.join(path, ".git")):
            found.append(path)
            return
        if depth == 2:
            return
        try:
            names = sorted(os.listdir(path))
        except OSError:
            return
        for name in names:
            sub = os.path.join(path, name)
            if not name.startswith(".") and os.path.isdir(sub) and not os.path.islink(sub):
                walk(sub, depth + 1)

    walk(os.path.abspath(folder), 0)
    return found


def not_covered(text):
    """Repository names whose REPOS.md row's Status says "not covered" (today only hermes-agent)."""
    out = set()
    for line in (text or "").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not line.lstrip().startswith("|") or len(cells) < 5:
            continue
        name = re.split(r"[\s(]", cells[0], maxsplit=1)[0].strip("`*")
        if name and re.fullmatch(r"[A-Za-z0-9._-]+", name) and cells[4].lower().startswith("not covered"):
            out.add(name)
    return out


def read_repos_md(checkouts):
    """REPOS.md's text from the repository this file runs in, else from a nuey-skills checkout found; "" when none."""
    here = os.path.dirname(os.path.abspath(__file__))
    roots = [(git_try(here, "rev-parse", "--show-toplevel") or "").strip()]
    roots += [c for c in checkouts if os.path.basename(c) == "nuey-skills"]
    for root in roots:
        if not root:
            continue
        try:
            with open(os.path.join(root, REPOS_MD_PATH), encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            continue
    return ""


def githooks_problem(repo):
    """Why the repository's own .githooks/pre-push cannot be the push checks, or "" when it can."""
    hook = os.path.join(repo, ".githooks", "pre-push")
    if not os.path.isfile(hook):
        return "no push checks exist in this repository (no .githooks/pre-push)"
    try:
        with open(hook, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        return f".githooks/pre-push cannot be read ({exc.strerror or type(exc).__name__})"
    if not os.access(hook, os.X_OK):
        return ".githooks/pre-push is there but cannot be run (no execute bit)"
    missing = [name for name, mark in (("secret scan", SECRET_SCAN_MARK), ("Jev review", PRE_PUSH_MARK))
               if mark not in text]
    if missing:
        return ".githooks/pre-push lacks the " + " and the ".join(missing) + " block"
    return ""


def hook_on(repo):
    """What a push from this clone really runs: git's hooks folder runs the whole .githooks/pre-push, or a hook with
    both the secret scan's and the gate's blocks (pre_push_runs_gate, whole), and the repository's .githooks/pre-push
    is there, runnable, with both blocks. A hook with the gate's block alone never counts: it skips the scan."""
    return not githooks_problem(repo) and pre_push_runs_gate(repo, whole=True)


def own_hooks_folder(repo):
    common = (git_try(repo, "rev-parse", "--git-common-dir") or "").strip()
    return os.path.join(repo, common, "hooks") if common else ""


def own_hook_runs(repo):
    """The clone's own hooks folder (<git-common-dir>/hooks) holds a runnable pre-push that runs the whole push checks:
    the hook this mode writes, one chained by hand, or one with both blocks. Never a hook that is on only through
    core.hooksPath."""
    folder = own_hooks_folder(repo)
    hook = os.path.join(folder, "pre-push") if folder else ""
    try:
        with open(hook, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return False
    calls = any(".githooks/pre-push" in ln and not ln.lstrip().startswith("#") for ln in text.splitlines())
    return os.access(hook, os.X_OK) and (calls or (PRE_PUSH_MARK in text and SECRET_SCAN_MARK in text))


def remote_refs(repo):
    """origin's branch refs this clone holds (origin/HEAD left out)."""
    out = git_try(repo, "for-each-ref", "--format=%(refname)", "refs/remotes/origin/") or ""
    return [r for r in out.split() if r != "refs/remotes/origin/HEAD"]


def base_problem(repo):
    """Why the push's base cannot be found (no origin refs, origin/HEAD unset or dangling), or ""."""
    if not remote_refs(repo):
        return "no origin branch refs (the secret scan would read every commit)"
    head = (git_try(repo, "symbolic-ref", "-q", "refs/remotes/origin/HEAD") or "").strip()
    if not head:
        return "origin/HEAD is not set (the base of a push is not known)"
    if not is_commit(repo, head):
        return f"origin/HEAD points to {head}, which this clone does not hold"
    return ""


def cloud_git(repo, *args, timeout=CLOUD_FETCH_TIMEOUT_S):
    """Run a git command that may reach the network: no prompt, no stdin. (ok, last error line)."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0",
           "GIT_SSH_COMMAND": os.environ.get("GIT_SSH_COMMAND", "ssh") + " -o BatchMode=yes -o ConnectTimeout=15"}
    try:
        proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=timeout,
                              env=env, stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return False, f"timed out after {timeout} s"
    except OSError as exc:
        return False, exc.strerror or type(exc).__name__
    lines = [ln for ln in (proc.stderr or "").strip().splitlines() if ln.strip()]
    return proc.returncode == 0, (lines[-1][:200] if lines else f"exit {proc.returncode}")


def refresh_origin(repo):
    """Fetch every branch of origin, pruning refs it no longer has, and set origin/HEAD to its real default branch.
    Returns "" or why it could not."""
    if git_try(repo, "remote", "get-url", "origin") is None:
        return "no remote named origin"
    ok, err = cloud_git(repo, "fetch", "--quiet", "--prune", "--no-tags", "--no-write-fetch-head", "origin",
                        "+refs/heads/*:refs/remotes/origin/*")
    if not ok:
        return f"could not fetch origin's branches: {err}"
    ok, err = cloud_git(repo, "remote", "set-head", "origin", "--auto")
    if not ok:
        return f"could not set origin/HEAD: {err}"
    return ""


def write_own_hook(repo):
    """Write this mode's hook (the shim that runs .githooks/pre-push) into the clone's own hooks folder where that
    slot is free. Returns "" or why not. Never touches core.hooksPath or another tool's hook."""
    folder = own_hooks_folder(repo)
    if not folder:
        return "git did not name this clone's hooks folder"
    hook = os.path.join(folder, "pre-push")
    if os.path.lexists(hook):
        return f"{hook} is another tool's pre-push; {CHAIN_LINE}"
    try:
        os.makedirs(folder, exist_ok=True)
        with open(hook, "x", encoding="utf-8") as fh:
            fh.write(SHIM)
        os.chmod(hook, 0o755)
    except OSError as exc:
        return f"could not write {hook} ({exc.strerror or type(exc).__name__})"
    return ""


def setup_checkout(repo):
    """Switch the push checks on in one checkout. (ok, what to print)."""
    problem = githooks_problem(repo)
    if problem:
        return False, problem
    problem = refresh_origin(repo)
    if problem:
        return False, problem
    was_on = hook_on(repo) and own_hook_runs(repo)
    if not was_on:
        if not pre_push_runs_gate(repo, whole=True):
            ok, what = ensure_pre_push(repo)
            if not ok:
                return False, f"the hook could not be set: {what}" + ("" if "chain" in what else f"; {CHAIN_LINE}")
        if not own_hook_runs(repo) and (git_try(repo, "config", "--get", "core.hooksPath") or "").strip():
            # on through core.hooksPath only: also put the hook in the clone's own folder, so it does not depend on
            # a setting a task may change, and --check can tell it from one a task set
            problem = write_own_hook(repo)
            if problem:
                return False, f"on only through core.hooksPath, and {problem}"
    if not hook_on(repo):
        return False, ("the hook is still not on after the set-up: git's hooks folder does not run the whole "
                       f".githooks/pre-push (a hook with the Jev block alone skips the secret scan); {CHAIN_LINE}")
    if not own_hook_runs(repo):
        return False, ("the clone's own hooks folder holds no hook that runs the whole .githooks/pre-push, so --check "
                       f"would fail; {CHAIN_LINE}")
    problem = base_problem(repo)
    if problem:
        return False, problem
    base = default_remote_ref(repo)
    return True, f"hook {'already on' if was_on else 'set now'}; base {base}"


def check_checkout(repo):
    """--check: read one checkout, write nothing. (ok, what to print)."""
    problem = githooks_problem(repo)
    if problem:
        return False, problem
    if not hook_on(repo):
        return False, ("the hook is not on (a push here does not run the whole .githooks/pre-push: the secret scan and "
                       "the Jev review)")
    if not own_hook_runs(repo):
        setting = (git_try(repo, "config", "--get", "core.hooksPath") or "").strip()
        return False, (f"the hook is on only through core.hooksPath ({setting}), which a task sets itself "
                       "(AGENTS.md): the environment did not bring the hook")
    problem = base_problem(repo)
    if problem:
        return False, problem
    return True, f"hook on; base {default_remote_ref(repo)}"


def cloud_setup(folder, check=False, out=None):
    """--mode cloud-setup --all <folder> [--check]: one line per checkout, then a total; exit 0 only when every
    checkout but those REPOS.md marks "not covered" has the hook on and its base. Never reads stdin. A missing Jev key
    is not checked: an environment may be prepared before its value is there, and at a push the hook says so."""
    out = out or sys.stdout
    if not folder or not os.path.isdir(folder):
        print(f"{CLOUD_SETUP_TAG}: FAIL: {folder!r} is not a folder", file=out)
        return 1
    checkouts = find_checkouts(folder)
    if not checkouts:
        print(f"{CLOUD_SETUP_TAG}: FAIL: no git checkout in {folder} or two folders down", file=out)
        return 1
    skip = not_covered(read_repos_md(checkouts))
    on = skipped = failed = 0
    for repo in checkouts:
        name = repo_name(repo)
        label = os.path.relpath(repo, os.path.abspath(folder))
        if name in skip:
            skipped += 1
            print(f"{CLOUD_SETUP_TAG}: {label}: skipped, not covered (checks-before-main REPOS.md)", file=out)
            continue
        try:
            ok, said = (check_checkout if check else setup_checkout)(repo)
        except Exception as exc:   # one checkout's error is its failure, never a pass
            ok, said = False, f"error ({type(exc).__name__}: {str(exc)[:160]})"
        if ok:
            on += 1
            print(f"{CLOUD_SETUP_TAG}: {label}: {said}", file=out)
        else:
            failed += 1
            print(f"{CLOUD_SETUP_TAG}: {label}: FAIL: {said}", file=out)
    print(f"{CLOUD_SETUP_TAG}{' --check' if check else ''}: {len(checkouts)} checkouts, {on} on, {skipped} skipped, "
          f"{failed} failed", file=out)
    return 1 if failed else 0


def run(args):
    started = time.monotonic()
    mode = args.mode
    budget = (CURSOR_STOP_BUDGET_S if mode == "stop" and args.cursor else BUDGET_S[mode])
    deadline = started + budget
    stdin_text = _read_stdin() if mode in ("pre-push", "stop") else ""
    out = sys.stdout if mode == "ci" else sys.stderr   # stop: stdout is for hook JSON only

    hook = {}
    loop = False
    if mode == "stop":
        try:
            hook = json.loads(stdin_text) if stdin_text.strip() else {}
            hook = hook if isinstance(hook, dict) else {}
        except ValueError:
            hook = {}
        loop = hook.get("stop_hook_active") or (args.cursor and (hook.get("loop_count") or 0) >= 1)
        if (loop or (args.cursor and hook.get("status") in ("aborted", "error"))) and not args.require_review:
            if args.require_model:
                print(json.dumps({"followup_message": "Fresh Jev evaluation required."} if args.cursor else
                                 {"decision": "block", "reason": "Fresh Jev evaluation required."}))
                return 0
            print("{}")
            return 0

    repo = args.repo or hook.get("cwd") or os.getcwd()
    top = git_try(repo, "rev-parse", "--show-toplevel")
    if not top:
        print("jev-gate: not inside a git repository; skipped.", file=out)
        if mode == "stop":
            # Setup problem: block once at most, never again on a repeat Stop.
            print(json.dumps({"followup_message": "Fresh Jev evaluation required."} if args.cursor else
                             {"decision": "block", "reason": "Fresh Jev evaluation required."})
                  if (args.require_model or args.require_review) and not loop else "{}")
            return 0
        return 1 if args.require_model or args.require_review else 0
    repo = top.strip()
    if mode == "stop" and args.only_without_pre_push and pre_push_runs_gate(repo):
        print("jev-gate: this clone's pre-push runs the Jev review; turn-end check skipped.", file=out)
        print("{}")
        return 0

    key, credential_source = load_credential()
    network_secret = not key and mode != "ci" and claude_cloud()
    if network_secret:
        key, credential_source = NETWORK_SECRET, NETWORK_SECRET
    if not key and mode == "ci":
        print(f"::error title=Jev gate::{MISSING_KEY_CI}")
        print(MISSING_KEY_CI)
        return 1
    if not key and not (args.require_model or args.require_review):
        print("jev-gate: no TYPESAFE_API_KEY; Jev check skipped (regex secret scan still runs).", file=out)

    if mode == "ci":
        if not args.base:
            print("jev-gate: --base is required in ci mode", file=out)
            return 1
        diff, log, base = collect_ci(repo, args.base)
    elif mode == "pre-push":
        diff, log, base = collect_pre_push(repo, stdin_text, args.base, strict=args.require_review)
    else:
        diff, log, base = collect_stop(repo, args.base, strict=args.require_review)

    profile = args.profile or default_profile(repo)
    name = repo_name(repo)
    diff_sha = hashlib.sha256(diff.encode("utf-8")).hexdigest()
    head_sha = (git_try(repo, "rev-parse", "HEAD") or "").strip()
    rules = read_rules(repo, base)
    task = task_text(args.task, log)
    task_sha = hashlib.sha256(task.encode("utf-8")).hexdigest()[:16]
    rules_sha = hashlib.sha256((rules or "").encode("utf-8")).hexdigest()[:16]
    # In CI the checkout is GitHub's test merge commit, but a workflow run belongs to the pull request's head commit:
    # The pull request's head commit (read from the event payload GitHub writes, GITHUB_EVENT_PATH; PR_HEAD_SHA
    # overrides it) finds the earlier runs and is logged as pr_head
    pr_head = pull_request_head() if mode == "ci" else ""
    commit = pr_head or head_sha
    known = None
    if (mode == "ci" and args.reuse_earlier and os.environ.get("EVENT_ACTION") in REUSE_EVENTS
            and os.environ.get("RUN_ATTEMPT", "1") == "1" and commit):
        fetch_started = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="jev-gate-earlier-") as tmp:
            known = earlier_verdict(fetch_earlier_rows(
                commit, tmp, stop=lambda rows: earlier_verdict(rows, commit, diff_sha, rules_sha, task_sha)),
                commit, diff_sha, rules_sha, task_sha)
        deadline += min(time.monotonic() - fetch_started, EARLIER_FETCH_S + 30)   # the search never shortens the Jev call's time
    rec = evaluate(diff, task=task, rules=rules,
                   profile=profile, key=key, deadline=deadline, repository=name,
                   data_paths=data_paths_for(repo, base, mode, stdin_text),
                   cache_file=cache_path(repo) if mode != "ci" and not (network_secret or args.no_cache or args.require_model or args.require_review) else None,
                   known=known,
                   judged_file=judged_path() if mode == "pre-push" and args.require_review and not (
                       network_secret or args.no_cache or args.require_model) else None,
                   refuse_too_big=args.require_model or args.require_review)
    override = find_override(log)
    rec.update(credential_source=credential_source, key_read_through=read_through(credential_source),
               repo=name, head=head_sha, diff_sha=diff_sha, pr_head=pr_head, rules_sha=rules_sha, task_sha=task_sha, mode=mode,
               version=VERSION, latency_ms=int((time.monotonic() - started) * 1000),
               overridden=bool(override and rec["verdict"] == "fail"),
               override_reason=override if rec["verdict"] == "fail" else "")

    if credential_source == "revoked-legacy-file":
        rec.update(failure_kind="legacy_source_revoked", replacement_needed=True)
    elif credential_source in UNAVAILABLE_MESSAGES:
        rec.update(failure_kind="credential_unavailable", replacement_needed=False)
    model_required = ((args.require_model or (args.require_review and rec["jev_status"] != "empty"))
                      and not rec["model_verified"])
    replacement = rec["replacement_needed"]
    real_fail = rec["verdict"] == "fail" and not rec["overridden"]
    setup_block = replacement or (model_required and rec["failure_kind"] in
                                  ("no_credentials", "credential_rejected", "credential_unavailable"))
    setup_msg = key_setup_message(credential_source, rec["failure_kind"]) if setup_block else ""
    # Stop blocks once for a setup problem; a repeat Stop cannot fix the key, so let it end.
    loop_release = bool(loop and setup_block and not real_fail)
    if loop_release:
        print(setup_msg + " Not blocking this Stop again.", file=out)
    blocked = not loop_release and (replacement or model_required or real_fail)
    rec["review_requirement"] = ("fresh-probe" if args.require_model else
                                 "fresh-for-change" if args.require_review else "advisory")
    rec["review_enforcement"] = ("blocked" if blocked else "not-applicable" if rec["jev_status"] == "empty" else
                                 "released-repeat-stop" if loop_release else
                                 "satisfied" if args.require_model or args.require_review else "not-required")
    # A retry of the same unchanged change that fails the same checks: say it in one line (local
    # modes only; CI always prints the full report, since nobody saw the earlier one).
    repeat = (blocked and real_fail and not replacement and not model_required and mode != "ci"
              and os.environ.get("GITHUB_ACTIONS") != "true"
              and repeated_refusal(repo, mode + ("/cursor" if args.cursor else ""), diff, rec))
    rec["repeat_refusal"] = bool(repeat)
    if not network_secret:  # the health record lives on the Macs
        record_model_health(rec, repo)
    write_log(rec, mode)
    if model_required and not loop_release and not setup_block:
        print("jev-gate: fresh complete model evaluation required; readiness not verified.", file=out)

    repeat_line = REPEAT_LINE.format(reason=short_reason(rec)) if repeat else ""
    if mode == "stop":
        if (rec["verdict"] != "pass" or rec["jev_status"] in ("unavailable", "too-big")) and not loop_release and not repeat:
            print(human_report(rec, full=False, hints=fix_hints(repo)), file=sys.stderr)
        if blocked:
            incomplete = "Fresh complete Jev evaluation required; readiness not verified."
            if rec["jev_status"] == "too-big":
                # the hook's reader sees only this reason, so it carries a secret hit and the fix too
                incomplete = "Fresh complete Jev evaluation required; no part was sent to Jev.\n" + size_fix(rec).strip()
                if real_fail:
                    incomplete = failing_reason(rec) + "\n" + incomplete
            reason = (repeat_line if repeat else
                      setup_msg if setup_block and not real_fail and credential_source in UNAVAILABLE_MESSAGES else
                      setup_msg + STOP_ALERT if setup_block and not real_fail else
                      "TypeSafe credential replacement is required; Jev review is incomplete."
                      if replacement else
                      incomplete if model_required else failing_reason(rec, fix_hints(repo)))
            print(json.dumps({"followup_message": reason} if args.cursor else
                             {"decision": "block", "reason": reason}))
        else:
            print("{}")
        return 0

    print(repeat_line or human_report(rec, full=(mode == "ci"), hints=fix_hints(repo)), file=out)
    if mode == "pre-push" and blocked:
        for line in cannot_pass_lines(rec, real_fail, stdin_text):
            print(line, file=out)
    if blocked and setup_msg:
        print(setup_msg, file=out)  # last line: where the key is missing and the fix
    if mode == "ci":
        github_outputs(rec)
    if args.json:
        print(json.dumps(rec, indent=2))
    return 1 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())

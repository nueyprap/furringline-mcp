#!/usr/bin/env python3
"""The shared lint driver: what does this change add that a linter or one of our lessons would catch?

    lint.py staged            pre-commit: the staged files against HEAD
    lint.py ci [--base REF]   CI: this change against its base
    lint.py all               every finding in HEAD, old ones too (a survey; always exits 0)
    lint.py setup             install the pinned tools on this machine; a commit that lacks one starts it by itself
    lint.py version           this kit's version

It runs each tool on the changed files as they are now and as they were before, both read from Git, and reports
only what is new. Old findings never fail a change, so there is no list of known findings to keep.

Python: ruff and ty. Shell: ShellCheck. JavaScript and TypeScript: ESLint. All files: the rules in rules/, each
made from one of our lessons. A repository's own settings are in .lint/local.json, each with its reason:
    {"exclude": {"vendor/**": "copied from upstream, not ours"}, "off": {"ty": "generated code has no types"}}
One rule finding is silenced on its own line with `lint-ok: <rule id> <why, 3 words or more>` in a comment; the
tools keep their own comments (noqa, type: ignore, shellcheck disable, eslint-disable-line).

Standard library only; Python 3.9 and later. How it is installed and kept current: README.md in nuey-skills
scripts/lint.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import contextlib
import difflib
import fcntl
import fnmatch
import hashlib
import importlib.util
import io
import json
import os
import pkgutil
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple, Optional

KIT = Path(__file__).resolve().parent
LESSONS = "https://github.com/nueyprap/nuey-skills/blob/main/"
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
REGULAR = ("100644", "100755")
MAX_BYTES = 1_000_000  # a bigger file is data, not code somebody wrote
ALWAYS_OUT = (".lint/*", "*/node_modules/*", "node_modules/*", "*.min.js")
RULE_FILES = ("*/lint/kit/rules/*",)  # a rule's own file shows the form it looks for
PY = (".py", ".pyi")
JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
TEST = re.compile(r"(^|/)(tests?|test_[^/]*|[^/]*_test)(/|\.py$)")
TOOLS = ("ruff", "ty", "shellcheck", "eslint")


class LintError(Exception):
    """The lint could not do its work; never a finding."""


class MissingTool(LintError):
    """A pinned tool is not installed on this machine."""


class Finding(NamedTuple):
    path: str
    line: int
    tool: str
    code: str
    message: str

    def key(self):
        """What makes two findings the same one: a moved line or another number in the message does not."""
        return self.path, self.tool, self.code, re.sub(r"\d+", "N", self.message)


class Change(NamedTuple):
    path: str
    old_path: str  # another one when the file was renamed
    old_blob: str  # "" when the file is new or was not a regular file


def start(name, cmd, **options):
    """Run a program to its end; one that cannot start or hangs is a lint that could not run."""
    try:
        return subprocess.run(cmd, capture_output=True, timeout=900, **options)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise LintError(f"{name} could not run: {e}") from e


# --- Git -------------------------------------------------------------------------------------------------------------

def git(root, *args, stdin=None):
    r = start("git", ["git", "-C", str(root), *args], input=stdin)
    if r.returncode:
        raise LintError(f"git {args[0]}: {r.stderr.decode(errors='replace').strip()[-400:]}")
    return r.stdout


def git_ok(root, *args):
    try:
        return git(root, *args).decode().strip()
    except LintError:
        return ""


def default_branch(root):
    event = os.environ.get("GITHUB_EVENT_PATH")
    if event and os.path.exists(event):
        name = (json.loads(Path(event).read_text() or "{}").get("repository") or {}).get("default_branch")
        if name:
            return name
    head = git_ok(root, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
    return head.split("/", 1)[1] if "/" in head else "main"


def find_base(root):
    """The commit this change starts from. A pull request's checkout is GitHub's merge commit, whose first parent is
    the base branch. On the default branch, and for a commit of it checked out by itself: the commit before. Any other
    checkout: where it left the default branch, also when it has added nothing yet."""
    first = git_ok(root, "rev-parse", "-q", "--verify", "HEAD^1")
    if os.environ.get("GITHUB_EVENT_NAME") == "pull_request" and git_ok(root, "rev-parse", "-q", "--verify", "HEAD^2"):
        return first
    main = default_branch(root)
    own = os.environ.get("GITHUB_EVENT_NAME") == "pull_request_target"  # its own head, while GITHUB_REF names its base
    ref = "" if own else os.environ.get("GITHUB_REF") or git_ok(root, "symbolic-ref", "-q", "HEAD")
    if ref != f"refs/heads/{main}":
        head = git(root, "rev-parse", "HEAD").decode().strip()
        fork = git_ok(root, "merge-base", f"origin/{main}", head)
        if not fork and deepen(root, f"+refs/heads/{main}:refs/remotes/origin/{main}", head):
            fork = git_ok(root, "merge-base", f"origin/{main}", head)
        if not fork:
            raise LintError(f"no commit found where this branch left {main}; fetch more of both, or use --base")
        if ref or own or fork != head:
            return fork
    if first:
        return first
    if git_ok(root, "rev-parse", "--is-shallow-repository") == "true":
        raise LintError("this checkout holds one commit only, so there is no base to compare with; use fetch-depth: 2 "
                        "or more, or --base")
    return EMPTY_TREE


def deepen(root, *wanted):
    """Get more history for a checkout that has only the last commits, as many CI jobs do. False when it has them all."""
    if git_ok(root, "rev-parse", "--is-shallow-repository") != "true":
        return False
    try:
        git(root, "fetch", "-q", "--no-tags", "--deepen=200", "origin", *wanted)
    except LintError as e:
        print(f"lint: could not fetch more history, which a revert or a branch may need: {e}")
    return True


def changes(root, base, head):
    """The regular files that head adds or changes against base; a renamed file keeps its old path and content."""
    raw = git(root, "diff", "--raw", "-z", "-M", "--no-abbrev", base, head).decode("utf-8", "backslashreplace").split("\0")
    out, i = [], 0
    while i + 1 < len(raw):
        old_mode, new_mode, old, _new, status = raw[i].lstrip(":").split(" ")
        two = status[0] in "RC"
        old_path, path = raw[i + 1], raw[i + 2 if two else i + 1]
        i += 3 if two else 2
        if new_mode in REGULAR:
            out.append(Change(path, old_path, old if old_mode in REGULAR else ""))
    return out


class Tree:
    """The regular files of one commit or index, read from Git and never from the working folder. Repository rules
    get one: `paths` (every path) and `read(path)`. A name that is not UTF-8, which no tool takes, is written with \\x."""

    def __init__(self, root, treeish):
        self.root, self.blobs, self.sizes = root, {}, {}
        for row in git(root, "ls-tree", "-r", "-l", "-z", "--full-tree", treeish).decode("utf-8", "backslashreplace").split("\0"):
            if row:
                meta, path = row.split("\t", 1)
                mode, _type, blob, size = meta.split()
                if mode in REGULAR:
                    self.blobs[path], self.sizes[path] = blob, int(size)

    @property
    def paths(self):
        return tuple(self.blobs)

    def read(self, path):
        return git(self.root, "cat-file", "blob", self.blobs[path]).decode("utf-8", "replace")


def write_files(root, blobs, dest):
    """Write {path: blob} under dest with one git process."""
    if not blobs:
        return
    out = git(root, "cat-file", "--batch", stdin="".join(b + "\n" for b in blobs.values()).encode())
    at = 0
    for path in blobs:
        end = out.index(b"\n", at)
        size = int(out[at:end].split()[2])
        target = Path(dest, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(out[end + 1:end + 1 + size])
        at = end + size + 2


def kit_at(root, tree, dest):
    """This kit's files for one run. When the kit is part of the repository they come from its tree too, so an unstaged
    edit of a rule, a config or a pin changes nothing."""
    inside = os.path.relpath(KIT, root) + "/"
    own = {p[len(inside):]: b for p, b in tree.blobs.items() if p.startswith(inside)}
    if own:
        write_files(root, own, dest)
    else:
        shutil.copytree(KIT, dest, ignore=shutil.ignore_patterns("__pycache__"))
    return dest


# --- Tools -----------------------------------------------------------------------------------------------------------

def cache_home():
    return Path(os.environ.get("NUEY_LINT_CACHE") or Path.home() / ".cache" / "nuey-lint")


PINS = {"py": "requirements.txt", "node": "package.json"}


def tool_home(kind, kit):
    """The folder that holds a kit's pinned tools: one per pin file, so repositories on another pin keep theirs."""
    return cache_home() / f"{kind}-{hashlib.sha256((kit / PINS[kind]).read_bytes()).hexdigest()[:12]}"


def installed(kind, kit):
    """Whether the tools are there. The Python ones are programs of their own, which an upgrade of Python leaves alone."""
    return Path(tool_home(kind, kit), {"py": "bin/ty", "node": "node_modules/eslint/bin/eslint.js"}[kind]).exists()


def install(kind, kit):
    """Install the pinned tools unless they are there; built beside its place and moved in, so a stopped run or two at
    once leave no half folder. A pin nobody used for 30 days goes, a half folder of a stopped run after a day."""
    home = tool_home(kind, kit)
    if installed(kind, kit):
        return home
    home.parent.mkdir(parents=True, exist_ok=True)
    for old in home.parent.iterdir():
        days = {"py": 30, "node": 30, "new": 1}.get(old.name.split("-")[0])
        if old == home or days and time.time() - old.stat().st_mtime > days * 86400:
            shutil.rmtree(old, ignore_errors=True)
    new = Path(tempfile.mkdtemp(prefix="new-", dir=home.parent))
    if kind == "py":
        steps = [[sys.executable, "-I", "-m", "venv", str(new)],  # -I: never a module of the folder it runs in
                 [str(new / "bin" / "python"), "-I", "-m", "pip", "install", "-q", "--disable-pip-version-check",
                  "-r", str(kit / PINS[kind])]]
    else:
        shutil.copy(kit / PINS[kind], new)
        steps = [["npm", "install", "--silent", "--no-audit", "--no-fund", "--ignore-scripts", "--prefix", str(new)]]
    try:
        for cmd in steps:
            r = start(cmd[0], cmd, text=True)
            if r.returncode:  # once more: a download that failed by chance must not turn a branch red
                time.sleep(15)
                r = start(cmd[0], cmd, text=True)
            if r.returncode:
                raise LintError(f"could not install the {kind} tools: {(r.stderr or r.stdout).strip()[-600:]}")
        if not home.exists():  # another run may have put it there first
            new.rename(home)
    finally:
        shutil.rmtree(new, ignore_errors=True)
    return home


def setup(kit):
    """Install every pinned tool, one run at a time: a second one leaves it to the first."""
    cache_home().mkdir(parents=True, exist_ok=True)
    with open(cache_home() / "setup.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("lint tools: another run is installing them")
            return
        print("lint tools:", install("py", kit), install("node", kit))


def setup_in_background(tree):
    """So the commit that finds a tool missing does not wait for the download; with the pins of its tree. Its log."""
    cache_home().mkdir(parents=True, exist_ok=True)
    log = cache_home() / "setup.log"
    with open(log, "a") as out:
        subprocess.Popen([sys.executable, str(KIT / "lint.py"), "setup", "--tree", tree], stdin=subprocess.DEVNULL,
                         stdout=out, stderr=out, start_new_session=True)
    return log


def tool(name, strict, kit):
    """The command that starts a pinned tool. In CI (strict) a missing one is installed; a commit goes on without it."""
    kind = "node" if name == "eslint" else "py"
    home, configs = tool_home(kind, kit), kit / "configs"
    if not installed(kind, kit):
        if not strict:
            raise MissingTool(name)
        install(kind, kit)
    os.utime(home)
    if name == "eslint":
        (configs / "node_modules").symlink_to(home / "node_modules")  # what the config imports is looked up beside it
        return ["node", str(home / "node_modules" / "eslint" / "bin" / "eslint.js"), "--config",
                str(configs / "eslint.config.mjs")]
    if name == "ty":  # --python: never the packages this machine happens to have
        return [str(home / "bin" / "ty"), "check", "--config-file", str(configs / "ty.toml"), "--python", str(home)]
    if name == "ruff":
        return [str(home / "bin" / "ruff"), "check", "--config", str(configs / "ruff.toml")]
    return [str(home / "bin" / "shellcheck"), "--rcfile", str(configs / "shellcheckrc")]


# Each tool also gets one planted file with a fault it must report: a run in which it does not has read nothing.
PLANTED = {
    "ruff": ("nuey_lint_planted.py", "import os\n", "F401"),
    "ty": ("nuey_lint_planted.py", "len()\n", "missing-argument"),
    "shellcheck": ("nuey_lint_planted.sh", "#!/bin/sh\ncd /x\n", "SC2164"),
    "eslint": ("nuey_lint_planted.js", "debugger;\n", "no-debugger"),
}


def run_tool(name, cmd, folder, files):
    r = start(name, [*cmd, "--", *files], cwd=folder, text=True, errors="replace")
    if r.returncode not in (0, 1):
        raise LintError(f"{name} stopped with exit {r.returncode}: {(r.stderr or r.stdout).strip()[-600:]}")
    return r.stdout


def ruff(cmd, folder, files):
    out = run_tool("ruff", [*cmd, "--no-cache", "--output-format", "json"], folder, files)
    return [Finding(os.path.relpath(f["filename"], folder), (f.get("location") or {}).get("row", 1), "ruff",
                    f.get("code") or "syntax", f["message"].splitlines()[0]) for f in json.loads(out)]


def shellcheck(cmd, folder, files):
    out = run_tool("shellcheck", [*cmd, "-S", "warning", "-f", "json1"], folder, files)
    return [Finding(c["file"], c["line"], "shellcheck", f"SC{c['code']}", c["message"])
            for c in json.loads(out)["comments"]]


# A .js file with one of these is a module, for Node or a bundler; any other is a page's plain script.
MODULE = re.compile(r"^#!.*\bnode|^\s*(import|export)\b|\brequire\(|\bmodule\.exports\b|\bexports\.", re.M)
SHARED = ("no-undef", "@typescript-eslint/no-unused-vars")  # what a page's plain scripts have from and for each other


def page_scripts(folder, paths):
    return {p for p in paths if p.endswith(".js") and not MODULE.search(Path(folder, p).read_text("utf-8", "replace"))}


def eslint(cmd, folder, files):
    """Errors only (--quiet): its warnings are about a file it ignores and a disable comment nobody needs. A disable
    comment for a plugin of the repository's own, which the kit does not have, is no fault either."""
    out = run_tool("eslint", [*cmd, "--quiet", "--format", "json"], folder, files)
    return [Finding(os.path.relpath(f["filePath"], folder), m.get("line") or 1, "eslint", m.get("ruleId") or "syntax",
                    m["message"].splitlines()[0]) for f in json.loads(out) for m in f["messages"]
            if not m["message"].startswith("Definition for rule ")]


# What works at run time though ty names it: a value that may be None or whose type it does not know, one it takes for all
# the kinds of data that stand beside it (`str | int`), what a dict, list or set of Python's own may hold, which it guesses
# from the first values, or what a generic function takes (`sorted`), and an attribute, which a script may give to any object.
UNSURE = re.compile(r"\b(None|Unknown)\b|^Unresolved attribute |^Method `__getitem__` "
                    r"|^Argument to bound method `(dict|list|set|deque|defaultdict|Counter|OrderedDict|(Mutable)?(Mapping|Sequence)|MutableSet)\."
                    r"|^(Function|Object of type) `[^`]*` has no attribute | of type variable `|, found `[^`]* \| ")
MODULE_LACKS = re.compile(r"^(?:Module|Submodule) `([\w.]+)` has no member `(\w+)`")
RELATIVE = re.compile(r"^\s*from\s+\.", re.M)
STDLIB = os.path.dirname(os.__file__)
PYTHONS_OWN = getattr(sys, "stdlib_module_names", None) or {  # which Python 3.9 does not have
    *sys.builtin_module_names, *(m.name for m in pkgutil.iter_modules([STDLIB, f"{STDLIB}/lib-dynload"]))}


def importable(folder, name):
    path = Path(folder, *name.split("."))
    return Path(f"{path}.py").exists() or (path / "__init__.py").exists()


def sure(finding, folders):
    """Whether to believe ty. It takes a mere folder for a module of its name, where a script reads a file elsewhere, and does
    not see a module of Python's own that another one imports (base64.binascii)."""
    module = MODULE_LACKS.match(finding.message)
    return (finding.code == "unused-coroutine" or not UNSURE.search(finding.message)) and (  # that names what it gives back
        not module or module[2] not in PYTHONS_OWN and (
            module[1].split(".")[0] in PYTHONS_OWN or any(importable(f, module[1]) for f in folders)))


def ty(cmd, folder, files):
    """One run per folder, in which the files of that folder come first, as they do for a script that imports the file
    beside it. In a package the files with a relative import get a run with the folder that holds the whole package first
    too, and all get only that one when it holds a module named like one of Python's own: there the same import means the
    one or the other."""
    planted, groups, found = files[0], collections.defaultdict(list), collections.Counter()
    for f in files[1:]:
        groups[os.path.dirname(f)].append(f)
    for group, members in groups.items():
        runs, here = [([f"--extra-search-path={group}"] if group else [], members)], Path(folder, group)
        if group and (here / "__init__.py").exists():
            top = os.path.dirname(group)
            while top and Path(folder, top, "__init__.py").exists():
                top = os.path.dirname(top)
            whole = [f"--extra-search-path={top}"] if top else []
            beside = {p.stem for p in here.glob("*.py")} | {p.parent.name for p in here.glob("*/__init__.py")}
            if beside & PYTHONS_OWN:
                runs = [(whole, members)]
            else:
                runs.append((whole, [f for f in members if RELATIVE.search(Path(folder, f).read_text("utf-8", "replace"))]))
        for first, some in runs:
            if some:
                found |= collections.Counter(ty_run([*cmd, *first], folder, [planted, *some]))
    return sorted(found.elements())


def ty_run(cmd, folder, files):
    """What ty is sure of: not what it says about a value that may be None or whose type it does not know. It judges each
    file by itself, so one it cannot read stops no other; a file that is no text (exit 2) is ruff's finding."""
    r = start("ty", [*cmd, "--project", str(folder), "--no-progress", "--output-format", "gitlab", "--", *files], cwd=folder,
              text=True, errors="replace", env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"})  # not in Git
    if r.returncode not in (0, 1, 2) or not r.stdout.startswith("["):
        raise LintError(f"ty stopped with exit {r.returncode}: {(r.stderr or r.stdout).strip()[-600:]}")
    found = [Finding(f["location"]["path"], f["location"]["positions"]["begin"]["line"], "ty", f["check_name"],
                     f["description"].split(": ", 1)[-1]) for f in json.loads(r.stdout)]
    must_report("ty", files[0], found)
    return [f for f in found if f.code not in ("io", "invalid-syntax")
            and sure(f, (folder, Path(folder, os.path.dirname(f.path))))]


RUN = {"ruff": ruff, "ty": ty, "shellcheck": shellcheck, "eslint": eslint}


def started_by(folder, path, program):
    """Whether a file's #! line names this program; None when it has no such line."""
    with open(Path(folder, path), "rb") as fh:
        first = fh.readline(200)
    return bool(re.search(program, first)) if first.startswith(b"#!") else None


def files_for(name, folder, paths):
    """The files a tool reads: by their ending, and for Python and shell a file with none by its #! line."""
    bare = [p for p in paths if "." not in os.path.basename(p)]
    if name == "eslint":
        return [p for p in paths if p.endswith(JS)]
    if name in ("ruff", "ty"):  # ty: not the tests, which stub and reassign on purpose
        return [p for p in paths if (p.endswith(PY) or p in bare and started_by(folder, p, rb"\bpython"))
                and not (name == "ty" and TEST.search(p))]
    shell = rb"\b(ba|da)?sh\b"
    return [p for p in paths if p.endswith((".sh", ".bash")) and started_by(folder, p, shell) is not False
            or p in bare and started_by(folder, p, shell)]


def must_report(name, planted, found):
    if not any(f.path == planted and f.code == PLANTED[name][2] for f in found):
        raise LintError(f"{name} did not report the fault planted for it, so it read no files")


def check_with(name, cmd, folder, files):
    """One tool on one folder's files; the planted file proves it read them."""
    if not files:
        return []
    planted, text, _code = PLANTED[name]
    own = Path(folder, f"planted-{name}")
    own.mkdir()
    (own / planted).write_text(text)
    planted = f"planted-{name}/{planted}"
    found = RUN[name](cmd, folder, [planted, *files])
    must_report(name, planted, found)
    return [f for f in found if f.path != planted]


# --- Lesson rules ----------------------------------------------------------------------------------------------------

@contextlib.contextmanager
def naming(what):
    """Any fault of a rule, also its own sys.exit, is a lint that could not run, and says which rule it was."""
    try:
        yield
    except (Exception, SystemExit) as e:
        raise LintError(f"{what}: {type(e).__name__}: {e}") from e


ANY_FOLDERS = re.compile(r"(?:^|(?<=/))\*\*/")


def load_rules(kit=KIT):
    rules = []
    for path in sorted((kit / "rules").glob("*.py")):
        spec = importlib.util.spec_from_file_location("nuey_rule_" + path.stem.replace("-", "_"), path)
        rule = importlib.util.module_from_spec(spec)
        with naming(f"rule {path.name} did not load"):
            spec.loader.exec_module(rule)
        missing = [f for f in ("ID", "LESSON", "SUMMARY", "GLOBS") if not hasattr(rule, f)]
        if missing or rule.ID != path.stem or not (hasattr(rule, "check") or hasattr(rule, "check_repo")):
            raise LintError(f"rule {path.name}: " + (f"no {', '.join(missing)}" if missing else
                                                      "its ID is not its file name, or it has no check"))
        rules.append(rule)
    return rules


def matches(path, globs):
    """Whether one of these patterns names the path; `**/` stands for any folders, also for none."""
    return any(fnmatch.fnmatchcase(path, g) or matches(path, {g[:m.start()] + g[m.end():] for m in ANY_FOLDERS.finditer(g)})
               for g in globs)


def is_reason(text):
    return sum(bool(re.search(r"\w", word)) for word in text.split()) >= 3


def lines_of(text):
    """The lines as the tools count them: str.splitlines() also ends one at a form feed or a U+2028."""
    return text.replace("\r\n", "\n").replace("\r", "\n").removesuffix("\n").split("\n")


def rule_findings(rule, path, lines, found):
    """A rule's (line, message) pairs as findings, but for the lines that say why they are fine."""
    ok = re.compile(r"lint-ok:\s*" + re.escape(rule.ID) + r"\s+(.*)")
    for n, message in found:
        said = ok.search(lines[n - 1]) if 0 < n <= len(lines) else None
        if not (said and is_reason(said.group(1))):
            yield Finding(path, n, "rule", rule.ID, f"{message} ({LESSONS}{rule.LESSON})")


def check_rules(rules, folder, paths, tree=None, moved=None, leave_out=()):
    """The lesson rules' findings on these files and, given a tree, on the whole repository but for `leave_out`; a file
    that was renamed since (`moved`: its path then and now) goes by the path it has now, as in `paths`."""
    out = []
    for path in paths:
        mine = [r for r in rules if hasattr(r, "check") and matches(path, r.GLOBS)
                and not matches(path, (*RULE_FILES, *getattr(r, "EXCLUDE", ())))]
        if mine:
            text = Path(folder, path).read_text("utf-8", "replace")
            for r in mine:
                with naming(f"rule {r.ID} stopped on {path}"):
                    out += rule_findings(r, path, lines_of(text), r.check(path, text))
    for r in rules if tree else ():
        if hasattr(r, "check_repo"):
            with naming(f"rule {r.ID} stopped"):
                for path, n, message in r.check_repo(tree):
                    now = (moved or {}).get(path, path)
                    if not matches(now, leave_out):
                        lines = lines_of(tree.read(path)) if path in tree.blobs else []
                        out += rule_findings(r, now, lines, [(n, message)])
    return out


# --- Compare ---------------------------------------------------------------------------------------------------------

REVERTS = re.compile(r"^This reverts commit ([0-9a-f]{7,40})\b", re.M)
DID_NOT_PARSE = ("syntax", "invalid-syntax", "E902", "SC1072")  # what ESLint, ruff and ShellCheck then say, and little else
NEWER_PYTHON = "(syntax was added in Python"  # ruff's invalid-syntax too, about a file it did read


class Local(NamedTuple):
    exclude: tuple
    off: dict


def load_local(tree, rules):
    if ".lint/local.json" not in tree.blobs:
        return Local((), {})
    try:
        data = json.loads(tree.read(".lint/local.json"))
        exclude, off = dict(data.get("exclude", {})), dict(data.get("off", {}))
    except (ValueError, TypeError, AttributeError) as e:
        raise LintError(f".lint/local.json: {e}") from e
    bad = [k for k, why in [*exclude.items(), *off.items()] if not (isinstance(why, str) and is_reason(why))]
    unknown = set(off) - set(TOOLS) - {r.ID for r in rules}
    if bad or unknown or set(data) - {"exclude", "off"}:
        raise LintError(".lint/local.json: every entry needs a reason of 3 words or more, and `off` names a tool or a rule"
                        f" ({', '.join([*bad, *sorted(unknown)]) or 'unknown key'})")
    return Local((*exclude, *(e.replace("[", "[[]") for e in exclude)), off)  # a folder may be named [id]


class Result(NamedTuple):
    new: list
    read: dict      # tool: files read
    skipped: list   # tools that are not installed here


def undone(root, base, head):
    """The commits of the base this change takes back, in git's own words for a revert. What stood there before each of
    them is old too: a revert must be able to land, also when the merge it takes back had tidied something up. Each with
    whether the base has a commit that took it back already."""
    if head != "HEAD":  # a commit being made: a revert that stopped for a conflict
        found = [git_ok(root, "rev-parse", "-q", "--verify", "REVERT_HEAD")]
    elif base == EMPTY_TREE:
        found = []
    else:
        found, log = [], git(root, "log", "-z", "--topo-order", "--format=%H%n%B", f"{base}..{head}").decode(errors="replace")
        for commit, _, said in (entry.partition("\n") for entry in log.split("\0")):  # the newest first
            if commit not in found:  # a revert that was itself taken back since takes nothing back
                found += [git_ok(root, "rev-parse", "-q", "--verify", f"{sha}^{{commit}}")
                          for sha in REVERTS.findall(said)]
    old = base if head == "HEAD" else "HEAD"
    return {sha: any(sha.startswith(named) for named in REVERTS.findall(
                git(root, "log", "--format=%B", f"{sha}..{old}").decode(errors="replace")))
            for sha in found if sha and git_ok(root, "rev-parse", "-q", "--verify", f"{sha}^1^{{tree}}")
            and git_ok(root, "merge-base", sha, old) == sha}


def added(now, before, new, olds, unread):
    """Of one key's findings `now`, as many as there are more of than `before`: those on lines that no old text has go
    first, so an old one of the same kind is not named in their place. When the tool could not read the old file (`unread`)
    only those: it never counted the others."""
    if not before and not unread:
        return now
    text, *was = (lines_of(p.read_text("utf-8", "replace")) if p.is_file() else [] for p in (new, *olds))
    kept = {b + i + 1 for old in was for _, b, size in difflib.SequenceMatcher(None, old, text).get_matching_blocks()
            for i in range(size)}
    first = sorted((f for f in now if not (unread and f.line in kept)), key=lambda f: f.line in kept)
    return first[:max(0, len(now) - before)]


class Side(NamedTuple):
    """The repository at one moment: now ("head"), or before the change."""
    tree: Tree
    files: dict  # the changed files that were there: {path now: blob then}
    moved: dict  # {path then: path now} of the files renamed since


def side_at(root, then, head, paths):
    """How the files that head has at these paths were at an earlier commit, also where they had another path."""
    tree, since = Tree(root, then), {c.path: c for c in changes(root, then, head)}
    blobs = {p: since[p].old_blob if p in since else tree.blobs[p] for p in paths}
    return Side(tree, {p: b for p, b in blobs.items() if b}, {c.old_path: c.path for c in since.values() if c.old_path != c.path})


def compare(root, base, head, whole):
    """What head adds. `whole` (CI) also installs missing tools, and runs the rules that look at the whole repository."""
    with tempfile.TemporaryDirectory(prefix="nuey-lint-") as made:
        tmp = os.path.realpath(made)  # a Mac's temp folder is a link, and the tools print the real path
        tree = Tree(root, head)
        kit = kit_at(root, tree, Path(tmp, "kit"))
        rules = load_rules(kit)
        local = load_local(tree, rules)
        rules = [r for r in rules if r.ID not in local.off]
        out = (*ALWAYS_OUT, *local.exclude)
        todo = [c.path for c in changes(root, base, head) if not matches(c.path, out) and tree.sizes[c.path] <= MAX_BYTES]
        sides = {"head": Side(tree, {p: tree.blobs[p] for p in todo}, {}), "base": side_at(root, base, head, todo)}
        reverts = undone(root, base, head)
        for sha in reverts:  # the files it touched, before it and after it
            was, became = (side_at(root, then, head, todo) for then in (f"{sha}^1", sha))
            for name, side in ((f"{sha}-was", was), (sha, became)):
                sides[name] = side._replace(files={p: b for p, b in side.files.items()
                                                   if was.files.get(p) != became.files.get(p)})
        for side, (t, files, moved) in sides.items():
            write_files(root, files, Path(tmp, side))
            if files_for("ty", Path(tmp, side), list(files)):  # what it reads an import from; no folder that is a file now
                write_files(root, {p: b for p, b in t.blobs.items() if p.endswith(PY) and p not in files
                                   and not any(str(folder) in files for folder in Path(p).parents)}, Path(tmp, side))
        jobs, read, skipped = [], {}, []
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for name in TOOLS:
                now = files_for(name, Path(tmp, "head"), todo)
                if not now or name in local.off:
                    continue
                try:
                    cmd = tool(name, whole, kit)
                except MissingTool:
                    skipped.append(name)
                    continue
                read[name] = len(now)
                for side, (_, files, _) in sides.items():
                    have = files_for(name, Path(tmp, side), [f for f in now if f in files])
                    jobs.append((side, pool.submit(check_with, name, cmd, Path(tmp, side), have)))
            found = {side: check_rules(rules, Path(tmp, side), list(files), t if whole else None, moved, out)
                     for side, (t, files, moved) in sides.items()}
            plain = page_scripts(Path(tmp, "head"), todo)  # as they are now, so that a change of kind makes nothing new
            for side, job in jobs:
                found[side] += [f for f in job.result() if not (f.code in SHARED and f.path in plain)]
        count = {side: collections.Counter(f.key() for f in fs) for side, fs in found.items()}
        now, new = collections.defaultdict(list), []
        for f in found["head"]:
            now[f.key()].append(f)
        unread = {(f.path, f.tool) for f in found["base"] if f.code in DID_NOT_PARSE and NEWER_PYTHON not in f.message}
        for key, fs in now.items():  # old is what the base has, and what a commit removed that is taken back only now
            before = count["base"][key] + sum(max(0, count[f"{sha}-was"][key] - count[sha][key]) for sha, already in
                                              reverts.items() if not already or count["base"][key] < count[f"{sha}-was"][key])
            new += added(fs, before, Path(tmp, "head", key[0]),
                         [Path(tmp, side, key[0]) for side in ("base", *(f"{sha}-was" for sha in reverts))],
                         key[:2] in unread)
    read["rules"] = len(todo)
    return Result(sorted(new), read, skipped)


def report(result, tree):
    for f in result.new:
        print(f"{f.path}:{f.line}: {f.tool} {f.code} {f.message}")
    if result.skipped:
        print(f"lint: {', '.join(result.skipped)} not installed here yet, so left to CI this time; installing now in the "
              f"background ({setup_in_background(tree)})")
    print(f"lint: {len(result.new) or 'no'} new finding{'' if len(result.new) == 1 else 's'}; files read: "
          + ", ".join(f"{k} {v}" for k, v in result.read.items()), flush=True)  # a full disk shows here, not at the exit


def files_of_kit(kit=KIT):
    """The kit's own files, in order: all but its version, the repository's settings and Python's cache."""
    return sorted(p for p in kit.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                  and p.relative_to(kit).as_posix() not in ("VERSION", "local.json"))


def kit_version(kit=KIT):
    """One hash over every kit file, so any edit to an installed copy shows."""
    h = hashlib.sha256()
    for p in files_of_kit(kit):
        h.update(p.relative_to(kit).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()[:12]


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("command", choices=("staged", "ci", "all", "setup", "version"))
    ap.add_argument("--base", help="ci: the commit to compare with (default: found from the checkout)")
    ap.add_argument("--tree", help="setup: the Git tree to take the pins from (default: the kit's own files)")
    a = ap.parse_args(argv)
    for out in (sys.stdout, sys.stderr):  # a tool's message can hold half an emoji, which cannot be printed as it is
        if isinstance(out, io.TextIOWrapper):
            out.reconfigure(errors="backslashreplace")
    try:
        if a.command == "version":
            print(kit_version(), flush=True)
            return 0
        if a.command == "setup" and not a.tree:
            setup(KIT)
            return 0
        root = git(os.getcwd(), "rev-parse", "--show-toplevel").decode().strip()
        if a.command == "setup":
            with tempfile.TemporaryDirectory(prefix="nuey-lint-") as tmp:
                setup(kit_at(root, Tree(root, a.tree), Path(tmp, "kit")))
            return 0
        if a.command == "staged":
            if git_ok(root, "rev-parse", "-q", "--verify", "MERGE_HEAD"):
                print("lint: a merge is judged in CI", flush=True)
                return 0
            head = git(root, "write-tree").decode().strip()
            result = compare(root, git_ok(root, "rev-parse", "-q", "--verify", "HEAD") or EMPTY_TREE, head, whole=False)
        else:
            head = "HEAD"
            base = EMPTY_TREE if a.command == "all" else a.base or find_base(root)
            result = compare(root, base, head, whole=True)
            # before it says no: is this a revert, of a commit this checkout does not hold?
            if result.new and deepen(root, *git(root, "rev-parse", "HEAD^@").decode().split()) and undone(root, base, head):
                result = compare(root, base, head, whole=True)
        report(result, head)
        return 1 if result.new and a.command != "all" else 0
    except Exception as e:  # a fault of the lint itself is never a finding, so never exit 1: a full disk, a broken rule
        said = str(e) if isinstance(e, LintError) else f"could not run: {type(e).__name__}: {e}"
        with contextlib.suppress(OSError):  # the same full disk
            print("lint:", " ".join(said.split()), file=sys.stderr)  # a tool's own words can be many lines
        return 2


if __name__ == "__main__":
    code = main()
    if code == 2:
        sys.stdout = sys.stderr = None  # Python would try once more to write what a full disk refused, and exit 120
    sys.exit(code)

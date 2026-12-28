"""Keep sign-in secrets in memory; never stage a password or code in a /tmp file.

A cloud sign-in left a password in plain text in /tmp for about four hours.

Catches:
- a quoted path under /tmp/ or /var/tmp/ opened or written on a line that also says password, token or TOTP:
  Python's `open`, `Path` and `write_text`, Node's `writeFile` (hit/signin.py, hit/signin.mjs)
- Python's `tempfile.mkstemp` on such a line (hit/signin.py)
- a shell temp file from mktemp, or a path in `$TMPDIR/`, on a line that says token or API key, as in
  `token_file=$(mktemp)` (hit/save.sh)

Does not see:
- a temp file whose own line names no secret word, even when a later line writes a secret into it
  (a plain `f=` from mktemp, then `op read ... > "$f"`).
- temp paths spelled another way, such as `tempfile.gettempdir()`, `${TMPDIR:-/tmp}/...`, `/dev/shm` or a
  path held in a variable.
- a secret named by a word the list lacks, such as credential, PIN or cookie, or `tokens`, which mostly counts a
  model's.
- a quoted temp path that the line does not open, such as a folder beside an API key in one `env.update(...)`.
- a line that deletes the file or also says `.log`, `.lock`, `.pid` or `lockf`, and comment lines, are skipped on
  purpose.
"""
import re

ID = "no-secret-temp-file"
LESSON = "lessons/2026-10-09-keep-sign-in-secrets-in-memory.md"
SUMMARY = "Never write a password, TOTP or token to a temp file; hold it in memory (memory_secrets.py)"
GLOBS = ["*.py", "*.sh", "*.bash", "*.mjs", "*.js", "*.ts"]
EXCLUDE = ["**/tests/**", "**/test_*.py", "**/*_test.py", "**/fixtures/**"]

# A temp file (not a temp folder: mkdtemp and mktemp -d make a private folder, which may hold a FIFO).
TEMP = re.compile(r"(\bopen|\bwrite\w*|Path)\(.*[\"'](/private)?(/var)?/tmp/|[>=]\s*[\"']?\$TMPDIR/"
                  r"|\bmktemp\b(?!\s+(-\w*d|--directory))"
                  r"|NamedTemporaryFile|tempfile\.mkstemp")
SECRET = re.compile(r"passw(or)?d|totp|otp[_-]?code|one[-_]time|2fa[_-]?code|secret(?![-_]scan)|api[_-]?key"
                    r"|token(?!s|iz|_?(count|usage|limit))", re.I)
SAFE = re.compile(r"\.lock\b|\.pid\b|\.log\b|lockf|^\s*(rm|os\.remove|os\.unlink)\b|\.unlink\(", re.I)


def check(path, text):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("#", "//")) or SAFE.search(line):
            continue
        t = TEMP.search(line)
        if t and SECRET.search(line):
            out.append((n, "a secret goes to a temp file; keep it in memory inside the one step that needs it"))
    return out

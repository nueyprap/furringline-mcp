"""The one TypeSafe (Jev) key lookup every installed tool imports. Stdlib only; the key is never printed or logged.

Order (`find`): the environment (TYPESAFE_API_KEY), '' in a Claude Code cloud session (the platform adds the
Authorization header), this Mac's login-Keychain copy kept by jev-key, then the mode-600 file ~/.config/jev-key/credential
(the Linux copy). No `jev-key heal` here: a hook must stay fast, and `jev-key watch` repairs a missing copy every 6 hours.

The Keychain copy is read in one place, `keychain_lookup` (2026-12-04, job jev-key-reads-through-ssh-20261204-1208-tk3n):
jev-key, with-typesafe-key.py and the Jev gate use it too, so a failure mode is fixed once. macOS never lets an SSH
login read the login Keychain (`security` exit 36), so the lookup does not run it there (`ssh_login`; Narathip,
2026-12-04: "it shouldnt use this path since it cannot work") and gets the key through the Mac's logged-in session:
one job there (login_session.py, the 1Password helper's mechanism: `launchctl bootstrap gui/<uid>`, gone after one
answer) runs this file's `session-key`, which reads the `TypeSafe API Key` item and nothing else and sends it back
over a socket in a folder only this user can open. About 0.2 s; SESSION_WAIT is the most a hook waits, and
SESSION_TIDY the most the job's clean-up adds, so a lookup ends in 5 s however slow launchctl is. No key in a
file, on a command line or in a log; nothing keeps running. An SSH login reads nothing it could not read before: it
could already start a command in that session. Old-Way: until 2026-12-04 four loaders each read the Keychain and
each handled exit 36 their own way (this file returned no key without a word), and a run sent over SSH had to be
given TYPESAFE_API_KEY on stdin.

`post_json` is the one POST to the TypeSafe endpoint (the header, the body, the timeout floor, the read cap); each caller
keeps its own timeout, its own reading of the answer and what a failure means for it (it raises, the caller decides).

Every function fails open (but `post_json`, which raises): no key, a refused Keychain, a bad file all come back as None (or ''), never an exception.
Each caller keeps its own fail-open behaviour (what "no key" means for it); `why()` gives it the reason in one line.

Copies: scripts/record/install.py, scripts/plain-check/install.py and scripts/jobq/install.py each copy this file next to
the tool they install (their ~/.local/share/<tool>/ folder), and `jev-key install` next to jev_key.py
(~/.local/share/jev-key/, where the Jev gate and with-typesafe-key.py find it). Callers import it with
`import typesafe_key`, falling back to this folder in a checkout, and treat a failed import as "no key" (an older
install keeps working).
"""
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request

KEYCHAIN_ARGV = ('/usr/bin/security', 'find-generic-password', '-s', 'TypeSafe API Key', '-a', 'TYPESAFE_API_KEY', '-w')
KEYCHAIN_LOCKED_EXIT = 36   # `security`: this login may not read the Keychain (an SSH login); 44: no such item
CREDENTIAL_FILE = '~/.config/jev-key/credential'
# The read through the logged-in session (login_session.py, found where the 1Password helper is installed on every
# Mac, else in this checkout). Its own folder and label: its jobs and its log are never another kind's.
# The checkout's copy only when this file is in a checkout (scripts/typesafe-key/): from a copy elsewhere (beside the
# Jev gate in another repository's .jev/, or installed under ~/.local/share/<tool>/) the same two steps up end in a
# folder that is nobody's, and no code is loaded from there (second review of PR 3385, note n35cb5).
_HERE = os.path.dirname(os.path.abspath(__file__))
_IN_CHECKOUT = (os.path.basename(_HERE), os.path.basename(os.path.dirname(_HERE))) == ('typesafe-key', 'scripts')
SESSION_SCRIPTS = ('~/.local/share/1password-agents/skills/1password-agent-access/scripts',) + ((
    os.path.join(_HERE, '..', '..', '.agents', 'skills', '1password-agent-access', 'scripts'),) if _IN_CHECKOUT else ())
# What the job in the logged-in session runs: the installed lookup, else this file when it is itself under ~/.local
# (another tool's installed copy). Never a file in a checkout (login_session.job_script says why).
SESSION_LOOKUP = '~/.local/share/jev-key/typesafe_key.py'
SESSION_FOLDER = '~/.local/state/jev-key/session-read'
SESSION_LABEL = 'com.nuey.jev-key-session-read.'
SESSION_WAIT = 4.0          # seconds a lookup waits for the logged-in session: a hook must end inside its own limit
SESSION_TIDY = 1.0          # seconds, at most, the job's clean-up may add after that (login_session.ask_job `tidy`)
SESSION_PYTHON = '/usr/bin/python3'
# How the last lookup ended: 'direct' or 'session' (a copy was read), 'missing' (no copy on this Mac), 'locked'
# (nobody is logged in at the Mac, or its Keychain is locked there too), 'slow' (the session did not answer in time),
# 'failed' (the read failed in the session for another reason), 'unrouted' (no login_session.py on this Mac, or
# no installed lookup a job there may run),
# 'off' (not a Mac, or `security` could not run). 'through': 'direct' when this login read the Keychain itself,
# 'session' when it passed the read to the logged-in session (an SSH login: a write has to go there too, jev-key),
# None when no read ran.
LAST = {'state': None, 'through': None}
WHY = {
    'missing': "this Mac's Keychain has no copy of the Jev key (jev-key heal restores it from 1Password)",
    'locked': ('the Jev key cannot be read: this login cannot read the Keychain and nobody is logged in at the Mac, '
               'or its Keychain is locked there too (it works once someone has logged in at the Mac)'),
    'slow': "the Mac's logged-in session did not answer the Jev key read in time (a later try may work)",
    'failed': ("the Jev key read failed in the Mac's logged-in session for another reason (logging in at the Mac "
               'will not help)'),
    'unrouted': ('this login cannot read the Keychain and this Mac lacks an installed part to pass the read to its '
                 'logged-in session: login_session.py (run .agents/skills/1password-agent-access/scripts/'
                 'install_local.py from main) or the Jev key lookup (run `jev-key install`)'),
}
_SESSION = {}
# One process reuses a valid copy it read for FOUND_FOR seconds, and its threads share one read: a hook that asks Jev
# several questions at once (record's answered check: up to 8 threads) starts one job in the logged-in session, not
# eight. In memory only, never in a file. `keychain_lookup` itself always reads (jev-key's read back after a write).
# A read that went to the logged-in session and brought no key (slow, locked, failed, unrouted, or no copy there) is
# shared for FAILED_FOR seconds too: the threads that waited on the lock get that answer at once instead of each
# waiting SESSION_WAIT in turn (eight threads behind one stalled session were eight waits, past the caller's own
# deadline; Codex review of PR 3385). A direct read that found no copy is never kept: it costs nothing to repeat.
FOUND_FOR = 30.0
FAILED_FOR = 10.0
_FOUND = {}
_FOUND_LOCK = threading.Lock()


def valid(key):
    """The key when usable (not an op:// reference, ASCII, no spaces or control characters), else None."""
    if (not isinstance(key, str) or not key or key.lower().startswith('op://') or not key.isascii()
            or any(ord(c) <= 32 or ord(c) >= 127 for c in key)):
        return None
    return key


def cloud(env=None):
    """True in a Claude Code cloud session: the platform adds the Authorization header itself."""
    return (os.environ if env is None else env).get('CLAUDE_CODE_REMOTE', '').lower() == 'true'


SSH_VARS = ('SSH_CONNECTION', 'SSH_CLIENT', 'SSH_TTY')


def ssh_login(env=None, platform=None):
    """True in a login that can never read this Mac's login Keychain itself: an SSH login on a Mac (macOS unlocks the
    login Keychain only for his own login session, so `security` exits 36 there). Narathip, 2026-12-04: "it shouldnt
    use this path since it cannot work", so `keychain_lookup` never runs `security` in such a login: it goes straight
    to the route that works, the Mac's logged-in session (session_read). jobq asks this too. JOBQ_SSH_LOGIN=1 or 0
    says it outright (tests, a login that carries the SSH variables but has the Keychain). A login that is not seen
    as SSH and still gets exit 36 takes the same route."""
    env = os.environ if env is None else env
    said = env.get('JOBQ_SSH_LOGIN', '')
    if said in ('0', '1'):
        return said == '1'
    return (platform or sys.platform) == 'darwin' and any(env.get(k) for k in SSH_VARS)


def session_module():
    """login_session.py (the one mechanism for a job in the Mac's logged-in session), or None when this machine has
    none that knows `ask_value` (not a Mac with the helper, or a helper from before 4 Dec 2026)."""
    if 'module' not in _SESSION:
        _SESSION['module'] = None
        import importlib.util
        for folder in SESSION_SCRIPTS:
            path = os.path.join(os.path.expanduser(folder), 'login_session.py')
            try:
                spec = importlib.util.spec_from_file_location('_jev_login_session', path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
            except Exception:   # noqa: BLE001 - missing, unreadable or not importable here: try the next place
                continue
            if all(hasattr(module, name) for name in ('ask_value', 'answer', 'keychain_open', 'ANSWERING',
                                                      'job_script')):
                _SESSION['module'] = module
                break
    return _SESSION['module']


def direct_read(timeout=3):
    """(exit code, output) of the one `security` read of the Keychain copy; (None, '') when it could not run."""
    try:
        r = subprocess.run(KEYCHAIN_ARGV, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None, ''
    return r.returncode, (r.stdout.strip() if r.returncode == 0 else '')


def session_read(wait=None, action='find'):
    """(key, state) through the Mac's logged-in session, for a login that may not read the Keychain itself."""
    module = session_module()
    if module is None or os.environ.get(module.ANSWERING):   # the answering copy never passes the read on again
        return '', 'unrouted' if module is None else 'locked'
    python = SESSION_PYTHON if os.access(SESSION_PYTHON, os.X_OK) else sys.executable
    script = module.job_script(SESSION_LOOKUP, os.path.abspath(__file__))
    if script is None:   # no installed lookup, and this file is in a checkout: no job may run it there
        return '', 'unrouted'
    wait = SESSION_WAIT if wait is None else wait
    # a hook-sized wait gets the short clean-up; a longer one (jev-key's own reads, the 6-hour replay) keeps the full
    # limits, so its sweep also removes what a short clean-up had to leave on a slow Mac (note n963a4)
    tidy = SESSION_TIDY if wait <= SESSION_WAIT else None
    try:
        key = module.ask_value(lambda sock: [python, script, 'session-key', '--socket', sock],
                               label=SESSION_LABEL, folder=os.path.expanduser(SESSION_FOLDER), who='jev-key',
                               action=action, wait=wait, tidy=tidy)
    except (module.NoLoginSession, module.SessionLocked):
        return '', 'locked'
    except module.SessionTimeout:
        return '', 'slow'
    except Exception:   # noqa: BLE001 - SessionFailed, a folder that cannot be used: fail open, with its own word
        return '', 'failed'
    return (key.strip(), 'session') if key and key.strip() else ('', 'missing')


def keychain_lookup(timeout=3, session_wait=None, action='find'):
    """The one read of this Mac's Keychain copy: (key, state). key is the stripped copy ('' when none was read; the
    caller checks it with `valid`); state is how it ended (see LAST). A login that may not read the Keychain (an SSH
    login: not tried there; any other login that gets exit 36) gets it through the Mac's logged-in session."""
    through = None
    if sys.platform != 'darwin':
        key, state = '', 'off'
    else:
        # In an SSH login `security` cannot work and is not run (ssh_login): straight to the logged-in session.
        code, text = (KEYCHAIN_LOCKED_EXIT, '') if ssh_login() else direct_read(timeout)
        if code is None:
            key, state = '', 'off'
        elif code == KEYCHAIN_LOCKED_EXIT:
            key, state = session_read(session_wait, action)
            through = 'session'
        else:
            key, state = (text, 'direct') if code == 0 and text else ('', 'missing')
            through = 'direct'
    LAST['state'], LAST['through'] = state, through
    return key, state


def why():
    """One plain line for why the last lookup gave no key, '' when it gave one or there is nothing to say."""
    return WHY.get(LAST.get('state'), '')


def keychain_copy(timeout=3, session_wait=None):
    """This Mac's Keychain copy, stripped: '' when there is none or it could not be read (`why()` says which), None
    when the lookup could not run (not a Mac, no `security`, timed out)."""
    key, state = keychain_lookup(timeout, session_wait)
    return None if state == 'off' else key


def session_answer(sock):
    """`typesafe_key.py session-key --socket <path>`, started by session_read as a one-shot job in the logged-in
    session: read the `TypeSafe API Key` item here, and nothing else, and send it to the one socket that asked.
    Never by hand: it answers only a socket in this user's private session-read folder."""
    module = session_module()
    if module is None:
        return 2

    def read():
        if module.keychain_open() is False:   # locked here too: say so, and never raise its dialog on his screen
            raise PermissionError()
        code, text = direct_read(10)
        if code == 0:
            return text or None
        if code == KEYCHAIN_LOCKED_EXIT:
            raise PermissionError()
        if code is None:
            raise RuntimeError('the read could not run')
        return None
    return module.answer(sock, read, folder=os.path.expanduser(SESSION_FOLDER))


def file_copy(path=None):
    """The Linux copy (stripped), '' when missing, empty, not ours or readable by others (not trusted)."""
    path = os.path.expanduser(path or CREDENTIAL_FILE)
    try:
        st = os.stat(path)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            return ''
        with open(path, encoding='utf-8') as f:
            return f.read().strip()
    except OSError:
        return ''


def find(env=None, keychain_timeout=3, session_wait=None):
    """The key: a valid one, '' in a cloud session (send no header), None when there is none, or when the one
    in the environment or the Keychain is not usable (a copy that is present but bad is never replaced by a later source).
    `session_wait`: the most this call waits on the Mac's logged-in session (default SESSION_WAIT)."""
    env = os.environ if env is None else env
    k = env.get('TYPESAFE_API_KEY', '').strip()
    if k or cloud(env):
        # why() speaks of this call only: a key from the environment or a cloud session asks no Keychain, so an
        # earlier lookup's reason in this process must not be given for it (second review of PR 3385, note n95ca8)
        LAST.update(state=None, through=None)
        return valid(k) if k else ''
    with _FOUND_LOCK:
        age = time.monotonic() - _FOUND['at'] if 'at' in _FOUND else None
        if age is not None and age < (FOUND_FOR if _FOUND['key'] else FAILED_FOR):
            LAST.update(state=_FOUND['state'], through=_FOUND['through'])
            if _FOUND['key']:
                return _FOUND['key']
            k = ''
        else:
            k = keychain_copy(keychain_timeout, session_wait)
            if (k and valid(k)) or (not k and LAST['through'] == 'session'):
                _FOUND.update(key=k or '', state=LAST['state'], through=LAST['through'], at=time.monotonic())
            else:
                _FOUND.clear()
    if k:  # a copy that is there but unusable ends the lookup, as in every caller before this module
        return valid(k)
    return valid(file_copy())


def post_json(url, payload, key, timeout, user_agent=None, ensure_ascii=False, max_bytes=1 << 20):
    """POST `payload` as JSON to `url` and return the answer's raw bytes (at most `max_bytes`; None: all of it).
    `key` '' sends no Authorization header (a Claude Code cloud session: the platform adds it). Waits at most
    max(0.5, timeout) seconds. Raises urllib's own errors (HTTPError, URLError, OSError, timeout): the caller decides
    what a failure means. Never prints or logs the key."""
    headers = {'Content-Type': 'application/json'}
    if key:
        headers['Authorization'] = 'Bearer ' + key
    if user_agent:
        headers['User-Agent'] = user_agent
    body = json.dumps(payload, ensure_ascii=ensure_ascii).encode()
    req = urllib.request.Request(url, data=body, method='POST', headers=headers)
    with urllib.request.urlopen(req, timeout=max(0.5, timeout)) as resp:
        return resp.read() if max_bytes is None else resp.read(max_bytes)


if __name__ == '__main__':   # only the one-shot job in the logged-in session runs this file
    if len(sys.argv) == 4 and sys.argv[1:3] == ['session-key', '--socket']:
        raise SystemExit(session_answer(sys.argv[3]))
    raise SystemExit(2)

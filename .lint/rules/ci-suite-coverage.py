"""Every Python test file is run by a workflow.

An audit found eight test suites that no workflow ran; a break in them would have reached main unseen.

Catches:
- a tracked `test_*.py` that no workflow names, by its own path, its name or a folder above it
  (hit/other/tests/test_other.py)

Does not see:
- on purpose: a repository where a workflow runs `pytest` or `unittest discover` with no path, as that runs them all
- a workflow that names the folder for something else than running its tests, or a `.sh` script or Makefile it starts
  that does
- test files in other languages
"""
import posixpath
import re

ID = "ci-suite-coverage"
LESSON = "lessons/2026-10-18-run-every-test-suite-in-ci.md"
SUMMARY = "Every Python test file must be run by a CI workflow"
GLOBS: list = []

TEST = re.compile(r"(^|/)(test_[^/]*|[^/]*_test)\.py$")
DATA = {"fixtures", "testdata", "node_modules", "evals", ".lint"}
# pytest or unittest discover with nothing but flags after it reads the whole repository.
ALL = re.compile(r"\b(pytest|unittest(\s+discover)?)(\s+(-[nmpW]\s+(\"[^\"\n]*\"|'[^'\n]*'|\S+)|(-s\s+)?\.(?=[\s\"']|$)|"
                 r"-(?!s\b|-start-directory\b)[\w-]+(=\S+)?))*\s*([\"'&;|)]|$)", re.M)
NOT_A_RUN = re.compile(r"(^|\s)#.*|\bname:.*|\binstall\b[^\n&;]*")  # a comment, a step's name, `pip install pytest`


def names(text):
    """The paths a workflow or script names, `app.tests.test_a` and `app/tests/*.py` too."""
    words = {re.sub(r"^\./|/$|/[^/]*\*.*$", "", w) for w in re.split(r"[\s\"'`=:;,()\[\]{}]+", text)}
    return words | {w.replace(".", "/") + ".py" for w in words}


def check_repo(repo):
    tests = [p for p in repo.paths if TEST.search(p) and not DATA & set(p.split("/"))]
    runs = "\n".join(repo.read(p) for p in repo.paths if re.match(r"\.github/workflows/[^/]+\.ya?ml$", p))
    started = names(runs)
    runs += "".join("\n" + repo.read(p) for p in repo.paths
                    if p in started and p.endswith(".sh") or p == "Makefile" and "make" in started)
    if not tests or ALL.search(NOT_A_RUN.sub("", runs)):
        return []
    named = names(runs)
    out = []
    for path in tests:
        above, d = {path, posixpath.basename(path)}, posixpath.dirname(path)
        while d:
            above.add(d)
            d = posixpath.dirname(d)
        if not above & named:
            out.append((path, 1, "no workflow runs this test file; add the command that runs it to the CI workflow"))
    return out

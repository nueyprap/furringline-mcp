"""A repo with database migrations has a test that builds the schema from them.

A migration missed a column its code wrote; every test passed and every cron run failed after deploy.

Catches:
- a `migrations/` folder holding `.sql` files when no test file in the repo mentions `migrations`
  (hit/migrations/0001_init.sql, hit/tests/test_jobs.py)

Does not see:
- a test that names `migrations` but never builds the schema from them, such as in a comment or a skipped test;
  any mention in a test file passes.
- migrations that are not `.sql` files, such as Alembic or Knex steps in `.py` or `.js`, or SQL kept in a folder
  with another name.
- one test that mentions `migrations` clears every migrations folder in the repo, so a second app's folder with no
  test of its own passes.
- folders such as `fixtures`, `vendor`, `node_modules`, `build` and `dist` are skipped on purpose.
"""
import os

ID = "migrations-have-schema-test"
LESSON = "lessons/2026-10-02-test-code-against-the-migrated-schema.md"
SUMMARY = "When migrations/ holds SQL, some test must read that folder and build the schema from it"
GLOBS: list = []

SKIP_DIRS = {".git", "node_modules", "fixtures", "testdata", "vendor", ".venv", "venv", "dist", "build", ".lint"}
TEST_EXT = (".py", ".ts", ".js", ".mjs", ".sql", ".sh")


def _is_test(rel):
    name = os.path.basename(rel)
    parts = rel.split("/")
    return (name.startswith("test_") or name.endswith(("_test.py", ".test.ts", ".test.js", ".test.mjs", ".spec.ts", ".spec.js"))
            or "tests" in parts[:-1] or "test" in parts[:-1]) and name.endswith(TEST_EXT)


def check_repo(repo):
    paths = [p for p in repo.paths if not SKIP_DIRS & set(p.split("/")[:-1])]
    migrations = sorted(p for p in paths if p.endswith(".sql") and p.split("/")[-2:-1] == ["migrations"])
    if not migrations or any("migrations" in repo.read(p).lower() for p in paths if _is_test(p)):
        return []
    return [(migrations[0], 1, "no test builds the schema from migrations/; apply every migration to an empty database in a "
                               "test and run the statements the code uses")]

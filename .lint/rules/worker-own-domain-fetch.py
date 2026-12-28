"""A Worker calls a Worker of its own account through a service binding, never over the public route.

The site watchdog Worker fetched mcp.furringline.com and got 403 (Cloudflare error 1042); two probes in a row sent a
false "Broken:" alert.

Catches:
- Worker code next to a wrangler file that calls `fetch("https://<name>.furringline.com/...")` or a host of
  our `narathip.workers.dev` (hit/src/index.ts, hit/src/jobs.ts)
- Worker code that fetches a host named in its own wrangler `routes` pattern (hit/wrangler.jsonc, hit/src/index.ts)

Does not see:
- a URL held in a variable, built from pieces or wrapped in `new Request(...)`, or a `fetch(` whose URL is on
  the next line
- another of our Workers on a host that is neither a `furringline.com` subdomain nor our `workers.dev` one, when
  its route sits in another repo's wrangler file
- Worker code outside the wrangler file's folder, such as a shared library in a sibling folder
- on purpose: the apex, `www` and `staging` hosts, test files, comment lines, and what no Worker runs: a `scripts`,
  `tools`, `bin`, `public`, `static` or `assets` folder beside the wrangler file
"""
import posixpath
import re

ID = "worker-own-domain-fetch"
LESSON = "lessons/2026-10-24-a-worker-cannot-fetch-its-own-accounts-custom-domain.md"
SUMMARY = "A Worker reaches our own Workers through a service binding (env.NAME.fetch), not fetch() to their domain"
GLOBS: list = []

SKIP_DIRS = {".git", "node_modules", "fixtures", "dist", "build", ".wrangler", ".lint", "tests", "test"}
NOT_WORKER = {"scripts", "tools", "bin", "public", "static", "assets"}  # Node scripts, and files a browser runs
WRANGLER = re.compile(r"^wrangler(\.[\w-]+)?\.(toml|json|jsonc)$")
SOURCE = (".ts", ".js", ".mjs")
# A host in a route or custom domain line of a wrangler file (zone_name names the zone, not the Worker's host).
ROUTE_HOST = re.compile(r"""(pattern|route|custom_domain)\w*["']?\s*[:=]\s*\[?\s*["']\*?\.?([a-z0-9-]+(\.[a-z0-9-]+)+)""")
# Our account's Workers: its workers.dev subdomain and furringline.com subdomains. The apex, www and staging sit on
# Cloudways behind Cloudflare, not on a Worker, so a Worker may fetch them.
OURS = re.compile(r"^([\w-]+\.narathip\.workers\.dev|(?!www\.|staging)[\w-]+\.furringline\.com)$")
# A global fetch (not env.NAME.fetch) to a literal URL.
FETCH = re.compile(r"""(?<![\w.$])fetch\(\s*["'`]https?://([^/"'`$]+)""")


def in_worker(path, home):
    """Whether the file is Worker code of the wrangler file in this folder."""
    return path.startswith(home and home + "/") and not NOT_WORKER & set(path[len(home):].split("/")[:-1])


def check_repo(repo):
    paths = [p for p in repo.paths if not any(d in SKIP_DIRS or d.startswith(".") for d in p.split("/")[:-1])]
    wranglers = [p for p in paths if WRANGLER.match(posixpath.basename(p))]
    hosts = {m.group(2) for p in wranglers for m in ROUTE_HOST.finditer(repo.read(p))}
    homes = {posixpath.dirname(p) for p in wranglers}
    out = []
    for path in paths:
        if not path.endswith(SOURCE) or re.search(r"\.(test|spec)\.", path) or not any(in_worker(path, h) for h in homes):
            continue
        for n, line in enumerate(repo.read(path).splitlines(), 1):
            m = FETCH.search(line)
            if m and not line.lstrip().startswith(("//", "*")) and (m.group(1) in hosts or OURS.match(m.group(1))):
                out.append((path, n, f"a Worker fetches {m.group(1)} on its own account (Cloudflare answers 403); "
                                     "add a service binding and call env.NAME.fetch"))
    return out

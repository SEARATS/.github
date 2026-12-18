"""Writes OVERVIEW.md: every public SEARATS repository, its health and its submodule pins.

Run by .github/workflows/overview.yml. Locally: GITHUB_TOKEN=$(gh auth token) python3 scripts/overview.py
Reads the GitHub REST API only; private repositories are left out so the page is the same with any token.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

ORG = "SEARATS"
API = "https://api.github.com"
# Order of the repository table, most important first. Edit freely.
ORDER = ["sp-rats-keel", "sp-ini", "sp-controls", "sp-cli", "sp-flotilla", "sp-internals", "sp-sounding",
         "sp-testrig", "sp-method-history", "lodhash", "sp-media", ".github"]
STALE = 10  # a pin this many commits behind its main is marked
OFF_MAIN = "off-main"  # marker: the pin is not an ancestor of main
TOKEN = os.environ.get("GITHUB_TOKEN", "")


def get(path):
    req = urllib.request.Request(API + path, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "searats-overview",
        **({"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}),
    })
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 404, 409, 422):
                return None
            if attempt == 2 or e.code < 500:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(5 * (attempt + 1))


def pages(path):
    out, page = [], 1
    while True:
        sep = "&" if "?" in path else "?"
        chunk = get(f"{path}{sep}per_page=100&page={page}") or []
        out += chunk
        if len(chunk) < 100:
            return out
        page += 1


def submodules(repo, branch):
    """[(path, upstream 'owner/name', pinned sha)] from .gitmodules."""
    meta = get(f"/repos/{ORG}/{repo}/contents/.gitmodules?ref={branch}")
    if not meta:
        return []
    import base64
    text = base64.b64decode(meta["content"]).decode("utf-8", "replace")
    found, path = [], None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("path"):
            path = line.split("=", 1)[1].strip()
        elif line.startswith("url") and path:
            url = line.split("=", 1)[1].strip()
            slug = url.split("github.com", 1)[-1].lstrip(":/").removesuffix(".git")
            pin = get(f"/repos/{ORG}/{repo}/contents/{path}?ref={branch}")
            found.append((path, slug, (pin or {}).get("sha")))
            path = None
    return found


# Workflows that only post notices or build this page: not CI, so no badge.
NOT_CI = ("discord", "overview")


def ci_state(repo, branch):
    """Live status badges: GitHub draws each one when the page is viewed, so they never go stale."""
    flows = (get(f"/repos/{ORG}/{repo}/actions/workflows?per_page=100") or {}).get("workflows", [])
    badges = []
    for wf in flows:
        file = wf["path"].rsplit("/", 1)[-1]
        if wf["state"] != "active" or not wf["path"].startswith(".github/workflows/") \
                or any(k in (file + wf["name"]).lower() for k in NOT_CI):
            continue
        runs = get(f"/repos/{ORG}/{repo}/actions/workflows/{wf['id']}/runs?branch={branch}&per_page=1") or {}
        if not runs.get("total_count"):
            continue  # never ran on main (e.g. pull requests only): its badge would say nothing
        url = f"https://github.com/{ORG}/{repo}/actions/workflows/{file}"
        badges.append(f"[![{wf['name']}]({url}/badge.svg?branch={branch})]({url}?query=branch%3A{branch})")
    return " ".join(badges) if badges else "–"


def ago(stamp):
    days = (datetime.now(timezone.utc) - datetime.fromisoformat(stamp.replace("Z", "+00:00"))).days
    return "today" if days == 0 else f"{days} d"


def main():
    repos = [r for r in pages(f"/orgs/{ORG}/repos?type=public&sort=pushed")
             if not r["private"] and not r["archived"]]
    # most important first; repositories not in the list follow, most recently pushed first
    repos.sort(key=lambda r: ORDER.index(r["name"]) if r["name"] in ORDER else len(ORDER))
    rows, pins = [], []
    for r in repos:
        name, branch = r["name"], r["default_branch"]
        prs = pages(f"/repos/{ORG}/{name}/pulls?state=open")
        bot = sum(1 for p in prs if p["user"]["login"] == "dependabot[bot]")
        issues = r["open_issues_count"] - len(prs)  # the API counts pull requests as issues too
        pr_cell = f"[{len(prs)}](https://github.com/{ORG}/{name}/pulls)" if prs else "0"
        if bot:
            pr_cell += f" ({bot} 🤖)"
        head = get(f"/repos/{ORG}/{name}/commits/{branch}") or {}
        push_cell = (f"[{ago(head['commit']['committer']['date'])}](https://github.com/{ORG}/{name}/commit/{head['sha']})"
                     if head else ago(r["pushed_at"]))
        issue_cell = f"[{issues}](https://github.com/{ORG}/{name}/issues)" if issues else "0"
        rows.append(f"| [{name}](https://github.com/{ORG}/{name}) | {r['description'] or ''} | {push_cell} "
                    f"| {ci_state(name, branch)} | {pr_cell} | {issue_cell} |")
        for path, slug, sha in submodules(name, branch):
            up = get(f"/repos/{slug}")
            behind = None
            if up and sha:
                cmp = get(f"/repos/{slug}/compare/{sha}...{up['default_branch']}")
                if cmp and cmp["status"] in ("identical", "behind", "ahead"):
                    behind = cmp["ahead_by"]
                elif cmp or get(f"/repos/{slug}/commits/{sha}"):
                    # the pinned commit exists but is not on main (history rewritten or a branch commit)
                    behind = OFF_MAIN
            pins.append((name, path, slug, sha, behind))

    lines = [
        "# SEARATS overview",
        "",
        f"Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC by "
        "[overview.yml](https://github.com/SEARATS/.github/blob/main/.github/workflows/overview.yml). Do not edit by hand.",
        "",
        "## Repositories",
        "",
        "| Repo | What | Last push | CI on main (live) | Open PRs | Open issues |",
        "|---|---|---|---|---|---|",
        *rows,
        "",
        "## Submodule pins",
        "",
        "| Repo | Submodule | Points to | Pin | Behind main |",
        "|---|---|---|---|---|",
    ]
    pins.sort(key=lambda p: ORDER.index(p[0]) if p[0] in ORDER else len(ORDER))
    for name, path, slug, sha, behind in pins:
        mark = "?" if behind is None else "⛔ not on main" if behind == OFF_MAIN else ("✅ 0" if behind == 0 else (f"⚠️ {behind}" if behind >= STALE else str(behind)))
        pin = f"[`{sha[:7]}`](https://github.com/{slug}/commit/{sha})" if sha else "?"
        lines.append(f"| [{name}](https://github.com/{ORG}/{name}) | `{path}` | [{slug}](https://github.com/{slug}) | {pin} | {mark} |")
    lines += ["", "## Who includes whom", "", "```mermaid", "graph LR"]
    for name, path, slug, sha, behind in pins:
        target = slug.split("/", 1)[1] if slug.startswith(ORG + "/") else slug
        label = "" if behind in (None, 0) else ("|not on main|" if behind == OFF_MAIN else f"|{behind} behind|")
        lines.append(f'  {name.replace(".", "_").replace("-", "_")}["{name}"] -->{label} '
                     f'{target.replace("/", "_").replace(".", "_").replace("-", "_")}["{target}"]')
    # red arrows: pins from STALE commits behind, or not on main (edges are numbered in the order they are written)
    red = [str(i) for i, (_, _, _, _, b) in enumerate(pins) if b == OFF_MAIN or (isinstance(b, int) and b >= STALE)]
    if red:
        lines.append(f"  linkStyle {','.join(red)} stroke:#d73a49,stroke-width:3px,color:#d73a49")
    lines += ["```", ""]

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "OVERVIEW.md")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    print(f"{len(repos)} repositories, {len(pins)} submodule pins")


if __name__ == "__main__":
    sys.exit(main())

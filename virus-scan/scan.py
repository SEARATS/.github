"""Checks every file of a GitHub release on VirusTotal. Exit 0 only when all of them are clean.

A file VirusTotal does not know is sent there (and is public there from then on). One big scanner or three small ones make a file
flagged. No result, no key, no file or any error counts as not clean. Standard library only.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

GITHUB = os.environ.get("GITHUB_API_URL", "https://api.github.com")
VT = os.environ.get("VT_API_URL", "https://www.virustotal.com/api/v3")
PAUSE = float(os.environ.get("SCAN_PAUSE", "16"))   # a free key allows 4 calls a minute
WORKERS = 4
request_slot = threading.Lock()
ARRIVE = float(os.environ.get("SCAN_ARRIVE", "600"))  # seconds for the files to arrive: many are attached after publishing
WAIT = float(os.environ.get("SCAN_WAIT", "2400"))   # seconds for VirusTotal; with ARRIVE well under the job's 60 minutes
DIRECT = 32 * 1024 * 1024                           # larger files need a special upload address
LARGEST = 200 * 1024 * 1024                         # above this the programs in SHA256SUMS.txt count
MIN_SCANNERS = 30                                   # fewer: the check is not finished
TEXT = (".txt", ".md", ".json")
BIG = {"Microsoft", "Kaspersky", "BitDefender", "ESET-NOD32", "Avast", "AVG", "McAfee", "McAfee Scanner", "Symantec", "Sophos",
       "TrendMicro", "Malwarebytes", "Avira (no cloud)", "F-Secure", "GData", "Emsisoft", "DrWeb", "Fortinet", "CrowdStrike Falcon",
       "SentinelOne (Static ML)", "Google", "Panda", "Norton", "WithSecure"}


def call(url, headers, method="GET", body=None, raw=False):
    request = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": "release-virus-scan", **headers})
    with urllib.request.urlopen(request, timeout=120) as response:
        data = response.read()
    return data if raw else json.loads(data)


def github(path, method="GET", body=None):
    return call(f"{GITHUB}/repos/{os.environ['GITHUB_REPOSITORY']}{path}",
                {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}", "Accept": "application/vnd.github+json"},
                method, json.dumps(body).encode() if body is not None else None)


def vt(until, url, method="GET", body=None, headers=None):
    """Busy is no verdict: other jobs share the key on release day, so it asks again until the time is up."""
    while True:
        # All workers, including uploads and retries, share one request budget.
        # Only the wait is serialized. A slow response can overlap the next call.
        with request_slot:
            time.sleep(PAUSE)
        try:
            return call(url, {"x-apikey": os.environ["VT_API_KEY"], **(headers or {})}, method, body)
        except urllib.error.HTTPError as error:
            if error.code != 429 and error.code < 500:
                raise
            busy = "the limit of the key is used up" if error.code == 429 else f"HTTP {error.code}"
        except OSError as error:
            busy = str(error)
        if time.monotonic() > until:
            raise RuntimeError(f"VirusTotal does not answer: {busy}")


def report(digest, until):
    """None when VirusTotal does not know the file, else (names of the scanners that flag it, scanners that looked at it)."""
    try:
        results = vt(until, f"{VT}/files/{digest}")["data"]["attributes"].get("last_analysis_results") or {}
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    flagged = sorted(n for n, r in results.items() if r.get("category") in ("malicious", "suspicious"))
    return flagged, len(flagged) + sum(r.get("category") in ("undetected", "harmless") for r in results.values())


def download(asset):
    # The token goes to GitHub only: the storage behind it gets the request without it.
    class NoToken(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return urllib.request.Request(newurl, headers={"User-Agent": "release-virus-scan"})
    request = urllib.request.Request(asset["url"], headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
                                                            "Accept": "application/octet-stream", "User-Agent": "release-virus-scan"})
    with urllib.request.build_opener(NoToken).open(request, timeout=120) as response:
        return response.read()


def send(name, data, until):
    target = vt(until, f"{VT}/files/upload_url")["data"] if len(data) > DIRECT else f"{VT}/files"
    boundary = uuid.uuid4().hex
    safe = re.sub(r"[^\w.\-]", "_", name)
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    vt(until, target, "POST", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})


def is_text(asset):
    return asset["name"].lower().endswith(TEXT)


def files_of(assets):
    """[(name, sha256, bytes or None)] of everything to check."""
    def read(asset):
        if asset["size"] <= LARGEST:
            data = download(asset)
            return [(asset["name"], hashlib.sha256(data).hexdigest(), data)]
        sums = next((a for a in assets if a["name"] == "SHA256SUMS.txt"), None)
        listed = re.findall(r"^([0-9a-fA-F]{64}) [ *](.+?)\r?$", download(sums).decode("utf-8"), re.M) if sums else []
        programs = [(name, digest.lower(), None) for digest, name in listed if name.lower().endswith((".exe", ".dll", ".bin"))]
        if not programs:
            raise RuntimeError(f"{asset['name']} is too big for VirusTotal: attach a SHA256SUMS.txt that lists its .dll and .exe files")
        return programs

    # One release-wide manifest covers every oversized asset.
    large = next((a for a in assets if not is_text(a) and a["size"] > LARGEST), None)
    inputs = [a for a in assets if not is_text(a) and (a["size"] <= LARGEST or a is large)]
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return [file for group in pool.map(read, inputs) for file in group]


def find(tag):
    # The address by tag hides drafts, the list does not.
    return next((r for r in github("/releases?per_page=100") if r["tag_name"] == tag), None)


def same_files(one, other):
    return [(a["id"], a["state"]) for a in one["assets"]] == [(a["id"], a["state"]) for a in other["assets"]]


def with_files(tag, end):
    """The release once its files are all there: something to check, nothing half uploaded, no change between two looks."""
    until, before = min(time.monotonic() + ARRIVE, end), None
    while True:
        release = find(tag)
        ready = release and all(a["state"] == "uploaded" for a in release["assets"]) and any(not is_text(a) for a in release["assets"])
        if ready and before and same_files(release, before):
            return release
        if time.monotonic() > until:
            raise RuntimeError(f"{tag} has no complete file to check")
        before = release
        time.sleep(PAUSE)


def scan(release, until):
    """(clean?, table rows)"""
    files = files_of(release["assets"])
    # Keep each filename in the report. Query and poll once per digest, preferring
    # bytes we can submit when a program is also listed in the manifest.
    unique = {}
    for name, digest, data in files:
        if digest not in unique or (unique[digest][2] is None and data is not None):
            unique[digest] = (name, digest, data)

    def check(file, submit=False):
        name, digest, data = file
        result = report(digest, until)
        if submit and result is None and data is not None:
            send(name, data, until)
        return digest, result

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        found = dict(pool.map(lambda file: check(file, submit=True), unique.values()))
        while True:
            open_ones = [f for f in unique.values() if found[f[1]] is None or found[f[1]][1] < MIN_SCANNERS]
            if not open_ones or time.monotonic() > until or all(f[2] is None and found[f[1]] is None for f in open_ones):
                break
            found.update(pool.map(check, open_ones))
    rows, clean = [], True
    for name, digest, _ in files:
        flagged, ran = found[digest] or ([], 0)
        bad = len(flagged) >= 3 or any(n in BIG for n in flagged)
        clean &= ran >= MIN_SCANNERS and not bad
        verdict = "**flagged**" if bad else "clean" if ran >= MIN_SCANNERS else "**no result**"
        rows.append(f"| `{name}` | [{len(flagged)} / {ran}](https://www.virustotal.com/gui/file/{digest}) | {verdict} | {', '.join(flagged)} |")
    return clean, rows


def summary(text):
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(text + "\n")


def main():
    tag = os.environ["TAG"]
    release = find(tag)
    if not release:
        print(f"::error::No release {tag}")
        return 1
    try:
        if not os.environ.get("VT_API_KEY"):
            raise RuntimeError("The secret VT_API_KEY is missing")
        until = time.monotonic() + ARRIVE + WAIT
        while True:
            release = with_files(tag, until)
            clean, rows = scan(release, until)
            if same_files(release, find(tag) or release):
                break       # else a file came or changed during the scan
        summary("\n".join([f"### Virus scan of {tag}", "", "| File | Flagged / scanners | Result | By |", "|---|---|---|---|", *rows]))
    except Exception as error:  # whatever goes wrong, the release has not been checked
        clean = False
        print(f"::error::Virus scan failed: {error}")
    if clean:
        return 0
    if os.environ.get("PULL_BACK") == "true" and not release["draft"]:
        github(f"/releases/{release['id']}", "PATCH", {"draft": True})
        summary(f"{tag} is a draft again. Fix it, or run this workflow again if VirusTotal was only slow, then publish.")
    print(f"::error::{tag} is not clean, so it is not published")
    return 1


if __name__ == "__main__":
    sys.exit(main())

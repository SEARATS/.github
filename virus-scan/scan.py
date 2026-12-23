"""Checks every file of a GitHub release on VirusTotal. Exit 0 only when all of them are clean.

A file VirusTotal does not know is sent there (and is public there from then on). One big scanner or three small ones make a file
flagged. No result, no key or any error counts as not clean. Standard library only.
"""
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid

GITHUB = os.environ.get("GITHUB_API_URL", "https://api.github.com")
VT = os.environ.get("VT_API_URL", "https://www.virustotal.com/api/v3")
PAUSE = float(os.environ.get("SCAN_PAUSE", "16"))   # a free key allows 4 calls a minute
WAIT = 40 * 60                                      # seconds for all files together
DIRECT = 32 * 1024 * 1024                           # larger files need a special upload address
LARGEST = 200 * 1024 * 1024                         # above this the programs in SHA256SUMS.txt count
MIN_SCANNERS = 30                                   # fewer: the check is not finished
TEXT = (".txt", ".md", ".json")
BIG = {"Microsoft", "Kaspersky", "BitDefender", "ESET-NOD32", "Avast", "AVG", "McAfee", "McAfee Scanner", "Symantec", "Sophos",
       "TrendMicro", "Malwarebytes", "Avira (no cloud)", "F-Secure", "GData", "Emsisoft", "DrWeb", "Fortinet", "CrowdStrike Falcon",
       "SentinelOne (Static ML)", "Google", "Panda", "Norton", "WithSecure"}


def call(url, headers, method="GET", body=None, raw=False):
    request = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": "release-virus-scan", **headers})
    with urllib.request.urlopen(request, timeout=600) as response:
        data = response.read()
    return data if raw else json.loads(data)


def github(path, method="GET", body=None):
    return call(f"{GITHUB}/repos/{os.environ['GITHUB_REPOSITORY']}{path}",
                {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}", "Accept": "application/vnd.github+json"},
                method, json.dumps(body).encode() if body is not None else None)


def vt(url, method="GET", body=None, headers=None):
    for _ in range(5):
        time.sleep(PAUSE)
        try:
            return call(url, {"x-apikey": os.environ["VT_API_KEY"], **(headers or {})}, method, body)
        except urllib.error.HTTPError as error:
            if error.code != 429:
                raise
    raise RuntimeError("VirusTotal: the limit of the key is used up")


def report(digest):
    """None when VirusTotal does not know the file, else (names of the scanners that flag it, scanners that looked at it)."""
    try:
        results = vt(f"{VT}/files/{digest}")["data"]["attributes"].get("last_analysis_results") or {}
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
    with urllib.request.build_opener(NoToken).open(request, timeout=600) as response:
        return response.read()


def send(name, data):
    target = vt(f"{VT}/files/upload_url")["data"] if len(data) > DIRECT else f"{VT}/files"
    boundary = uuid.uuid4().hex
    safe = re.sub(r"[^\w.\-]", "_", name)
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    vt(target, "POST", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})


def files_of(assets):
    """[(name, sha256, bytes or None)] of everything to check."""
    out = []
    for asset in assets:
        if asset["name"].lower().endswith(TEXT):
            continue
        if asset["size"] > LARGEST:
            sums = next((a for a in assets if a["name"] == "SHA256SUMS.txt"), None)
            listed = re.findall(r"^([0-9a-fA-F]{64}) [ *](.+?)\r?$", download(sums).decode("utf-8"), re.M) if sums else []
            programs = [(name, digest.lower(), None) for digest, name in listed if name.lower().endswith((".exe", ".dll", ".bin"))]
            if not programs:
                raise RuntimeError(f"{asset['name']} is too big for VirusTotal: attach a SHA256SUMS.txt that lists its .dll and .exe files")
            out += programs
        else:
            data = download(asset)
            out.append((asset["name"], hashlib.sha256(data).hexdigest(), data))
    return out


def scan(release):
    """(clean?, table rows)"""
    files, found, until = files_of(release["assets"]), {}, time.monotonic() + WAIT
    for name, digest, data in files:
        found[digest] = report(digest)
        if found[digest] is None and data is not None:
            send(name, data)
    while True:
        open_ones = [f for f in files if found[f[1]] is None or found[f[1]][1] < MIN_SCANNERS]
        if not open_ones or time.monotonic() > until or all(f[2] is None and found[f[1]] is None for f in open_ones):
            break
        for _, digest, _ in open_ones:
            found[digest] = report(digest)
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
    # The address by tag hides drafts, the list does not.
    release = next((r for r in github("/releases?per_page=100") if r["tag_name"] == tag), None)
    if not release:
        print(f"::error::No release {tag}")
        return 1
    try:
        if not os.environ.get("VT_API_KEY"):
            raise RuntimeError("The secret VT_API_KEY is missing")
        clean, rows = scan(release)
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

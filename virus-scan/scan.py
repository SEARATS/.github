"""Checks every file of a GitHub release on VirusTotal. Local artifact scans may opt into ClamAV on persistent HTTP 429.

A file VirusTotal does not know is sent there (and is public there from then on). One big scanner or three small ones make a file
flagged. No result, no key, no file or any error counts as not clean. Standard library only.
"""
from collections import Counter
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

GITHUB = os.environ.get("GITHUB_API_URL", "https://api.github.com")
VT = os.environ.get("VT_API_URL", "https://www.virustotal.com/api/v3")
PAUSE = float(os.environ.get("SCAN_PAUSE", "16"))   # a free key allows 4 calls a minute
WORKERS = 4
request_slot = threading.Lock()
ARRIVE = float(os.environ.get("SCAN_ARRIVE", "600"))  # seconds for the files to arrive: many are attached after publishing
WAIT = float(os.environ.get("SCAN_WAIT", "2400"))   # seconds for VirusTotal; with ARRIVE well under the job's 60 minutes
DIRECT = 32 * 1024 * 1024                           # larger files need a special upload address
LARGEST = 200 * 1024 * 1024                         # inspect programs inside large ZIPs
MAX_UPLOAD = 650_000_000                           # https://docs.virustotal.com/reference/files-upload-url
PROGRAMS = (".exe", ".dll", ".bin")
MIN_SCANNERS = 30                                   # fewer: the check is not finished
TEXT = (".txt", ".md", ".json")
BIG = {"Microsoft", "Kaspersky", "BitDefender", "ESET-NOD32", "Avast", "AVG", "McAfee", "McAfee Scanner", "Symantec", "Sophos",
       "TrendMicro", "Malwarebytes", "Avira (no cloud)", "F-Secure", "GData", "Emsisoft", "DrWeb", "Fortinet", "CrowdStrike Falcon",
       "SentinelOne (Static ML)", "Google", "Panda", "Norton", "WithSecure"}


# One process per action. Only count the scheduled pauses once, even with four workers.
started = time.monotonic()
stats = Counter()
stats_lock = threading.Lock()


def progress(message):
    seconds = int(time.monotonic() - started)
    safe = re.sub(r"[\x00-\x1f\x7f]", " ", message)
    print(f"[{seconds // 60:02}:{seconds % 60:02}] {safe}", flush=True)


@contextmanager
def phase(name):
    before = time.monotonic()
    progress(name)
    try:
        yield
    finally:
        elapsed = time.monotonic() - before
        stats[name] += elapsed
        progress(f"{name} took {elapsed:.1f}s")


def timings():
    phases = ("Waiting for assets", "Download and hash", "First checks and uploads", "Polling")
    rows = [f"| {name} | {stats[name]:.1f}s |" for name in phases]
    summary("\n".join(["", "### Scan timing", "", "| Phase | Elapsed |", "|---|---|", *rows,
                       f"| Total | {time.monotonic() - started:.1f}s |", "",
                       f"VirusTotal requests {stats['requests']}, Uploads {stats['uploads']}, Retries {stats['retries']}",
                       f"Request pacing took {stats['pacing']:.1f}s within these phases and may overlap network activity."]))


def call(url, headers, method="GET", body=None, raw=False):
    request = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": "release-virus-scan", **headers})
    with urllib.request.urlopen(request, timeout=120) as response:
        data = response.read()
    return data if raw else json.loads(data)


def github(path, method="GET", body=None):
    return call(f"{GITHUB}/repos/{os.environ['GITHUB_REPOSITORY']}{path}",
                {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}", "Accept": "application/vnd.github+json"},
                method, json.dumps(body).encode() if body is not None else None)


class RateLimited(Exception):
    pass


# All workers share one API key. Stop queuing lookups once the limit persists.
limited = threading.Event()


def vt(until, url, method="GET", body=None, headers=None):
    """Give short-lived throttling a chance to clear before using the configured fallback."""
    fallback = os.environ.get("SCAN_DIRECTORY") and os.environ.get("RATE_LIMIT_FALLBACK") == "clamav"
    throttles = 0
    while True:
        # All workers, including uploads and retries, share one request budget.
        # Only the wait is serialized. A slow response can overlap the next call.
        with request_slot:
            if fallback and limited.is_set():
                raise RateLimited
            before = time.monotonic()
            time.sleep(PAUSE)
            stats["pacing"] += time.monotonic() - before
            stats["requests"] += 1
        try:
            return call(url, {"x-apikey": os.environ["VT_API_KEY"], **(headers or {})}, method, body)
        except urllib.error.HTTPError as error:
            if error.code != 429 and error.code < 500:
                raise
            if fallback and error.code == 429:
                throttles += 1
                if throttles >= 5:
                    limited.set()
                    raise RateLimited from error
            else:
                throttles = 0
            busy = "HTTP 429 rate limit" if error.code == 429 else f"HTTP {error.code}"
        except OSError as error:
            throttles = 0
            busy = type(error).__name__
        if time.monotonic() > until:
            raise RuntimeError(f"VirusTotal does not answer: {busy}")
        with stats_lock:
            stats["retries"] += 1
        progress(f"VirusTotal {method} retry after {busy}, next slot in at least {PAUSE:g}s")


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
    return urllib.request.build_opener(NoToken).open(request, timeout=120)


def send(name, data, until):
    target = vt(until, f"{VT}/files/upload_url")["data"] if len(data) > DIRECT else f"{VT}/files"
    boundary = uuid.uuid4().hex
    safe = re.sub(r"[^\w.\-]", "_", name)
    body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    vt(until, target, "POST", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})


def is_text(asset):
    return asset["name"].lower().endswith(TEXT)


def stage(source, directory):
    """Hash while streaming to a private path. Never extract using archive member names."""
    digest = hashlib.sha256()
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            out.write(chunk)
    return digest.hexdigest(), Path(out.name)


def local_assets(directory):
    root = Path(directory).resolve(strict=True)
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    if workspace not in root.parents:
        raise ValueError("Choose a dedicated artifacts directory inside the workspace")
    assets = []
    for path in sorted(root.iterdir()):
        if path.is_symlink() or not path.is_file() or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", path.name):
            raise ValueError("Expected regular files with simple release names in a flat directory")
        assets.append({"name": path.name, "size": path.stat().st_size, "path": path})
    return assets


def files_of(assets, directory):
    def read(asset):
        name = asset["name"]
        local = isinstance(asset.get("path"), Path)
        verb = "Reading" if local else "Downloading"
        progress(f"{verb} {name} ({asset['size']:,} bytes)")
        before = time.monotonic()
        with (asset["path"].open("rb") if local else download(asset)) as source:
            digest, path = stage(source, directory)
        if path.stat().st_size != asset["size"] or asset.get("digest") not in (None, "sha256:" + digest):
            raise RuntimeError(f"Size or digest does not match {name}")
        if local:
            asset["digest"] = "sha256:" + digest
        progress(f"Read and hashed {name} in {time.monotonic() - before:.1f}s")
        if asset["size"] > LARGEST and name.lower().endswith((".zip", ".vsix")):
            with zipfile.ZipFile(path) as archive:
                programs = [i for i in archive.infolist() if not i.is_dir() and i.filename.lower().endswith(PROGRAMS)]
                if sum(i.file_size for i in programs) > 2 * 1024**3:
                    raise RuntimeError(f"Programs in {name} exceed the 2 GiB unpacking limit")
                if programs:
                    progress(f"Hashing {len(programs)} programs inside {name}")
                    files = []
                    for entry in programs:
                        with archive.open(entry) as source:
                            files.append((f"{name}/{entry.filename}", *stage(source, directory)))
                    return files
        # Standalone installers and archives without Windows programs get a whole-file check.
        return [(name, digest, path)]

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return [file for group in pool.map(read, (a for a in assets if not is_text(a))) for file in group]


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


def scan_local_copy(directory):
    # Use the signature-bearing image. Mount only the already hashed files, without network or tokens.
    print("::warning::VirusTotal rate limit persisted. Scanning all staged files with ClamAV.")
    volume = "signatures-" + uuid.uuid4().hex
    image = "clamav/clamav:stable"
    docker = ["docker", "run", "--rm", "--security-opt=no-new-privileges"]
    database = f"{volume}:/var/lib/clamav"
    subprocess.run(["docker", "volume", "create", volume], check=True)
    try:
        # Only the updater needs network access. It never sees the release files.
        subprocess.run([*docker, "-v", database, "--entrypoint", "freshclam", image],
                       check=True, timeout=300)
        subprocess.run([
            *docker, "--network=none", "-v", database + ":ro",
            "--mount", f"type=bind,source={directory},target=/scan,readonly",
            "--entrypoint", "clamscan", image, "--recursive", "--infected",
            "--max-filesize=1024M", "--max-scansize=2048M", "--alert-exceeds-max=yes", "/scan",
        ], check=True, timeout=600)
    finally:
        subprocess.run(["docker", "volume", "rm", volume], check=True)
    summary("ClamAV passed. VirusTotal coverage was partial due to HTTP 429.")


def blocked(flagged):
    return len(flagged) >= 3 or any(n in BIG for n in flagged)


def scan(release, until):
    """(clean?, table rows)"""
    completed = 0
    limited.clear()
    skipped = set()  # Digests whose VirusTotal lookup or submission was rate limited.

    def check(file, submit=False):
        try:
            return lookup(file, submit)
        except RateLimited:
            digest = file[1]
            with stats_lock:
                skipped.add(digest)
            return digest, None

    def lookup(file, submit):
        nonlocal completed
        name, digest, path = file
        result = report(digest, until)
        if submit:
            with stats_lock:
                completed += 1
                label = f"Lookup {completed}/{len(unique)}"
        else:
            label = "Poll"
        status = "no report" if result is None else f"{result[1]} engines, {len(result[0])} flagged"
        progress(f"{label} {name} - {status}")
        if submit and result is None:
            if path.stat().st_size > MAX_UPLOAD:
                raise RuntimeError(f"No VirusTotal report for {name} and it exceeds the upload limit")
            progress(f"Uploading {name} ({path.stat().st_size:,} bytes)")
            send(name.rsplit("/", 1)[-1], path.read_bytes(), until)
            with stats_lock:
                stats["uploads"] += 1
            progress(f"Submitted {name}, awaiting analysis")
        return digest, result

    with tempfile.TemporaryDirectory() as directory:
        with phase("Download and hash"):
            files = files_of(release["assets"], directory)
        if not files:
            raise RuntimeError("No release programs or packages to check")
        # Query once for identical bytes but retain each filename in the report.
        unique = {}
        for name, digest, path in files:
            unique.setdefault(digest, (name, digest, path))

        progress(f"{len(files)} files, {len(unique)} unique hashes, {len(files)-len(unique)} duplicates")
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            with phase("First checks and uploads"):
                found = dict(pool.map(lambda file: check(file, submit=True), unique.values()))
            with phase("Polling"):
                while time.monotonic() < until:
                    pending = [
                        unique[digest] for digest, result in found.items()
                        if digest not in skipped and (result is None or (result[1] < MIN_SCANNERS and not blocked(result[0])))
                    ]
                    if not pending:
                        break
                    progress(f"Waiting for {len(pending)}/{len(unique)} reports to reach {MIN_SCANNERS} engines")
                    found.update(pool.map(check, pending))
        if skipped and not any(r and blocked(r[0]) for r in found.values()):
            scan_local_copy(directory)
        elif skipped:
            skipped.clear()
    rows, clean = [], True
    for name, digest, _ in files:
        flagged, ran = found[digest] or ([], 0)
        if digest in skipped:
            rows.append(f"| `{name}` | HTTP 429 | ClamAV passed | |")
            continue
        bad = blocked(flagged)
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
    directory = os.environ.get("SCAN_DIRECTORY")
    if directory and os.environ.get("PULL_BACK") == "true":
        print("::error::Pull-back requires a GitHub release scan")
        return 1
    release = None if directory else find(tag)
    if not directory and not release:
        print(f"::error::No release {tag}")
        return 1
    try:
        if not os.environ.get("VT_API_KEY"):
            raise RuntimeError("The secret VT_API_KEY is missing")
        until = time.monotonic() + ARRIVE + WAIT
        progress(f"{WORKERS} workers, one VirusTotal request slot every {PAUSE:g}s")
        if directory:
            assets = local_assets(directory)
            clean, rows = scan({"assets": assets}, until)
            if clean:
                digests = {a["name"]: a["digest"] for a in assets if not is_text(a)}
                with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                    print("digests=" + json.dumps(digests, separators=(",", ":")), file=out)
        else:
            while True:
                with phase("Waiting for assets"):
                    release = with_files(tag, until)
                clean, rows = scan(release, until)
                if same_files(release, find(tag) or release):
                    break
                progress("Release files changed during the scan, checking the new set")
        summary("\n".join([f"### Virus scan of {tag}", "", "| File | Flagged / scanners | Result | By |", "|---|---|---|---|", *rows]))
    except Exception as error:  # whatever goes wrong, the release has not been checked
        clean = False
        print(f"::error::Virus scan failed: {error}")
    finally:
        timings()
    if clean:
        return 0
    if os.environ.get("PULL_BACK") == "true" and not release["draft"]:
        github(f"/releases/{release['id']}", "PATCH", {"draft": True})
        summary(f"{tag} is a draft again. Fix it, or run this workflow again if VirusTotal was only slow, then publish.")
    print(f"::error::{tag} is not clean, so it is not published")
    return 1


if __name__ == "__main__":
    sys.exit(main())

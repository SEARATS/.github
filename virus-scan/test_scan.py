import hashlib
import io
import contextlib
import urllib.error
import zipfile
import json
import tempfile
import threading
from pathlib import Path
import unittest
from unittest.mock import patch

import scan


class ReleaseScan(unittest.TestCase):
    def test_large_downloads_without_manifest(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("dir/app.EXE", b"program")
            archive.writestr("copy.dll", b"program")
            archive.writestr("other.bin", b"other")
            archive.writestr("readme.txt", b"notes")
        assets = {"portable.zip": buffer.getvalue(), "setup.exe": b"installer"}
        release = {"assets": [{"name": k, "size": len(v)} for k, v in assets.items()]}
        digest = hashlib.sha256(b"program").hexdigest()

        missing = {hashlib.sha256(b"other").hexdigest()}

        def lookup(d, _):
            if d in missing:
                missing.remove(d)
                return None
            return (["Microsoft"] if d == digest else [], 60)

        with patch.object(scan, "LARGEST", 2), patch.object(scan, "send") as send, \
                patch.object(scan, "report", side_effect=lookup) as report, \
                patch.object(scan, "download", lambda a: io.BytesIO(assets[a["name"]])):
            clean, rows = scan.scan(release, float("inf"))
        self.assertFalse(clean)
        send.assert_called_once_with("other.bin", b"other", float("inf"))
        self.assertEqual(report.call_count, 4)
        self.assertEqual(len(rows), 4)
        self.assertIn("Microsoft", rows[0])
        self.assertIn("Microsoft", rows[1])
        self.assertIn("clean", rows[2])
        self.assertIn(hashlib.sha256(b"installer").hexdigest(), rows[3])

    def test_new_file_submitted_once_and_polled_until_ready(self):
        files = [{"name": name, "size": 3} for name in ("app.exe", "copy.exe")]
        with patch.object(scan, "download", lambda a: io.BytesIO(b"app")), patch.object(scan, "send") as send, \
                patch.object(scan, "report", side_effect=[None, ([], 1), ([], 60)]) as report:
            clean, rows = scan.scan({"assets": files}, float("inf"))
        self.assertTrue(clean)
        self.assertEqual(len(rows), 2)
        self.assertEqual(report.call_count, 3)
        send.assert_called_once_with("app.exe", b"app", float("inf"))

    def test_incomplete_or_corrupt_package_blocks_release(self):
        asset = {"name": "big.zip", "size": 3}
        with patch.object(scan, "download", lambda a: io.BytesIO(b"bad")), patch.object(scan, "LARGEST", 2), \
                patch.object(scan, "send") as send, patch.object(scan, "report", return_value=None):
            with self.assertRaises(zipfile.BadZipFile):
                scan.scan({"assets": [asset]}, 0)
            asset["name"] = "big.exe"
            with patch.object(scan, "MAX_UPLOAD", 2), self.assertRaisesRegex(RuntimeError, "upload limit"):
                scan.scan({"assets": [asset]}, 0)
            send.assert_not_called()
            clean, rows = scan.scan({"assets": [asset]}, 0)
            self.assertFalse(clean)
            self.assertIn("no result", rows[0])
            asset["digest"] = "sha256:incorrect"
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                scan.scan({"assets": [asset]}, 0)

    def test_downloads_and_lookups_overlap_but_share_one_request_budget(self):
        files = [{"name": name, "size": 5} for name in ("a.exe", "b.exe")]
        downloads, requests = threading.Barrier(2, timeout=5), threading.Barrier(2, timeout=5)

        def download(asset):
            downloads.wait()
            return io.BytesIO(asset["name"].encode())

        def wait(seconds):
            self.assertTrue(scan.request_slot.locked())
            self.assertEqual(seconds, scan.PAUSE)

        def call(*args):
            requests.wait()
            results = {str(i): {"category": "harmless"} for i in range(scan.MIN_SCANNERS)}
            return {"data": {"attributes": {"last_analysis_results": results}}}

        with patch.object(scan, "download", download), patch.object(scan, "call", call), \
                patch.object(scan.time, "sleep", side_effect=wait) as sleep, \
                patch.dict(scan.os.environ, {"VT_API_KEY": "offline"}):
            clean, rows = scan.scan({"assets": files}, float("inf"))
        self.assertTrue(clean)
        self.assertEqual(sleep.call_count, 2)
        self.assertIn("a.exe", rows[0])
        self.assertIn("b.exe", rows[1])

    def test_live_progress_identifies_delays_without_logging_credentials(self):
        output = io.StringIO()
        key = "private-test-value"
        url = "https://example.invalid/" + key
        error = urllib.error.HTTPError(url, 429, key, {}, None)
        with patch.object(scan, "PAUSE", 0), patch.object(scan, "call", side_effect=[error, {}]), \
                patch.dict(scan.os.environ, {"VT_API_KEY": key, "GITHUB_STEP_SUMMARY": ""}), \
                patch.object(scan, "stats", scan.Counter()), contextlib.redirect_stdout(output):
            with scan.phase("Polling"):
                scan.vt(float("inf"), url)
            scan.timings()
        log = output.getvalue()
        self.assertIn("HTTP 429", log)
        self.assertIn("Polling took", log)
        self.assertIn("VirusTotal requests 2", log)
        self.assertIn("Retries 1", log)
        self.assertNotIn(key, log)

    def test_build_artifacts_emit_only_clean_digests_without_a_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "artifacts"
            folder.mkdir()
            (folder / "example.vsix").write_bytes(b"extension")
            output = Path(tmp) / "outputs"
            env = dict(SCAN_DIRECTORY=str(folder), GITHUB_WORKSPACE=tmp, GITHUB_OUTPUT=str(output),
                       VT_API_KEY="offline", TAG="test", PULL_BACK="false", GITHUB_STEP_SUMMARY="")
            with patch.dict(scan.os.environ, env), patch.object(scan, "find") as remote, \
                    patch.object(scan, "report", side_effect=[(["Microsoft"], 60), ([], 60)]), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(scan.main(), 1)
                self.assertFalse(output.exists())
                self.assertEqual(scan.main(), 0)
                approved = json.loads(output.read_text().removeprefix("digests="))
                self.assertEqual(approved, {"example.vsix": "sha256:" + hashlib.sha256(b"extension").hexdigest()})
                remote.assert_not_called()
                with self.assertRaises(ValueError):
                    scan.local_assets(tmp)

    def test_only_persistent_429_can_use_local_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "artifacts"
            folder.mkdir()
            (folder / "example.vsix").write_bytes(b"extension")
            output = Path(tmp) / "outputs"
            env = dict(SCAN_DIRECTORY=str(folder), GITHUB_WORKSPACE=tmp, GITHUB_OUTPUT=str(output),
                       VT_API_KEY="offline", TAG="test", PULL_BACK="false", GITHUB_STEP_SUMMARY="",
                       RATE_LIMIT_FALLBACK="clamav")
            error = urllib.error.HTTPError("https://example.invalid", 429, "busy", {}, None)
            with patch.dict(scan.os.environ, env), patch.object(scan, "PAUSE", 0), \
                    patch.object(scan, "call", side_effect=error) as request, \
                    patch.object(scan, "scan_local_copy") as fallback, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(scan.main(), 0)
                self.assertEqual(request.call_count, 5)
                fallback.assert_called_once()
                self.assertIn("example.vsix", output.read_text())
                output.unlink()
                fallback.side_effect = RuntimeError("scan failed")
                self.assertEqual(scan.main(), 1)
                self.assertFalse(output.exists())
                fallback.reset_mock()
                request.side_effect = urllib.error.HTTPError("https://example.invalid", 403, "forbidden", {}, None)
                self.assertEqual(scan.main(), 1)
                fallback.assert_not_called()
                (folder / "another.zip").write_bytes(b"installer")
                with patch.object(scan, "report", side_effect=[scan.RateLimited(), (["Microsoft"], 60)]):
                    self.assertEqual(scan.main(), 1)
                    fallback.assert_not_called()
                self.assertFalse(output.exists())

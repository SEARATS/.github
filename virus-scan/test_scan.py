import hashlib
import threading
import unittest
from unittest.mock import patch

import scan


class ReleaseScan(unittest.TestCase):
    def test_shared_manifest_and_aliases(self):
        digest = hashlib.sha256(b"app").hexdigest()
        manifest = f"{digest}  a.exe\n{digest}  b.dll\n{'f' * 64}  other.bin\n".encode()
        assets = [{"name": name, "size": scan.LARGEST + 1} for name in ("portable.zip", "setup.exe")]
        assets.append({"name": "SHA256SUMS.txt", "size": len(manifest)})
        with patch.object(scan, "download", return_value=manifest) as download, \
                patch.object(scan, "report", side_effect=lambda d, _: (["Microsoft"] if d == digest else [], 60)) as report:
            clean, rows = scan.scan({"assets": assets}, float("inf"))
        self.assertFalse(clean)
        download.assert_called_once_with(assets[-1])
        self.assertEqual(report.call_count, 2)
        self.assertEqual(len(rows), 3)
        self.assertIn("Microsoft", rows[0])
        self.assertIn("Microsoft", rows[1])
        self.assertIn("clean", rows[2])

    def test_alias_with_bytes_is_submitted_once_and_polled_until_ready(self):
        files = [("alias.exe", "a", None), ("app.exe", "a", b"app"), ("copy.exe", "a", b"app")]
        with patch.object(scan, "files_of", return_value=files), patch.object(scan, "send") as send, \
                patch.object(scan, "report", side_effect=[None, ([], 1), ([], 60)]) as report:
            clean, rows = scan.scan({"assets": []}, float("inf"))
        self.assertTrue(clean)
        self.assertEqual(len(rows), 3)
        self.assertEqual(report.call_count, 3)
        send.assert_called_once_with("app.exe", b"app", float("inf"))

    def test_unknown_manifest_program_still_blocks_release(self):
        files = [("a.exe", "a", None), ("b.exe", "a", None)]
        with patch.object(scan, "files_of", return_value=files), patch.object(scan, "report", return_value=None):
            clean, rows = scan.scan({"assets": []}, float("inf"))
        self.assertFalse(clean)
        self.assertEqual(len(rows), 2)
        self.assertTrue(all("no result" in row for row in rows))

    def test_downloads_and_lookups_overlap_but_share_one_request_budget(self):
        files = [{"name": name, "size": 5} for name in ("a.exe", "b.exe")]
        downloads, requests = threading.Barrier(2, timeout=5), threading.Barrier(2, timeout=5)

        def download(asset):
            downloads.wait()
            return asset["name"].encode()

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

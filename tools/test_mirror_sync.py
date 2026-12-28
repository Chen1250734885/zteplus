"""Offline unit tests for tools/mirror_sync.py (zero external network calls)."""

from __future__ import annotations

import http.server
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import mirror_sync


class _FakeMirrorHandler(http.server.BaseHTTPRequestHandler):
    log_entries: list[tuple[str, str, int]] = []
    uploaded: dict[str, bytes] = {}
    verified: list[str] = []
    fail_upload_url_once: bool = False

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _read_body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or "0")
        return self.rfile.read(n) if n > 0 else b""

    def _send_json(self, code: int, obj: object) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        self.log_entries.append(("GET", self.path, 0))
        if "/packages?" in self.path:
            self._send_json(200, [{"id": 77, "version": "latest"}])
            return
        if "/releases/v2.3.7" in self.path or "/releases/tags/v2.3.7" in self.path:
            self._send_json(404, {"message": "not found"})
            return
        self._send_json(200, {})

    def do_DELETE(self) -> None:  # noqa: N802
        self.log_entries.append(("DELETE", self.path, 0))
        self._send_json(204, None)

    def do_PUT(self) -> None:  # noqa: N802
        body = self._read_body()
        self.log_entries.append(("PUT", self.path, len(body)))
        self.uploaded[self.path] = body
        self._send_json(201, {"ok": True})

    def do_POST(self) -> None:  # noqa: N802
        body = self._read_body()
        self.log_entries.append(("POST", self.path, len(body)))
        if self.path.endswith("/asset-upload-url"):
            if _FakeMirrorHandler.fail_upload_url_once:
                _FakeMirrorHandler.fail_upload_url_once = False
                self._send_json(404, {"errcode": 404, "errmsg": "not found"})
                return
            req = json.loads(body.decode("utf-8"))
            name = req["asset_name"]
            base = f"http://127.0.0.1:{self.server.server_port}"
            self._send_json(
                201,
                {
                    "upload_url": f"{base}/cos-put/{name}",
                    "verify_url": f"{base}/cnb-verify/{name}",
                    "expires_in_sec": 300,
                },
            )
            return
        if self.path.startswith("/cnb-verify/"):
            self.verified.append(self.path)
            self._send_json(200, {"ok": True})
            return
        if self.path.endswith("/-/releases"):
            self._send_json(201, {"id": "rel-42", "tag_name": "v2.3.7"})
            return
        self._send_json(201, {"ok": True})


class MirrorSyncTests(unittest.TestCase):
    def test_build_mirror_urls_and_redact_secrets(self) -> None:
        urls = mirror_sync.build_mirror_urls("zteplus", "zteplus", "v2.3.7")
        self.assertEqual(urls.gitlab_project_encoded, "zteplus%2Fzteplus")
        self.assertEqual(
            urls.gitlab_package_base,
            "https://gitlab.com/api/v4/projects/zteplus%2Fzteplus/packages/generic/releases/v2.3.7",
        )
        self.assertEqual(
            urls.gitlab_latest_base,
            "https://gitlab.com/api/v4/projects/zteplus%2Fzteplus/packages/generic/releases/latest",
        )
        self.assertEqual(
            urls.cnb_release_download_base,
            "https://cnb.cool/zteplus/zteplus/-/releases/download/v2.3.7",
        )

        clean = mirror_sync.redact_secrets("push https://oauth2:glpat-secret1@gitlab.com https://cnb:cnbsec2@cnb.cool", ["glpat-secret1", "cnbsec2"])
        self.assertNotIn("glpat-secret1", clean)
        self.assertNotIn("cnbsec2", clean)
        self.assertEqual(clean.count("<redacted>"), 2)

    def test_sync_release_gitlab_and_cnb_against_local_loopback(self) -> None:
        _FakeMirrorHandler.log_entries = []
        _FakeMirrorHandler.uploaded = {}
        _FakeMirrorHandler.verified = []
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeMirrorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_port}"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                asset_path = Path(tmp) / "manifest.json"
                asset_path.write_bytes(b'{"version":"2.3.7"}')
                rel = {"tag_name": "v2.3.7", "name": "ZTEPlus v2.3.7", "body": "Notes", "prerelease": False}
                with mock.patch.object(mirror_sync, "GITLAB_API", base), mock.patch.object(mirror_sync, "CNB_API", base):
                    mirror_sync.sync_release_gitlab("zteplus", "zteplus", rel, [("manifest.json", str(asset_path))], "gl-test", True)
                    mirror_sync.sync_release_cnb("zteplus", "zteplus", rel, [("manifest.json", str(asset_path))], "cnb-test", True)

            self.assertIn("/projects/zteplus%2Fzteplus/packages/generic/releases/v2.3.7/manifest.json", _FakeMirrorHandler.uploaded)
            self.assertIn("/projects/zteplus%2Fzteplus/packages/generic/releases/latest/manifest.json", _FakeMirrorHandler.uploaded)
            self.assertIn("/cos-put/manifest.json", _FakeMirrorHandler.uploaded)
            self.assertEqual(_FakeMirrorHandler.verified, ["/cnb-verify/manifest.json"])
            self.assertTrue(any(m == "DELETE" and "/packages/77" in p for m, p, _ in _FakeMirrorHandler.log_entries))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_sync_release_cnb_retries_transient_404_after_create(self) -> None:
        _FakeMirrorHandler.log_entries = []
        _FakeMirrorHandler.uploaded = {}
        _FakeMirrorHandler.verified = []
        _FakeMirrorHandler.fail_upload_url_once = True
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeMirrorHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_port}"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                asset_path = Path(tmp) / "lan-speed.rpkg"
                asset_path.write_bytes(b"rpkg-bytes")
                rel = {"tag_name": "v1.1.2", "name": "v1.1.2", "body": "", "prerelease": False}
                with (
                    mock.patch.object(mirror_sync, "CNB_API", base),
                    mock.patch.object(mirror_sync, "CNB_UPLOAD_URL_RETRY_DELAYS", (0.0, 0.0)),
                ):
                    mirror_sync.sync_release_cnb(
                        "zteplus",
                        "zteplus-plugin-lan-speed",
                        rel,
                        [("lan-speed.rpkg", str(asset_path))],
                        "cnb-test",
                        True,
                    )
            upload_url_calls = [p for m, p, _ in _FakeMirrorHandler.log_entries if m == "POST" and p.endswith("/asset-upload-url")]
            self.assertEqual(len(upload_url_calls), 2)
            self.assertEqual(_FakeMirrorHandler.uploaded.get("/cos-put/lan-speed.rpkg"), b"rpkg-bytes")
            self.assertEqual(_FakeMirrorHandler.verified, ["/cnb-verify/lan-speed.rpkg"])
        finally:
            _FakeMirrorHandler.fail_upload_url_once = False
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()

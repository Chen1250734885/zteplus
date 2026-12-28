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
            self._send_json(
                200,
                [
                    {"id": 77, "name": "releases", "version": "latest"},
                    {"id": 88, "name": "other-releases", "version": "latest"},
                ],
            )
            return
        if "/packages/77/package_files" in self.path:
            self._send_json(200, [{"id": 901, "file_name": "manifest.json"}])
            return
        if "/packages/88/package_files" in self.path:
            self._send_json(200, [{"id": 902, "file_name": "keep.bin"}])
            return
        if "/releases/v2.3.7" in self.path or "/releases/tags/v2.3.7" in self.path:
            self._send_json(404, {"message": "not found"})
            return
        self._send_json(200, {})

    def do_PATCH(self) -> None:  # noqa: N802
        body = self._read_body()
        self.log_entries.append(("PATCH", self.path, len(body)))
        self._send_json(200, {"id": "rel-42", "patched": json.loads(body.decode("utf-8")) if body else {}})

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
            # New `latest` asset must be uploaded BEFORE deleting stale package_files.
            put_idx = next(
                i for i, (m, p, _) in enumerate(_FakeMirrorHandler.log_entries)
                if m == "PUT" and "/releases/latest/manifest.json" in p
            )
            del_idx = next(
                i for i, (m, p, _) in enumerate(_FakeMirrorHandler.log_entries)
                if m == "DELETE" and "/packages/77/package_files/901" in p
            )
            self.assertLess(put_idx, del_idx)
            # Other packages whose name is not exact "releases" must never be deleted.
            self.assertFalse(any("/packages/88" in p for _, p, _ in _FakeMirrorHandler.log_entries if _ == "DELETE"))
            # CNB promotes latest via PATCH strictly AFTER asset verification succeeds.
            ver_idx = next(i for i, (m, p, _) in enumerate(_FakeMirrorHandler.log_entries) if m == "POST" and p == "/cnb-verify/manifest.json")
            patch_idx = next(i for i, (m, p, _) in enumerate(_FakeMirrorHandler.log_entries) if m == "PATCH" and p.endswith("/-/releases/rel-42"))
            self.assertLess(ver_idx, patch_idx)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cnb_rejects_untrusted_verify_url_origin(self) -> None:
        class _BadVerifyHandler(_FakeMirrorHandler):
            def do_POST(self) -> None:  # noqa: N802
                body = self._read_body()
                self.log_entries.append(("POST", self.path, len(body)))
                if self.path.endswith("/asset-upload-url"):
                    base = f"http://127.0.0.1:{self.server.server_port}"
                    self._send_json(
                        201,
                        {
                            "upload_url": f"{base}/cos-put/x.bin",
                            "verify_url": "https://evil.example/steal-token",
                        },
                    )
                    return
                if self.path.endswith("/-/releases"):
                    self._send_json(201, {"id": "rel-99", "tag_name": "v2.3.8"})
                    return
                self._send_json(201, {"ok": True})

        _BadVerifyHandler.log_entries = []
        _BadVerifyHandler.uploaded = {}
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BadVerifyHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{srv.server_port}"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                asset_path = Path(tmp) / "x.bin"
                asset_path.write_bytes(b"payload")
                rel = {"tag_name": "v2.3.8", "name": "v2.3.8", "body": "", "prerelease": False}
                with mock.patch.object(mirror_sync, "CNB_API", base):
                    with self.assertRaisesRegex(RuntimeError, "untrusted origin"):
                        mirror_sync.sync_release_cnb("zteplus", "zteplus", rel, [("x.bin", str(asset_path))], "cnb-secret", True)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cross_origin_redirect_strips_authorization_header(self) -> None:
        seen_auth: list[str | None] = []

        class _TargetHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                seen_auth.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        target_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        target_port = target_srv.server_port

        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{target_port}/asset")
                self.end_headers()

        redir_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        t1 = threading.Thread(target=target_srv.serve_forever, daemon=True)
        t2 = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dst = Path(tmp) / "out.bin"
                size, _ = mirror_sync.download_file(
                    f"http://127.0.0.1:{redir_srv.server_port}/start",
                    str(dst),
                    headers={"Authorization": "Bearer secret-token"},
                )
                self.assertEqual(size, 2)
                self.assertEqual(seen_auth, [None])
        finally:
            target_srv.shutdown()
            target_srv.server_close()
            redir_srv.shutdown()
            redir_srv.server_close()

    def test_resolve_branch_ref_detached_checkout_and_release_workflow_graph(self) -> None:
        import re
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            origin = Path(tmp) / "origin.git"
            work = Path(tmp) / "work"
            subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
            subprocess.run(["git", "init", "-b", "main", str(work)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", str(work), "config", "user.name", "Test"], check=True)
            (work / "f.txt").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "f.txt"], check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "tag", "v2.3.8"], check=True)
            subprocess.run(["git", "-C", str(work), "remote", "add", "origin", str(origin)], check=True)
            subprocess.run(["git", "-C", str(work), "push", "origin", "main", "--tags"], check=True, capture_output=True)
            # Simulate tag-triggered detached checkout with only origin/main.
            subprocess.run(["git", "-C", str(work), "checkout", "--detach", "v2.3.8"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "branch", "-D", "main"], check=True, capture_output=True)
            self.assertEqual(mirror_sync.resolve_branch_ref(str(work), "main"), "refs/remotes/origin/main")

        # Validate release.yml job dependency graph offline: every job listed in `needs:`
        # must match a defined job ID under `jobs:`, and mirror-sync must not interpolate
        # `${{ ... }}` directly inside its shell `run:` script.
        release_yml = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "release.yml"
        lines = release_yml.read_text(encoding="utf-8").splitlines()
        in_jobs = False
        cur_job = ""
        defined_jobs: set[str] = set()
        needs_map: dict[str, list[str]] = {}
        for line in lines:
            if re.match(r"^jobs:\s*$", line):
                in_jobs = True
                continue
            if in_jobs and re.match(r"^[A-Za-z0-9_-]+:", line):
                in_jobs = False
            if not in_jobs:
                continue
            m_job = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
            if m_job:
                cur_job = m_job.group(1)
                defined_jobs.add(cur_job)
                continue
            m_needs = re.match(r"^    needs:\s*(.+?)\s*$", line)
            if cur_job and m_needs:
                raw_n = m_needs.group(1).strip()
                if raw_n.startswith("[") and raw_n.endswith("]"):
                    needs_map[cur_job] = [x.strip() for x in raw_n[1:-1].split(",") if x.strip()]
                else:
                    needs_map[cur_job] = [raw_n]
        self.assertIn("publish-release", defined_jobs)
        self.assertIn("mirror-sync", defined_jobs)
        for job, deps in needs_map.items():
            missing = [d for d in deps if d not in defined_jobs]
            self.assertEqual(missing, [], f"release.yml job {job!r} depends on undefined job(s): {missing}")

        mirror_section = release_yml.read_text(encoding="utf-8").split("\n  mirror-sync:\n", 1)[1]
        run_part = mirror_section.split("run: |", 1)[1]
        self.assertNotIn("${{", run_part, "mirror-sync run block must pass tag via env, not ${{ ... }}")

    def test_replaying_older_tag_does_not_promote_latest(self) -> None:
        recorded: list[bool] = []

        def fake_fetch(_owner, _repo, tag, _tok):
            if tag == "v2.3.6":
                return {
                    "tag_name": "v2.3.6",
                    "name": "v2.3.6",
                    "body": "",
                    "prerelease": False,
                    "assets": [{"name": "manifest.json", "size": 4, "browser_download_url": "https://github.com/MiohalationM/zteplus/releases/download/v2.3.6/manifest.json"}],
                }
            return {"tag_name": "v2.3.8", "name": "v2.3.8", "body": "", "prerelease": False, "assets": []}

        def fake_dl(_url, dst, **_kw):
            Path(dst).write_bytes(b"1234")
            return 4, "0" * 64

        with (
            mock.patch.dict(os.environ, {"GITLAB_MIRROR_TOKEN": "gl", "CNB_MIRROR_TOKEN": "cnb"}, clear=False),
            mock.patch.object(mirror_sync, "fetch_github_release", side_effect=fake_fetch),
            mock.patch.object(mirror_sync, "download_file", side_effect=fake_dl),
            mock.patch.object(mirror_sync, "sync_release_gitlab", side_effect=lambda *a: recorded.append(a[5])),
            mock.patch.object(mirror_sync, "sync_release_cnb", side_effect=lambda *a: recorded.append(a[5])),
        ):
            rc = mirror_sync.main(["--repo", "zteplus", "--skip-git", "--tag", "v2.3.6"])
        self.assertEqual(rc, 0)
        self.assertEqual(recorded, [False, False])

        # Missing /releases/latest (404 -> None) must ALSO keep update_latest=False.
        recorded.clear()

        def fake_fetch_no_latest(_owner, _repo, tag, _tok):
            if tag == "v2.3.6":
                return {
                    "tag_name": "v2.3.6",
                    "name": "v2.3.6",
                    "body": "",
                    "prerelease": False,
                    "assets": [{"name": "manifest.json", "size": 4, "browser_download_url": "https://github.com/MiohalationM/zteplus/releases/download/v2.3.6/manifest.json"}],
                }
            return None

        with (
            mock.patch.dict(os.environ, {"GITLAB_MIRROR_TOKEN": "gl", "CNB_MIRROR_TOKEN": "cnb"}, clear=False),
            mock.patch.object(mirror_sync, "fetch_github_release", side_effect=fake_fetch_no_latest),
            mock.patch.object(mirror_sync, "download_file", side_effect=fake_dl),
            mock.patch.object(mirror_sync, "sync_release_gitlab", side_effect=lambda *a: recorded.append(a[5])),
            mock.patch.object(mirror_sync, "sync_release_cnb", side_effect=lambda *a: recorded.append(a[5])),
        ):
            rc = mirror_sync.main(["--repo", "zteplus", "--skip-git", "--tag", "v2.3.6"])
        self.assertEqual(rc, 0)
        self.assertEqual(recorded, [False, False])

    def test_empty_or_truncated_assets_refused_before_mutation(self) -> None:
        gl_called = False
        cnb_called = False

        def mark_gl(*_a):
            nonlocal gl_called
            gl_called = True

        def mark_cnb(*_a):
            nonlocal cnb_called
            cnb_called = True

        rel_empty = {"tag_name": "v2.3.8", "name": "v2.3.8", "body": "", "prerelease": False, "assets": []}
        with (
            mock.patch.dict(os.environ, {"GITLAB_MIRROR_TOKEN": "gl", "CNB_MIRROR_TOKEN": "cnb"}, clear=False),
            mock.patch.object(mirror_sync, "fetch_github_release", return_value=rel_empty),
            mock.patch.object(mirror_sync, "sync_release_gitlab", side_effect=mark_gl),
            mock.patch.object(mirror_sync, "sync_release_cnb", side_effect=mark_cnb),
        ):
            rc = mirror_sync.main(["--repo", "zteplus", "--skip-git", "--tag", "v2.3.8"])
        self.assertEqual(rc, 1)
        self.assertFalse(gl_called or cnb_called)

        rel_trunc = {
            "tag_name": "v2.3.8",
            "name": "v2.3.8",
            "body": "",
            "prerelease": False,
            "assets": [{"name": "zteplus.xz", "size": 4096, "browser_download_url": "https://github.com/MiohalationM/zteplus/releases/download/v2.3.8/zteplus.xz"}],
        }
        with (
            mock.patch.dict(os.environ, {"GITLAB_MIRROR_TOKEN": "gl", "CNB_MIRROR_TOKEN": "cnb"}, clear=False),
            mock.patch.object(mirror_sync, "fetch_github_release", return_value=rel_trunc),
            mock.patch.object(mirror_sync, "download_file", return_value=(5, "a" * 64)),
            mock.patch.object(mirror_sync, "sync_release_gitlab", side_effect=mark_gl),
            mock.patch.object(mirror_sync, "sync_release_cnb", side_effect=mark_cnb),
        ):
            rc = mirror_sync.main(["--repo", "zteplus", "--skip-git", "--tag", "v2.3.8"])
        self.assertEqual(rc, 1)
        self.assertFalse(gl_called or cnb_called)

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

#!/usr/bin/env python3
"""Mirror MiohalationM GitHub repositories and Releases to GitLab and CNB.

Zero third-party dependencies (Python 3.10+ stdlib only).
Reads tokens strictly from environment variables (GITLAB_MIRROR_TOKEN,
CNB_MIRROR_TOKEN, optional GITHUB_TOKEN) and never prints secret values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_GITHUB_OWNER = "MiohalationM"
DEFAULT_MIRROR_ORG = "zteplus"
GITLAB_API = "https://gitlab.com/api/v4"
CNB_API = "https://api.cnb.cool"
CNB_UPLOAD_URL_RETRY_DELAYS = (1.5, 3.0, 5.0)


@dataclass(frozen=True)
class MirrorURLs:
    gitlab_project_encoded: str
    gitlab_package_base: str
    gitlab_latest_base: str
    cnb_release_download_base: str


def build_mirror_urls(org: str, repo: str, tag: str) -> MirrorURLs:
    project_enc = urllib.parse.quote(f"{org}/{repo}", safe="")
    tag_enc = urllib.parse.quote(tag, safe="")
    return MirrorURLs(
        gitlab_project_encoded=project_enc,
        gitlab_package_base=f"{GITLAB_API}/projects/{project_enc}/packages/generic/releases/{tag_enc}",
        gitlab_latest_base=f"{GITLAB_API}/projects/{project_enc}/packages/generic/releases/latest",
        cnb_release_download_base=f"https://cnb.cool/{org}/{repo}/-/releases/download/{tag_enc}",
    )


def redact_secrets(text: str, secrets: list[str]) -> str:
    out = text
    for sec in secrets:
        if sec:
            out = out.replace(sec, "<redacted>")
    return out


def _origin(url: str) -> tuple[str, str]:
    u = urllib.parse.urlparse(url)
    scheme = u.scheme.lower()
    host = (u.hostname or "").lower()
    port = u.port
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        port = None
    netloc = f"{host}:{port}" if port is not None else host
    return scheme, netloc


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip auth credentials across origin boundaries and block HTTPS->HTTP downgrade."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        old_scheme, old_netloc = _origin(req.full_url)
        new_scheme, new_netloc = _origin(resolved)
        if old_scheme == "https" and new_scheme != "https":
            raise urllib.error.HTTPError(
                resolved, code, "Refusing HTTPS-to-HTTP redirect", headers, fp
            )
        new_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        if new_req is not None and (old_scheme, old_netloc) != (new_scheme, new_netloc):
            for k in list(new_req.headers.keys()):
                if k.lower() in ("authorization", "private-token", "cookie"):
                    new_req.headers.pop(k, None)
            for k in list(new_req.unredirected_hdrs.keys()):
                if k.lower() in ("authorization", "private-token", "cookie"):
                    new_req.unredirected_hdrs.pop(k, None)
        return new_req


_HTTP_OPENER = urllib.request.build_opener(_SafeRedirectHandler())


def _is_trusted_origin(url: str, base_url: str) -> bool:
    u_scheme, u_netloc = _origin(url)
    b_scheme, b_netloc = _origin(base_url)
    if not u_netloc or (u_scheme, u_netloc) != (b_scheme, b_netloc):
        return False
    if u_scheme == "https":
        return True
    # Permit plain HTTP strictly on localhost/127.0.0.1 for offline unit tests.
    host = urllib.parse.urlparse(url).hostname or ""
    return u_scheme == "http" and host in ("127.0.0.1", "localhost")


def http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: Any = None,
    timeout: int = 30,
) -> tuple[int, Any]:
    hdr = {"User-Agent": "zteplus-mirror-sync/1.0"}
    if headers:
        hdr.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdr.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    try:
        with _HTTP_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read()
            if not raw:
                return resp.status, None
            try:
                return resp.status, json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                return resp.status, raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            body = json.loads(raw.decode("utf-8")) if raw else None
        except json.JSONDecodeError:
            body = raw.decode("utf-8", "replace")
        return exc.code, body


def http_upload(
    url: str,
    data: bytes,
    *,
    method: str = "PUT",
    headers: dict[str, str] | None = None,
    timeout: int = 180,
) -> tuple[int, str]:
    hdr = {"User-Agent": "zteplus-mirror-sync/1.0", "Content-Length": str(len(data))}
    if headers:
        hdr.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    try:
        with _HTTP_OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def download_file(url: str, dst: str, headers: dict[str, str] | None = None, timeout: int = 180) -> tuple[int, str]:
    hdr = {"User-Agent": "zteplus-mirror-sync/1.0"}
    if headers:
        hdr.update(headers)
    req = urllib.request.Request(url, headers=hdr, method="GET")
    h = hashlib.sha256()
    size = 0
    with _HTTP_OPENER.open(req, timeout=timeout) as resp, open(dst, "wb") as f:
        while True:
            chunk = resp.read(128 * 1024)
            if not chunk:
                break
            f.write(chunk)
            h.update(chunk)
            size += len(chunk)
    return size, h.hexdigest()


def resolve_branch_ref(repo_dir: str, branch: str) -> str | None:
    """Resolve branch ref on both normal and detached tag-triggered checkouts."""
    for candidate in (f"refs/heads/{branch}", f"refs/remotes/origin/{branch}"):
        proc = subprocess.run(
            ["git", "-C", repo_dir, "rev-parse", "--verify", "--quiet", candidate],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return candidate
    return None


def sync_git(repo_dir: str, org: str, repo: str, gl_token: str, cnb_token: str, branch: str = "main") -> list[str]:
    errors: list[str] = []
    secrets = [gl_token, cnb_token]
    targets: list[tuple[str, str]] = []
    if gl_token:
        targets.append(("gitlab", f"https://oauth2:{gl_token}@gitlab.com/{org}/{repo}.git"))
    if cnb_token:
        targets.append(("cnb", f"https://cnb:{cnb_token}@cnb.cool/{org}/{repo}.git"))

    src_ref = resolve_branch_ref(repo_dir, branch)
    refspecs: list[str] = []
    if src_ref:
        refspecs.append(f"{src_ref}:refs/heads/{branch}")
    refspecs.append("--tags")

    for label, remote_url in targets:
        cmd = [
            "git",
            "-C",
            repo_dir,
            "push",
            "--force",
            remote_url,
            *refspecs,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            err_msg = redact_secrets((proc.stderr or proc.stdout).strip(), secrets)
            errors.append(f"{label} git push failed (rc={proc.returncode}): {err_msg[:300]}")
        else:
            scope = f"{branch} + tags" if src_ref else "tags only"
            print(f"[git] synced {org}/{repo} ({scope}) -> {label}")
    return errors


def fetch_github_release(owner: str, repo: str, tag: str | None, gh_token: str) -> dict[str, Any] | None:
    hdr = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if gh_token:
        hdr["Authorization"] = f"Bearer {gh_token}"
    if tag:
        url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{urllib.parse.quote(tag, safe='')}"
    else:
        url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
    status, body = http_json(url, headers=hdr)
    if status == 404:
        return None
    if status != 200 or not isinstance(body, dict):
        raise RuntimeError(f"GitHub release fetch failed: HTTP {status} {str(body)[:200]}")
    return body


def gitlab_list_package_files(project_enc: str, package_version: str, gl_token: str) -> list[tuple[int, int]]:
    """Return existing (package_id, file_id) pairs for a generic package version."""
    hdr = {"PRIVATE-TOKEN": gl_token}
    status, pkgs = http_json(
        f"{GITLAB_API}/projects/{project_enc}/packages?package_type=generic&package_name=releases&per_page=100",
        headers=hdr,
    )
    if status != 200 or not isinstance(pkgs, list):
        return []
    out: list[tuple[int, int]] = []
    for pkg in pkgs:
        if pkg.get("name") != "releases" or pkg.get("version") != package_version or not pkg.get("id"):
            continue
        pkg_id = int(pkg["id"])
        st_f, files = http_json(
            f"{GITLAB_API}/projects/{project_enc}/packages/{pkg_id}/package_files?per_page=100",
            headers=hdr,
        )
        if st_f == 200 and isinstance(files, list):
            for pf in files:
                if pf.get("id"):
                    out.append((pkg_id, int(pf["id"])))
    return out


def gitlab_delete_package_files(project_enc: str, old_files: list[tuple[int, int]], gl_token: str) -> None:
    hdr = {"PRIVATE-TOKEN": gl_token}
    for pkg_id, file_id in old_files:
        http_json(
            f"{GITLAB_API}/projects/{project_enc}/packages/{pkg_id}/package_files/{file_id}",
            method="DELETE",
            headers=hdr,
        )


def sync_release_gitlab(
    org: str,
    repo: str,
    release: dict[str, Any],
    assets: list[tuple[str, str]],
    gl_token: str,
    update_latest: bool,
) -> None:
    if not assets:
        raise RuntimeError("GitLab release sync refused: empty asset list")
    tag = str(release["tag_name"])
    title = str(release.get("name") or tag)
    body = str(release.get("body") or "")
    urls = build_mirror_urls(org, repo, tag)
    hdr = {"PRIVATE-TOKEN": gl_token}

    # Record existing package file IDs BEFORE upload, then delete stale files
    # only AFTER all replacement uploads succeed so an interrupted run never
    # leaves `latest` or `<tag>` empty.
    old_tag_files = gitlab_list_package_files(urls.gitlab_project_encoded, tag, gl_token)
    old_latest_files = gitlab_list_package_files(urls.gitlab_project_encoded, "latest", gl_token) if update_latest else []

    links: list[dict[str, str]] = []
    for name, fpath in assets:
        with open(fpath, "rb") as f:
            raw = f.read()
        enc_name = urllib.parse.quote(name, safe="")
        tag_url = f"{urls.gitlab_package_base}/{enc_name}"
        st, resp = http_upload(tag_url, raw, method="PUT", headers=hdr)
        if st not in (200, 201):
            raise RuntimeError(f"GitLab upload {name} ({tag}) failed: HTTP {st} {resp[:200]}")
        if update_latest:
            latest_url = f"{urls.gitlab_latest_base}/{enc_name}"
            st2, resp2 = http_upload(latest_url, raw, method="PUT", headers=hdr)
            if st2 not in (200, 201):
                raise RuntimeError(f"GitLab upload {name} (latest) failed: HTTP {st2} {resp2[:200]}")
        links.append({"name": name, "url": tag_url, "link_type": "package"})

    gitlab_delete_package_files(urls.gitlab_project_encoded, old_tag_files, gl_token)
    if update_latest:
        gitlab_delete_package_files(urls.gitlab_project_encoded, old_latest_files, gl_token)

    rel_api = f"{GITLAB_API}/projects/{urls.gitlab_project_encoded}/releases"
    tag_api = f"{rel_api}/{urllib.parse.quote(tag, safe='')}"
    st_get, _ = http_json(tag_api, headers=hdr)
    if st_get == 200:
        st_up, resp_up = http_json(tag_api, method="PUT", headers=hdr, payload={"name": title, "description": body})
        if st_up not in (200, 201):
            raise RuntimeError(f"GitLab release update {tag} failed: HTTP {st_up} {str(resp_up)[:200]}")
        # Refresh asset links
        _, existing_links = http_json(f"{tag_api}/assets/links", headers=hdr)
        if isinstance(existing_links, list):
            for ln in existing_links:
                if ln.get("id"):
                    http_json(f"{tag_api}/assets/links/{ln['id']}", method="DELETE", headers=hdr)
        for ln in links:
            http_json(f"{tag_api}/assets/links", method="POST", headers=hdr, payload=ln)
    else:
        st_cr, resp_cr = http_json(
            rel_api,
            method="POST",
            headers=hdr,
            payload={"name": title, "tag_name": tag, "description": body, "assets": {"links": links}},
        )
        if st_cr not in (200, 201):
            raise RuntimeError(f"GitLab release create {tag} failed: HTTP {st_cr} {str(resp_cr)[:200]}")

    print(f"[release] synced {org}/{repo} {tag} ({len(assets)} assets, latest={update_latest}) -> gitlab")


def sync_release_cnb(
    org: str,
    repo: str,
    release: dict[str, Any],
    assets: list[tuple[str, str]],
    cnb_token: str,
    update_latest: bool,
) -> None:
    if not assets:
        raise RuntimeError("CNB release sync refused: empty asset list")
    tag = str(release["tag_name"])
    title = str(release.get("name") or tag)
    body = str(release.get("body") or "")
    hdr = {
        "Authorization": f"Bearer {cnb_token}",
        "Accept": "application/vnd.cnb.api+json",
    }
    base = f"{CNB_API}/{org}/{repo}/-/releases"
    st_get, rel_obj = http_json(f"{base}/tags/{urllib.parse.quote(tag, safe='')}", headers=hdr)
    if st_get == 200 and isinstance(rel_obj, dict) and rel_obj.get("id"):
        rel_id = rel_obj["id"]
        http_json(
            f"{base}/{rel_id}",
            method="PATCH",
            headers=hdr,
            payload={"name": title, "body": body, "make_latest": "false"},
        )
    else:
        st_cr, rel_obj = http_json(
            base,
            method="POST",
            headers=hdr,
            payload={
                "tag_name": tag,
                "name": title,
                "body": body,
                "draft": False,
                "prerelease": bool(release.get("prerelease")),
                "make_latest": "false",
            },
        )
        if st_cr not in (200, 201) or not isinstance(rel_obj, dict) or not rel_obj.get("id"):
            raise RuntimeError(f"CNB release create {tag} failed: HTTP {st_cr} {str(rel_obj)[:200]}")
        rel_id = rel_obj["id"]

    for name, fpath in assets:
        with open(fpath, "rb") as f:
            raw = f.read()
        st_url, up_info = 0, None
        for attempt in range(len(CNB_UPLOAD_URL_RETRY_DELAYS) + 1):
            st_url, up_info = http_json(
                f"{base}/{rel_id}/asset-upload-url",
                method="POST",
                headers=hdr,
                payload={"asset_name": name, "size": len(raw), "overwrite": True},
            )
            if st_url in (200, 201) and isinstance(up_info, dict) and up_info.get("upload_url"):
                break
            if st_url not in (404, 429, 500, 502, 503, 504) or attempt >= len(CNB_UPLOAD_URL_RETRY_DELAYS):
                break
            delay = CNB_UPLOAD_URL_RETRY_DELAYS[attempt]
            if delay > 0:
                time.sleep(delay)
        if st_url not in (200, 201) or not isinstance(up_info, dict) or not up_info.get("upload_url"):
            raise RuntimeError(f"CNB asset-upload-url {name} failed: HTTP {st_url} {str(up_info)[:200]}")
        st_put, put_resp = http_upload(
            up_info["upload_url"],
            raw,
            method="PUT",
            headers={"Content-Type": "application/octet-stream"},
        )
        if st_put not in (200, 201, 204):
            raise RuntimeError(f"CNB asset PUT {name} failed: HTTP {st_put} {put_resp[:200]}")
        verify_url = up_info.get("verify_url")
        if verify_url:
            if not _is_trusted_origin(str(verify_url), CNB_API):
                raise RuntimeError(f"CNB asset verify {name} rejected untrusted origin")
            st_ver, ver_resp = http_json(str(verify_url), method="POST", headers=hdr)
            if st_ver not in (200, 201, 204):
                raise RuntimeError(f"CNB asset verify {name} failed: HTTP {st_ver} {str(ver_resp)[:200]}")

    if update_latest:
        st_pr, pr_resp = http_json(
            f"{base}/{rel_id}",
            method="PATCH",
            headers=hdr,
            payload={"name": title, "body": body, "make_latest": "true"},
        )
        if st_pr not in (200, 201):
            raise RuntimeError(f"CNB promote latest {tag} failed: HTTP {st_pr} {str(pr_resp)[:200]}")

    print(f"[release] synced {org}/{repo} {tag} ({len(assets)} assets, latest={update_latest}) -> cnb")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mirror GitHub repo & Release assets to GitLab and CNB.")
    ap.add_argument("--owner", default=DEFAULT_GITHUB_OWNER, help="GitHub owner (default: MiohalationM)")
    ap.add_argument("--org", default=DEFAULT_MIRROR_ORG, help="GitLab/CNB mirror org (default: zteplus)")
    ap.add_argument("--repo", required=True, help="Repository name (e.g. zteplus or zteplus-plugin-box)")
    ap.add_argument("--repo-dir", default=".", help="Local git repo directory for git push (default: .)")
    ap.add_argument("--branch", default="main", help="Branch to mirror (default: main)")
    ap.add_argument("--skip-git", action="store_true", help="Skip git push")
    ap.add_argument("--tag", default="", help="Sync specific GitHub Release tag")
    ap.add_argument("--latest-release", action="store_true", help="Sync latest GitHub Release")
    ap.add_argument("--no-update-latest", action="store_true", help="Do not update latest alias")
    args = ap.parse_args(argv)

    gl_tok = os.environ.get("GITLAB_MIRROR_TOKEN", "").strip()
    cnb_tok = os.environ.get("CNB_MIRROR_TOKEN", "").strip()
    gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if not gl_tok and not cnb_tok:
        print("No mirror tokens configured (GITLAB_MIRROR_TOKEN / CNB_MIRROR_TOKEN); skipping.", file=sys.stderr)
        return 0

    errors: list[str] = []
    if not args.skip_git:
        errors.extend(sync_git(args.repo_dir, args.org, args.repo, gl_tok, cnb_tok, branch=args.branch))

    if args.tag or args.latest_release:
        rel = fetch_github_release(args.owner, args.repo, args.tag or None, gh_tok)
        if rel is None:
            print(f"[release] no GitHub release found for {args.owner}/{args.repo} ({args.tag or 'latest'})")
        else:
            def _confirm_is_latest() -> bool:
                if args.no_update_latest or bool(rel.get("prerelease")):
                    return False
                latest_rel = fetch_github_release(args.owner, args.repo, None, gh_tok)
                if latest_rel is None:
                    return False
                return str(latest_rel.get("tag_name") or "") == str(rel.get("tag_name") or "")

            update_latest = _confirm_is_latest()
            with tempfile.TemporaryDirectory(prefix="zteplus-mirror-") as tmp:
                assets: list[tuple[str, str]] = []
                asset_err = False
                for a in rel.get("assets") or []:
                    name = str(a.get("name") or "").strip()
                    dl_url = str(a.get("browser_download_url") or "").strip()
                    if not name or not dl_url or "/" in name or "\\" in name or name in (".", ".."):
                        continue
                    dst = os.path.join(tmp, name)
                    # Download public GitHub release assets anonymously so no token
                    # is sent or forwarded across CDN redirects.
                    size, digest = download_file(dl_url, dst)
                    expected_size = a.get("size")
                    if isinstance(expected_size, int) and expected_size >= 0 and size != expected_size:
                        errors.append(f"download {name} size mismatch: got {size}, want {expected_size}")
                        asset_err = True
                        break
                    expected_digest = str(a.get("digest") or "").strip().lower()
                    if expected_digest.startswith("sha256:") and digest.lower() != expected_digest[len("sha256:"):]:
                        errors.append(f"download {name} sha256 mismatch")
                        asset_err = True
                        break
                    print(f"[download] {name} ({size} B, sha256={digest[:12]}...)")
                    assets.append((name, dst))
                if not asset_err and not assets:
                    errors.append(f"release {rel.get('tag_name')} has no downloadable assets; refusing to mutate mirrors")
                    asset_err = True
                if not asset_err:
                    # Recheck GitHub latest right before promoting to avoid stale-run rollback.
                    if update_latest:
                        update_latest = _confirm_is_latest()
                    if gl_tok:
                        try:
                            sync_release_gitlab(args.org, args.repo, rel, assets, gl_tok, update_latest)
                        except Exception as exc:
                            errors.append(redact_secrets(f"gitlab release: {exc}", [gl_tok, cnb_tok]))
                    if cnb_tok:
                        try:
                            sync_release_cnb(args.org, args.repo, rel, assets, cnb_tok, update_latest)
                        except Exception as exc:
                            errors.append(redact_secrets(f"cnb release: {exc}", [gl_tok, cnb_tok]))

    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

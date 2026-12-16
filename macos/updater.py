#!/usr/bin/env python3
"""macOS 端统一更新识别与 8MB 载荷包热更新器（纯 Python 3 标准库）。"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_REPO = "yys9253462-gif/claude-ag-zh"
DEFAULT_MANIFEST_URL = f"https://github.com/{DEFAULT_REPO}/releases/latest/download/update-manifest.json"
MAX_MANIFEST_BYTES = 256 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
MAX_UNZIPPED_BYTES = 160 * 1024 * 1024
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SEMVER_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)")

REQUIRED_MACOS_PAYLOAD_FILES = (
    "scripts/patch_claude_zh_cn.py",
    "scripts/patch_antigravity_macos.py",
    "resources/frontend-zh-CN.json",
    "resources/desktop-zh-CN.json",
    "resources/frontend-hardcoded-zh-CN.json",
    "resources/antigravity/dom-translator.js",
    "resources/antigravity/menu-translator.js",
    "resources/antigravity/swarm-translator.js",
    "resources/antigravity/swarm-redirects-hook.js",
)


def parse_version(raw: str | None) -> tuple[int, int, int] | None:
    if not raw or not isinstance(raw, str):
        return None
    m = SEMVER_RE.match(raw.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def normalize_version(raw: str | None) -> str | None:
    p = parse_version(raw)
    return f"{p[0]}.{p[1]}.{p[2]}" if p else None


def compare_version(a: str | None, b: str | None) -> int:
    pa = parse_version(a) or (0, 0, 0)
    pb = parse_version(b) or (0, 0, 0)
    return (pa > pb) - (pa < pb)


def is_trusted_github_host(host: str) -> bool:
    h = (host or "").lower()
    return (
        h == "github.com"
        or h == "raw.githubusercontent.com"
        or h == "objects.githubusercontent.com"
        or h == "release-assets.githubusercontent.com"
        or h.endswith(".githubusercontent.com")
    )


def is_loopback_host(host: str) -> bool:
    h = (host or "").lower()
    return h in ("127.0.0.1", "localhost", "::1")


def validate_manifest_url(raw_url: str, is_custom: bool) -> urllib.parse.ParseResult:
    u = urllib.parse.urlparse(raw_url)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise ValueError("更新清单地址格式无效。")
    if is_custom:
        if u.scheme == "https" or (u.scheme == "http" and is_loopback_host(u.hostname)):
            return u
        raise ValueError("自定义更新源仅允许 HTTPS 地址或本机回环测试地址。")
    if u.scheme != "https" or not is_trusted_github_host(u.hostname):
        raise ValueError("默认更新源仅允许受信任的 HTTPS 地址。")
    return u


def validate_download_url(raw_url: str, manifest_u: urllib.parse.ParseResult, is_custom: bool) -> urllib.parse.ParseResult:
    u = urllib.parse.urlparse(raw_url)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise ValueError("下载地址格式无效。")
    if u.scheme == "https":
        if is_trusted_github_host(u.hostname):
            return u
        if is_custom and u.hostname.lower() == (manifest_u.hostname or "").lower():
            return u
        raise ValueError(f"拒绝从不受信任的域名下载：{u.hostname}")
    if (
        is_custom
        and u.scheme == "http"
        and is_loopback_host(u.hostname)
        and u.hostname.lower() == (manifest_u.hostname or "").lower()
    ):
        return u
    raise ValueError("载荷包下载地址必须使用受信任的 HTTPS 协议。")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, manifest_u: urllib.parse.ParseResult, is_custom: bool) -> None:
        super().__init__()
        self.manifest_u = manifest_u
        self.is_custom = is_custom

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_download_url(resolved, self.manifest_u, self.is_custom)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def fetch_bytes(url: str, manifest_u: urllib.parse.ParseResult, is_custom: bool, max_bytes: int, timeout: float) -> bytes:
    handlers = [_SafeRedirectHandler(manifest_u, is_custom)]
    if is_loopback_host(urllib.parse.urlparse(url).hostname or ""):
        handlers.insert(0, urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "claude-ag-zh-macos-updater/1"})
    with opener.open(req, timeout=timeout) as resp:
        cl = resp.headers.get("Content-Length")
        if cl and int(cl) > max_bytes:
            raise ValueError("远端响应体积超出安全上限。")
        chunks = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("远端响应体积超出安全上限。")
            chunks.append(chunk)
        return b"".join(chunks)


def has_complete_payload(directory: Path) -> bool:
    if not directory.is_dir() or not (directory / ".complete").is_file():
        return False
    for rel in REQUIRED_MACOS_PAYLOAD_FILES:
        if not (directory / rel).is_file():
            return False
    return True


def extract_zip_safely(zip_path: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    total_unzipped = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            raw = info.filename.replace("\\", "/")
            if not raw:
                continue
            if raw.startswith("/") or ":" in raw or ".." in raw.split("/"):
                raise ValueError(f"检测到不安全的压缩包路径：{info.filename}")
            target = (dest_resolved / raw).resolve()
            try:
                target.relative_to(dest_resolved)
            except ValueError as exc:
                raise ValueError(f"检测到压缩包路径穿越攻击：{info.filename}") from exc
            if raw.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            # 拒绝符号链接条目
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise ValueError(f"拒绝解压包含符号链接的压缩包条目：{info.filename}")
            data = zf.read(info)
            total_unzipped += len(data)
            if total_unzipped > MAX_UNZIPPED_BYTES:
                raise ValueError("压缩包解压总大小超出安全上限。")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)


def default_updates_dir() -> Path:
    env_dir = os.environ.get("CLAUDE_ZH_UPDATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).resolve()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "ClaudeDesktop-ZH-CN" / "updates"
    return Path.home() / ".local" / "share" / "claude-desktop-zh-cn" / "updates"


def read_shell_version(bundled_root: Path, override: str = "") -> str:
    if override:
        v = normalize_version(override)
        if v:
            return v
    env_v = os.environ.get("CLAUDE_ZH_SHELL_VERSION_OVERRIDE", "").strip()
    if env_v:
        v = normalize_version(env_v)
        if v:
            return v
    rel_json = bundled_root / "resources" / "release.json"
    if rel_json.is_file():
        try:
            meta = json.loads(rel_json.read_text(encoding="utf-8"))
            v = normalize_version(meta.get("release"))
            if v:
                return v
        except Exception:
            pass
    return "0.9.0"


def resolve_manifest_url(bundled_root: Path, override: str = "") -> tuple[str, bool]:
    if override:
        return (override.strip(), True)
    env_u = os.environ.get("CLAUDE_ZH_UPDATE_MANIFEST_URL", "").strip()
    if env_u:
        return (env_u, True)
    rel_json = bundled_root / "resources" / "release.json"
    if rel_json.is_file():
        try:
            meta = json.loads(rel_json.read_text(encoding="utf-8"))
            u = str(meta.get("manifest_url") or "").strip()
            if u:
                return (u, False)
        except Exception:
            pass
    return (DEFAULT_MANIFEST_URL, False)


def resolve_active_hot_update(bundled_root: Path, updates_dir: Path, shell_ver: str) -> dict | None:
    active_file = updates_dir / "active.json"
    if not active_file.is_file():
        return None
    try:
        rec = json.loads(active_file.read_text(encoding="utf-8"))
        norm_ver = normalize_version(rec.get("version"))
        if not norm_ver or compare_version(norm_ver, shell_ver) <= 0:
            return None
        candidate = (updates_dir / norm_ver).resolve()
        candidate.relative_to(updates_dir.resolve())
        if not has_complete_payload(candidate):
            return None
        return {"version": norm_ver, "root": str(candidate), "sha256": rec.get("sha256", "")}
    except Exception:
        return None


def check_update(bundled_root: Path, updates_dir: Path, manifest_url_override: str = "", shell_ver_override: str = "") -> dict:
    shell_ver = read_shell_version(bundled_root, shell_ver_override)
    active = resolve_active_hot_update(bundled_root, updates_dir, shell_ver)
    effective_ver = active["version"] if active else shell_ver
    hot_updated = active is not None
    raw_url, is_custom = resolve_manifest_url(bundled_root, manifest_url_override)
    try:
        manifest_u = validate_manifest_url(raw_url, is_custom)
        raw = fetch_bytes(manifest_u.geturl(), manifest_u, is_custom, MAX_MANIFEST_BYTES, timeout=8.0)
        manifest = json.loads(raw.decode("utf-8"))
        if manifest.get("schema_version") != 1:
            raise ValueError(f"不支持的更新清单格式版本：{manifest.get('schema_version')}")
        latest_ver = normalize_version(manifest.get("version"))
        if not latest_ver:
            raise ValueError("更新清单中的版本号无效。")
        min_shell = normalize_version(manifest.get("min_shell_version")) or latest_ver
        notes = [n for n in (manifest.get("notes") or []) if isinstance(n, str)]
        payload = manifest.get("payload") or {}
        payload_size = int(payload.get("size") or 0)
        release_url = manifest.get("release_url") or f"https://github.com/{DEFAULT_REPO}/releases/latest"

        if compare_version(latest_ver, effective_ver) <= 0:
            return {
                "status": "up_to_date",
                "shell_version": shell_ver,
                "effective_version": effective_ver,
                "hot_updated": hot_updated,
                "latest_version": latest_ver,
                "min_shell_version": min_shell,
                "release_url": release_url,
                "payload_size": payload_size,
                "notes": notes,
                "message": f"当前已是最新版本（v{effective_ver}）。",
                "_manifest": manifest,
            }
        if compare_version(min_shell, shell_ver) > 0 or not payload.get("url"):
            return {
                "status": "shell_update_required",
                "shell_version": shell_ver,
                "effective_version": effective_ver,
                "hot_updated": hot_updated,
                "latest_version": latest_ver,
                "min_shell_version": min_shell,
                "release_url": release_url,
                "payload_size": payload_size,
                "notes": notes,
                "message": f"发现新版主程序 v{latest_ver}（外壳升级，需下载新版 .dmg 或 .zip）。",
                "_manifest": manifest,
            }
        size_mb = f"{payload_size / 1024 / 1024:.1f} MB" if payload_size > 0 else "约 8 MB"
        return {
            "status": "hot_update_available",
            "shell_version": shell_ver,
            "effective_version": effective_ver,
            "hot_updated": hot_updated,
            "latest_version": latest_ver,
            "min_shell_version": min_shell,
            "release_url": release_url,
            "payload_size": payload_size,
            "notes": notes,
            "message": f"发现新版本 v{latest_ver}（载荷包 {size_mb}，支持一键热更新）。",
            "_manifest": manifest,
        }
    except Exception as exc:
        return {
            "status": "error",
            "shell_version": shell_ver,
            "effective_version": effective_ver,
            "hot_updated": hot_updated,
            "latest_version": None,
            "min_shell_version": None,
            "release_url": None,
            "payload_size": 0,
            "notes": [],
            "message": f"未能连接更新源：{exc}",
        }


def apply_hot_update(bundled_root: Path, updates_dir: Path, manifest_url_override: str = "", shell_ver_override: str = "") -> dict:
    checked = check_update(bundled_root, updates_dir, manifest_url_override, shell_ver_override)
    if checked["status"] == "up_to_date":
        return {"ok": True, "already_latest": True, "version": checked["effective_version"], "message": checked["message"]}
    if checked["status"] != "hot_update_available" or "_manifest" not in checked:
        raise RuntimeError(checked["message"])

    manifest = checked["_manifest"]
    target_ver = normalize_version(manifest["version"])
    payload = manifest["payload"]
    expected_sha = str(payload.get("sha256") or "").strip().lower()
    if not SHA256_RE.match(expected_sha):
        raise ValueError("更新清单中的 SHA-256 校验和格式非法。")

    raw_url, is_custom = resolve_manifest_url(bundled_root, manifest_url_override)
    manifest_u = validate_manifest_url(raw_url, is_custom)
    dl_u = validate_download_url(str(payload["url"]), manifest_u, is_custom)

    updates_dir.mkdir(parents=True, exist_ok=True)
    token = uuid.uuid4().hex
    part_path = updates_dir / f"payload-{target_ver}-{token}.part"
    staging_dir = updates_dir / f"{target_ver}.tmp-{token}"
    final_dir = updates_dir / target_ver

    try:
        data = fetch_bytes(dl_u.geturl(), manifest_u, is_custom, MAX_PAYLOAD_BYTES, timeout=180.0)
        if payload.get("size") and len(data) != int(payload["size"]):
            raise ValueError(f"文件字节数不匹配：期望 {payload['size']} 字节，实际 {len(data)} 字节。")
        actual_sha = hashlib.sha256(data).hexdigest()
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise ValueError("SHA-256 校验失败（远端包可能已损坏或被篡改）。")

        part_path.write_bytes(data)
        extract_zip_safely(part_path, staging_dir)
        (staging_dir / ".complete").write_text(actual_sha, encoding="utf-8")
        if not has_complete_payload(staging_dir):
            raise ValueError("热更新包缺少必备核心脚本或中文词库文件，已取消应用。")

        if final_dir.exists():
            old_dir = updates_dir / f"{target_ver}.old-{token}"
            final_dir.rename(old_dir)
            shutil.rmtree(old_dir, ignore_errors=True)
        staging_dir.rename(final_dir)

        active_rec = {
            "version": target_ver,
            "sha256": actual_sha,
            "shell_version": checked["shell_version"],
            "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        active_tmp = updates_dir / f"active.json.tmp-{token}"
        active_tmp.write_bytes((json.dumps(active_rec, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        active_tmp.replace(updates_dir / "active.json")

        for child in updates_dir.iterdir():
            if child.is_dir() and child.name != target_ver and ".tmp-" not in child.name:
                shutil.rmtree(child, ignore_errors=True)

        return {
            "ok": True,
            "version": target_ver,
            "sha256": actual_sha,
            "payload_root": str(final_dir),
            "message": f"已成功热更新至 v{target_ver} 并即时生效。",
        }
    finally:
        if part_path.exists():
            try:
                part_path.unlink()
            except Exception:
                pass
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="macOS 端在线更新识别与载荷包热更新")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true", help="检查最新版本")
    group.add_argument("--apply", action="store_true", help="下载并应用最新热更新载荷包")
    group.add_argument("--resolve-root", action="store_true", help="输出当前应使用的生效载荷目录")
    parser.add_argument("--bundled-root", default=str(Path(__file__).resolve().parent.parent), help="内置资源根目录")
    parser.add_argument("--updates-dir", default="", help="可选：自定义热更新缓存目录")
    parser.add_argument("--manifest-url", default="", help="可选：自定义更新清单地址")
    parser.add_argument("--shell-version", default="", help="可选：覆盖内置外壳版本号")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出")
    args = parser.parse_args()

    bundled = Path(args.bundled_root).resolve()
    u_dir = Path(args.updates_dir).resolve() if args.updates_dir else default_updates_dir()

    if args.resolve_root:
        shell_ver = read_shell_version(bundled, args.shell_version)
        active = resolve_active_hot_update(bundled, u_dir, shell_ver)
        print(active["root"] if active else str(bundled))
        return 0

    if args.check:
        res = check_update(bundled, u_dir, args.manifest_url, args.shell_version)
        res.pop("_manifest", None)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print(res["message"])
        return 1 if res["status"] == "error" else 0

    try:
        applied = apply_hot_update(bundled, u_dir, args.manifest_url, args.shell_version)
        if args.json:
            print(json.dumps(applied, ensure_ascii=False))
        else:
            print(applied["message"])
        return 0
    except Exception as exc:
        err = {"ok": False, "error": str(exc)}
        if args.json:
            print(json.dumps(err, ensure_ascii=False))
        else:
            print(f"更新失败：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

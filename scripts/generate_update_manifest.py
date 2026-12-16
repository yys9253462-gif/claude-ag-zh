#!/usr/bin/env python3
"""生成统一更新清单 update-manifest.json（供视窗独立版、本地网页端与苹果端共同读取）。"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_REPO = "yys9253462-gif/claude-ag-zh"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_version(raw: str) -> str:
    v = raw.strip()
    if v.startswith(("v", "V")):
        v = v[1:]
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", v):
        raise ValueError(f"版本号格式不合法: {raw!r}")
    return v


def extract_changelog_notes(changelog_path: Path, version: str, max_items: int = 5) -> list[str]:
    if not changelog_path.is_file():
        return []
    text = changelog_path.read_text(encoding="utf-8", errors="replace")
    heading_re = re.compile(rf"^##\s+v?{re.escape(version)}\b.*$", re.MULTILINE)
    m = heading_re.search(text)
    if not m:
        return []
    rest = text[m.end():]
    next_h = re.search(r"^##\s+", rest, re.MULTILINE)
    section = rest[:next_h.start()] if next_h else rest
    notes: list[str] = []
    for line in section.splitlines():
        s = line.strip()
        if not s.startswith("- "):
            continue
        item = re.sub(r"\*\*([^*]+)\*\*", r"\1", s[2:].strip())
        item = re.sub(r"`([^`]+)`", r"\1", item)
        if item:
            notes.append(item[:160])
        if len(notes) >= max_items:
            break
    return notes


def build_manifest(
    *,
    version: str,
    tag: str,
    repo: str,
    payload_path: Path,
    min_shell_version: str,
    exe_path: Path | None = None,
    dmg_path: Path | None = None,
    notes: list[str] | None = None,
    published_at: str | None = None,
    download_base_url: str | None = None,
) -> dict:
    ver = normalize_version(version)
    min_shell = normalize_version(min_shell_version)
    clean_tag = tag.strip() or f"v{ver}"
    if not payload_path.is_file():
        raise FileNotFoundError(f"未找到载荷包: {payload_path}")

    base = (download_base_url or f"https://github.com/{repo}/releases/download/{clean_tag}").rstrip("/")
    release_url = f"https://github.com/{repo}/releases/tag/{clean_tag}"

    manifest: dict = {
        "schema_version": 1,
        "repo": repo,
        "version": ver,
        "tag": clean_tag,
        "published_at": published_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "min_shell_version": min_shell,
        "release_url": release_url,
        "notes": [n for n in (notes or []) if isinstance(n, str) and n.strip()],
        "payload": {
            "filename": payload_path.name,
            "url": f"{base}/{payload_path.name}",
            "sha256": sha256_file(payload_path),
            "size": payload_path.stat().st_size,
        },
    }
    if exe_path is not None and exe_path.is_file():
        manifest["windows_exe"] = {
            "filename": exe_path.name,
            "url": f"{base}/{exe_path.name}",
            "sha256": sha256_file(exe_path),
            "size": exe_path.stat().st_size,
        }
    if dmg_path is not None and dmg_path.is_file():
        manifest["macos_dmg"] = {
            "filename": dmg_path.name,
            "url": f"{base}/{dmg_path.name}",
            "sha256": sha256_file(dmg_path),
            "size": dmg_path.stat().st_size,
        }
    return manifest


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="生成统一更新清单 update-manifest.json")
    parser.add_argument("--version", required=True, help="发布版本号（如 0.10.0）")
    parser.add_argument("--tag", default="", help="发行版标签（默认 v<version>）")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="仓库标识（owner/repo）")
    parser.add_argument("--min-shell-version", default="", help="最低兼容外壳版本（默认等于 version）")
    parser.add_argument("--payload", required=True, help="热更新载荷包 payload.zip 路径")
    parser.add_argument("--exe", default="", help="可选：视窗独立单文件 .exe 路径")
    parser.add_argument("--dmg", default="", help="可选：苹果原生 .dmg 镜像路径")
    parser.add_argument("--changelog", default="", help="可选：CHANGELOG.md 路径用于自动提取摘要")
    parser.add_argument("--note", action="append", default=[], help="手动追加更新摘要（可重复传入）")
    parser.add_argument("--download-base-url", default="", help="可选：覆盖附件下载基址（测试或镜像用）")
    parser.add_argument("--output", required=True, help="输出 update-manifest.json 路径")
    args = parser.parse_args()

    ver = normalize_version(args.version)
    tag = args.tag or f"v{ver}"
    min_shell = args.min_shell_version or ver
    notes = list(args.note)
    if not notes and args.changelog:
        notes = extract_changelog_notes(Path(args.changelog), ver)

    manifest = build_manifest(
        version=ver,
        tag=tag,
        repo=args.repo,
        payload_path=Path(args.payload),
        min_shell_version=min_shell,
        exe_path=Path(args.exe) if args.exe else None,
        dmg_path=Path(args.dmg) if args.dmg else None,
        notes=notes,
        download_base_url=args.download_base_url or None,
    )
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(f"MANIFEST_OK: {out} (version={ver}, payload_sha256={manifest['payload']['sha256'][:16]}..., size={manifest['payload']['size']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

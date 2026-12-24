#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
One-click zh-CN patcher for Claude Desktop on macOS.

What it does:
1. Copies /Applications/Claude.app to a temporary working app.
2. Adds zh-CN to Claude Desktop's language whitelist.
3. Installs Chinese desktop-shell and frontend i18n resources.
4. Sets the current user's Claude config locale to zh-CN.
5. Moves the original app to a timestamped backup and installs the patched app.

Run from this folder:
    sudo /usr/bin/python3 scripts/patch_claude_zh_cn.py --user-home "$HOME"
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import struct
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


APP_DEFAULT = Path("/Applications/Claude.app")
ROOT = Path(__file__).resolve().parent.parent
RESOURCES = ROOT / "resources"
BACKUP_GLOB = "Claude.backup-before-zh-CN-*.app"

APP_ASAR_REL = Path("Contents/Resources/app.asar")
ELECTRON_FRAMEWORK_REL = Path("Contents/Frameworks/Electron Framework.framework/Versions/A/Electron Framework")
# Electron 37+ 在 macOS 的 Electron Framework 里预埋字典摘要槽位（sentinel + used + version + SHA256），
# 运行时用它校验整个 ElectronAsarIntegrity 字典未被篡改；改动字典后必须同步更新该槽位。
INTEGRITY_DIGEST_SENTINEL = b"AGbevlPCksUGKNL8TSn7wGmJEuJsXb2A"
# Claude 4.29 起前端整体打包为 ion-dist.asar；更早版本是 ion-dist 目录。
FRONTEND_ASAR_REL = Path("Contents/Resources/ion-dist.asar")
FRONTEND_DIR_REL = Path("Contents/Resources/ion-dist")
FRONTEND_I18N_REL = FRONTEND_DIR_REL / "i18n"
FRONTEND_ASSETS_REL = FRONTEND_DIR_REL / "assets/v1"
FRONTEND_PROBE_NEEDLE = '"en-US","de-DE","fr-FR","ko-KR","ja-JP"'
DESKTOP_RESOURCES_REL = Path("Contents/Resources")
ASAR_INTEGRITY_BLOCK_SIZE = 4 * 1024 * 1024
# 纯小写单词（hours、tokens、matches……）在打包后的 JS 里几乎都是对象键、枚举值或
# 状态值，而不是可见文案；静态替换会改坏程序逻辑（例如用量图表按 "tokens" 取指标，
# 被改成 "令牌" 后读 undefined.daily 使会话页整页崩溃）。这类词条只走在线 DOM 翻译。
STRUCTURAL_JS_IDENTIFIER_RE = re.compile(r"[a-z][A-Za-z0-9_]*")
# 结构性字面量跳过列表：兼作图标名、按键映射、事件后缀、枚举值或核心标识符的高危单词（#193, #204, #205, #206）。
# 这些短词在前端 bundle 中几乎都承担程序逻辑（图标字形查询、按键事件处理、动画状态、无障碍节点判断等），
# 真正的可见文案全部由官方 i18n（React Intl defaultMessage）映射翻译，静态替换只会破坏运行时。
STRUCTURAL_JS_LITERAL_REPLACEMENTS = {
    '"Search"',
    "Search",
    '"Add"',
    "Add",
    '"Copy"',
    "Copy",
    '"Check"',
    "Check",
    '"Tasks"',
    "Tasks",
    '"Settings"',
    "Settings",
    '"Command"',
    "Command",
    '"Cancel"',
    "Cancel",
    '"Sort"',
    "Sort",
    '"Voice"',
    "Voice",
    '"Default"',
    "Default",
    '"Arguments"',
    "Arguments",
    '"Normal"',
    "Normal",
    '"All"',
    "All",
    '"Application"',
    "Application",
    '"Medium"',
    "Medium",
    '"Motion"',
    "Motion",
    '"Thinking"',
    "Thinking",
    '"Verbose"',
    "Verbose",
}
# 结构上下文保护：除 KEY:"X" 直接形式外，还需覆盖压缩代码里同样把值当图标名/枚举名
# 使用的写法（缺一不可，否则字符串被译成中文后按名查图标表失败，按钮渲染成空白方块）：
#   icon:i="Add"            解构默认值
#   icon:f?"Add":void 0     三元第一分支（条件可含 ===、void 0 等，如 icon:t===void 0?）
#   icon:d?"Check":"Copy"   三元第二分支（允许嵌套链 icon:a?"B":c?"Check":"Copy"）
#   icon:e.length===0?"A":"B"  复杂条件
#   icon:c}=e;h=c===void 0?"Add":c  解构别名默认值与空值合并（#204）
# 键名用 [\w$-]*[Ii]con(?:Name)? 覆盖 Icon、primaryActionCompactIcon、openIcon、
# triggerIcon 等大小写与复合形态。条件原子排除 ? : , ; { } 与引号（引号仅允许成对的
# 短字符串），避免吞掉后续属性导致紧跟其后的 title:"X" 等正常文案被误保护。
_STRUCTURAL_COND = (
    r"(?:(?:[^?:\"'`,;{}]|\"[^\"]{0,60}\"|'[^']{0,60}'|`[^`]{0,60}`){1,120}?)"
)
_STRUCTURAL_QUOTED = r"(?:\"[^\"]{0,80}\"|'[^']{0,80}'|`[^`]{0,80}`)"
STRUCTURAL_JS_LITERAL_CONTEXT_RE = re.compile(
    r"(?<![A-Za-z0-9_$-])"
    r"(?:as|component|displayName|glyph|[\w$-]*[Ii]con(?:Name)?|name|role|type)"
    r"\s*[:=]\s*"
    r"(?:(?:"
    + _STRUCTURAL_COND
    + r"\?\??\s*"
    + _STRUCTURAL_QUOTED
    + r"\s*:\s*)*)"
    r"(?:"
    + _STRUCTURAL_COND
    + r"(?:\?\??)?\s*)?(?:=\s*)?$"
)
STRUCTURAL_JS_ALIAS_CONTEXT_RE = re.compile(
    r"(?<![A-Za-z0-9_$-])[\w$-]*[Ii]con(?:Name)?\s*:\s*(?P<alias>[A-Za-z0-9_$]+)\b"
    r".*?"
    r"(?:=\s*(?P=alias)\s*===\s*void 0\s*\?\s*"
    r"|=\s*(?P=alias)\s*!==\s*void 0\s*\?\s*(?P=alias)\s*:\s*"
    r"|(?<![A-Za-z0-9_$-])(?P=alias)\s*\?\?\s*)$"
)


def log(message: str) -> None:
    print(message, flush=True)


def elapsed_since(start: float) -> str:
    return f"{time.perf_counter() - start:.1f}s"

LANG_LIST_RE = re.compile(
    r'\["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"(?:(?:,"zh-CN")|(?:,"zh-TW")|(?:,"zh-HK"))*\]'
)
BASE_LANGUAGE_LIST = '["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"'


def get_language_config(lang_code: str) -> dict[str, Any]:
    """Return file paths and settings for the given language code."""
    return {
        "lang_code": lang_code,
        "frontend_translation": RESOURCES / f"frontend-{lang_code}.json",
        "frontend_hardcoded": RESOURCES / f"frontend-hardcoded-{lang_code}.json",
        "desktop_translation": RESOURCES / f"desktop-{lang_code}.json",
        "localizable_strings": RESOURCES / f"Localizable-{lang_code}.strings" if (RESOURCES / f"Localizable-{lang_code}.strings").exists() else RESOURCES / "Localizable.strings",
        "statsig_translation": RESOURCES / f"statsig-{lang_code}.json",
        "frame_types_translation": RESOURCES / f"frame-types-{lang_code}.json",
        "label": {
            "zh-CN": "简体中文",
            "zh-TW": "繁體中文（台灣）",
            "zh-HK": "繁體中文（香港）",
        }.get(lang_code, lang_code),
    }


def run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=check)


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def require_file(path: Path) -> None:
    if not path.exists():
        raise SystemExit(f"Missing required file: {path}")


def read_entitlements(path: Path) -> str:
    return run(["codesign", "-d", "--entitlements", "-", str(path)], check=False).stdout


def load_entitlements(path: Path) -> dict[str, Any]:
    result = subprocess.run(
        ["codesign", "-d", "--entitlements", ":-", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    stdout = result.stdout.rstrip(b"\x00")
    if result.returncode != 0 or not stdout.strip():
        return {}
    try:
        data = plistlib.loads(stdout)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def require_virtualization_entitlement(app: Path) -> None:
    entitlements = read_entitlements(app)
    if "com.apple.security.virtualization" not in entitlements:
        raise SystemExit(
            "Claude.app does not have the required virtualization entitlement. "
            "Restore or reinstall the official Claude.app first, then run this patcher again."
        )


def quit_claude() -> None:
    run(["osascript", "-e", 'tell application "Claude" to quit'], check=False)


def copy_app(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    start = time.perf_counter()
    log(f"Copying app to temporary workspace: {dst}")
    run(["ditto", str(src), str(dst)])
    log(f"Copied app to temporary workspace in {elapsed_since(start)}")


def find_frontend_assets_dir(app: Path) -> Path | None:
    """Locate the frontend JS bundle directory under the app.

    已知布局（Claude 2.x 至 2.31226.1）是 Contents/Resources/ion-dist/assets/v1；
    新版本若改名或换层级，则在 ion-dist 下递归查找：优先返回命中语言白名单锚点
    的目录（前端主 bundle），其次含 index-*.js 的目录，避免误选 worker 等辅助
    JS 目录（issue #196 同类风险的 Mac 侧防线）。
    """
    known = app / FRONTEND_ASSETS_REL
    if any(known.glob("*.js")):
        return known

    ion_dist = app / "Contents/Resources/ion-dist"
    if not ion_dist.is_dir():
        return None

    needle_hits: list[Path] = []
    index_dirs: list[Path] = []
    for js_path in sorted(ion_dist.rglob("*.js")):
        if not js_path.is_file():
            continue
        if js_path.name.startswith("index-") and js_path.parent not in index_dirs:
            index_dirs.append(js_path.parent)
        if js_path.parent not in needle_hits:
            try:
                if FRONTEND_PROBE_NEEDLE in js_path.read_text(encoding="utf-8"):
                    needle_hits.append(js_path.parent)
            except (OSError, UnicodeDecodeError):
                continue

    if needle_hits:
        return needle_hits[0]
    if index_dirs:
        return index_dirs[0]
    return None


def patch_language_whitelist(app: Path, lang_code: str) -> Path:
    assets_dir = find_frontend_assets_dir(app)
    if assets_dir is None:
        raise SystemExit(
            f"Cannot find frontend JS bundle under {app / 'Contents/Resources/ion-dist'} "
            f"(looked for {FRONTEND_ASSETS_REL} and any index bundle with the language whitelist)"
        )
    candidates = sorted(assets_dir.glob("*.js"))

    replacement = f'{BASE_LANGUAGE_LIST},"{lang_code}"]'

    patched_files: list[Path] = []
    for path in candidates:
        text = path.read_text(encoding="utf-8")
        if LANG_LIST_RE.search(text):
            # Claude 2.9939.2 起有多份语言白名单（导航语言解析与语言可用性校验各一份），
            # 必须全部补上，漏一份该路径就会把 zh 回退成 en-US。4.16336 起这两份被拆进
            # 不同 chunk（shared-123 与 shared-62），不能只补第一个命中的文件。
            # 正则会吞掉已存在的 zh 项，重复运行是幂等的。
            patched, occurrences = LANG_LIST_RE.subn(replacement, text)
            path.write_text(patched, encoding="utf-8")
            patched_files.append(path)
            print(f"Patched language whitelist: {path.name} ({occurrences} occurrence(s))")

    if not patched_files:
        raise SystemExit("Could not patch language whitelist. Claude's bundle format may have changed.")
    return patched_files[0]


_INDEX_I18N_CATALOGS_META_RE = re.compile(
    r"""<meta\b[^>]*\bname\s*=\s*(["'])i18n-catalogs\1[^>]*>""",
    re.IGNORECASE,
)
_INDEX_I18N_CATALOGS_ATTR_RE = re.compile(
    r"""(\bdata-i18n-catalogs\s*=\s*)(["'])([^"']*)\2""",
    re.IGNORECASE,
)
_STATIC_LOCALE_CORE_TABLE_RE = re.compile(
    r'("id-ID":\{name:"Indonesian \(Indonesia\)",localName:"Indonesia \(Indonesia\)"\})'
    r'(?:,"zh-(?:CN|TW|HK)":\{name:"[^"]*",localName:"[^"]*"\})*(\})'
)
_STATIC_LOCALE_EXTENDED_TABLE_RE = re.compile(
    r'("zh-Hant":\{name:"Chinese \(Traditional\)",localName:"(?:\\u4E2D\\u6587\\uFF08\\u7E41\\u9AD4\\uFF09|中文（繁體）)"\})'
    r'(?:,"zh-(?:CN|TW|HK)":\{name:"[^"]*",localName:"[^"]*"\})*(\})'
)
_STATIC_LOCALE_ZH_ENTRIES = (
    ',"zh-CN":{name:"Chinese (Simplified)",localName:"简体中文"}'
    ',"zh-TW":{name:"Chinese (Traditional, Taiwan)",localName:"繁體中文（台灣）"}'
    ',"zh-HK":{name:"Chinese (Traditional, Hong Kong)",localName:"繁體中文（香港）"}'
)


def patch_index_html_i18n_text(
    html_text: str,
    lang_code: str,
    base_hash12: str | None = None,
    dynamic_hash12: str | None = None,
) -> tuple[str, int, bool]:
    """幂等修补 ion-dist/index.html 中的语言白名单数组与 <meta name="i18n-catalogs"> 短哈希索引。"""
    if not html_text or not lang_code:
        return html_text, 0, False
    cur = html_text
    wl_changed = 0
    replacement = f'{BASE_LANGUAGE_LIST},"{lang_code}"]'
    if FRONTEND_PROBE_NEEDLE in cur and LANG_LIST_RE.search(cur):
        def _rep_wl(m: re.Match[str]) -> str:
            nonlocal wl_changed
            if m.group(0) != replacement:
                wl_changed += 1
            return replacement
        cur = LANG_LIST_RE.sub(_rep_wl, cur)

    catalogs_changed = False
    if base_hash12 and _INDEX_I18N_CATALOGS_META_RE.search(cur):
        entry_token = f"{lang_code}:{base_hash12}.{dynamic_hash12}" if dynamic_hash12 else f"{lang_code}:{base_hash12}"
        before = cur

        def _rep_attr(m: re.Match[str]) -> str:
            items = []
            for raw in m.group(3).split(","):
                part = raw.strip()
                if not part:
                    continue
                code = part.split(":", 1)[0]
                if code.lower() in {"zh-cn", "zh-tw", "zh-hk"}:
                    continue
                items.append(part)
            items.append(entry_token)
            return f"{m.group(1)}{m.group(2)}{','.join(items)}{m.group(2)}"

        cur = _INDEX_I18N_CATALOGS_META_RE.sub(
            lambda mm: _INDEX_I18N_CATALOGS_ATTR_RE.sub(_rep_attr, mm.group(0), count=1),
            cur,
            count=1,
        )
        catalogs_changed = cur != before
    return cur, wl_changed, catalogs_changed


def patch_index_html_i18n(app: Path, lang_code: str) -> bool:
    """修补 ion-dist/index.html 的语言白名单数组与 i18n-catalogs 12+12 位短哈希索引。"""
    frontend_root = app / FRONTEND_DIR_REL
    index_html = frontend_root / "index.html"
    if not index_html.is_file():
        return False
    base_file = frontend_root / "i18n" / f"{lang_code}.json"
    dyn_file = frontend_root / "i18n" / "dynamic" / f"{lang_code}.json"
    base_hash12 = hashlib.sha256(base_file.read_bytes()).hexdigest()[:12] if base_file.is_file() else None
    dyn_hash12 = hashlib.sha256(dyn_file.read_bytes()).hexdigest()[:12] if dyn_file.is_file() else None
    orig = index_html.read_text(encoding="utf-8")
    patched, wl_changed, cat_changed = patch_index_html_i18n_text(orig, lang_code, base_hash12, dyn_hash12)
    if patched != orig:
        index_html.write_bytes(patched.encode("utf-8"))
        print(f"Patched index.html i18n (whitelist={wl_changed}, catalogs={cat_changed})")
        return True
    return False


def patch_ion_standalone_html_titles(app: Path, lang_code: str) -> int:
    """幂等汉化 ion-dist 独立壳层页纯静态标题（frame-connect.html / frame-manage.html）。"""
    frontend_root = app / FRONTEND_DIR_REL
    rules = {
        "frame-connect.html": (
            r"<title>(?:Connect|连接|連線|連接)</title>",
            {"zh-CN": "连接", "zh-TW": "連線", "zh-HK": "連接"}.get(lang_code, "连接"),
        ),
        "frame-manage.html": (
            r"<title>(?:Share|共享|共用|分享)</title>",
            {"zh-CN": "共享", "zh-TW": "共用", "zh-HK": "分享"}.get(lang_code, "共享"),
        ),
    }
    changed = 0
    for name, (pat, title) in rules.items():
        path = frontend_root / name
        if not path.is_file():
            continue
        orig = path.read_text(encoding="utf-8")
        updated = re.sub(pat, f"<title>{title}</title>", orig)
        if updated != orig:
            path.write_bytes(updated.encode("utf-8"))
            changed += 1
    return changed


def patch_static_locale_tables_text(text: str) -> tuple[str, bool, bool]:
    """幂等向 19.x 静态语言显示名表（cv 核心表与 Yr 扩展表）注入中文三语名称。"""
    if not text:
        return text, False, False
    cur = text
    matched = False
    if "Indonesian (Indonesia)" in cur and _STATIC_LOCALE_CORE_TABLE_RE.search(cur):
        matched = True
        cur = _STATIC_LOCALE_CORE_TABLE_RE.sub(lambda m: m.group(1) + _STATIC_LOCALE_ZH_ENTRIES + m.group(2), cur)
    if "Chinese (Traditional)" in cur and _STATIC_LOCALE_EXTENDED_TABLE_RE.search(cur):
        matched = True
        cur = _STATIC_LOCALE_EXTENDED_TABLE_RE.sub(lambda m: m.group(1) + _STATIC_LOCALE_ZH_ENTRIES + m.group(2), cur)
    return cur, matched, (cur != text)


def patch_language_display_names(app: Path) -> None:
    assets_dir = find_frontend_assets_dir(app)
    if assets_dir is None:
        raise SystemExit(
            f"Cannot find frontend JS bundle under {app / 'Contents/Resources/ion-dist'}"
        )
    candidates = sorted(assets_dir.glob("index-*.js"))
    if not candidates:
        raise SystemExit(f"Cannot find frontend index bundle in {assets_dir}")

    marker = "__claudeZhLabelPatch"
    patch = ';(()=>{const e=Intl.DisplayNames&&Intl.DisplayNames.prototype;if(!e||e.__claudeZhLabelPatch)return;const n=e.of;e.of=function(e){const t=String(e);return t==="zh-CN"?"简体中文":t==="zh-HK"?"繁體中文（香港）":t==="zh-TW"?"繁體中文（台灣）":n.call(this,e)},Object.defineProperty(e,"__claudeZhLabelPatch",{value:!0})})();'
    for path in candidates:
        text = path.read_text(encoding="utf-8")
        if marker in text:
            print(f"Language display names already patched: {path.name}")
            continue
        path.write_text(text + patch, encoding="utf-8")
        print(f"Patched language display names: {path.name}")

    # 19.x 静态语言名表（cv 11 语核心表与 Yr 45 语扩展表）同步注入中文三语名称
    for path in sorted(assets_dir.glob("*.js")):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "Indonesian (Indonesia)" not in text and "Chinese (Traditional)" not in text:
            continue
        updated, matched, changed = patch_static_locale_tables_text(text)
        if matched and changed:
            path.write_text(updated, encoding="utf-8")
            print(f"Patched static language display name table: {path.name}")


def load_frontend_hardcoded_replacements(lang_code: str) -> list[tuple[str, str]]:
    path = get_language_config(lang_code)["frontend_hardcoded"]
    require_file(path)
    data = load_json(path)
    if not isinstance(data, list):
        raise SystemExit(f"Unsupported hardcoded frontend replacement JSON shape: {path}")

    replacements: list[tuple[str, str]] = []
    for item in data:
        if not (
            isinstance(item, list)
            and len(item) == 2
            and isinstance(item[0], str)
            and isinstance(item[1], str)
        ):
            raise SystemExit(f"Invalid hardcoded frontend replacement entry in {path}: {item!r}")
        replacements.append((item[0], item[1]))
    return replacements


def is_plain_ui_text_replacement(source: str) -> bool:
    code_markers = ['"', "\\", "=", ";", "=>"]
    return "\n" not in source and not any(marker in source for marker in code_markers)


def is_structural_js_literal_context(text: str, literal_start: int) -> bool:
    prefix = text[max(0, literal_start - 160) : literal_start]
    if STRUCTURAL_JS_ALIAS_CONTEXT_RE.search(prefix) is not None:
        return True
    short_prefix = prefix[-96:] if len(prefix) > 96 else prefix
    return STRUCTURAL_JS_LITERAL_CONTEXT_RE.search(short_prefix) is not None


def replace_frontend_hardcoded_text(
    text: str,
    source: str,
    target: str,
    pattern: re.Pattern[str] | None = None,
) -> tuple[str, int]:
    if STRUCTURAL_JS_IDENTIFIER_RE.fullmatch(source) or source in STRUCTURAL_JS_LITERAL_REPLACEMENTS:
        return text, 0

    if not is_plain_ui_text_replacement(source):
        count = text.count(source)
        if count:
            text = text.replace(source, target)
        return text, count

    if pattern is None:
        pattern = re.compile(r'(?P<quote>["\'`])' + re.escape(source) + r"(?P=quote)")
    replacement_count = 0

    def replace_match(match: re.Match[str]) -> str:
        nonlocal replacement_count
        if is_structural_js_literal_context(text, match.start()):
            return match.group(0)
        replacement_count += 1
        quote = match.group("quote")
        return f"{quote}{target}{quote}"

    return pattern.sub(replace_match, text), replacement_count


_WORKER_RULES: list[tuple[str, str, "re.Pattern[str] | None"]] = []


def _prepare_hardcoded_rules(
    replacement_items: list[tuple[str, str]],
) -> list[tuple[str, str, "re.Pattern[str] | None"]]:
    return [
        (
            source,
            target,
            re.compile(r'(?P<quote>["\'`])' + re.escape(source) + r"(?P=quote)")
            if is_plain_ui_text_replacement(source)
            else None,
        )
        for source, target in replacement_items
        if not (
            STRUCTURAL_JS_IDENTIFIER_RE.fullmatch(source)
            or source in STRUCTURAL_JS_LITERAL_REPLACEMENTS
        )
    ]


def _init_patch_worker(replacement_items: list[tuple[str, str]]) -> None:
    global _WORKER_RULES
    _WORKER_RULES = _prepare_hardcoded_rules(replacement_items)


def _patch_frontend_file(path_str: str) -> tuple[bool, int]:
    path = Path(path_str)
    text = path.read_text(encoding="utf-8")
    # 任何替换（引号包裹或直接替换）都要求原文至少出现一次，粗筛可跳过绝大多数无命中文件。
    if not any(source in text for source, _, _ in _WORKER_RULES):
        return False, 0
    patched = text
    count = 0
    for source, target, pattern in _WORKER_RULES:
        patched, occurrences = replace_frontend_hardcoded_text(patched, source, target, pattern)
        if occurrences:
            count += occurrences
    if patched != text:
        path.write_text(patched, encoding="utf-8")
        return True, count
    return False, 0


def patch_hardcoded_frontend_strings(app: Path, lang_code: str) -> None:
    start = time.perf_counter()
    assets_dir = find_frontend_assets_dir(app)
    if assets_dir is None:
        raise SystemExit(
            f"Cannot find frontend JS bundle under {app / 'Contents/Resources/ion-dist'}"
        )
    replacement_items = sorted(
        load_frontend_hardcoded_replacements(lang_code),
        key=lambda item: len(item[0]),
        reverse=True,
    )
    js_files = sorted(assets_dir.glob("*.js"))
    total_files = len(js_files)

    log(
        "Scanning frontend JS for hardcoded strings: "
        f"{total_files} files, {len(replacement_items)} replacement rules"
    )

    patched_files = 0
    patched_strings = 0

    def report(index: int) -> None:
        if index % 50 == 0 or index == total_files:
            log(
                "  scanned "
                f"{index}/{total_files} JS files, "
                f"{patched_strings} replacements so far ({elapsed_since(start)})"
            )

    pool = None
    results = None
    workers = min(os.cpu_count() or 1, 12)
    if workers > 1 and total_files > 64:
        try:
            from concurrent.futures import ProcessPoolExecutor

            # 文件互相独立，可并行；大文件先派发以均衡各 worker 负载。
            # 子进程启动/任务提交可能因受限环境失败，整体回退单进程；
            # 而迭代结果阶段的工作异常仍会照常抛出终止安装。
            by_size = sorted(js_files, key=lambda p: p.stat().st_size, reverse=True)
            pool = ProcessPoolExecutor(
                max_workers=workers,
                initializer=_init_patch_worker,
                initargs=(replacement_items,),
            )
            results = pool.map(_patch_frontend_file, (str(p) for p in by_size), chunksize=1)
        except Exception as exc:
            log(f"Parallel scan unavailable ({type(exc).__name__}: {exc}); falling back to single process")
            if pool is not None:
                pool.shutdown(wait=False, cancel_futures=True)
            pool = None
            results = None

    if pool is not None and results is not None:
        try:
            for index, (file_patched, count) in enumerate(results, start=1):
                patched_files += int(file_patched)
                patched_strings += count
                report(index)
        finally:
            pool.shutdown()
    else:
        _init_patch_worker(replacement_items)
        for index, path in enumerate(js_files, start=1):
            file_patched, count = _patch_frontend_file(str(path))
            patched_files += int(file_patched)
            patched_strings += count
            report(index)

    log(
        "Patched hardcoded frontend strings: "
        f"{patched_strings} replacements in {patched_files} files ({elapsed_since(start)})"
    )


def load_slash_command_gloss_config(lang_code: str) -> tuple[dict[str, Any], dict[str, str]]:
    profile = load_json(RESOURCES / "slash-command-menu-patch.json")
    labels = load_json(RESOURCES / "slash-command-glosses.json")[lang_code]
    if not isinstance(labels, dict) or not labels or any(
        not re.fullmatch(r"[a-z][a-z0-9-]*", key)
        or not isinstance(value, str) or not value.strip()
        for key, value in labels.items()
    ):
        raise ValueError("Invalid slash command gloss catalog")
    return profile, labels


def _slash_anchor_specs(profile: dict[str, Any]) -> list[dict[str, str]]:
    """构造斜杠命令菜单的候选锚点列表（主锚点优先，随后按序回退 fallback_anchors）。"""
    specs: list[dict[str, str]] = []
    primary_rep = str(profile.get("replacement", ""))
    primary_anchor = profile.get("anchor_pattern")
    if isinstance(primary_anchor, str) and primary_anchor:
        primary_patched = profile.get("already_patched_pattern")
        specs.append(
            {
                "anchor_pattern": primary_anchor,
                "already_patched_pattern": (
                    primary_patched
                    if isinstance(primary_patched, str) and primary_patched
                    else primary_anchor.replace("children:", r"children:\[", 1)
                ),
                "replacement": primary_rep,
            }
        )
    fallbacks = profile.get("fallback_anchors")
    if isinstance(fallbacks, list):
        for item in fallbacks:
            if not isinstance(item, dict):
                continue
            ap = item.get("anchor_pattern")
            if not isinstance(ap, str) or not ap:
                continue
            app = item.get("already_patched_pattern")
            rep = item.get("replacement")
            specs.append(
                {
                    "anchor_pattern": ap,
                    "already_patched_pattern": (
                        app
                        if isinstance(app, str) and app
                        else ap.replace("children:", r"children:\[", 1)
                    ),
                    "replacement": rep if isinstance(rep, str) and rep else primary_rep,
                }
            )
    return specs


def _slash_gloss_replacement(
    match: re.Match[str], replacement_template: dict[str, Any] | str, patched: bool = False
) -> str:
    template = replacement_template["replacement"] if isinstance(replacement_template, dict) else replacement_template
    original = match.group(0).split(":", 1)[1].lstrip()
    if patched:
        original = original[1:].lstrip()
    values = {"__ORIGINAL__": original, "__ITEM__": match.group(3), "__JSX__": match.group(1)}
    return re.sub(r"__ORIGINAL__|__ITEM__|__JSX__", lambda token: values[token.group(0)], template)


def replace_slash_command_menu_text(
    text: str, profile: dict[str, Any], labels: dict[str, str]
) -> tuple[str, str]:
    """只修改真实菜单行的显示层，不修改 label、命令 ID、搜索和点击回调。"""
    if not re.search(profile["module_pattern"], text):
        raise ValueError("SlashCommandMenuPopupBody export not found")
    specs = _slash_anchor_specs(profile)
    if not specs:
        raise ValueError("Expected exactly one slash menu label anchor")
    marker = profile["marker"]
    encoded = json.dumps(labels, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    encoded = encoded.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    suffix = "\n" + marker + profile["suffix"].replace("__LABELS__", encoded)
    if marker in text:
        if text.count(marker) != 1 or "\n" + marker not in text:
            raise ValueError("Ambiguous slash command gloss marker")
        body, tail = text.split("\n" + marker, 1)
        left, right = profile["suffix"].split("__LABELS__", 1)
        if not tail.startswith(left) or not tail.endswith(right):
            raise ValueError("Unrecognized existing slash command helper")
        try:
            previous_labels = json.loads(tail[len(left):len(tail) - len(right)])
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid existing slash command catalog") from exc
        row_matched = False
        had_mismatch = False
        for spec in specs:
            matches = list(re.finditer(spec["already_patched_pattern"], body))
            if not matches:
                continue
            if len(matches) > 1:
                raise ValueError("Existing slash menu row is missing or ambiguous")
            replacement = _slash_gloss_replacement(matches[0], spec["replacement"], patched=True)
            start = matches[0].start()
            if body[start:start + len(replacement)] == replacement:
                row_matched = True
                break
            had_mismatch = True
        if not row_matched:
            if had_mismatch:
                raise ValueError("Existing slash menu row does not match the patch")
            raise ValueError("Existing slash menu row is missing or ambiguous")
        if previous_labels == labels:
            return text, "already"
        return body + suffix, "updated"

    if "__claudeZhSlashGloss" in text or "__claudeZhSlashLabels" in text:
        raise ValueError("Slash command helper name already exists")
    matched_anchor: re.Match[str] | None = None
    matched_spec: dict[str, str] | None = None
    for spec in specs:
        matches = list(re.finditer(spec["anchor_pattern"], text))
        if not matches:
            continue
        if len(matches) > 1:
            raise ValueError("Expected exactly one slash menu label anchor")
        matched_anchor = matches[0]
        matched_spec = spec
        break
    if matched_anchor is None or matched_spec is None:
        raise ValueError("Expected exactly one slash menu label anchor")
    if not re.search(re.escape(matched_anchor.group(3)) + r'\.type\s*===\s*"skill"', text):
        raise ValueError("Slash menu skill row not found")
    updated = (
        text[:matched_anchor.start()]
        + _slash_gloss_replacement(matched_anchor, matched_spec["replacement"])
        + text[matched_anchor.end():]
    )
    return updated + suffix, "updated"


def patch_slash_command_menu(app: Path, lang_code: str) -> int:
    assets_dir = find_frontend_assets_dir(app)
    if assets_dir is None:
        log("WARNING: Slash command gloss skipped: frontend assets not found")
        return 0
    profile, labels = load_slash_command_gloss_config(lang_code)
    candidates = []
    for path in sorted(assets_dir.glob("*.js")):
        text = path.read_text(encoding="utf-8")
        if re.search(profile["module_pattern"], text):
            candidates.append((path, text))
    if len(candidates) != 1:
        log("WARNING: Slash command gloss skipped: expected one menu component")
        return 0
    path, text = candidates[0]
    try:
        updated, status = replace_slash_command_menu_text(text, profile, labels)
    except ValueError as exc:
        log(f"WARNING: Slash command gloss skipped: {exc}")
        return 0
    if status == "already":
        log(f"Slash command gloss already installed: {path.name}")
        return 0
    path.write_text(updated, encoding="utf-8")
    log(f"Patched bilingual slash command menu ({lang_code}): {path.name}")
    return 1


def align4(value: int) -> int:
    return value + ((4 - (value % 4)) % 4)


def read_asar_header(data: bytes, path: Path) -> tuple[int, str, dict[str, Any]]:
    if len(data) < 16:
        raise SystemExit(f"Unsupported app.asar header in {path}")

    size_pickle_payload = struct.unpack_from("<I", data, 0)[0]
    header_size = struct.unpack_from("<I", data, 4)[0]
    if size_pickle_payload != 4 or header_size <= 0 or len(data) < 8 + header_size:
        raise SystemExit(f"Unsupported app.asar size pickle in {path}")

    header_pickle = data[8 : 8 + header_size]
    header_payload_size = struct.unpack_from("<I", header_pickle, 0)[0]
    header_string_size = struct.unpack_from("<i", header_pickle, 4)[0]
    expected_payload_size = align4(4 + header_string_size)
    if header_payload_size != expected_payload_size or header_size != 4 + header_payload_size:
        raise SystemExit(f"Unsupported app.asar header pickle in {path}")

    header_start = 8
    header_end = header_start + header_string_size
    header_string = header_pickle[header_start:header_end].decode("utf-8")
    header = json.loads(header_string)
    if not isinstance(header, dict):
        raise SystemExit(f"Unsupported app.asar header JSON in {path}")
    return header_size, header_string, header


def walk_asar_entries(header: dict[str, Any]):
    """Yield (relative_path, entry) for every file entry in an ASAR header."""
    stack: list[tuple[str, dict[str, Any]]] = [("", header)]
    while stack:
        prefix, node = stack.pop()
        files = node.get("files") if isinstance(node, dict) else None
        if not isinstance(files, dict):
            continue
        for name, child in files.items():
            if not isinstance(child, dict):
                continue
            relative = f"{prefix}/{name}" if prefix else name
            if "files" in child:
                stack.append((relative, child))
            else:
                yield relative, child


def asar_entry(header: dict[str, Any], relative: str) -> dict[str, Any] | None:
    node: Any = header
    for part in relative.split("/"):
        files = node.get("files") if isinstance(node, dict) else None
        if not isinstance(files, dict) or part not in files:
            return None
        node = files[part]
    if not isinstance(node, dict) or "files" in node:
        return None
    return node


def read_asar_entry(data: bytes, header_size: int, header: dict[str, Any], relative: str) -> bytes | None:
    """Read one file entry from an in-memory ASAR archive."""
    entry = asar_entry(header, relative)
    if entry is None or entry.get("unpacked"):
        return None
    offset = int(entry["offset"])
    size = int(entry["size"])
    start = 8 + header_size + offset
    if offset < 0 or size < 0 or start + size > len(data):
        raise SystemExit(f"ASAR 文件边界无效: {relative}")
    return data[start : start + size]


def asar_header_hash(header_string: str) -> str:
    return hashlib.sha256(header_string.encode("utf-8")).hexdigest()


def _asar_bytes_integrity(data: bytes) -> dict[str, Any]:
    blocks = [
        hashlib.sha256(data[offset : offset + ASAR_INTEGRITY_BLOCK_SIZE]).hexdigest()
        for offset in range(0, len(data), ASAR_INTEGRITY_BLOCK_SIZE)
    ]
    if not blocks:
        blocks = [hashlib.sha256(b"").hexdigest()]
    return {
        "algorithm": "SHA256",
        "hash": hashlib.sha256(data).hexdigest(),
        "blockSize": ASAR_INTEGRITY_BLOCK_SIZE,
        "blocks": blocks,
    }


def _asar_integrity(path: Path) -> dict[str, Any]:
    return _asar_bytes_integrity(path.read_bytes())


def extract_asar(asar_path: Path, destination: Path, unpacked: set[str] | None = None) -> None:
    """Expand an ASAR archive into *destination*.

    Files flagged ``unpacked`` are copied from the sibling ``.unpacked`` directory;
    their relative paths are recorded in *unpacked* so repacking can preserve them.
    """
    data = asar_path.read_bytes()
    header_size, _header_string, header = read_asar_header(data, asar_path)
    data_start = 8 + header_size
    unpacked_root = Path(str(asar_path) + ".unpacked")
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()

    for relative, entry in walk_asar_entries(header):
        parts = relative.split("/")
        if any(part in ("", ".", "..") or "\\" in part for part in parts):
            raise SystemExit(f"ASAR 包含不安全路径: {relative}")
        target = (destination / Path(*parts)).resolve()
        if target != root and root not in target.parents:
            raise SystemExit(f"ASAR 路径越界: {relative}")
        if entry.get("link"):
            raise SystemExit(f"暂不支持包含软链接的 ASAR: {relative}")

        target.parent.mkdir(parents=True, exist_ok=True)
        if entry.get("unpacked"):
            source = unpacked_root / Path(*parts)
            if not source.is_file():
                raise SystemExit(f"ASAR unpacked 文件缺失: {relative}")
            shutil.copy2(source, target)
            if unpacked is not None:
                unpacked.add(relative)
            continue

        offset = int(entry["offset"])
        size = int(entry["size"])
        if offset < 0 or size < 0 or data_start + offset + size > len(data):
            raise SystemExit(f"ASAR 文件边界无效: {relative}")
        target.write_bytes(data[data_start + offset : data_start + offset + size])


def build_asar(source_dir: Path, destination: Path, unpacked: set[str] | None = None) -> None:
    """Pack *source_dir* into an Electron-compatible ASAR archive."""
    unpacked = unpacked or set()
    file_entries: list[tuple[Path, str, dict[str, Any]]] = []

    def walk(directory: Path, node: dict[str, Any]) -> None:
        for item in sorted(directory.iterdir(), key=lambda path: path.name):
            if item.is_symlink():
                raise SystemExit(f"ASAR 源目录包含不支持的软链接: {item}")
            if item.is_dir():
                child: dict[str, Any] = {"files": {}}
                node["files"][item.name] = child
                walk(item, child)
            elif item.is_file():
                relative = str(item.relative_to(source_dir)).replace(os.sep, "/")
                entry: dict[str, Any] = {"size": item.stat().st_size}
                node["files"][item.name] = entry
                file_entries.append((item, relative, entry))
            else:
                raise SystemExit(f"ASAR 源目录包含不支持的文件类型: {item}")

    header: dict[str, Any] = {"files": {}}
    walk(source_dir, header)

    offset = 0
    for path, relative, entry in file_entries:
        entry["offset"] = str(offset)
        entry["integrity"] = _asar_integrity(path)
        if relative in unpacked:
            # unpacked 文件不写入归档数据区，Electron 从同名 .unpacked 目录读取。
            entry["unpacked"] = True
            continue
        offset += int(entry["size"])

    header_string = json.dumps(header, separators=(",", ":"), ensure_ascii=False)
    header_bytes = header_string.encode("utf-8")
    payload_size = align4(4 + len(header_bytes))
    header_size = 4 + payload_size
    prefix = struct.pack("<II", 4, header_size)
    payload = (
        struct.pack("<II", payload_size, len(header_bytes))
        + header_bytes
        + b"\x00" * (payload_size - 4 - len(header_bytes))
    )

    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    unpacked_root = Path(str(destination) + ".unpacked")
    try:
        with temporary.open("wb") as output:
            output.write(prefix)
            output.write(payload)
            for path, relative, _entry in file_entries:
                if relative in unpacked:
                    continue
                with path.open("rb") as source:
                    shutil.copyfileobj(source, output)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)

    if unpacked:
        unpacked_root.mkdir(parents=True, exist_ok=True)
        for relative in sorted(unpacked):
            source = source_dir / Path(*relative.split("/"))
            target = unpacked_root / Path(*relative.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)


def get_frontend_bundle_mode(app: Path) -> str:
    if (app / FRONTEND_ASAR_REL).is_file():
        return "asar"
    if (app / FRONTEND_DIR_REL).is_dir():
        return "directory"
    return "missing"


def prepare_frontend_target(app: Path) -> dict[str, Any]:
    """Expose the frontend bundle as a directory so the existing patches work unchanged.

    Claude 4.29+ ships ``ion-dist.asar``; it is expanded into a temporary
    ``ion-dist`` directory inside the patched app copy and repacked in
    :func:`finalize_frontend_target`.
    """
    mode = get_frontend_bundle_mode(app)
    asar = app / FRONTEND_ASAR_REL
    directory = app / FRONTEND_DIR_REL
    if mode == "asar":
        if directory.exists():
            # Claude 4.16336 起同时保留 ion-dist.asar 与一个只含占位页的 ion-dist 目录
            # （占位页提示旧版本已被覆盖，当前版本不会加载）。目录内没有 JS 时按占位页
            # 处理，删除后继续使用 ASAR 布局。
            if any(directory.rglob("*.js")):
                raise SystemExit(f"前端目录与 ASAR 同时存在，无法安全判定布局: {directory}")
            shutil.rmtree(directory)
            print(f"Removed placeholder frontend directory: {directory}")
        unpacked: set[str] = set()
        extract_asar(asar, directory, unpacked)
        print(f"Extracted ion-dist.asar for patching ({len(unpacked)} unpacked file(s))")
        return {"mode": "asar", "work": directory, "asar": asar, "unpacked": unpacked}
    if mode == "directory":
        return {"mode": "directory", "work": directory, "asar": None, "unpacked": set()}
    raise SystemExit(f"未找到前端资源: {directory} 或 {asar}")


FRONTEND_OFFICIAL_LOCALE_RE = re.compile(
    r"^i18n/(?:dynamic/)?(?!zh-)[a-z]{2,3}(?:-[A-Za-z0-9]{2,4})?\.json$"
)


def is_frontend_i18n_marker_path(path: str) -> bool:
    """判定归档内是否存在合法的前端国际化词库标记（兼容旧版 en-US.json 与 19.56+ 无根级 en-US.json 布局）。"""
    return path in ("i18n/en-US.json", "i18n/dynamic/en-US.json") or bool(
        FRONTEND_OFFICIAL_LOCALE_RE.match(path)
    )


def finalize_frontend_target(app: Path, target: dict[str, Any]) -> None:
    if target.get("mode") != "asar":
        return
    work: Path = target["work"]
    asar: Path = target["asar"]
    if not work.is_dir():
        raise SystemExit(f"ASAR 临时工作目录不存在: {work}")

    temporary = asar.with_name(asar.name + ".zh-cn-new")
    print("Rebuilding ion-dist.asar...")
    build_asar(work, temporary, target.get("unpacked") or set())
    try:
        data = temporary.read_bytes()
        _header_size, _header_string, header = read_asar_header(data, temporary)
        paths = {relative for relative, _entry in walk_asar_entries(header)}
        has_i18n = any(is_frontend_i18n_marker_path(path) for path in paths)
        has_bundle = any(re.search(r"(^|/)assets/(?:[^/]+/)?index-[^/]+\.js$", path) for path in paths)
        if not (has_i18n and has_bundle):
            missing = []
            if not has_i18n:
                missing.append("缺少前端 i18n 词库条目（i18n/en-US.json、i18n/dynamic/en-US.json 或官方语言包）")
            if not has_bundle:
                missing.append("缺少前端主脚本（assets/.../index-*.js）")
            raise SystemExit(f"重新打包后的 ion-dist.asar 未通过结构校验（共 {len(paths)} 个条目）：{'；'.join(missing)}。")
        os.replace(temporary, asar)
    finally:
        temporary.unlink(missing_ok=True)

    cleanup_frontend_target(target)
    update_electron_asar_integrity(app, "Resources/ion-dist.asar", asar)
    print("Rebuilt ion-dist.asar")


def cleanup_frontend_target(target: dict[str, Any] | None) -> None:
    if not target or target.get("mode") != "asar":
        return
    work = target.get("work")
    if isinstance(work, Path) and work.exists():
        shutil.rmtree(work, ignore_errors=True)


def compute_integrity_dictionary_digest(integrity: dict[str, Any]) -> str:
    """Digest Electron's package-time integrity dictionary (sorted key + algorithm + hash)."""
    hasher = hashlib.sha256()
    for key in sorted(integrity):
        entry = integrity[key]
        hasher.update(key.encode("utf-8"))
        hasher.update(str(entry.get("algorithm", "")).encode("utf-8"))
        hasher.update(str(entry.get("hash", "")).encode("utf-8"))
    return hasher.hexdigest()


def sync_integrity_digest_slot(app: Path, integrity: dict[str, Any]) -> int:
    """Update the package-time dictionary digest slot inside Electron Framework.

    Returns the number of patched slots (one per Mach-O slice). Older Electron
    builds have no slot; those are left untouched.
    """
    framework = app / ELECTRON_FRAMEWORK_REL
    if not framework.is_file():
        return 0
    data = bytearray(framework.read_bytes())
    digest = bytes.fromhex(compute_integrity_dictionary_digest(integrity))
    updated = 0
    start = 0
    while True:
        index = data.find(INTEGRITY_DIGEST_SENTINEL, start)
        if index < 0:
            break
        slot = index + len(INTEGRITY_DIGEST_SENTINEL)
        if slot + 34 > len(data):
            break
        # used=0 表示打包时未启用字典摘要，保持 fail-open。
        if data[slot] == 1:
            data[slot] = 1
            data[slot + 1] = 1
            data[slot + 2 : slot + 34] = digest
            updated += 1
        start = index + 1
    if updated:
        framework.write_bytes(data)
    return updated


def verify_integrity_digest_slot(app: Path, integrity: dict[str, Any]) -> None:
    framework = app / ELECTRON_FRAMEWORK_REL
    if not framework.is_file():
        return
    data = framework.read_bytes()
    expected = compute_integrity_dictionary_digest(integrity)
    start = 0
    checked = 0
    while True:
        index = data.find(INTEGRITY_DIGEST_SENTINEL, start)
        if index < 0:
            break
        slot = index + len(INTEGRITY_DIGEST_SENTINEL)
        if slot + 34 > len(data):
            break
        if data[slot] == 1:
            actual = data[slot + 2 : slot + 34].hex()
            if actual != expected:
                raise SystemExit(
                    "Electron integrity dictionary digest mismatch in Electron Framework: "
                    f"binary has {actual!r}, expected {expected}."
                )
            checked += 1
        start = index + 1
    if checked:
        print(f"Verified Electron integrity dictionary digest ({checked} slice(s))")


def update_electron_asar_integrity(app: Path, key: str, asar_path: Path) -> bool:
    """Sync Info.plist ElectronAsarIntegrity for *key* when the app declares it."""
    info_plist = app / "Contents/Info.plist"
    with info_plist.open("rb") as f:
        info = plistlib.load(f)
    integrity = info.get("ElectronAsarIntegrity")
    if not isinstance(integrity, dict) or key not in integrity:
        return False
    data = asar_path.read_bytes()
    _header_size, header_string, _header = read_asar_header(data, asar_path)
    expected = asar_header_hash(header_string)
    if integrity[key].get("hash") == expected:
        return False
    integrity[key]["hash"] = expected
    with info_plist.open("wb") as f:
        plistlib.dump(info, f, fmt=plistlib.FMT_BINARY, sort_keys=False)
    sync_integrity_digest_slot(app, integrity)
    return True












































































def merge_frontend_locale(app: Path, lang_code: str) -> tuple[int, int, int]:
    config = get_language_config(lang_code)
    i18n_dir = app / FRONTEND_I18N_REL
    source = i18n_dir / "en-US.json"
    target = i18n_dir / f"{lang_code}.json"
    require_file(config["frontend_translation"])

    zh_pack = load_json(config["frontend_translation"])
    if not isinstance(zh_pack, dict):
        raise SystemExit("Unsupported frontend i18n JSON shape.")

    if not source.exists():
        # Claude 19.56+ 已移除根级 i18n/en-US.json（英文改由前端源码内联 defaultMessage 兜底），
        # 确认 i18n 目录含 dynamic/en-US.json 或官方语言包后直接写入完整中文词库，严禁回退非英语原文。
        has_official_marker = (i18n_dir / "dynamic" / "en-US.json").is_file() or (
            i18n_dir.is_dir()
            and any(
                is_frontend_i18n_marker_path(f"i18n/{p.name}")
                for p in i18n_dir.iterdir()
                if p.is_file()
            )
        )
        if not has_official_marker:
            require_file(source)
        i18n_dir.mkdir(parents=True, exist_ok=True)
        save_json(target, zh_pack)
        print(
            f"Installed frontend {lang_code} directly: {len(zh_pack)} keys "
            "(19.56+ layout without root i18n/en-US.json)"
        )
        return len(zh_pack), 0, 0

    en = load_json(source)
    if not isinstance(en, dict):
        raise SystemExit("Unsupported frontend i18n JSON shape.")

    merged: dict[str, Any] = {}
    translated = 0
    fallback = 0
    for key, value in en.items():
        if key in zh_pack:
            merged[key] = zh_pack[key]
            if zh_pack[key] != value:
                translated += 1
        else:
            merged[key] = value
            fallback += 1

    save_json(target, merged)
    extra = len(set(zh_pack) - set(en))
    print(f"Installed frontend {lang_code}: {translated} translated, {fallback} fallback, {extra} extra old keys ignored")
    return translated, fallback, extra


def install_desktop_locale(app: Path, lang_code: str) -> None:
    config = get_language_config(lang_code)
    resources_dir = app / DESKTOP_RESOURCES_REL
    require_file(config["desktop_translation"])
    require_file(config["localizable_strings"])

    shutil.copy2(config["desktop_translation"], resources_dir / f"{lang_code}.json")
    for folder in [f"{lang_code}.lproj", f"{lang_code.replace('-', '_')}.lproj"]:
        out_dir = resources_dir / folder
        out_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(config["localizable_strings"], out_dir / "Localizable.strings")
    print(f"Installed desktop shell {lang_code} resources")


def install_statsig_locale(app: Path, lang_code: str) -> None:
    config = get_language_config(lang_code)
    statsig_dir = app / FRONTEND_I18N_REL / "statsig"
    if not statsig_dir.exists():
        return
    target = statsig_dir / f"{lang_code}.json"
    bundled = config["statsig_translation"]
    if bundled.exists():
        shutil.copy2(bundled, target)
    elif (statsig_dir / "en-US.json").exists():
        shutil.copy2(statsig_dir / "en-US.json", target)
    print(f"Installed statsig {lang_code} resource")


def install_dynamic_locale(app: Path, lang_code: str) -> None:
    dynamic_dir = app / FRONTEND_I18N_REL / "dynamic"
    source = dynamic_dir / "en-US.json"
    if not source.exists():
        # Claude < 2.9939.2 没有 dynamic 目录，无需处理。
        return
    # 2.9939.2 起 dynamic catalog 与主语言包一起强制加载（fetch 非 2xx 直接抛错），
    # 缺失会让整个 zh 语言包加载失败并回退英文。以官方 en-US.json 为底表合并
    # 随包中文 dynamic 词表，确保 19.x 新增键永不缺失且已有译文立即生效。
    localized = RESOURCES / f"dynamic-{lang_code}.json"
    target = dynamic_dir / f"{lang_code}.json"
    if localized.exists():
        en_map = load_json(source)
        loc_map = load_json(localized)
        if isinstance(en_map, dict) and isinstance(loc_map, dict):
            merged = {k: (loc_map[k] if isinstance(loc_map.get(k), str) else v) for k, v in en_map.items()}
            target.write_bytes(json.dumps(merged, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        else:
            shutil.copy2(localized, target)
    else:
        shutil.copy2(source, target)
    print(f"Installed frontend dynamic {lang_code} resource")


FRAME_SHELL_FALLBACK_TRANSLATIONS: dict[str, dict[str, str]] = {
    "zh-CN": {
        "+AjSatu6Iu": "{count, plural, one {允许 # 项权限} other {允许 # 项权限}}",
        "5oH9ivHQMl": "可以读取和修改",
        "LS8BpPL34g": "详情",
        "ZtLZM0wAa4": "未找到匹配的连接器",
        "phwbaFrIn9": "仅可读取",
        "piImN8Yj4m": "此用量会计入你的使用限额。",
        "ESGGdCzpFr": "包含之后受邀的访客。",
        "JALmXV2vGl": "永不",
        "bZKPsC9hoa": "{days, plural, other {# 天后}}",
        "pP3ugdc+X2": "公开链接与访客访问截止时间",
        "+hOLZCqT55": "分享链接后，{org} 中的任何人均可查看。",
        "1xXIL6XxmF": "要将此内容发送给某人吗？",
        "26QxW0kwPn": "你已无法访问此 Artifact",
        "6IWAN1NiDl": "公开链接仅限查看。如需指定谁可以查看或编辑，请邀请成员。",
        "8VDvfhe4uS": "公开链接仅可查看。邀请他人即可让他们评论和编辑。",
        "L5wDQQpNfI": "它位于你已不再属于的账户中。如果你迁移了该账户的数据，请在你的 Artifacts 中查找副本。",
        "Zpn8L4Eljb": "与文件不同，链接始终显示最新版本。",
        "fPFHtQlLed": "{value}，{label}",
        "gWxw4ecF4q": "共享链接将允许 {org} 中的任何人查看和评论。",
        "jaOytQhtBm": "未列出",
        "pmWhLc4F+o": "涵盖它之后发送的任何数据，即使此 Artifact 已更新。可在此 Artifact 的“权限”中撤销。",
    },
    "zh-TW": {
        "+AjSatu6Iu": "{count, plural, one {允許 # 項權限} other {允許 # 項權限}}",
        "5oH9ivHQMl": "可讀取與修改",
        "LS8BpPL34g": "詳細資料",
        "ZtLZM0wAa4": "找不到相符的連接器",
        "phwbaFrIn9": "僅供讀取",
        "piImN8Yj4m": "此用量將計入你的使用量上限。",
        "ESGGdCzpFr": "包含之後受邀的訪客。",
        "JALmXV2vGl": "永不",
        "bZKPsC9hoa": "{days, plural, other {# 天後}}",
        "pP3ugdc+X2": "公開連結與訪客存取截止時間",
        "+hOLZCqT55": "分享鏈接後，{org} 中的任何人均可查看。",
        "1xXIL6XxmF": "要將此內容傳送給某人嗎？",
        "26QxW0kwPn": "你已無法存取此 Artifact",
        "6IWAN1NiDl": "公開鏈接僅限查看。如需指定誰可以查看或編輯，請邀請成員。",
        "8VDvfhe4uS": "公開鏈接僅可查看。邀請他人即可讓他們評論和編輯。",
        "L5wDQQpNfI": "它位於你已不再屬於的賬戶中。如果你遷移了該賬戶的資料，請在你的 Artifacts 中查詢副本。",
        "Zpn8L4Eljb": "與檔案不同，鏈接始終顯示最新版本。",
        "fPFHtQlLed": "{value}，{label}",
        "gWxw4ecF4q": "共享鏈接將允許 {org} 中的任何人查看和評論。",
        "jaOytQhtBm": "未列出",
        "pmWhLc4F+o": "涵蓋它之後傳送的任何資料，即使此 Artifact 已更新。可在此 Artifact 的“權限”中撤銷。",
    },
    "zh-HK": {
        "+AjSatu6Iu": "{count, plural, one {允許 # 項權限} other {允許 # 項權限}}",
        "5oH9ivHQMl": "可讀取及修改",
        "LS8BpPL34g": "詳情",
        "ZtLZM0wAa4": "找不到相符的連接器",
        "phwbaFrIn9": "只可讀取",
        "piImN8Yj4m": "此用量會計入你的使用量上限。",
        "ESGGdCzpFr": "包含之後受邀的訪客。",
        "JALmXV2vGl": "永不",
        "bZKPsC9hoa": "{days, plural, other {# 天後}}",
        "pP3ugdc+X2": "公開連結與訪客存取截止時間",
        "+hOLZCqT55": "分享鏈接後，{org} 中的任何人均可查看。",
        "1xXIL6XxmF": "要將此內容發送給某人嗎？",
        "26QxW0kwPn": "你已無法存取此 Artifact",
        "6IWAN1NiDl": "公開鏈接僅限查看。如需指定誰可以查看或編輯，請邀請成員。",
        "8VDvfhe4uS": "公開鏈接僅可查看。邀請他人即可讓他們評論和編輯。",
        "L5wDQQpNfI": "它位於你已不再屬於的賬户中。如果你遷移了該賬户的數據，請在你的 Artifacts 中查找副本。",
        "Zpn8L4Eljb": "與檔案不同，鏈接始終顯示最新版本。",
        "fPFHtQlLed": "{value}，{label}",
        "gWxw4ecF4q": "共享鏈接將允許 {org} 中的任何人查看和評論。",
        "jaOytQhtBm": "未列出",
        "pmWhLc4F+o": "涵蓋它之後發送的任何數據，即使此 Artifact 已更新。可在此 Artifact 的“權限”中撤銷。",
    },
}

_FRAME_SHELL_META_RE = re.compile(
    r"""<meta\b[^>]*\bname\s*=\s*(["'])frame-shell-i18n\1[^>]*>""",
    re.IGNORECASE,
)
_FRAME_SHELL_SHIPPED_RE = re.compile(
    r"""(\bdata-shipped\s*=\s*)(["'])([^"']*)\2""",
    re.IGNORECASE,
)
_FRAME_SHELL_CATALOGS_RE = re.compile(
    r"""(\bdata-catalogs\s*=\s*)(["'])([^"']*)\2""",
    re.IGNORECASE,
)


def _is_zh_locale_code(code: str) -> bool:
    return code.lower() in {"zh-cn", "zh-tw", "zh-hk"}


def pick_reference_frame_shell_name(names: list[str]) -> str | None:
    """从框架壳层切片目录挑选参考语言文件名（优先官方非中文切片）。"""
    json_names = [n for n in names if n.lower().endswith(".json")]
    if not json_names:
        return None
    for preferred in ("en-US.json", "de-DE.json", "fr-FR.json", "ja-JP.json"):
        if preferred in json_names:
            return preferred
    non_zh = sorted(n for n in json_names if not n.lower().startswith("zh-"))
    return non_zh[0] if non_zh else sorted(json_names)[0]


def build_frame_shell_catalog(
    reference_map: dict[str, Any],
    frontend_pack: dict[str, Any],
    lang_code: str,
    en_us_fallback: dict[str, Any] | None = None,
    *,
    reference_is_english: bool = False,
) -> tuple[dict[str, Any], int, int]:
    """按参考切片键集合，从主词库投影生成框架壳层切片，并彻底禁止把德语等非英文参考值写进中文切片。"""
    builtin = FRAME_SHELL_FALLBACK_TRANSLATIONS.get(lang_code, FRAME_SHELL_FALLBACK_TRANSLATIONS["zh-CN"])
    projected: dict[str, Any] = {}
    translated = 0
    for key, ref_val in reference_map.items():
        if key in frontend_pack and isinstance(frontend_pack[key], str):
            projected[key] = frontend_pack[key]
            translated += 1
        elif key in builtin:
            projected[key] = builtin[key]
            translated += 1
        elif en_us_fallback and key in en_us_fallback and isinstance(en_us_fallback[key], str):
            projected[key] = en_us_fallback[key]
        elif reference_is_english and isinstance(ref_val, str):
            projected[key] = ref_val
        # 未命中的键跳过，由运行时 FormatJS 安全回退至源码内联英文 defaultMessage，绝不泄漏德语原文。
    return projected, len(reference_map), translated


def sync_frame_shell_files_manifest(app: Path) -> int:
    """若 ion-dist 根目录存在 frame-shell.files.json，按实际文件内容重算 SHA-256 写回以消除哈希失配。"""
    frontend_root = app / FRONTEND_DIR_REL
    manifest_path = frontend_root / "frame-shell.files.json"
    if not manifest_path.is_file():
        return 0
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return 0
    if not isinstance(manifest, dict):
        return 0
    rehashed = 0
    for raw_key, old_sha in list(manifest.items()):
        if not isinstance(raw_key, str):
            continue
        rel = raw_key.lstrip("/")
        target = frontend_root / rel
        if not target.is_file():
            continue
        new_sha = hashlib.sha256(target.read_bytes()).hexdigest()
        if not isinstance(old_sha, str) or old_sha.lower() != new_sha:
            manifest[raw_key] = new_sha
            rehashed += 1
    if rehashed > 0:
        manifest_path.write_bytes(
            json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        )
        print(f"Synced frame-shell.files.json hashes ({rehashed} updated)")
    return rehashed


def patch_frame_shell_html(html_text: str, lang_code: str, hash8: str) -> str:
    """幂等向 frame-shell.html 的 frame-shell-i18n 元标签注入语言与切片短哈希。"""
    if not html_text or not lang_code or not hash8:
        return html_text

    def replace_shipped(match: re.Match[str]) -> str:
        items = [p.strip() for p in match.group(3).split(",") if p.strip() and not _is_zh_locale_code(p.strip())]
        items.append(lang_code)
        return f"{match.group(1)}{match.group(2)}{','.join(items)}{match.group(2)}"

    def replace_catalogs(match: re.Match[str]) -> str:
        items = []
        for raw in match.group(3).split(","):
            part = raw.strip()
            if not part:
                continue
            code = part.split(":", 1)[0]
            if _is_zh_locale_code(code):
                continue
            items.append(part)
        items.append(f"{lang_code}:{hash8}")
        return f"{match.group(1)}{match.group(2)}{','.join(items)}{match.group(2)}"

    def replace_meta(meta_match: re.Match[str]) -> str:
        tag = meta_match.group(0)
        tag = _FRAME_SHELL_SHIPPED_RE.sub(replace_shipped, tag, count=1)
        tag = _FRAME_SHELL_CATALOGS_RE.sub(replace_catalogs, tag, count=1)
        return tag

    return _FRAME_SHELL_META_RE.sub(replace_meta, html_text, count=1)


def update_frame_shell_manifest(
    manifest_bytes: bytes, lang_code: str, html_bytes: bytes, slice_bytes: bytes
) -> bytes:
    """同步更新 shell-manifest.json 中 frame-shell.html 与切片条目的字节数及哈希。"""
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise ValueError("shell-manifest.json 结构无效")
    files = manifest["files"]
    html_meta = files.get("frame-shell.html")
    if not isinstance(html_meta, dict):
        html_meta = {"contentType": "text/html; charset=utf-8"}
        files["frame-shell.html"] = html_meta
    html_meta["bytes"] = len(html_bytes)
    html_meta["sha256"] = hashlib.sha256(html_bytes).hexdigest()

    slice_key = f"i18n/frame-shell/{lang_code}.json"
    files[slice_key] = {
        "bytes": len(slice_bytes),
        "contentType": "application/json; charset=utf-8",
        "sha256": hashlib.sha256(slice_bytes).hexdigest(),
    }
    return json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def install_frame_shell_locale(app: Path, lang_code: str) -> bool:
    """若前端包内存在框架壳层目录，则写入切片并注入 frame-shell.html 元标签。"""
    frontend_root = app / FRONTEND_DIR_REL
    html_path = frontend_root / "frame-shell.html"
    fs_dir = frontend_root / "i18n" / "frame-shell"
    if not html_path.is_file() or not fs_dir.is_dir():
        return False

    ref_name = pick_reference_frame_shell_name([p.name for p in fs_dir.iterdir() if p.is_file()])
    if not ref_name:
        return False

    config = get_language_config(lang_code)
    require_file(config["frontend_translation"])
    ref_map = load_json(fs_dir / ref_name)
    frontend_pack = load_json(config["frontend_translation"])
    en_us_path = frontend_root / "i18n" / "en-US.json"
    en_us_fallback = load_json(en_us_path) if en_us_path.is_file() else None

    projected, total_keys, translated_keys = build_frame_shell_catalog(
        ref_map,
        frontend_pack,
        lang_code,
        en_us_fallback,
        reference_is_english=(ref_name.lower() == "en-us.json"),
    )
    slice_bytes = json.dumps(projected, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    hash8 = hashlib.sha256(slice_bytes).hexdigest()[:8]

    target_slice = fs_dir / f"{lang_code}.json"
    if not target_slice.is_file() or target_slice.read_bytes() != slice_bytes:
        target_slice.write_bytes(slice_bytes)

    orig_html = html_path.read_text(encoding="utf-8")
    patched_html = patch_frame_shell_html(orig_html, lang_code, hash8)
    if patched_html != orig_html:
        html_path.write_bytes(patched_html.encode("utf-8"))

    print(
        f"Installed frontend frame-shell {lang_code} catalog "
        f"({translated_keys}/{total_keys} translated, v={hash8})"
    )
    return True


def _asar_node(header: dict[str, Any], relative: str) -> dict[str, Any] | None:
    node: Any = header
    for part in relative.split("/"):
        files = node.get("files") if isinstance(node, dict) else None
        if not isinstance(files, dict) or part not in files:
            return None
        node = files[part]
    return node if isinstance(node, dict) else None


def _validate_asar_header_paths(header: dict[str, Any]) -> int:
    count = 0
    stack: list[dict[str, Any]] = [header]
    while stack:
        node = stack.pop()
        files = node.get("files") if isinstance(node, dict) else None
        if not isinstance(files, dict):
            continue
        for name, child in files.items():
            if not name or name in {".", ".."} or "/" in name or "\\" in name:
                raise SystemExit(f"ASAR 包含不安全路径: {name}")
            if not isinstance(child, dict):
                continue
            if "files" in child:
                stack.append(child)
            else:
                count += 1
    return count


def _ensure_asar_dir(header: dict[str, Any], dir_path: str) -> dict[str, Any]:
    cur = header
    if not dir_path:
        return cur
    for part in dir_path.split("/"):
        files = cur.setdefault("files", {})
        cur = files.setdefault(part, {"files": {}})
    return cur


_APP_GATED_MESSAGES_RE = re.compile(
    r'("en-US\.de-DE\.fr-FR\.ko-KR\.ja-JP\.es-419\.es-ES\.it-IT\.hi-IN\.pt-BR\.id-ID\.[^"]*?\.zh-Hans\.zh-Hant)'
    r'((?:\.zh-(?:CN|TW|HK))*)("\.split\("\."\))'
)
_APP_BOOTSTRAP_LOCALE_FALLBACK_RE = re.compile(
    r'(featureFlagsOrgUuid:[A-Za-z0-9_$]+\.orgUuid,locale:([A-Za-z0-9_$]+)\?\.locale\?\?)'
    r'(?:null|"(?:zh-(?:CN|TW|HK))")(,growthbook:\{features:)'
)
_APP_SYSTEM_LOCALE_MAP_RE = re.compile(
    r'(\{en:"en-US",de:"de-DE",fr:"fr-FR",ko:"ko-KR",ja:"ja-JP","es-419":"es-419",es:"es-ES",it:"it-IT",hi:"hi-IN",pt:"pt-BR",id:"id-ID")'
    r'(?:,zh:"zh-(?:CN|TW|HK)")?(\})'
)
_APPIFACT_CATALOGUES_TPL_RE = re.compile(
    r'(<template\b[^>]*\bid\s*=\s*(["\'])appifact-catalogues\2[^>]*>)([\s\S]*?)(</template>)',
    re.IGNORECASE,
)
_APPIFACT_CATALOGUES_ZH_SCRIPT_RE = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']artifact-type/i18n/zh-(?:CN|TW|HK)\.js["'][^>]*>\s*</script>""",
    re.IGNORECASE,
)
_APPIFACT_LANG_ARRAY_RE = re.compile(
    r'\["de-DE","es-419","es-ES","fr-FR","hi-IN","id-ID","it-IT","ja-JP","ko-KR","pt-BR"(?:,"zh-(?:CN|TW|HK)")*\]'
)


def _replace_exact_alternation(text: str, prefix: str, suffix: str, variants: list[str], target: str) -> str:
    pat = re.escape(prefix) + "(?:" + "|".join(re.escape(v) for v in variants) + ")" + re.escape(suffix)
    return re.sub(pat, lambda _m: prefix + target + suffix, text)


def patch_main_process_build_js(text: str, lang_code: str) -> tuple[str, bool, int, int]:
    """修补 app.asar/.vite/build/*.js 中 19.x 主进程 3 处语言激活锚点及纯静态 tier_1 标题。"""
    if not text or not lang_code:
        return text, False, 0, 0
    cur = text
    activation_hit = False
    activation_changes = 0
    static_changes = 0

    if "zh-Hans.zh-Hant" in cur and _APP_GATED_MESSAGES_RE.search(cur):
        activation_hit = True
        nxt = _APP_GATED_MESSAGES_RE.sub(lambda m: m.group(1) + ".zh-CN.zh-TW.zh-HK" + m.group(3), cur)
        if nxt != cur:
            cur = nxt
            activation_changes += 1

    if "featureFlagsOrgUuid:" in cur and _APP_BOOTSTRAP_LOCALE_FALLBACK_RE.search(cur):
        nxt = _APP_BOOTSTRAP_LOCALE_FALLBACK_RE.sub(
            lambda m: f'{m.group(1)}"{lang_code}"{m.group(3)}', cur
        )
        if nxt != cur:
            cur = nxt
            activation_changes += 1

    if 'id:"id-ID"' in cur and _APP_SYSTEM_LOCALE_MAP_RE.search(cur):
        activation_hit = True
        nxt = _APP_SYSTEM_LOCALE_MAP_RE.sub(
            lambda m: f'{m.group(1)},zh:"{lang_code}"{m.group(2)}', cur
        )
        if nxt != cur:
            cur = nxt
            activation_changes += 1

    is_cn = lang_code == "zh-CN"
    is_tw = lang_code == "zh-TW"

    if 'accelerator:"CmdOrCtrl+Shift+W"' in cur:
        win_label = "窗口" if is_cn else "視窗"
        fs_label = "全屏" if is_cn else "全螢幕"
        nxt = re.sub(
            r'(\[\{label:")(?:Window|窗口|視窗)(",submenu:\[\{role:"close"\},\{role:"close",accelerator:"CmdOrCtrl\+Shift\+W"\},\{label:")(?:Full Screen|全屏|全螢幕)(",accelerator:"F11")',
            lambda m: m.group(1) + win_label + m.group(2) + fs_label + m.group(3),
            cur,
        )
        if nxt != cur:
            cur = nxt
            static_changes += 1

    if any(k in cur for k in ("Folder access request", "文件夹访问请求", "資料夾存取要求")):
        folder_title = "文件夹访问请求" if is_cn else "資料夾存取要求"
        folder_single = "允许 Claude 访问此文件夹？" if is_cn else "允許 Claude 存取此資料夾？"
        nxt = re.sub(
            r'(title:")(?:Folder access request|文件夹访问请求|資料夾存取要求)(",message:([A-Za-z0-9_$]+\.length===1\?"))'
            r'(?:Allow Claude to access this folder\?|允许 Claude 访问此文件夹？|允許 Claude 存取此資料夾？)(":)',
            lambda m: m.group(1) + folder_title + m.group(2) + folder_single + m.group(4),
            cur,
        )
        if nxt != cur:
            cur = nxt
            static_changes += 1

    if any(k in cur for k in ("File Access Request", "文件访问请求", "檔案存取要求")):
        file_title = "文件访问请求" if is_cn else "檔案存取要求"
        nxt = re.sub(
            r'(title:")(?:File Access Request|文件访问请求|檔案存取要求)(",message:`)',
            lambda m: m.group(1) + file_title + m.group(2),
            cur,
        )
        if nxt != cur:
            cur = nxt
            static_changes += 1

    if any(k in cur for k in ("workspace disk is nearly full", "工作区磁盘空间即将耗尽", "工作區磁碟空間即將耗盡")):
        disk_title = "Claude 工作区磁盘空间即将耗尽" if is_cn else "Claude 工作區磁碟空間即將耗盡"
        nxt = re.sub(
            r'(title:")(?:Claude\\u2019s workspace disk is nearly full|Claude 工作区磁盘空间即将耗尽|Claude 工作區磁碟空間即將耗盡)(")',
            lambda m: m.group(1) + disk_title + m.group(2),
            cur,
        )
        if nxt != cur:
            cur = nxt
            static_changes += 1

    if "dialog.showErrorBox(" in cur:
        launch_fail = "Claude Desktop 启动失败" if is_cn else "Claude Desktop 啟動失敗"
        js_err = "主进程发生 JavaScript 错误" if is_cn else ("主程序發生 JavaScript 錯誤" if is_tw else "主進程發生 JavaScript 錯誤")
        nxt = re.sub(
            r'(dialog\.showErrorBox\(")(?:Claude Desktop failed to launch|Claude Desktop 启动失败|Claude Desktop 啟動失敗)(")',
            lambda m: m.group(1) + launch_fail + m.group(2),
            cur,
        )
        nxt = re.sub(
            r'(dialog\.showErrorBox\(")(?:A JavaScript error occurred in the main process|主进程发生 JavaScript 错误|主程序發生 JavaScript 錯誤|主進程發生 JavaScript 錯誤)(")',
            lambda m: m.group(1) + js_err + m.group(2),
            nxt,
        )
        if nxt != cur:
            cur = nxt
            static_changes += 1

    return cur, activation_hit, activation_changes, static_changes


def patch_local_exec_consent_html(html_text: str, lang_code: str) -> str:
    """幂等汉化 localExecConsent.html 的纯静态授权提示与取消按钮。"""
    if not html_text:
        return html_text
    is_cn = lang_code == "zh-CN"
    is_tw = lang_code == "zh-TW"
    warn_zh = (
        "断开连接会清除此设备上已存储的该连接器凭据。"
        if is_cn
        else ("中斷連線會清除此裝置上已儲存的該連接器憑證。" if is_tw else "中斷連接會清除此裝置上已儲存的該連接器憑證。")
    )
    cur = re.sub(
        r"(>)Disconnecting clears the stored credentials for this connector on\s+this device\.(</span>)",
        lambda m: m.group(1) + warn_zh + m.group(2),
        html_text,
    )
    cur = _replace_exact_alternation(
        cur,
        ">",
        "</span>",
        [
            "断开连接会清除此设备上已存储的该连接器凭据。",
            "中斷連線會清除此裝置上已儲存的該連接器憑證。",
            "中斷連接會清除此裝置上已儲存的該連接器憑證。",
        ],
        warn_zh,
    )
    cur = _replace_exact_alternation(cur, 'id="cancel" type="button">', "</button>", ["Cancel", "取消"], "取消")
    return cur


def patch_local_exec_consent_js(js_text: str, lang_code: str) -> str:
    """幂等汉化 local_exec_consent 独立授权窗脚本中的纯静态字面量（绝不触碰 ${...} 动态模板）。"""
    if not js_text:
        return js_text
    is_cn = lang_code == "zh-CN"
    is_tw = lang_code == "zh-TW"
    cur = js_text

    cur = _replace_exact_alternation(
        cur,
        'desc:"',
        '"',
        [
            "Claude will stop using this connector until you connect again.",
            "在重新连接前，Claude 将停止使用此连接器。",
            "在重新連線前，Claude 將停止使用此連接器。",
            "在重新連接前，Claude 將停止使用此連接器。",
        ],
        "在重新连接前，Claude 将停止使用此连接器。"
        if is_cn
        else ("在重新連線前，Claude 將停止使用此連接器。" if is_tw else "在重新連接前，Claude 將停止使用此連接器。"),
    )
    cur = _replace_exact_alternation(
        cur,
        'primaryLabel:"',
        '",secondaryLabel:',
        ["Disconnect", "断开连接", "中斷連線", "中斷連接"],
        "断开连接" if is_cn else ("中斷連線" if is_tw else "中斷連接"),
    )
    cur = _replace_exact_alternation(
        cur,
        'desc:"',
        '"',
        [
            "Actions your organization allows will run when requested in chat. Actions marked as needing approval will ask in the conversation before running. Cancelling stops further prompts for this connector for a few minutes \u2014 reconnect it in Settings to reset sooner.",
            "Actions your organization allows will run when requested in chat. Actions marked as needing approval will ask in the conversation before running. Cancelling stops further prompts for this connector for a few minutes \\u2014 reconnect it in Settings to reset sooner.",
            "对话中请求时，你所在组织允许的操作将自动运行；标记为需批准的操作会在运行前于对话中询问。取消后数分钟内不会再为此连接器弹出提示——如需立即恢复，请在设置中重新连接。",
            "對話中請求時，你所在組織允許的操作將自動執行；標記為需核准的操作會在執行前於對話中詢問。取消後數分鐘內不會再為此連接器彈出提示——如需立即重設，請在設定中重新連線。",
            "對話中請求時，你所在組織允許的操作將自動執行；標記為需批准的操作會在執行前於對話中詢問。取消後數分鐘內不會再為此連接器彈出提示——如需立即重設，請在設定中重新連接。",
        ],
        "对话中请求时，你所在组织允许的操作将自动运行；标记为需批准的操作会在运行前于对话中询问。取消后数分钟内不会再为此连接器弹出提示——如需立即恢复，请在设置中重新连接。"
        if is_cn
        else (
            "對話中請求時，你所在組織允許的操作將自動執行；標記為需核准的操作會在執行前於對話中詢問。取消後數分鐘內不會再為此連接器彈出提示——如需立即重設，請在設定中重新連線。"
            if is_tw
            else "對話中請求時，你所在組織允許的操作將自動執行；標記為需批准的操作會在執行前於對話中詢問。取消後數分鐘內不會再為此連接器彈出提示——如需立即重設，請在設定中重新連接。"
        ),
    )
    cur = _replace_exact_alternation(
        cur,
        'desc:"',
        '"',
        [
            "Your organization set up this connector. You may be asked to sign in.",
            "你的组织配置了此连接器，你可能需要登录。",
            "你的組織設定了此連接器，你可能需要登入。",
        ],
        "你的组织配置了此连接器，你可能需要登录。" if is_cn else "你的組織設定了此連接器，你可能需要登入。",
    )
    cur = _replace_exact_alternation(
        cur,
        'primaryLabel:"',
        '",secondaryLabel:',
        ["Connect", "连接", "連線", "連接"],
        "连接" if is_cn else ("連線" if is_tw else "連接"),
    )
    cur = _replace_exact_alternation(
        cur,
        'title:"',
        '"',
        ["Open this site to sign in?", "打开此网站以登录？", "開啟此網站以登入？"],
        "打开此网站以登录？" if is_cn else "開啟此網站以登入？",
    )
    cur = _replace_exact_alternation(
        cur,
        'primaryLabel:"',
        '",secondaryLabel:',
        ["Open", "打开", "開啟"],
        "打开" if is_cn else "開啟",
    )
    cur = _replace_exact_alternation(
        cur,
        '?"',
        '":`',
        [
            "They can use your files. If you didn't upload or change this plugin, don't allow it.",
            "它们可以访问你的文件。如果你没有上传或修改过此插件，请勿允许。",
            "它們可以存取你的檔案。如果你沒有上傳或修改過此外掛程式，請勿允許。",
            "它們可以存取你的檔案。如果你沒有上載或修改過此插件，請勿允許。",
        ],
        "它们可以访问你的文件。如果你没有上传或修改过此插件，请勿允许。"
        if is_cn
        else (
            "它們可以存取你的檔案。如果你沒有上傳或修改過此外掛程式，請勿允許。"
            if is_tw
            else "它們可以存取你的檔案。如果你沒有上載或修改過此插件，請勿允許。"
        ),
    )
    cur = _replace_exact_alternation(
        cur,
        'title:"',
        '"',
        ["Apply settings from your organization?", "应用来自你所在组织的设置？", "套用來自你所在組織的設定？"],
        "应用来自你所在组织的设置？" if is_cn else "套用來自你所在組織的設定？",
    )
    cur = _replace_exact_alternation(
        cur,
        'primaryLabel:"',
        '",secondaryLabel:',
        ["Allow", "允许", "允許"],
        "允许" if is_cn else "允許",
    )
    cur = _replace_exact_alternation(cur, 'secondaryLabel:"', '"', ["Cancel", "取消"], "取消")
    cur = _replace_exact_alternation(
        cur,
        'secondaryLabel:"',
        '"',
        ["Don't allow", "不允许", "不允許"],
        "不允许" if is_cn else "不允許",
    )
    cur = _replace_exact_alternation(
        cur,
        'secondaryLabel:"',
        '"',
        ["Quit", "退出", "結束"],
        "退出" if is_cn else "結束",
    )
    cur = _replace_exact_alternation(
        cur,
        '.textContent="',
        '"',
        [
            "Only allow these if you trust your organization's IT and expect them to be configured. If you quit, none of your organization's settings are applied and Claude asks again the next time it opens.",
            "仅在你信任组织的 IT 部门并预期配置这些项时才允许。如果退出，将不会应用任何组织设置，下次打开 Claude 时会再次询问。",
            "僅在你信任組織的 IT 部門並預期設定這些項目時才允許。如果結束，將不會套用任何組織設定，下次開啟 Claude 時會再次詢問。",
        ],
        "仅在你信任组织的 IT 部门并预期配置这些项时才允许。如果退出，将不会应用任何组织设置，下次打开 Claude 时会再次询问。"
        if is_cn
        else "僅在你信任組織的 IT 部門並預期設定這些項目時才允許。如果結束，將不會套用任何組織設定，下次開啟 Claude 時會再次詢問。",
    )
    return cur


def patch_file_viewer_html(html_text: str, lang_code: str) -> str:
    if not html_text:
        return html_text
    title = "预览" if lang_code == "zh-CN" else "預覽"
    return re.sub(r"<title>(?:Preview|预览|預覽)</title>", f"<title>{title}</title>", html_text)


def pick_reference_frame_type_name(names: list[str]) -> str | None:
    js_names = [n for n in names if n.lower().endswith(".js") and not n.lower().startswith("zh-")]
    if not js_names:
        return None
    for preferred in ("en-US.js", "de-DE.js", "fr-FR.js", "ja-JP.js"):
        if preferred in js_names:
            return preferred
    return sorted(js_names)[0]


def build_frame_type_catalog(
    reference_map: dict[str, Any], frame_types_pack: dict[str, Any]
) -> tuple[dict[str, Any], int, int]:
    """按参考编辑器键集投影生成纯 JSON 词典；未译键直接跳过，绝不回退德语原文。"""
    projected: dict[str, Any] = {}
    translated = 0
    for key in reference_map:
        val = frame_types_pack.get(key)
        if isinstance(val, str) and val:
            projected[key] = val
            translated += 1
    return projected, len(reference_map), translated


def patch_appifact_index_html(html_text: str, artifact_type: str, lang_code: str) -> str:
    """幂等向 Design/Slides index.html 的 appifact-catalogues 模板与 10 语数组同步追加目标中文。"""
    if not html_text or not lang_code:
        return html_text
    cur = html_text
    if _APPIFACT_CATALOGUES_TPL_RE.search(cur) and _APPIFACT_LANG_ARRAY_RE.search(cur):
        script_tag = f'<script src="artifact-type/i18n/{lang_code}.js" data-frame-by-hash></script>'
        cur = _APPIFACT_CATALOGUES_TPL_RE.sub(
            lambda m: m.group(1) + _APPIFACT_CATALOGUES_ZH_SCRIPT_RE.sub("", m.group(3)) + script_tag + m.group(4),
            cur,
            count=1,
        )
        target_arr = f'["de-DE","es-419","es-ES","fr-FR","hi-IN","id-ID","it-IT","ja-JP","ko-KR","pt-BR","{lang_code}"]'
        cur = _APPIFACT_LANG_ARRAY_RE.sub(target_arr, cur)

    if artifact_type.lower() == "design":
        loading_text = "正在加载…" if lang_code == "zh-CN" else "正在載入…"
        cur = re.sub(
            r'(style="[^"]*">)(?:Loading…|正在加载…|正在載入…)(</p>)',
            lambda m: m.group(1) + loading_text + m.group(2),
            cur,
        )
    elif artifact_type.lower() == "slides":
        slides_title = "幻灯片" if lang_code == "zh-CN" else "簡報"
        cur = re.sub(r"<title>(?:Slides|幻灯片|簡報)</title>", f"<title>{slides_title}</title>", cur)
    return cur


def patch_appifact_thumbnail_json(thumb_bytes: bytes, lang_code: str) -> bytes:
    try:
        obj = json.loads(thumb_bytes.decode("utf-8"))
    except Exception:
        return thumb_bytes
    if not isinstance(obj, dict) or not isinstance(obj.get("captureOmits"), list):
        return thumb_bytes
    omits = [
        item
        for item in obj["captureOmits"]
        if item not in {
            "artifact-type/i18n/zh-CN.js",
            "artifact-type/i18n/zh-TW.js",
            "artifact-type/i18n/zh-HK.js",
        }
    ]
    omits.append(f"artifact-type/i18n/{lang_code}.js")
    if omits == obj["captureOmits"]:
        return thumb_bytes
    obj["captureOmits"] = omits
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _commit_app_asar_upserts(
    app: Path,
    asar_path: Path,
    data: bytes,
    header_size: int,
    header: dict[str, Any],
    orig_entry_count: int,
    upserts: list[tuple[str, bytes, bool]],
) -> None:
    """以无损单遍追加方式写回 app.asar，保留全部 unpacked/executable/link 元数据并刷新签名完整性。"""
    old_data_start = 8 + header_size
    old_payload = data[old_data_start:]
    append_offset = len(old_payload)
    added_count = 0
    for rel, payload_bytes, is_new in upserts:
        if is_new:
            added_count += 1
        parent_dir, _, file_name = rel.rpartition("/")
        parent_node = _ensure_asar_dir(header, parent_dir)
        files_dict = parent_node.setdefault("files", {})
        node = files_dict.get(file_name)
        if not isinstance(node, dict):
            node = {}
            files_dict[file_name] = node
        node["size"] = len(payload_bytes)
        node["offset"] = str(append_offset)
        node["integrity"] = _asar_bytes_integrity(payload_bytes)
        append_offset += len(payload_bytes)

    header_string = json.dumps(header, separators=(",", ":"), ensure_ascii=False)
    header_bytes = header_string.encode("utf-8")
    header_payload_size = align4(4 + len(header_bytes))
    new_header_size = 4 + header_payload_size
    padding = b"\x00" * (header_payload_size - 4 - len(header_bytes))
    new_blob = (
        struct.pack("<II", 4, new_header_size)
        + struct.pack("<II", header_payload_size, len(header_bytes))
        + header_bytes
        + padding
        + old_payload
        + b"".join(payload_bytes for _rel, payload_bytes, _is_new in upserts)
    )

    temporary = asar_path.with_name(asar_path.name + ".zh-cn-new")
    try:
        temporary.write_bytes(new_blob)
        _vhs, _vhstr, verify_header = read_asar_header(new_blob, temporary)
        verify_count = _validate_asar_header_paths(verify_header)
        expected_count = orig_entry_count + added_count
        if verify_count != expected_count:
            raise SystemExit(f"app.asar 头部改写后条目数不一致: {expected_count} -> {verify_count}")
        os.replace(temporary, asar_path)
    finally:
        temporary.unlink(missing_ok=True)

    if (app / "Contents/Info.plist").is_file():
        update_electron_asar_integrity(app, "Resources/app.asar", asar_path)


def _collect_app_frame_shell_upserts(
    app: Path,
    data: bytes,
    header_size: int,
    header: dict[str, Any],
    lang_code: str,
) -> tuple[list[tuple[str, bytes, bool]], tuple[int, int, str] | None]:
    html_rel = "resources/frame/shell/frame-shell.html"
    dir_rel = "resources/frame/shell/i18n/frame-shell"
    manifest_rel = "resources/frame/shell/shell-manifest.json"

    html_node = asar_entry(header, html_rel)
    dir_node = _asar_node(header, dir_rel)
    if html_node is None or dir_node is None or not isinstance(dir_node.get("files"), dict):
        return [], None

    dir_files: dict[str, Any] = dir_node["files"]
    candidate_names = [
        name
        for name, child in dir_files.items()
        if isinstance(child, dict) and "files" not in child and not child.get("unpacked") and "link" not in child
    ]
    ref_name = pick_reference_frame_shell_name(candidate_names)
    if not ref_name:
        return [], None

    ref_bytes = read_asar_entry(data, header_size, header, f"{dir_rel}/{ref_name}")
    orig_html_bytes = read_asar_entry(data, header_size, header, html_rel)
    if ref_bytes is None or orig_html_bytes is None:
        return [], None

    config = get_language_config(lang_code)
    require_file(config["frontend_translation"])
    ref_map = json.loads(ref_bytes.decode("utf-8"))
    frontend_pack = load_json(config["frontend_translation"])

    en_us_raw = read_frontend_entry(app, "i18n/en-US.json")
    en_us_fallback = json.loads(en_us_raw.decode("utf-8")) if en_us_raw is not None else None

    projected, total_keys, translated_keys = build_frame_shell_catalog(
        ref_map,
        frontend_pack,
        lang_code,
        en_us_fallback,
        reference_is_english=(ref_name.lower() == "en-us.json"),
    )
    slice_bytes = json.dumps(projected, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    hash8 = hashlib.sha256(slice_bytes).hexdigest()[:8]

    slice_rel = f"{dir_rel}/{lang_code}.json"
    existing_slice = read_asar_entry(data, header_size, header, slice_rel)
    is_new_slice = asar_entry(header, slice_rel) is None
    patched_html_bytes = patch_frame_shell_html(orig_html_bytes.decode("utf-8"), lang_code, hash8).encode("utf-8")

    upserts: list[tuple[str, bytes, bool]] = []
    if existing_slice != slice_bytes:
        upserts.append((slice_rel, slice_bytes, is_new_slice))
    if patched_html_bytes != orig_html_bytes:
        upserts.append((html_rel, patched_html_bytes, False))

    manifest_raw = read_asar_entry(data, header_size, header, manifest_rel)
    if manifest_raw is not None:
        updated_manifest_bytes = update_frame_shell_manifest(
            manifest_raw, lang_code, patched_html_bytes, slice_bytes
        )
        if updated_manifest_bytes != manifest_raw:
            upserts.append((manifest_rel, updated_manifest_bytes, False))
    return upserts, (translated_keys, total_keys, hash8)


def patch_app_asar_frame_shell(app: Path, lang_code: str) -> bool:
    """若 app.asar 内含本地框架壳层，则以无损单遍追加方式补入切片并同步清单与完整性哈希。"""
    asar_path = app / APP_ASAR_REL
    if not asar_path.is_file():
        return False

    data = asar_path.read_bytes()
    header_size, _header_string, header = read_asar_header(data, asar_path)
    orig_entry_count = _validate_asar_header_paths(header)

    upserts, stats = _collect_app_frame_shell_upserts(app, data, header_size, header, lang_code)
    if not upserts:
        return False

    _commit_app_asar_upserts(app, asar_path, data, header_size, header, orig_entry_count, upserts)
    if stats is not None:
        translated_keys, total_keys, hash8 = stats
        print(
            f"Patched app.asar frame-shell {lang_code} catalog "
            f"({translated_keys}/{total_keys} translated, v={hash8})"
        )
    return True


def patch_app_asar(
    app: Path,
    lang_code: str,
    *,
    frame_types_pack_path: Path | None = None,
) -> dict[str, Any]:
    """单遍无损修补 app.asar：桌面壳层词库、19.x 主进程语言激活、安全静态标题、授权窗、Frame Shell 与 Design/Slides 切片。"""
    summary: dict[str, Any] = {
        "written": False,
        "desktop_locale_written": False,
        "main_activation_patches": 0,
        "main_static_patches": 0,
        "native_consent_patches": 0,
        "frame_shell_patched": False,
        "frame_types_patched": 0,
    }
    asar_path = app / APP_ASAR_REL
    if not asar_path.is_file():
        return summary

    data = asar_path.read_bytes()
    header_size, _header_string, header = read_asar_header(data, asar_path)
    orig_entry_count = _validate_asar_header_paths(header)

    config = get_language_config(lang_code)
    upserts: list[tuple[str, bytes, bool]] = []

    # 1. 补齐/热更新 app.asar/resources/i18n/<lang_code>.json（彻底修复苹果端长期漏写主进程壳层中文的缺陷！）
    i18n_dir_node = _asar_node(header, "resources/i18n")
    desktop_pack_path = config["desktop_translation"]
    if i18n_dir_node is not None and isinstance(i18n_dir_node.get("files"), dict) and desktop_pack_path.is_file():
        desktop_bytes = desktop_pack_path.read_bytes()
        locale_rel = f"resources/i18n/{lang_code}.json"
        existing_locale = read_asar_entry(data, header_size, header, locale_rel)
        is_new_locale = asar_entry(header, locale_rel) is None
        if existing_locale != desktop_bytes:
            upserts.append((locale_rel, desktop_bytes, is_new_locale))
            summary["desktop_locale_written"] = True

    # 2. 动态扫描 .vite/build/*.js：PATCH-APP-1/2/3 语言激活补丁 + 安全静态 tier_1 标题
    build_dir_node = _asar_node(header, ".vite/build")
    if build_dir_node is not None and isinstance(build_dir_node.get("files"), dict):
        for name, child in sorted(build_dir_node["files"].items()):
            if not name.endswith(".js") or not isinstance(child, dict) or "files" in child or child.get("unpacked") or "link" in child:
                continue
            rel = f".vite/build/{name}"
            orig_bytes = read_asar_entry(data, header_size, header, rel)
            if orig_bytes is None:
                continue
            orig_text = orig_bytes.decode("utf-8", errors="replace")
            patched_text, _act_hit, act_chg, st_chg = patch_main_process_build_js(orig_text, lang_code)
            summary["main_activation_patches"] += act_chg
            summary["main_static_patches"] += st_chg
            if patched_text != orig_text:
                upserts.append((rel, patched_text.encode("utf-8"), False))

    # 3. 原生授权弹窗 local_exec_consent 与本地预览窗 file_viewer 纯静态三语汉化
    consent_html_rel = ".vite/renderer/local_exec_consent/localExecConsent.html"
    orig_consent_html = read_asar_entry(data, header_size, header, consent_html_rel)
    if orig_consent_html is not None:
        patched_ch = patch_local_exec_consent_html(orig_consent_html.decode("utf-8"), lang_code).encode("utf-8")
        if patched_ch != orig_consent_html:
            upserts.append((consent_html_rel, patched_ch, False))
            summary["native_consent_patches"] += 1

    consent_assets_node = _asar_node(header, ".vite/renderer/local_exec_consent/assets")
    if consent_assets_node is not None and isinstance(consent_assets_node.get("files"), dict):
        for name, child in sorted(consent_assets_node["files"].items()):
            if not name.endswith(".js") or not isinstance(child, dict) or "files" in child or child.get("unpacked") or "link" in child:
                continue
            rel = f".vite/renderer/local_exec_consent/assets/{name}"
            orig_bytes = read_asar_entry(data, header_size, header, rel)
            if orig_bytes is None:
                continue
            patched_cj = patch_local_exec_consent_js(orig_bytes.decode("utf-8"), lang_code).encode("utf-8")
            if patched_cj != orig_bytes:
                upserts.append((rel, patched_cj, False))
                summary["native_consent_patches"] += 1

    viewer_html_rel = ".vite/renderer/file_viewer/fileViewer.html"
    orig_viewer_html = read_asar_entry(data, header_size, header, viewer_html_rel)
    if orig_viewer_html is not None:
        patched_vh = patch_file_viewer_html(orig_viewer_html.decode("utf-8"), lang_code).encode("utf-8")
        if patched_vh != orig_viewer_html:
            upserts.append((viewer_html_rel, patched_vh, False))
            summary["native_consent_patches"] += 1

    # 4. Frame Shell 切片 + frame-shell.html + shell-manifest.json
    fs_upserts, fs_stats = _collect_app_frame_shell_upserts(app, data, header_size, header, lang_code)
    if fs_upserts:
        upserts.extend(fs_upserts)
        summary["frame_shell_patched"] = True

    # 5. Design / Slides 制品编辑器独立切片（当 app.asar 含对应目录且存在 frame-types-<lang>.json 时注入）
    ft_path = frame_types_pack_path or config["frame_types_translation"]
    if ft_path is not None and Path(ft_path).is_file():
        ft_pack = load_json(Path(ft_path))
        if isinstance(ft_pack, dict):
            for ed_type in ("design", "slides"):
                base_dir = f"resources/frame/types/{ed_type}"
                i18n_dir_rel = f"{base_dir}/artifact-type/i18n"
                html_rel = f"{base_dir}/index.html"
                i18n_dir_node = _asar_node(header, i18n_dir_rel)
                html_node = asar_entry(header, html_rel)
                if (
                    i18n_dir_node is None
                    or not isinstance(i18n_dir_node.get("files"), dict)
                    or html_node is None
                ):
                    continue
                cand_names = [
                    n
                    for n, ch in i18n_dir_node["files"].items()
                    if isinstance(ch, dict) and "files" not in ch and not ch.get("unpacked") and "link" not in ch
                ]
                ref_js = pick_reference_frame_type_name(cand_names)
                if not ref_js:
                    continue
                ref_bytes = read_asar_entry(data, header_size, header, f"{i18n_dir_rel}/{ref_js}")
                orig_html_bytes = read_asar_entry(data, header_size, header, html_rel)
                if ref_bytes is None or orig_html_bytes is None:
                    continue
                ref_map = json.loads(ref_bytes.decode("utf-8"))
                projected, _ft_total, _ft_translated = build_frame_type_catalog(ref_map, ft_pack)
                slice_bytes = json.dumps(projected, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                slice_rel = f"{i18n_dir_rel}/{lang_code}.js"
                existing_slice = read_asar_entry(data, header_size, header, slice_rel)
                is_new_slice = asar_entry(header, slice_rel) is None
                if existing_slice != slice_bytes:
                    upserts.append((slice_rel, slice_bytes, is_new_slice))

                patched_html_bytes = patch_appifact_index_html(
                    orig_html_bytes.decode("utf-8"), ed_type, lang_code
                ).encode("utf-8")
                if patched_html_bytes != orig_html_bytes:
                    upserts.append((html_rel, patched_html_bytes, False))

                thumb_rel = f"{base_dir}/artifact-type/thumbnail/thumbnail.json"
                orig_thumb = read_asar_entry(data, header_size, header, thumb_rel)
                if orig_thumb is not None:
                    patched_thumb = patch_appifact_thumbnail_json(orig_thumb, lang_code)
                    if patched_thumb != orig_thumb:
                        upserts.append((thumb_rel, patched_thumb, False))
                summary["frame_types_patched"] += 1

    if not upserts:
        return summary

    _commit_app_asar_upserts(app, asar_path, data, header_size, header, orig_entry_count, upserts)
    summary["written"] = True
    print(
        f"Patched app.asar ({lang_code}): desktop={summary['desktop_locale_written']}, "
        f"activation={summary['main_activation_patches']}, static={summary['main_static_patches']}, "
        f"consent={summary['native_consent_patches']}, frame_shell={summary['frame_shell_patched']}, "
        f"frame_types={summary['frame_types_patched']}"
    )
    if fs_stats is not None:
        translated_keys, total_keys, hash8 = fs_stats
        print(
            f"Patched app.asar frame-shell {lang_code} catalog "
            f"({translated_keys}/{total_keys} translated, v={hash8})"
        )
    return summary


def app_bundle_identifier(app: Path) -> str | None:
    """Return CFBundleIdentifier of *app*, or None when it cannot be read."""
    info_plist = app / "Contents/Info.plist"
    try:
        with info_plist.open("rb") as f:
            plist = plistlib.load(f)
        value = plist.get("CFBundleIdentifier")
        return value if isinstance(value, str) and value else None
    except Exception:
        return None


def sign_path(
    path: Path,
    entitlements_dir: Path,
    *,
    hardened_runtime: bool = True,
    force_get_task_allow: bool = False,
    designated_requirement: str | None = None,
) -> None:
    entitlements = load_entitlements(path)
    if entitlements is None:
        entitlements = {}
    if entitlements or force_get_task_allow:
        entitlements.pop("com.apple.application-identifier", None)
        entitlements.pop("com.apple.developer.team-identifier", None)
        entitlements.pop("keychain-access-groups", None)
        # Ad-hoc signatures do not have a real Team ID. Under hardened runtime,
        # Electron's main process otherwise fails library validation when it loads
        # bundled frameworks, even when the whole bundle is signed consistently.
        entitlements["com.apple.security.cs.disable-library-validation"] = True
        if force_get_task_allow:
            # Required for Frida/task_for_pid against this process under SIP.
            entitlements["com.apple.security.get-task-allow"] = True
            entitlements.setdefault("com.apple.security.cs.allow-jit", True)

    cmd = [
        "codesign",
        "--force",
        "--sign",
        "-",
        "--timestamp=none",
    ]
    if hardened_runtime:
        cmd.extend(["--options", "runtime", "--preserve-metadata=identifier,flags"])
    if entitlements:
        entitlement_path = entitlements_dir / f"{abs(hash(path.as_posix()))}.plist"
        entitlement_path.write_bytes(plistlib.dumps(entitlements, fmt=plistlib.FMT_XML))
        cmd.extend(["--entitlements", str(entitlement_path)])
    if designated_requirement:
        cmd.extend(["-r", f"=designated => {designated_requirement}"])
    cmd.append(str(path))

    result = run(cmd, check=False)
    if result.returncode != 0:
        print(result.stdout, end="")
        raise SystemExit(f"Failed to re-sign: {path}")


def is_signable_file(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    if path.suffix in {".dylib", ".node", ".so"}:
        return True
    return os.access(path, os.X_OK)


def _collect_sign_targets(app: Path) -> tuple[list[Path], list[Path]]:
    contents = app / "Contents"
    bundle_targets: list[Path] = []
    file_targets: list[Path] = []
    for root, dirs, files in os.walk(contents):
        root_path = Path(root)
        for dirname in dirs:
            path = root_path / dirname
            if path.suffix in {".app", ".framework"}:
                bundle_targets.append(path)
        for filename in files:
            path = root_path / filename
            if is_signable_file(path):
                file_targets.append(path)
    return file_targets, bundle_targets


def resign_app(app: Path) -> None:
    start = time.perf_counter()
    log("Re-signing patched app with local ad-hoc signature, preserving entitlements")
    entitlements_dir = Path(tempfile.mkdtemp(prefix="claude-zh-cn-entitlements."))
    file_targets, bundle_targets = _collect_sign_targets(app)

    # Sign nested Mach-O files first, then their containing bundles, then the outer app.
    log(f"  signing {len(file_targets)} executable files and {len(bundle_targets) + 1} bundles")
    sorted_file_targets = sorted(file_targets, key=lambda p: len(p.parts), reverse=True)
    for index, path in enumerate(sorted_file_targets, start=1):
        sign_path(path, entitlements_dir)
        if index % 25 == 0 or index == len(sorted_file_targets):
            log(f"  signed {index}/{len(sorted_file_targets)} executable files ({elapsed_since(start)})")
    sorted_bundle_targets = sorted(bundle_targets, key=lambda p: len(p.parts), reverse=True)
    for index, path in enumerate(sorted_bundle_targets, start=1):
        sign_path(path, entitlements_dir)
        if index % 10 == 0 or index == len(sorted_bundle_targets):
            log(f"  signed {index}/{len(sorted_bundle_targets)} nested bundles ({elapsed_since(start)})")
    # ShipIt validates downloaded updates against the installed app's designated
    # requirement. The ad-hoc default DR is a cdhash pin that no official update
    # can satisfy, which is why patched apps silently never install updates.
    # An identifier-only DR is satisfied by any official Claude release, so
    # auto-update keeps working (the update replaces the patch with the
    # official app; re-run the patch afterwards).
    bundle_id = app_bundle_identifier(app)
    if bundle_id:
        sign_path(app, entitlements_dir, designated_requirement=f'identifier "{bundle_id}"')
    else:
        log("  warning: CFBundleIdentifier not found; keeping default ad-hoc DR (auto-update will not install)")
        sign_path(app, entitlements_dir)
    log(f"Re-signed patched app in {elapsed_since(start)}")


def codesign_info(app: Path) -> dict[str, Any]:
    """Return a small codesign summary for *app* (best-effort)."""
    result = run(["codesign", "-dv", "--verbose=4", str(app)], check=False)
    text = (result.stdout or "") + (result.stderr or "")
    flags = ""
    for line in text.splitlines():
        if "flags=" in line:
            flags = line.split("flags=", 1)[-1].strip()
            break
    entitlements = load_entitlements(app) or {}
    return {
        "flags": flags,
        "adhoc": "adhoc" in flags or "Signature=adhoc" in text or "Signature=adhoc" in (result.stderr or ""),
        "hardened_runtime": "runtime" in flags,
        "get_task_allow": bool(entitlements.get("com.apple.security.get-task-allow")),
        "entitlements": entitlements,
        "raw": text,
    }










def clear_quarantine(app: Path) -> None:
    result = run(["xattr", "-dr", "com.apple.quarantine", str(app)], check=False)
    if result.returncode == 0:
        print("Cleared Gatekeeper quarantine attribute")


def _is_user_data_migrated_away(user_data_dir: Path) -> bool:
    if not user_data_dir.is_dir():
        return False
    try:
        return any(p.is_file() for p in user_data_dir.glob(".user-data-left.*"))
    except OSError:
        return False


def discover_claude_user_data_roots(user_home: Path) -> list[Path]:
    """发现当前用户的 Claude / Claude-3p 活跃数据目录（修复历史 config.name 判断缺陷并跳过已迁出目录）。"""
    roots: list[Path] = []
    app_support = user_home / "Library/Application Support"
    primary = app_support / "Claude"
    third_party = app_support / "Claude-3p"
    if not _is_user_data_migrated_away(primary):
        roots.append(primary)
    if third_party.is_dir() and not _is_user_data_migrated_away(third_party):
        roots.append(third_party)

    # 兼容 Linux 目录布局（仅当目录已存在时纳入）
    if sys.platform.startswith("linux"):
        for cand in (user_home / ".config/Claude", user_home / ".config/Claude-3p"):
            if cand.is_dir() and not _is_user_data_migrated_away(cand) and cand not in roots:
                roots.append(cand)
    return roots


def find_cowork_account_settings_files(roots: list[Path]) -> list[Path]:
    """严格只扫描 <userData>/local-agent-mode-sessions/*/*/cowork_account_settings.json（2 层子目录）。"""
    found: list[Path] = []
    for root in roots:
        sessions_root = root / "local-agent-mode-sessions"
        if not sessions_root.is_dir():
            continue
        for lvl1 in sorted(sessions_root.iterdir()):
            if not lvl1.is_dir():
                continue
            for lvl2 in sorted(lvl1.iterdir()):
                if not lvl2.is_dir():
                    continue
                cand = lvl2 / "cowork_account_settings.json"
                if cand.is_file():
                    found.append(cand)
    return found


def default_locale_rollback_state_path(user_home: Path) -> Path:
    return user_home / "Library/Application Support/Claude/.claude-zh-locale-rollback-state.json"


def _resolve_sudo_owner(user_home: Path) -> tuple[int | None, int | None]:
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    geteuid = getattr(os, "geteuid", None)
    if not (sudo_uid and sudo_gid) and callable(geteuid) and geteuid() == 0:
        owner = user_home.stat()
        return owner.st_uid, owner.st_gid
    if sudo_uid and sudo_gid:
        return int(sudo_uid), int(sudo_gid)
    return None, None


def _apply_owner_and_mode(path: Path, uid: int | None, gid: int | None, mode: int = 0o600) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    chown = getattr(os, "chown", None)
    if uid is not None and gid is not None and callable(chown):
        try:
            chown(path, uid, gid)
        except OSError:
            pass


def set_user_locale(
    user_home: Path,
    lang_code: str,
    *,
    rollback_state_path: Path | None = None,
) -> None:
    """Write locale into Claude (+ Claude-3p if present) config.json & cowork_account_settings.json."""
    roots = discover_claude_user_data_roots(user_home)
    uid, gid = _resolve_sudo_owner(user_home)

    is_zh_target = lang_code in {"zh-CN", "zh-TW", "zh-HK"}
    state_path = rollback_state_path or default_locale_rollback_state_path(user_home)
    state_data: dict[str, Any] = {"version": 1, "entries": {}}
    state_dirty = False
    if is_zh_target and state_path.is_file():
        try:
            loaded_state = load_json(state_path)
            if isinstance(loaded_state, dict) and isinstance(loaded_state.get("entries"), dict):
                state_data = loaded_state
        except Exception:
            pass

    def record_original(file_path: Path, kind: str, existed: bool, had_locale: bool, orig_locale: Any) -> None:
        nonlocal state_dirty
        if not is_zh_target:
            return
        key = str(file_path.resolve())
        entries = state_data.setdefault("entries", {})
        # 仅首次记录用户原始基线，二次安装或切语绝不覆写！
        if key in entries:
            return
        entries[key] = {
            "kind": kind,
            "existed": existed,
            "had_locale": had_locale,
            "original_locale": orig_locale if had_locale else None,
        }
        state_dirty = True

    for root in roots:
        config = root / "config.json"
        if config.parent.name.startswith("Claude-3p") and not config.parent.exists():
            continue
        config.parent.mkdir(parents=True, exist_ok=True)
        existed = config.exists()
        data: dict[str, Any] = {}
        if existed:
            try:
                loaded = load_json(config)
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                backup = config.with_suffix(".json.bak-invalid")
                shutil.copy2(config, backup)
                print(f"Existing config was not valid JSON; backed up to {backup}")
                data = {}
        had_locale = "locale" in data
        orig_locale = data.get("locale")
        record_original(config, "config", existed, had_locale, orig_locale)
        if data.get("locale") == lang_code:
            print(f"Claude config locale already {lang_code}: {config}")
            continue
        data["locale"] = lang_code
        save_json(config, data)
        _apply_owner_and_mode(config, uid, gid, 0o600)
        print(f"Set Claude config locale: {config} -> {lang_code}")

    # 同步更新 3P 账号设置文件 cowork_account_settings.json 中的 __account_profile.locale
    # 严禁触碰 Local Storage、Cookies、Token 及任何会话内容！
    for acct_path in find_cowork_account_settings_files(roots):
        try:
            acct_data = load_json(acct_path)
            if not isinstance(acct_data, dict):
                continue
        except Exception:
            continue
        profile = acct_data.get("__account_profile")
        if not isinstance(profile, dict):
            profile = {}
            acct_data["__account_profile"] = profile
        had_acct_locale = "locale" in profile
        orig_acct_locale = profile.get("locale")
        record_original(acct_path, "cowork_account_settings", True, had_acct_locale, orig_acct_locale)
        if profile.get("locale") == lang_code:
            print(f"Claude account profile locale already {lang_code}: {acct_path}")
            continue
        profile["locale"] = lang_code
        save_json(acct_path, acct_data)
        _apply_owner_and_mode(acct_path, uid, gid, 0o600)
        print(f"Set Claude account profile locale: {acct_path} -> {lang_code}")

    if is_zh_target and state_dirty:
        save_json(state_path, state_data)
        _apply_owner_and_mode(state_path, uid, gid, 0o600)
        print(f"Saved locale rollback snapshot: {state_path}")


def restore_user_locale(
    user_home: Path,
    *,
    rollback_state_path: Path | None = None,
) -> None:
    """卸载还原用户语言偏好：优先按 locale-rollback-state.json 精准恢复，无快照时仅安全回退中文代码且不伤 1P zh-Hans。"""
    uid, gid = _resolve_sudo_owner(user_home)
    state_path = rollback_state_path or default_locale_rollback_state_path(user_home)

    if state_path.is_file():
        try:
            state_data = load_json(state_path)
            entries = state_data.get("entries") if isinstance(state_data, dict) else None
            if isinstance(entries, dict):
                for raw_path, rec in entries.items():
                    if not isinstance(rec, dict):
                        continue
                    target = Path(raw_path)
                    if not target.is_file():
                        continue
                    kind = rec.get("kind")
                    existed = bool(rec.get("existed", True))
                    had_locale = bool(rec.get("had_locale", False))
                    orig_locale = rec.get("original_locale")
                    try:
                        doc = load_json(target)
                        if not isinstance(doc, dict):
                            continue
                    except Exception:
                        continue
                    if kind == "cowork_account_settings":
                        profile = doc.get("__account_profile")
                        if isinstance(profile, dict):
                            if had_locale and orig_locale is not None:
                                profile["locale"] = orig_locale
                            else:
                                profile.pop("locale", None)
                            save_json(target, doc)
                            _apply_owner_and_mode(target, uid, gid, 0o600)
                            print(f"Restored account profile locale: {target}")
                    else:
                        if had_locale and orig_locale is not None:
                            doc["locale"] = orig_locale
                            save_json(target, doc)
                            _apply_owner_and_mode(target, uid, gid, 0o600)
                            print(f"Restored Claude config locale ({orig_locale}): {target}")
                        else:
                            doc.pop("locale", None)
                            if not existed and not doc:
                                target.unlink(missing_ok=True)
                                print(f"Removed newly created empty config: {target}")
                            else:
                                save_json(target, doc)
                                _apply_owner_and_mode(target, uid, gid, 0o600)
                                print(f"Removed added locale key from config: {target}")
                state_path.unlink(missing_ok=True)
                return
        except Exception as exc:
            print(f"Failed to read locale rollback state ({exc}); falling back to safe zh rollback")

    # 无快照兜底：仅将 zh-CN / zh-TW / zh-HK 安全回退为 en-US，绝不误伤官方 1P 的 zh-Hans / zh-Hant
    zh_codes = {"zh-CN", "zh-TW", "zh-HK"}
    roots = discover_claude_user_data_roots(user_home)
    for root in roots:
        config = root / "config.json"
        if not config.is_file():
            continue
        try:
            doc = load_json(config)
            if isinstance(doc, dict) and doc.get("locale") in zh_codes:
                doc["locale"] = "en-US"
                save_json(config, doc)
                _apply_owner_and_mode(config, uid, gid, 0o600)
                print(f"Reset Claude config locale to en-US: {config}")
        except Exception:
            continue
    for acct_path in find_cowork_account_settings_files(roots):
        try:
            doc = load_json(acct_path)
            profile = doc.get("__account_profile") if isinstance(doc, dict) else None
            if isinstance(profile, dict) and profile.get("locale") in zh_codes:
                profile["locale"] = "en-US"
                save_json(acct_path, doc)
                _apply_owner_and_mode(acct_path, uid, gid, 0o600)
                print(f"Reset account profile locale to en-US: {acct_path}")
        except Exception:
            continue




def chown_to_sudo_user(path: Path) -> None:
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if sudo_uid and sudo_gid and path.exists():
        os.chown(path, int(sudo_uid), int(sudo_gid))


def load_json_object_or_backup(path: Path, dry_run: bool = False) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = load_json(path)
        if isinstance(data, dict):
            return data
        raise ValueError("JSON root is not an object")
    except Exception:
        backup = path.with_suffix(path.suffix + ".bak-invalid")
        if dry_run:
            print(f"[dry-run] Existing config is not valid JSON; would back up to {backup}")
        else:
            shutil.copy2(path, backup)
        return {}


def ensure_config_library_entry(meta: dict[str, Any], config_id: str) -> None:
    meta["appliedId"] = config_id
    entries = meta.get("entries")
    if not isinstance(entries, list):
        entries = []
        meta["entries"] = entries
    for entry in entries:
        if isinstance(entry, dict) and entry.get("id") == config_id:
            return
    entries.append({"id": config_id, "name": "Default"})


def get_existing_third_party_config(user_home: Path, dry_run: bool = False) -> tuple[Path, Path, dict[str, Any]] | None:
    config_library = user_home / "Library/Application Support/Claude-3p/configLibrary"
    meta_path = config_library / "_meta.json"
    if not meta_path.exists():
        return None

    meta = load_json_object_or_backup(meta_path, dry_run=dry_run)
    applied_id = meta.get("appliedId")
    config_id = str(applied_id) if isinstance(applied_id, str) and applied_id.strip() else ""
    if not config_id:
        return None

    config_path = config_library / f"{config_id}.json"
    if not config_path.exists():
        return None

    return meta_path, config_path, meta


def set_third_party_config_auto_updates(user_home: Path, enabled: bool, dry_run: bool = False) -> bool:
    existing = get_existing_third_party_config(user_home, dry_run=dry_run)
    if existing is None:
        return False

    meta_path, config_path, meta = existing
    config = load_json_object_or_backup(config_path, dry_run=dry_run)
    config["disableAutoUpdates"] = not enabled
    ensure_config_library_entry(meta, config_path.stem)

    state = "允许" if enabled else "禁止"
    if dry_run:
        print(f"[dry-run] Would update Claude-3p config and {state}自动更新: {config_path}")
        return True

    save_json(config_path, config)
    save_json(meta_path, meta)
    chown_to_sudo_user(config_path)
    chown_to_sudo_user(meta_path)

    print("允许更新成功" if enabled else "禁止更新成功")
    return True


def managed_preferences_user_name(user_home: Path) -> str:
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        return sudo_user
    return user_home.name


def set_macos_managed_auto_updates(user_home: Path, enabled: bool, dry_run: bool = False) -> bool:
    user_name = managed_preferences_user_name(user_home)
    plist_path = Path("/Library/Managed Preferences") / user_name / "com.anthropic.claudefordesktop.plist"
    data: dict[str, Any] = {}
    if plist_path.exists():
        try:
            with plist_path.open("rb") as f:
                loaded = plistlib.load(f)
            if isinstance(loaded, dict):
                data = loaded
            else:
                raise ValueError("plist root is not a dictionary")
        except Exception:
            backup = plist_path.with_suffix(plist_path.suffix + ".bak-invalid")
            if dry_run:
                print(f"[dry-run] Existing managed plist is invalid; would back up to {backup}")
            else:
                shutil.copy2(plist_path, backup)

    state = "允许" if enabled else "禁止"
    plist_existed = plist_path.exists()
    if enabled:
        data.pop("disableAutoUpdates", None)
    else:
        data["disableAutoUpdates"] = True

    if dry_run:
        action = "remove disableAutoUpdates from" if enabled else "write disableAutoUpdates=true to"
        print(f"[dry-run] Would {action} Claude Desktop managed policy and {state}自动更新: {plist_path}")
        return True

    if enabled and not plist_existed:
        print("允许更新成功")
        print(f"Claude Desktop managed policy was already absent: {plist_path}")
        return True

    plist_path.parent.mkdir(parents=True, exist_ok=True)
    with plist_path.open("wb") as f:
        plistlib.dump(data, f, sort_keys=True)
    os.chmod(plist_path, 0o644)
    print("允许更新成功" if enabled else "禁止更新成功")
    print(f"Updated Claude Desktop managed policy: {plist_path}")
    return True


def set_auto_updates(user_home: Path, enabled: bool, dry_run: bool = False) -> bool:
    if set_third_party_config_auto_updates(user_home, enabled=enabled, dry_run=dry_run):
        return True
    return set_macos_managed_auto_updates(user_home, enabled=enabled, dry_run=dry_run)


def read_skill_frontmatter(skill_md: Path) -> dict[str, str]:
    text = skill_md.read_text(encoding="utf-8")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}

    end = None
    for index, line in enumerate(lines[1:], start=1):
        if line.strip() == "---":
            end = index
            break
    if end is None:
        return {}

    data: dict[str, str] = {}
    key = ""
    value_lines: list[str] = []

    def flush() -> None:
        nonlocal key, value_lines
        if key:
            data[key] = "\n".join(line.strip() for line in value_lines).strip()
        key = ""
        value_lines = []

    for raw_line in lines[1:end]:
        if not raw_line.strip():
            if key and value_lines:
                value_lines.append("")
            continue
        if raw_line[:1].isspace():
            if key:
                value_lines.append(raw_line.strip())
            continue
        match = re.match(r"^([A-Za-z0-9_-]+):(?:\s*(.*))?$", raw_line)
        if not match:
            continue
        flush()
        key = match.group(1)
        value = (match.group(2) or "").strip()
        value_lines = [value] if value else []
    flush()
    return data


def discover_cc_switch_skills(skills_dir: Path) -> list[dict[str, Any]]:
    if not skills_dir.exists():
        raise SystemExit(f"CC Switch skills directory not found: {skills_dir}")
    if not skills_dir.is_dir():
        raise SystemExit(f"CC Switch skills path is not a directory: {skills_dir}")

    skills: list[dict[str, Any]] = []
    for path in sorted(skills_dir.iterdir(), key=lambda item: item.name):
        if not path.is_dir():
            continue
        skill_md = path / "SKILL.md"
        if not skill_md.is_file():
            continue
        frontmatter = read_skill_frontmatter(skill_md)
        name = frontmatter.get("name", "").strip() or path.name
        if not name:
            continue
        if "/" in name or "\\" in name or name in {".", ".."}:
            print(f"Invalid skill name, skipped: {name}")
            continue
        description = frontmatter.get("description", "").strip()
        skills.append({"name": name, "description": description, "path": path})
    return skills


def find_claude_desktop_skills_plugin_root(user_home: Path) -> Path:
    base = user_home / "Library/Application Support/Claude-3p/local-agent-mode-sessions/skills-plugin"
    if not base.exists():
        raise SystemExit(f"Claude Desktop skills-plugin directory not found: {base}")

    candidates: list[Path] = []
    for org_dir in sorted(base.iterdir(), key=lambda item: item.name):
        if not org_dir.is_dir():
            continue
        for plugin_dir in sorted(org_dir.iterdir(), key=lambda item: item.name):
            if (
                plugin_dir.is_dir()
                and (plugin_dir / "manifest.json").is_file()
                and (plugin_dir / "skills").is_dir()
            ):
                candidates.append(plugin_dir)

    if not candidates:
        raise SystemExit(f"No Claude Desktop skills plugin root found under: {base}")
    return max(candidates, key=lambda path: (path / "manifest.json").stat().st_mtime)


def load_skills_manifest(manifest_path: Path, dry_run: bool = False) -> dict[str, Any]:
    data = load_json_object_or_backup(manifest_path, dry_run=dry_run)
    skills = data.get("skills")
    if not isinstance(skills, list):
        data["skills"] = []
    return data


def sync_cc_switch_skills(user_home: Path, skills_dir: Path, dry_run: bool = False) -> bool:
    plugin_root = find_claude_desktop_skills_plugin_root(user_home)
    desktop_skills_dir = plugin_root / "skills"
    manifest_path = plugin_root / "manifest.json"
    manifest = load_skills_manifest(manifest_path, dry_run=dry_run)
    manifest_skills = manifest["skills"]
    existing_manifest_names = {
        str(item.get("name"))
        for item in manifest_skills
        if isinstance(item, dict) and isinstance(item.get("name"), str)
    }

    cc_skills = discover_cc_switch_skills(skills_dir)
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    added = 0
    skipped = 0

    print(f"Claude Desktop skills plugin: {plugin_root}")
    print(f"CC Switch skills source: {skills_dir}")

    for skill in cc_skills:
        name = str(skill["name"])
        source = Path(skill["path"])
        target = desktop_skills_dir / name

        if target.exists() or target.is_symlink() or name in existing_manifest_names:
            print(f"已存在，跳过: {name}")
            skipped += 1
            continue

        print(f"{'[dry-run] Would sync' if dry_run else '同步'}: {name} -> {source}")
        if not dry_run:
            os.symlink(source, target, target_is_directory=True)
        manifest_skills.append(
            {
                "skillId": name,
                "name": name,
                "description": str(skill["description"]),
                "creatorType": "user",
                "syncManaged": False,
                "updatedAt": now,
                "enabled": True,
            }
        )
        existing_manifest_names.add(name)
        added += 1

    if added:
        manifest["lastUpdated"] = int(time.time() * 1000)
        backup = manifest_path.with_name("manifest.json.bak-before-cc-switch-sync")
        if dry_run:
            print(f"[dry-run] Would back up manifest to: {backup}")
            print(f"[dry-run] Would update manifest: {manifest_path}")
        else:
            shutil.copy2(manifest_path, backup)
            chown_to_sudo_user(backup)
            save_json(manifest_path, manifest)
            chown_to_sudo_user(manifest_path)

    print(f"同步完成：新增 {added} 个，跳过 {skipped} 个。")
    if dry_run:
        print("[dry-run] 未写入任何文件。")
    return True


def path_is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def unsync_cc_switch_skills(user_home: Path, skills_dir: Path, dry_run: bool = False) -> bool:
    plugin_root = find_claude_desktop_skills_plugin_root(user_home)
    desktop_skills_dir = plugin_root / "skills"
    manifest_path = plugin_root / "manifest.json"
    manifest = load_skills_manifest(manifest_path, dry_run=dry_run)
    manifest_skills = manifest["skills"]
    cc_skills = discover_cc_switch_skills(skills_dir)
    cc_root = skills_dir.resolve()
    removed_names: set[str] = set()
    skipped = 0

    print(f"Claude Desktop skills plugin: {plugin_root}")
    print(f"CC Switch skills source: {skills_dir}")

    for skill in cc_skills:
        name = str(skill["name"])
        target = desktop_skills_dir / name
        if not target.is_symlink():
            print(f"不是 CC Switch 同步软链接，跳过: {name}")
            skipped += 1
            continue

        try:
            resolved_target = target.resolve(strict=False)
        except OSError:
            print(f"无法解析软链接，跳过: {target}")
            skipped += 1
            continue

        if not path_is_within(resolved_target, cc_root):
            print(f"软链接目标不在 CC Switch skills 目录内，跳过: {name}")
            skipped += 1
            continue

        print(f"{'[dry-run] Would remove sync' if dry_run else '删除同步'}: {name} -> {resolved_target}")
        if not dry_run:
            target.unlink()
        removed_names.add(name)

    if removed_names:
        kept_skills = [
            item
            for item in manifest_skills
            if not (
                isinstance(item, dict)
                and isinstance(item.get("name"), str)
                and item.get("name") in removed_names
            )
        ]
        removed_manifest_count = len(manifest_skills) - len(kept_skills)
        manifest["skills"] = kept_skills
        manifest["lastUpdated"] = int(time.time() * 1000)
        backup = manifest_path.with_name("manifest.json.bak-before-cc-switch-sync")
        if dry_run:
            print(f"[dry-run] Would remove {removed_manifest_count} manifest entries")
            print(f"[dry-run] Would back up manifest to: {backup}")
            print(f"[dry-run] Would update manifest: {manifest_path}")
        else:
            shutil.copy2(manifest_path, backup)
            chown_to_sudo_user(backup)
            save_json(manifest_path, manifest)
            chown_to_sudo_user(manifest_path)
        print(f"取消同步完成：删除 {len(removed_names)} 个软链接，删除 {removed_manifest_count} 条 manifest 记录，跳过 {skipped} 个。")
    else:
        print(f"取消同步完成：删除 0 个，跳过 {skipped} 个。")

    if dry_run:
        print("[dry-run] 未写入任何文件。")
    return True


def backup_and_replace(original: Path, patched: Path, dry_run: bool) -> Path:
    start = time.perf_counter()
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = original.with_name(f"Claude.backup-before-zh-CN-{stamp}.app")
    if dry_run:
        print(f"[dry-run] Would move {original} -> {backup}")
        print(f"[dry-run] Would move {patched} -> {original}")
        return backup

    log(f"Backing up current app: {backup}")
    shutil.move(str(original), str(backup))
    log(f"Installing patched app: {original}")
    shutil.move(str(patched), str(original))
    log(f"Replaced app in {elapsed_since(start)}")
    return backup


def remove_path(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def find_app_backups(app: Path) -> list[Path]:
    return sorted(path for path in app.parent.glob(BACKUP_GLOB) if path.is_dir())


def bundle_version(app: Path) -> str:
    """Return the app bundle version, or "0" when it cannot be read."""
    info_plist = app / "Contents/Info.plist"
    try:
        with info_plist.open("rb") as f:
            info = plistlib.load(f)
    except Exception:
        return "0"
    for key in ("CFBundleShortVersionString", "CFBundleVersion"):
        value = info.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "0"


def version_key(value: str) -> tuple[int, ...]:
    """Numeric sort key for versions like "1.2" or "1.46388.3"."""
    parts = [int(part) for part in re.findall(r"\d+", value)]
    return tuple(parts + [0] * (3 - len(parts)))


def _official_signature(info: dict[str, Any]) -> bool:
    """Classify a codesign_info() result as an unpatched official build."""
    if info.get("adhoc"):
        return False
    return "Authority=Developer ID Application" in info.get("raw", "")


def is_officially_signed(app: Path) -> bool:
    """True when *app* still carries its official Developer ID signature.

    The patcher always re-signs with an ad-hoc signature, so a non-official
    signature means the on-disk app was patched (or Frida-prepared) by this
    toolchain and only a backup restore brings back clean official resources.
    Anything unreadable counts as non-official to stay conservative.
    """
    try:
        return _official_signature(codesign_info(app))
    except Exception:
        return False


def preinstall_should_restore(app: Path) -> bool:
    """True when the installed app needs a backup restore before re-patching.

    Auto-update replaces the patched app with an official build, so an
    officially signed install is never restored: restoring would downgrade
    Claude to a stale backup and delete the fresh version (issue #156).
    """
    return not (app.exists() and is_officially_signed(app))


def select_backup(backups: list[Path]) -> Path:
    """Pick the backup with the highest bundled version (name as tie-breaker).

    Restoring the oldest backup could downgrade Claude below the currently
    installed version; the highest-version backup is the safest official
    snapshot to fall back to.
    """
    return max(backups, key=lambda path: (version_key(bundle_version(path)), path.name))


def prune_stale_backups(app: Path, keep: Path, dry_run: bool) -> None:
    """Delete all zh-CN app backups except *keep*."""
    for path in find_app_backups(app):
        if path == keep:
            continue
        if dry_run:
            print(f"[dry-run] Would delete stale backup: {path}")
            continue
        print(f"Deleting stale backup: {path}")
        remove_path(path)


def restore_backup(app: Path, dry_run: bool) -> Path:
    backups = find_app_backups(app)
    if not backups:
        raise SystemExit(f"No Claude backup found in {app.parent}: {BACKUP_GLOB}")

    backup = select_backup(backups)
    extra_backups = [path for path in backups if path != backup]
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    current_tmp = app.with_name(f"Claude.restore-current-{stamp}.app")

    if dry_run:
        if app.exists():
            print(f"[dry-run] Would move current app {app} -> {current_tmp}")
        print(f"[dry-run] Would restore backup {backup} -> {app}")
        for extra_backup in extra_backups:
            print(f"[dry-run] Would delete extra backup: {extra_backup}")
        return backup

    if app.exists():
        print(f"Moving current app aside: {current_tmp}")
        shutil.move(str(app), str(current_tmp))

    try:
        print(f"Restoring backup: {backup}")
        shutil.move(str(backup), str(app))
    except Exception:
        if current_tmp.exists() and not app.exists():
            shutil.move(str(current_tmp), str(app))
        raise

    if current_tmp.exists():
        print(f"Removing replaced app: {current_tmp}")
        remove_path(current_tmp)
    for extra_backup in extra_backups:
        print(f"Deleting extra backup: {extra_backup}")
        remove_path(extra_backup)
    return backup


def verify_electron_asar_integrity(app: Path) -> None:
    info_plist = app / "Contents/Info.plist"
    with info_plist.open("rb") as f:
        info = plistlib.load(f)
    integrity = info.get("ElectronAsarIntegrity", {})
    if not isinstance(integrity, dict):
        raise SystemExit("Unsupported ElectronAsarIntegrity shape in Info.plist.")

    targets = [("Resources/app.asar", app / APP_ASAR_REL)]
    frontend_asar = app / FRONTEND_ASAR_REL
    if frontend_asar.is_file():
        targets.append(("Resources/ion-dist.asar", frontend_asar))

    for key, asar_path in targets:
        entry = integrity.get(key)
        # app.asar 必须由官方声明；ion-dist.asar 仅在应用声明了完整性时才校验。
        if not isinstance(entry, dict):
            if key == "Resources/app.asar":
                raise SystemExit(f"Electron {key} integrity entry is missing from Info.plist.")
            continue
        data = asar_path.read_bytes()
        _header_size, header_string, _header = read_asar_header(data, asar_path)
        expected = asar_header_hash(header_string)
        actual = entry.get("hash")
        if actual != expected:
            raise SystemExit(
                f"Electron {key} integrity mismatch: "
                f"Info.plist has {actual!r}, expected {expected}."
            )
        print(f"Verified Electron {key} integrity")
    verify_integrity_digest_slot(app, integrity)




def read_frontend_entry(app: Path, relative: str) -> bytes | None:
    """Read one frontend file whether it lives in ion-dist/ or ion-dist.asar."""
    asar = app / FRONTEND_ASAR_REL
    if asar.is_file():
        data = asar.read_bytes()
        header_size, _header_string, header = read_asar_header(data, asar)
        return read_asar_entry(data, header_size, header, relative)
    path = app / FRONTEND_DIR_REL / relative
    return path.read_bytes() if path.is_file() else None


def verify(app: Path, lang_code: str) -> None:
    start = time.perf_counter()
    raw = read_frontend_entry(app, f"i18n/{lang_code}.json")
    if raw is None:
        raise SystemExit(f"Missing frontend i18n catalog: i18n/{lang_code}.json")
    data = json.loads(raw.decode("utf-8"))
    values = [v for v in data.values() if isinstance(v, str)]
    chinese = sum(1 for v in values if re.search(r"[\u4e00-\u9fff]", v))
    print(f"Verified frontend {lang_code} JSON: {chinese}/{len(values)} strings contain Chinese")

    if read_frontend_entry(app, "i18n/dynamic/en-US.json") is not None:
        if read_frontend_entry(app, f"i18n/dynamic/{lang_code}.json") is None:
            raise SystemExit(
                f"Missing required dynamic i18n catalog: i18n/dynamic/{lang_code}.json; "
                "Claude >= 2.9939.2 fails to load the language without it."
            )
        print(f"Verified frontend dynamic {lang_code} catalog exists")

    if read_frontend_entry(app, "frame-shell.html") is not None and any(
        read_frontend_entry(app, f"i18n/frame-shell/{loc}.json") is not None
        for loc in ("en-US", "de-DE", "fr-FR", "ja-JP")
    ):
        if read_frontend_entry(app, f"i18n/frame-shell/{lang_code}.json") is None:
            raise SystemExit(
                f"Missing frame-shell i18n catalog: i18n/frame-shell/{lang_code}.json"
            )
        print(f"Verified frontend frame-shell {lang_code} catalog exists")

    verify_electron_asar_integrity(app)

    verify_result = run(["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app)], check=False)
    if verify_result.returncode == 0:
        print("Verified app signature")
    else:
        print("App signature verification failed:")
        print(verify_result.stdout, end="")
        raise SystemExit("Refusing to install an app with an invalid signature.")

    entitlements = read_entitlements(app)
    if "com.apple.security.virtualization" in entitlements:
        print("Verified virtualization entitlement")
    else:
        raise SystemExit("Virtualization entitlement is missing after re-signing.")

    result = run(["codesign", "-dv", str(app)], check=False).stdout
    for line in result.splitlines():
        if line.startswith("TeamIdentifier="):
            print(line)
    log(f"Verification finished in {elapsed_since(start)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Patch Claude Desktop with Chinese language resources.")
    parser.add_argument("--app", type=Path, default=APP_DEFAULT, help="Path to Claude.app")
    parser.add_argument("--user-home", type=Path, default=Path.home(), help="Home directory whose Claude config should be updated")
    parser.add_argument("--lang", choices=["zh-CN", "zh-TW", "zh-HK"], default="zh-CN", help="Language code to install (default: zh-CN)")
    parser.add_argument("--dry-run", action="store_true", help="Prepare and verify a patched temp app, but do not replace /Applications/Claude.app")
    parser.add_argument("--launch", action="store_true", help="Launch Claude after installation")
    parser.add_argument("--restore", action="store_true", help="Restore the latest macOS app backup and delete other backups")
    parser.add_argument(
        "--restore-if-backup-exists",
        action="store_true",
        help="Before install, restore the latest app backup when the installed app is patched; skip when it is an official build",
    )
    parser.add_argument(
        "--skip-asar-patch",
        action="store_true",
        help="Deprecated and ignored: this localization no longer modifies app.asar",
    )
    parser.add_argument(
        "--set-auto-updates",
        choices=["enabled", "disabled"],
        help="Only update Claude Desktop auto-update setting, then exit",
    )
    parser.add_argument(
        "--sync-cc-switch-skills",
        action="store_true",
        help="Link missing CC Switch skills into Claude Desktop and update the skills manifest, then exit",
    )
    parser.add_argument(
        "--unsync-cc-switch-skills",
        action="store_true",
        help="Remove CC Switch skill symlinks from Claude Desktop and update the skills manifest, then exit",
    )
    parser.add_argument(
        "--cc-switch-skills-dir",
        type=Path,
        help="CC Switch skills directory (default: USER_HOME/.cc-switch/skills)",
    )
    args = parser.parse_args()

    if args.set_auto_updates:
        set_auto_updates(
            args.user_home,
            enabled=args.set_auto_updates == "enabled",
            dry_run=args.dry_run,
        )
        return 0

    if args.sync_cc_switch_skills:
        sync_cc_switch_skills(
            args.user_home,
            args.cc_switch_skills_dir or args.user_home / ".cc-switch/skills",
            dry_run=args.dry_run,
        )
        return 0

    if args.unsync_cc_switch_skills:
        unsync_cc_switch_skills(
            args.user_home,
            args.cc_switch_skills_dir or args.user_home / ".cc-switch/skills",
            dry_run=args.dry_run,
        )
        return 0

    try:
        in_applications = args.app.resolve().as_posix().startswith("/Applications/")
    except Exception:
        in_applications = str(args.app).startswith("/Applications/")
    if os.geteuid() != 0 and in_applications and not args.dry_run:
        print("This usually needs sudo because /Applications is protected.", file=sys.stderr)

    if args.restore:
        if args.dry_run:
            print("[dry-run] Claude will not be quit.")
        else:
            quit_claude()
        restored = restore_backup(args.app, args.dry_run)
        if args.dry_run:
            print(f"[dry-run] Would restore Claude user locale under: {args.user_home}")
        else:
            restore_user_locale(args.user_home)
            print(f"Restored from backup: {restored}")
            if args.launch:
                run(["open", "-a", str(args.app)], check=False)
        print("Done. Claude Desktop has been restored from the latest backup.")
        return 0

    if args.restore_if_backup_exists:
        if not find_app_backups(args.app):
            print(f"No Claude backup found in {args.app.parent}: {BACKUP_GLOB}; skipping pre-install restore.")
            return 0
        if not preinstall_should_restore(args.app):
            # Auto-update replaces the patched app with an official build, so a
            # lingering backup is stale here. Restoring it would downgrade Claude
            # and delete the fresh version (issue #156); patch this app directly.
            print(
                f"Officially signed app detected: {args.app} "
                f"(version {bundle_version(args.app)}); skipping pre-install restore."
            )
            return 0
        if args.dry_run:
            print("[dry-run] Claude will not be quit.")
        else:
            quit_claude()
        restored = restore_backup(args.app, args.dry_run)
        if not args.dry_run:
            print(f"Restored from backup before install: {restored}")
        print("Done. Existing Chinese patch has been cleared before install.")
        return 0

    lang_code = args.lang
    config = get_language_config(lang_code)
    label = config["label"]

    require_file(config["frontend_translation"])
    require_file(config["frontend_hardcoded"])
    require_file(config["desktop_translation"])
    require_file(config["localizable_strings"])
    if not args.app.exists():
        raise SystemExit(f"Claude.app not found: {args.app}")
    require_virtualization_entitlement(args.app)

    if args.dry_run:
        print("[dry-run] Claude will not be quit.")
    else:
        quit_claude()
    tmp_root = Path(tempfile.mkdtemp(prefix=f"claude-{lang_code}-patch."))
    patched_app = tmp_root / "Claude.app"

    copy_app(args.app, patched_app)
    frontend_target = prepare_frontend_target(patched_app)
    try:
        patch_language_whitelist(patched_app, lang_code)
        patch_hardcoded_frontend_strings(patched_app, lang_code)
        patch_slash_command_menu(patched_app, lang_code)
        patch_language_display_names(patched_app)
        merge_frontend_locale(patched_app, lang_code)
        install_desktop_locale(patched_app, lang_code)
        install_statsig_locale(patched_app, lang_code)
        install_dynamic_locale(patched_app, lang_code)
        patch_index_html_i18n(patched_app, lang_code)
        patch_ion_standalone_html_titles(patched_app, lang_code)
        install_frame_shell_locale(patched_app, lang_code)
        sync_frame_shell_files_manifest(patched_app)
        finalize_frontend_target(patched_app, frontend_target)
        patch_app_asar(patched_app, lang_code)
    finally:
        cleanup_frontend_target(frontend_target)
    resign_app(patched_app)
    clear_quarantine(patched_app)
    if args.dry_run:
        print(f"[dry-run] Would set Claude config locale under: {args.user_home}")
    else:
        set_user_locale(args.user_home, lang_code)
    verify(patched_app, lang_code)

    backup = backup_and_replace(args.app, patched_app, args.dry_run)
    if not args.dry_run:
        print(f"Backup kept at: {backup}")
        prune_stale_backups(args.app, keep=backup, dry_run=False)
        if args.launch:
            run(["open", "-a", str(args.app)], check=False)

    print(f"Done. Select Language -> {label} in Claude if it is not already selected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = fileURLToPath(new URL("..", import.meta.url));
const PYTHON = process.platform === "win32" ? "python" : "python3";

function runPython(code, extraArgs = []) {
  return spawnSync(PYTHON, ["-I", "-X", "utf8", "-c", code, ...extraArgs], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
}

test("macOS Antigravity 补丁器：就地差量修补保留 unpacked/executable、刷新完整性槽位、幂等热更新与无损还原", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "ag-macos-patch-"));
  try {
    const pyScript = `
import hashlib, json, plistlib, struct, sys
from pathlib import Path

root = Path(sys.argv[1])
repo = Path(sys.argv[2])
sys.path.insert(0, str(repo / "scripts"))
import patch_claude_zh_cn as core
import patch_antigravity_macos as ag

def make_asar(out_path: Path, files_spec: dict, extra_meta: dict | None = None) -> tuple[str, bytes]:
    extra_meta = extra_meta or {}
    header = {"files": {}}
    chunks = []
    offset = 0
    for rel, content in files_spec.items():
        parts = rel.split("/")
        node = header
        for p in parts[:-1]:
            node = node.setdefault("files", {}).setdefault(p, {"files": {}})
        meta = dict(extra_meta.get(rel, {}))
        if meta.get("unpacked"):
            meta.setdefault("size", len(content))
            node.setdefault("files", {})[parts[-1]] = meta
        else:
            meta["size"] = len(content)
            meta["offset"] = str(offset)
            meta["integrity"] = ag._compute_bytes_integrity(content)
            node.setdefault("files", {})[parts[-1]] = meta
            chunks.append(content)
            offset += len(content)
    hstr = json.dumps(header, separators=(",", ":"), ensure_ascii=False)
    hbytes = hstr.encode("utf-8")
    psize = core.align4(4 + len(hbytes))
    hsize = 4 + psize
    blob = struct.pack("<II", 4, hsize) + struct.pack("<II", psize, len(hbytes)) + hbytes + b"\\x00" * (psize - 4 - len(hbytes)) + b"".join(chunks)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)
    return core.asar_header_hash(hstr), blob

app = root / "Antigravity.app"
asar_path = app / "Contents/Resources/app.asar"
orig_files = {
    "dist/preload.js": b"console.log('preload');\\n",
    "dist/menu.js": b"const { Menu } = require('electron');\\n",
    "dist/redirects.js": b"exports.pluginResponse = function(r) { return r; };\\n",
    "dist/tray.js": b"const items = [{ label: 'Show Antigravity' }, { label: 'Quit' }];\\n",
    "dist/loadingOverlay.js": b"const html = '<div>Loading Antigravity</div>';\\n",
    "bin/tool.js": b"#!/usr/bin/env node\\nconsole.log('keep');\\n",
    "native/addon.node": b"NATIVE_UNPACKED_MARKER",
}
extra_meta = {
    "bin/tool.js": {"executable": True},
    "native/addon.node": {"unpacked": True},
}
orig_hash, orig_blob = make_asar(asar_path, orig_files, extra_meta)

# 构造同步包含 Info.plist ElectronAsarIntegrity 与 Electron 37+ 摘要槽位的假框架二进制
unpacked_file = app / "Contents/Resources/app.asar.unpacked/native/addon.node"
unpacked_file.parent.mkdir(parents=True, exist_ok=True)
unpacked_file.write_bytes(b"NATIVE_UNPACKED_REAL_BYTES")

integrity_dict = {"Resources/app.asar": {"algorithm": "SHA256", "hash": orig_hash}}
info_plist = app / "Contents/Info.plist"
info_plist.write_bytes(plistlib.dumps({
    "CFBundleIdentifier": "com.google.antigravity",
    "CFBundleShortVersionString": "2.35.1",
    "CFBundleVersion": "2351",
    "ElectronAsarIntegrity": integrity_dict,
}, fmt=plistlib.FMT_BINARY))

fw_path = app / core.ELECTRON_FRAMEWORK_REL
fw_path.parent.mkdir(parents=True, exist_ok=True)
orig_digest = core.compute_integrity_dictionary_digest(integrity_dict).encode("ascii")
fw_path.write_bytes(b"HEADER" + core.INTEGRITY_DIGEST_SENTINEL + b"10" + orig_digest + b"TRAILER")

ls_path = app / "Contents/Resources/bin/language_server"
ls_path.parent.mkdir(parents=True, exist_ok=True)
orig_ls_blob = b"MACH_FAKE" + ag.LS_TITLE_PROMPT_PAIRS[0][0] + b"\\x00SEP\\x00" + ag.LS_TITLE_PROMPT_PAIRS[1][0] + b"END"
ls_path.write_bytes(orig_ls_blob)

res_dir = repo / "resources/antigravity"

# 1. 首次安装
res1 = ag.install_antigravity(app, res_dir, skip_quit=True, skip_codesign=True)
assert "dist/preload.js" in res1["injected"]
assert "dist/menu.js" in res1["injected"]
assert "dist/redirects.js" in res1["injected"]
assert "dist/swarm-translator.js" in res1["injected"]
assert "dist/tray.js" in res1["injected"]
assert "dist/loadingOverlay.js" in res1["injected"]
assert res1["integrity_updated"] is True
assert res1["language_server_titles"]["status"] == "patched"
assert res1["language_server_titles"]["patched"] == 2
patched_ls_blob = ls_path.read_bytes()
assert len(patched_ls_blob) == len(orig_ls_blob)
assert b"Simplified Chinese title" in patched_ls_blob
assert "修复登录跳转缺陷".encode("utf-8") in patched_ls_blob
assert b"3-5 words, title-cased" not in patched_ls_blob

# 校验修补后的 ASAR：目标全注入、unpacked/executable 完整保留、原字节与外部文件原封不动
patched_data = asar_path.read_bytes()
hs, hstr, h = core.read_asar_header(patched_data, asar_path)
assert core.asar_header_hash(hstr) == res1["header_sha256"]
assert core.asar_entry(h, "bin/tool.js").get("executable") is True
assert core.asar_entry(h, "native/addon.node").get("unpacked") is True
assert unpacked_file.read_bytes() == b"NATIVE_UNPACKED_REAL_BYTES"
assert core.read_asar_entry(patched_data, hs, h, "bin/tool.js") == orig_files["bin/tool.js"]
preload_patched = core.read_asar_entry(patched_data, hs, h, "dist/preload.js").decode("utf-8")
redirects_patched = core.read_asar_entry(patched_data, hs, h, "dist/redirects.js").decode("utf-8")
swarm_in_asar = core.read_asar_entry(patched_data, hs, h, "dist/swarm-translator.js").decode("utf-8")
tray_patched = core.read_asar_entry(patched_data, hs, h, "dist/tray.js").decode("utf-8")
loading_patched = core.read_asar_entry(patched_data, hs, h, "dist/loadingOverlay.js").decode("utf-8")
assert "Antigravity Chinese Localization Engine" in preload_patched
assert "Antigravity Chinese Localization Engine - Swarm" in redirects_patched
assert "Antigravity Chinese Localization Engine - Swarm Board" in swarm_in_asar
assert "'显示 Antigravity'" in tray_patched and "'退出'" in tray_patched
assert ">正在加载 Antigravity<" in loading_patched

# 校验 Info.plist 与 Electron 37+ 槽位一致性（使用上游官方核验函数）
info_after = plistlib.loads(info_plist.read_bytes())
assert info_after["ElectronAsarIntegrity"]["Resources/app.asar"]["hash"] == res1["header_sha256"]
core.verify_integrity_digest_slot(app, info_after["ElectronAsarIntegrity"])

# 2. 同版本二次安装（幂等热更新，只保留 1 份官方备份且注入不重复）
res2 = ag.install_antigravity(app, res_dir, skip_quit=True, skip_codesign=True)
assert len(ag.list_backups(app)) == 1
patched_data2 = asar_path.read_bytes()
hs2, _hstr2, h2 = core.read_asar_header(patched_data2, asar_path)
preload2 = core.read_asar_entry(patched_data2, hs2, h2, "dist/preload.js").decode("utf-8")
redirects2 = core.read_asar_entry(patched_data2, hs2, h2, "dist/redirects.js").decode("utf-8")
assert preload2.count("// Antigravity Chinese Localization Engine") == 1
assert redirects2.count("// Antigravity Chinese Localization Engine - Swarm") == 1

# 3. 模拟官方恢复后校验逐字节还原回原始 ASAR 与 Info.plist
restored = ag.restore_antigravity(app, skip_quit=True)
assert restored is True
assert len(ag.list_backups(app)) == 0
assert asar_path.read_bytes() == orig_blob
assert ls_path.read_bytes() == orig_ls_blob
info_restored = plistlib.loads(info_plist.read_bytes())
assert info_restored["ElectronAsarIntegrity"]["Resources/app.asar"]["hash"] == orig_hash
core.verify_integrity_digest_slot(app, info_restored["ElectronAsarIntegrity"])
print("MACOS_PATCH_E2E_OK")
`;
    const res = runPython(pyScript, [tempDir, REPO_ROOT]);
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /MACOS_PATCH_E2E_OK/);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("macOS Antigravity 补丁器拦截恶意 ASAR 路径穿越条目", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "ag-macos-evil-"));
  try {
    const pyScript = `
import json, struct, sys
from pathlib import Path

root = Path(sys.argv[1])
repo = Path(sys.argv[2])
sys.path.insert(0, str(repo / "scripts"))
import patch_claude_zh_cn as core
import patch_antigravity_macos as ag

evil_asar = root / "evil.asar"
header = {"files": {"..": {"files": {"pwn.js": {"size": 4, "offset": "0"}}}}}
hbytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
psize = core.align4(4 + len(hbytes))
hsize = 4 + psize
blob = struct.pack("<II", 4, hsize) + struct.pack("<II", psize, len(hbytes)) + hbytes + b"\\x00" * (psize - 4 - len(hbytes)) + b"evil"
evil_asar.write_bytes(blob)

try:
    ag.patch_asar_in_place(evil_asar, repo / "resources/antigravity")
except SystemExit as exc:
    assert "不安全路径" in str(exc), f"unexpected error: {exc}"
    print("EVIL_PATH_BLOCKED")
    raise SystemExit(0)
raise SystemExit("Expected SystemExit for path traversal!")
`;
    const res = runPython(pyScript, [tempDir, REPO_ROOT]);
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /EVIL_PATH_BLOCKED/);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("macOS 0.8.0 双端打包器产物包含完整双端资源、Unix 执行权限且两次构建哈希完全可复现", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "ag-macos-pkg-"));
  try {
    const pyScript = `
import importlib.util, plistlib, sys, zipfile
from pathlib import Path

out_dir = Path(sys.argv[1])
repo = Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("macos_pkg", repo / "macos/package.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

zip1, sha1, cnt1 = mod.build_package(out_dir)
zip2, sha2, cnt2 = mod.build_package(out_dir)
assert sha1 == sha2, f"Non-deterministic zip: {sha1} vs {sha2}"
assert cnt1 == cnt2

prefix = f"ClaudeDesktop-ZH-CN-macOS-{mod.VERSION}"
required_exec = [
    f"{prefix}/打开中文助手.command",
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/MacOS/ClaudeZhLauncher",
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/launch.command",
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/scripts/patch_antigravity_macos.py",
]
required_files = [
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/scripts/patch_claude_zh_cn.py",
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/resources/frontend-zh-CN.json",
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/resources/antigravity/dom-translator.js",
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/resources/antigravity/menu-translator.js",
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/resources/antigravity/swarm-translator.js",
    f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/resources/antigravity/swarm-redirects-hook.js",
]

with zipfile.ZipFile(zip1) as zf:
    names = set(zf.namelist())
    for p in required_exec:
        assert p in names, f"missing exec: {p}"
        mode = (zf.getinfo(p).external_attr >> 16) & 0o777
        assert mode == 0o755, f"expected 0755 for {p}, got {oct(mode)}"
    for p in required_files:
        assert p in names, f"missing file: {p}"
    # 校验包内 Shell 启动器保持纯 LF 无 CR
    launch_bytes = zf.read(f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Resources/launch.command")
    assert b"\\r" not in launch_bytes, "launch.command must use LF line endings"
    plist = plistlib.loads(zf.read(f"{prefix}/ClaudeDesktop-ZH-CN.app/Contents/Info.plist"))
    assert plist["CFBundleShortVersionString"] == "0.8.0"

print(f"MACOS_PKG_OK sha={sha1} files={cnt1}")
`;
    const res = runPython(pyScript, [tempDir, REPO_ROOT]);
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /MACOS_PKG_OK/);

    // 确认仓库源码中的脚本均为纯 LF（无 CR）
    for (const rel of ["scripts/patch_antigravity_macos.py", "macos/launch.command", "macos/package.py"]) {
      const raw = await readFile(join(REPO_ROOT, rel));
      assert.equal(raw.includes(0x0d), false, `${rel} 不得包含 CR 回车符`);
    }
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("macOS 原生 DMG 构建脚本、真机验签脚本与云端工作流契约完整且纯 LF", async () => {
  const buildSh = await readFile(join(REPO_ROOT, "macos/build_dmg.sh"), "utf8");
  const verifyPy = await readFile(join(REPO_ROOT, "macos/verify_on_macos.py"), "utf8");
  const wf = await readFile(join(REPO_ROOT, ".github/workflows/macos-dmg.yml"), "utf8");
  const launchSh = await readFile(join(REPO_ROOT, "macos/launch.command"), "utf8");

  assert.match(buildSh, /hdiutil create/);
  assert.match(buildSh, /hdiutil verify/);
  assert.match(buildSh, /hdiutil attach/);
  assert.match(buildSh, /codesign --verify --deep --strict/);
  assert.match(verifyPy, /REAL_MACOS_CODESIGN_AND_RESTORE_OK/);
  assert.match(wf, /runs-on:\s*macos-latest/);
  assert.match(wf, /bash macos\/build_dmg\.sh/);
  assert.match(wf, /gh release upload/);
  assert.match(launchSh, /"\$PYTHON" -I -B -u /);

  for (const rel of ["macos/build_dmg.sh", "macos/verify_on_macos.py", ".github/workflows/macos-dmg.yml"]) {
    const raw = await readFile(join(REPO_ROOT, rel));
    assert.equal(raw.includes(0x0d), false, `${rel} 不得包含 CR 回车符`);
  }

  const pyChk = spawnSync(PYTHON, ["-m", "py_compile", join(REPO_ROOT, "macos/verify_on_macos.py")], { encoding: "utf8" });
  assert.equal(pyChk.status, 0, pyChk.stderr);
});

test("macOS Claude 补丁器支持新旧双版斜杠命令菜单、双 ASAR 框架壳层切片与清单完整性同步及二次幂等", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "claude-macos-v18-"));
  try {
    const pyScript = `
import hashlib, json, plistlib, struct, sys
from pathlib import Path

root = Path(sys.argv[1])
repo = Path(sys.argv[2])
sys.path.insert(0, str(repo / "scripts"))
import patch_claude_zh_cn as core

# 1. 验证斜杠命令菜单双锚点（18.57950.2.0 React Compiler 形态 + 旧版内联形态 + 反向失败拦截）
profile, labels_cn = core.load_slash_command_gloss_config("zh-CN")
_, labels_tw = core.load_slash_command_gloss_config("zh-TW")
_, labels_hk = core.load_slash_command_gloss_config("zh-HK")
assert len(labels_cn) == 98 and set(labels_cn) == set(labels_tw) == set(labels_hk)

modern_js = (
    'function renderModern(e){let{item:t,query:g}=$e(e),a=(t.type==="skill"?t.shownLabel:void 0)??t.label,'
    'o=x&&bq(a)?"ltr":void 0,c=t.type==="skill"&&t.onThisComputer&&"text-secondary",'
    'l=J1($,40,c)?K1($,40,c,Tc("min-w-0 truncate",c)):$[41],'
    'u=G1($,42,gl(vk,{text:a,query:g,highlightClassName:"font-semibold"})),'
    'd=G1($,43,gl("span",{dir:o,className:l,children:u})),f=t.disabled||void 0;'
    'return gl("div",{"aria-hidden":!0,className:Tc(t.type==="skill"&&t.wrapLabel?"whitespace-normal":"truncate"),children:d});}\\n'
    'export { renderModern as SlashCommandMenuPopupBody };\\n'
)
legacy_js = (
    'function renderLegacy(t){const row={children:jsx(Highlight,{text:item.label,query:q,highlightClassName:"font-semibold"})};'
    'if(item.type==="skill")return row;return null;}\\n'
    'export { renderLegacy as SlashCommandMenuPopupBody };\\n'
)

m1, s1 = core.replace_slash_command_menu_text(modern_js, profile, labels_cn)
assert s1 == "updated" and 'ms-2 text-secondary' in m1 and 'children:[u,t.type==="skill"' in m1
m2, s2 = core.replace_slash_command_menu_text(m1, profile, labels_cn)
assert s2 == "already" and m2 == m1
m3, s3 = core.replace_slash_command_menu_text(m1, profile, labels_tw)
assert s3 == "updated" and '"reload-plugins":"重新載入外掛程式"' in m3

l1, ls1 = core.replace_slash_command_menu_text(legacy_js, profile, labels_cn)
assert ls1 == "updated" and 'ms-2 text-muted-as-secondary' in l1
l2, ls2 = core.replace_slash_command_menu_text(l1, profile, labels_cn)
assert ls2 == "already" and l2 == l1

try:
    core.replace_slash_command_menu_text(modern_js.replace('t.type==="skill"', 't.type==="other"'), profile, labels_cn)
    raise AssertionError("应拒绝缺失 skill 行的文本")
except ValueError:
    pass

# 2. 验证 ion-dist 目录下的 Frame Shell 切片写入、meta 注入与二次幂等
app = root / "Claude.app"
ion_root = app / "Contents/Resources/ion-dist"
(ion_root / "i18n/frame-shell").mkdir(parents=True)
(ion_root / "i18n/en-US.json").write_text(json.dumps({"+0zv6gS/c6": "Image", "untranslatedKey": "Clean En"}), encoding="utf-8")
de_bytes = json.dumps({"+0zv6gS/c6": "Bild", "untranslatedKey": "Deutsch"}).encode("utf-8")
(ion_root / "i18n/frame-shell/de-DE.json").write_bytes(de_bytes)
de_hash8 = hashlib.sha256(de_bytes).hexdigest()[:8]
(ion_root / "frame-shell.html").write_text(
    f'<!doctype html><html><head><meta name="frame-shell-i18n" data-shipped="en-US,de-DE" data-catalogs="de-DE:{de_hash8}"></head></html>',
    encoding="utf-8",
)

assert core.install_frame_shell_locale(app, "zh-CN") is True
zh_slice = (ion_root / "i18n/frame-shell/zh-CN.json").read_bytes()
zh_obj = json.loads(zh_slice.decode("utf-8"))
assert zh_obj["+0zv6gS/c6"] == "图片"
assert zh_obj["untranslatedKey"] == "Clean En"
zh_hash8 = hashlib.sha256(zh_slice).hexdigest()[:8]
html_cn = (ion_root / "frame-shell.html").read_text(encoding="utf-8")
assert f'data-shipped="en-US,de-DE,zh-CN"' in html_cn and f'zh-CN:{zh_hash8}' in html_cn
# 二次幂等
assert core.install_frame_shell_locale(app, "zh-CN") is True
assert (ion_root / "frame-shell.html").read_text(encoding="utf-8") == html_cn

# 3. 验证 app.asar 无损就地差量修补 Frame Shell、shell-manifest 哈希同步、Info.plist + Framework 槽位更新与二次幂等
def make_asar(out_path: Path, files_spec: dict, extra_meta: dict | None = None) -> str:
    extra_meta = extra_meta or {}
    header = {"files": {}}
    chunks = []
    offset = 0
    for rel, content in files_spec.items():
        parts = rel.split("/")
        node = header
        for p in parts[:-1]:
            node = node.setdefault("files", {}).setdefault(p, {"files": {}})
        meta = dict(extra_meta.get(rel, {}))
        if meta.get("unpacked"):
            meta.setdefault("size", len(content))
            node.setdefault("files", {})[parts[-1]] = meta
        else:
            meta["size"] = len(content)
            meta["offset"] = str(offset)
            meta["integrity"] = core._asar_bytes_integrity(content)
            node.setdefault("files", {})[parts[-1]] = meta
            chunks.append(content)
            offset += len(content)
    hstr = json.dumps(header, separators=(",", ":"), ensure_ascii=False)
    hbytes = hstr.encode("utf-8")
    psize = core.align4(4 + len(hbytes))
    hsize = 4 + psize
    blob = struct.pack("<II", 4, hsize) + struct.pack("<II", psize, len(hbytes)) + hbytes + b"\\x00" * (psize - 4 - len(hbytes)) + b"".join(chunks)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)
    return core.asar_header_hash(hstr)

app_de = json.dumps({
    "+0zv6gS/c6": "Bild",
    "+AjSatu6Iu": "{count, plural, one {# Berechtigung erlauben} other {# Berechtigungen erlauben}}",
    "5oH9ivHQMl": "Kann lesen und Änderungen vornehmen",
    "LS8BpPL34g": "Details",
    "ZtLZM0wAa4": "Kein passender Konnektor gefunden",
    "phwbaFrIn9": "Kann nur lesen",
    "piImN8Yj4m": "Diese Nutzung wird auf deine Nutzungslimits angerechnet.",
    "untranslatedKey": "Deutsch",
}).encode("utf-8")
app_html = f'<!doctype html><html><head><meta name="frame-shell-i18n" data-shipped="en-US,de-DE" data-catalogs="de-DE:{hashlib.sha256(app_de).hexdigest()[:8]}"></head></html>'.encode("utf-8")
app_manifest = json.dumps({
    "v": 1,
    "files": {
        "frame-shell.html": {"bytes": len(app_html), "contentType": "text/html; charset=utf-8", "sha256": hashlib.sha256(app_html).hexdigest()},
        "i18n/frame-shell/de-DE.json": {"bytes": len(app_de), "contentType": "application/json; charset=utf-8", "sha256": hashlib.sha256(app_de).hexdigest()},
    },
}).encode("utf-8")

asar_path = app / "Contents/Resources/app.asar"
orig_hash = make_asar(
    asar_path,
    {
        "resources/frame/shell/frame-shell.html": app_html,
        "resources/frame/shell/shell-manifest.json": app_manifest,
        "resources/frame/shell/i18n/frame-shell/de-DE.json": app_de,
        "bin/tool.sh": b"#!/bin/sh\\n",
        "native/ext.node": b"NATIVE",
    },
    {"bin/tool.sh": {"executable": True}, "native/ext.node": {"unpacked": True}},
)

integrity_dict = {"Resources/app.asar": {"algorithm": "SHA256", "hash": orig_hash}}
info_plist = app / "Contents/Info.plist"
info_plist.write_bytes(plistlib.dumps({"ElectronAsarIntegrity": integrity_dict}, fmt=plistlib.FMT_BINARY))
fw_path = app / core.ELECTRON_FRAMEWORK_REL
fw_path.parent.mkdir(parents=True, exist_ok=True)
fw_path.write_bytes(b"HDR" + core.INTEGRITY_DIGEST_SENTINEL + b"\\x01\\x01" + bytes.fromhex(core.compute_integrity_dictionary_digest(integrity_dict)) + b"TRL")

assert core.patch_app_asar_frame_shell(app, "zh-HK") is True
# 二次幂等应返回 False 且不重写
assert core.patch_app_asar_frame_shell(app, "zh-HK") is False

patched = asar_path.read_bytes()
hs, hstr, h = core.read_asar_header(patched, asar_path)
assert core.asar_entry(h, "bin/tool.sh").get("executable") is True
assert core.asar_entry(h, "native/ext.node").get("unpacked") is True

hk_slice = core.read_asar_entry(patched, hs, h, "resources/frame/shell/i18n/frame-shell/zh-HK.json")
hk_html = core.read_asar_entry(patched, hs, h, "resources/frame/shell/frame-shell.html")
hk_man = json.loads(core.read_asar_entry(patched, hs, h, "resources/frame/shell/shell-manifest.json").decode("utf-8"))
hk_obj = json.loads(hk_slice.decode("utf-8"))
assert hk_obj["LS8BpPL34g"] == "詳情" and "允許 # 項權限" in hk_obj["+AjSatu6Iu"] and hk_obj["untranslatedKey"] == "Clean En"
for k6 in ("+AjSatu6Iu", "5oH9ivHQMl", "LS8BpPL34g", "ZtLZM0wAa4", "phwbaFrIn9", "piImN8Yj4m"):
    assert any("\\u4e00" <= ch <= "\\u9fff" for ch in hk_obj[k6]), f"{k6} 未译: {hk_obj[k6]}"
assert hk_man["files"]["frame-shell.html"]["bytes"] == len(hk_html)
assert hk_man["files"]["frame-shell.html"]["sha256"] == hashlib.sha256(hk_html).hexdigest()
assert hk_man["files"]["i18n/frame-shell/zh-HK.json"]["bytes"] == len(hk_slice)
assert hk_man["files"]["i18n/frame-shell/zh-HK.json"]["sha256"] == hashlib.sha256(hk_slice).hexdigest()

info_after = plistlib.loads(info_plist.read_bytes())
assert info_after["ElectronAsarIntegrity"]["Resources/app.asar"]["hash"] == core.asar_header_hash(hstr)
core.verify_integrity_digest_slot(app, info_after["ElectronAsarIntegrity"])

# 4. 旧版无 frame-shell 目录的 app.asar 必须安全静默跳过
old_app = root / "OldClaude.app"
make_asar(old_app / "Contents/Resources/app.asar", {"resources/i18n/en-US.json": b'{"a":"b"}'})
assert core.patch_app_asar_frame_shell(old_app, "zh-CN") is False

print("MACOS_CLAUDE_V18_OK")
`;
    const res = runPython(pyScript, [tempDir, REPO_ROOT]);
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /MACOS_CLAUDE_V18_OK/);

    // 确认 patch_claude_zh_cn.py 与斜杠配置文件保持纯 LF
    for (const rel of ["scripts/patch_claude_zh_cn.py", "resources/slash-command-menu-patch.json", "resources/slash-command-glosses.json"]) {
      const raw = await readFile(join(REPO_ROOT, rel));
      assert.equal(raw.includes(0x0d), false, `${rel} 不得包含 CR 回车符`);
    }
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

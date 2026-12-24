import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { createRequire } from "node:module";
import { createRunner } from "../lib/runner.mjs";

const read = (path) => readFile(fileURLToPath(new URL(`../${path}`, import.meta.url)), "utf8");
const agScriptPath = () => fileURLToPath(new URL("../scripts/install_antigravity_windows.ps1", import.meta.url));

function buildMiniAsar(filesMap) {
  const entries = Object.entries(filesMap);
  const filesTree = { dist: { files: {} } };
  const chunks = [];
  let offset = 0;

  for (const [name, content] of entries) {
    const buf = Buffer.from(content, "utf8");
    filesTree.dist.files[name] = { size: buf.length, offset: String(offset) };
    chunks.push(buf);
    offset += buf.length;
  }

  const headerJsonBuf = Buffer.from(JSON.stringify({ files: filesTree }), "utf8");
  const alignedHeaderLen = Math.ceil(headerJsonBuf.length / 4) * 4;
  const headerPadded = Buffer.alloc(alignedHeaderLen, 0);
  headerJsonBuf.copy(headerPadded);

  const headerBuf = Buffer.alloc(16);
  headerBuf.writeUInt32LE(4, 0);
  headerBuf.writeUInt32LE(8 + alignedHeaderLen, 4);
  headerBuf.writeUInt32LE(4 + alignedHeaderLen, 8);
  headerBuf.writeUInt32LE(headerJsonBuf.length, 12);

  return Buffer.concat([headerBuf, headerPadded, ...chunks]);
}

test("Antigravity PowerShell 安装器语法有效且支持只读 SelfTest", { skip: process.platform !== "win32" }, async () => {
  const file = agScriptPath();
  const syntax = spawnSync("powershell.exe", [
    "-NoProfile", "-NonInteractive", "-Command",
    `$null = [scriptblock]::Create((Get-Content -LiteralPath '${file.replaceAll("'", "''")}' -Raw))`
  ], { encoding: "utf8" });
  assert.equal(syntax.status, 0, syntax.stderr);

  const selfTest = spawnSync("powershell.exe", [
    "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", file,
    "uninstall", "zh-CN", "-SelfTest"
  ], { encoding: "utf8" });
  assert.equal(selfTest.status, 0, selfTest.stdout + selfTest.stderr);
  assert.match(selfTest.stdout, /只读自检通过/);
});

test("Antigravity 沙箱端到端：ASAR 解包、幂等注入与无损还原", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "ag-patch-test-"));
  try {
    const appDir = join(tempRoot, "Programs", "antigravity");
    const resDir = join(appDir, "resources");
    const binDir = join(resDir, "bin");
    await mkdir(binDir, { recursive: true });
    const fakeLsPath = join(binDir, "language_server.exe");
    const fakeLsOrig = Buffer.concat([
      Buffer.from("MZ_FAKE_HEADER_0000"),
      Buffer.from("Respond with ONLY a short conversation title (3-5 words, title-cased, no prefix) describing the USER's intent.", "utf8"),
      Buffer.from("\0MID_GAP\0"),
      Buffer.from('Reply with only a plain 3 to 6 word title in sentence case, with no quotes or trailing period, naming what the USER worked on; use the replies only as context. For example: Fixing the login redirect bug, or Planning the websocket rollout.', "utf8"),
      Buffer.from("TAIL_9999"),
    ]);
    await writeFile(fakeLsPath, fakeLsOrig);

    const originalAsar = buildMiniAsar({
      "preload.js": "console.log('preload-origin');\n",
      "menu.js": "const { Menu } = require('electron');\n",
      "redirects.js": "exports.pluginResponse = function(res) { return res; };\n",
      "tray.js": "const items = [{ label: 'Show Antigravity' }, { label: 'Quit' }];\n",
      "loadingOverlay.js": "const LABELS = { minimize: 'Minimize', maximize: 'Maximize', close: 'Close' };\nconst html = '<div>Loading Antigravity</div>';\n",
    });
    const asarPath = join(resDir, "app.asar");
    await writeFile(asarPath, originalAsar);

    // 1. 首次安装
    const installRes = spawnSync("powershell.exe", [
      "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", agScriptPath(),
      "install", "zh-CN", "-AppDirOverride", appDir, "-SkipLaunch", "-SkipProcessStop"
    ], { encoding: "utf8" });
    assert.equal(installRes.status, 0, installRes.stdout + installRes.stderr);

    // app.asar 已被改名为 app.asar.disabled
    await assert.rejects(() => stat(asarPath));
    assert.ok((await stat(asarPath + ".disabled")).isFile());

    const preload = await readFile(join(resDir, "app", "dist", "preload.js"), "utf8");
    const menu = await readFile(join(resDir, "app", "dist", "menu.js"), "utf8");
    const redirects = await readFile(join(resDir, "app", "dist", "redirects.js"), "utf8");
    const swarmCopied = await readFile(join(resDir, "app", "dist", "swarm-translator.js"), "utf8");
    const tray = await readFile(join(resDir, "app", "dist", "tray.js"), "utf8");
    const loading = await readFile(join(resDir, "app", "dist", "loadingOverlay.js"), "utf8");

    assert.match(preload, /preload-origin/);
    assert.match(preload, /Antigravity Chinese Localization Engine/);
    assert.match(menu, /Antigravity Chinese Localization Engine - Menu/);
    assert.match(redirects, /Antigravity Chinese Localization Engine - Swarm/);
    assert.match(swarmCopied, /Antigravity Chinese Localization Engine - Swarm Board/);
    assert.match(tray, /显示 Antigravity/);
    assert.match(tray, /退出/);
    assert.match(loading, />正在加载 Antigravity</);
    assert.match(loading, /minimize: '最小化'/);
    assert.match(loading, /maximize: '最大化'/);
    assert.match(loading, /close: '关闭'/);
    const patchedLs = await readFile(fakeLsPath);
    assert.equal(patchedLs.length, fakeLsOrig.length, "language_server.exe 原位修补不得改变文件字节长度");
    assert.ok(patchedLs.includes(Buffer.from("Simplified Chinese title", "utf8")), "应写入简体中文标题指令");
    assert.ok(patchedLs.includes(Buffer.from("修复登录跳转缺陷", "utf8")), "应写入简体中文章节标题示例");
    assert.equal(patchedLs.includes(Buffer.from("3-5 words, title-cased", "utf8")), false, "原英文标题指令应被替换");
    const lsBackup = await readFile(join(binDir, "language_server.exe.orig"));
    assert.deepEqual(lsBackup, fakeLsOrig, "原厂 language_server.exe 备份必须逐字节一致");

    // 2. 重复安装（热更新词典，不重复叠加两份）
    const reinstallRes = spawnSync("powershell.exe", [
      "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", agScriptPath(),
      "install", "zh-CN", "-AppDirOverride", appDir, "-SkipLaunch", "-SkipProcessStop"
    ], { encoding: "utf8" });
    assert.equal(reinstallRes.status, 0, reinstallRes.stdout + reinstallRes.stderr);
    const preloadAfter = await readFile(join(resDir, "app", "dist", "preload.js"), "utf8");
    assert.equal(preloadAfter.split("Antigravity Chinese Localization Engine").length - 1, 1);
    const redirectsAfter = await readFile(join(resDir, "app", "dist", "redirects.js"), "utf8");
    assert.equal(redirectsAfter.split("Antigravity Chinese Localization Engine - Swarm").length - 1, 1);
    assert.match(reinstallRes.stdout, /已是简体中文版本/, "二次安装应幂等跳过语言服务器修补");
    assert.deepEqual(await readFile(join(binDir, "language_server.exe.orig")), fakeLsOrig, "二次安装不得覆盖原厂备份");

    // 3. 还原官方文件
    const uninstallRes = spawnSync("powershell.exe", [
      "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", agScriptPath(),
      "uninstall", "zh-CN", "-AppDirOverride", appDir, "-SkipLaunch", "-SkipProcessStop"
    ], { encoding: "utf8" });
    assert.equal(uninstallRes.status, 0, uninstallRes.stdout + uninstallRes.stderr);

    const restoredBuf = await readFile(asarPath);
    assert.equal(Buffer.compare(restoredBuf, originalAsar), 0, "还原后的 app.asar 应与原版逐字节一致");
    await assert.rejects(() => stat(asarPath + ".disabled"));
    await assert.rejects(() => stat(join(resDir, "app")));
    await assert.rejects(() => stat(join(binDir, "language_server.exe.orig")));
    assert.deepEqual(await readFile(fakeLsPath), fakeLsOrig, "卸载后 language_server.exe 必须逐字节还原为原厂文件");
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("Runner 校验 Antigravity 目标参数与只允许简体中文", async () => {
  const calls = [];
  const runner = createRunner({
    platform: "win32",
    stateDir: await mkdtemp(join(tmpdir(), "ag-runner-test-")),
    execute: async (cmd, args) => {
      calls.push({ cmd, args });
      return { code: 0, output: "ok" };
    },
  });

  assert.throws(() => runner.begin({ target: "unknown", action: "install", language: "zh-CN" }), /目标应用/);
  assert.throws(() => runner.begin({ target: "antigravity", action: "install", language: "zh-TW" }), /仅支持简体中文/);
  assert.throws(() => runner.begin({ target: "antigravity", action: "install", language: "zh-CN", allowTakeOwnership: true }), /WindowsApps/);

  runner.begin({ target: "antigravity", action: "install", language: "zh-CN" });
  await runner.active.done;
  assert.equal(calls.length, 1);
  assert.match(calls[0].args.join(" "), /install_antigravity_windows\.ps1/);
});

test("Antigravity 上游资源与 MIT 许可保留完整", async () => {
  const lock = JSON.parse(await read("UPSTREAM.lock.json"));
  assert.equal(lock.antigravity.project, "MIMICTE/Antigravity-zh-CN");
  assert.match(await read("resources/antigravity/LICENSE"), /Copyright \(c\) 2026 Antigravity-zh Contributors/);
  assert.match(await read("resources/antigravity/dom-translator.js"), /Antigravity Chinese Localization Engine/);
  assert.match(await read("resources/antigravity/menu-translator.js"), /Antigravity Chinese Localization Engine - Menu/);
});

test("蜂群协议响应钩子仅向 swarm-board 页面内联注入翻译器，不影响其他插件与重定向", async () => {
  const tempDir = await mkdtemp(join(tmpdir(), "ag-swarm-hook-"));
  try {
    const swarmTranslator = await read("resources/antigravity/swarm-translator.js");
    const swarmHook = await read("resources/antigravity/swarm-redirects-hook.js");
    // 显式写入 CommonJS 标记，避免宿主临时目录上级残留 "type": "module" 干扰
    await writeFile(join(tempDir, "package.json"), JSON.stringify({ type: "commonjs" }), "utf8");
    await writeFile(join(tempDir, "swarm-translator.js"), swarmTranslator, "utf8");
    const fakeRedirects = join(tempDir, "redirects.js");
    await writeFile(
      fakeRedirects,
      `exports.pluginResponse = function(response) { return response; };\n\n${swarmHook}\n`,
      "utf8"
    );

    const localRequire = createRequire(import.meta.url);
    const mod = localRequire(fakeRedirects);

    // 1. 蜂群面板 HTML 必须注入翻译器并移除旧 content-length
    const swarmHtml = '<!doctype html><html><body><div id="board" data-testid="swarm-board">Board</div></body></html>';
    const swarmRes = await mod.pluginResponse(
      new Response(swarmHtml, {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8", "content-length": String(swarmHtml.length), etag: '"abc"' },
      })
    );
    const swarmBody = await swarmRes.text();
    assert.match(swarmBody, /Antigravity Chinese Localization Engine - Swarm Board/);
    assert.ok(swarmBody.includes("已完成 $1 / $2 项任务"), "替换逻辑不得吞掉脚本源码中的 $1/$2 占位符");
    assert.ok(swarmBody.indexOf("<script>") < swarmBody.indexOf("</body>"), "脚本应插在 </body> 之前");
    assert.equal(swarmRes.headers.get("content-length"), null, "注入后必须移除过期 content-length");
    assert.equal(swarmRes.headers.get("etag"), null, "注入后必须移除过期 etag");

    // 1b. 已注入过的 HTML 再次经过钩子不得重复插入第二个脚本
    const secondRes = await mod.pluginResponse(
      new Response(swarmBody, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } })
    );
    const secondBody = await secondRes.text();
    assert.equal(secondBody.split("Antigravity Chinese Localization Engine - Swarm Board").length - 1, 1);

    // 2. 其他非蜂群边车 HTML 原样透传，绝不注入
    const otherHtml = '<!doctype html><html><body><div id="other-plugin">Hello</div></body></html>';
    const otherRes = await mod.pluginResponse(
      new Response(otherHtml, { status: 200, headers: { "content-type": "text/html" } })
    );
    const otherBody = await otherRes.text();
    assert.equal(otherBody, otherHtml);

    // 3. JSON / 空响应体（如 HEAD 请求）保持原样同步返回
    const jsonRes = new Response('{"swarm":"ok"}', { status: 200, headers: { "content-type": "application/json" } });
    assert.equal(mod.pluginResponse(jsonRes), jsonRes);
    const headRes = new Response(null, { status: 200, headers: { "content-type": "text/html" } });
    assert.equal(mod.pluginResponse(headRes), headRes);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

test("蜂群前端翻译引擎覆盖静态标签、动态进度、SVG 与微任务防闪烁，并严格隔离消息正文与代号", async () => {
  const swarmCode = await read("resources/antigravity/swarm-translator.js");

  // 构造极简内存 DOM 树用于实测遍历、属性翻译、物理隔离与 MutationObserver 微任务刷新
  function makeEl(tag, { id = "", classes = [], attrs = {}, text = "", parent = null } = {}) {
    const attrMap = new Map(Object.entries(attrs));
    const el = {
      nodeType: 1,
      tagName: tag.toUpperCase(),
      id,
      classList: { contains: (c) => classes.includes(c) },
      parentElement: parent,
      children: [],
      hasAttribute: (k) => attrMap.has(k),
      getAttribute: (k) => attrMap.get(k) ?? null,
      setAttribute: (k, v) => attrMap.set(k, String(v)),
      closest(sel) {
        const parts = sel.split(",").map((s) => s.trim());
        let cur = this;
        while (cur) {
          for (const part of parts) {
            if (part.startsWith("#") && cur.id === part.slice(1)) return cur;
            if (part.startsWith(".") && !part.includes(" ") && !part.includes(":") && cur.classList.contains(part.slice(1))) return cur;
            if (part === cur.tagName.toLowerCase()) return cur;
            if (part === ".hv-svg text" && cur.tagName === "TEXT" && cur.parentElement?.classList?.contains("hv-svg")) return cur;
            if (part === '[data-testid="swarm-member-workspace"]' && cur.getAttribute("data-testid") === "swarm-member-workspace") return cur;
          }
          cur = cur.parentElement;
        }
        return null;
      },
    };
    if (text) {
      el.textNode = { nodeType: 3, nodeValue: text, parentElement: el };
    }
    if (parent) parent.children.push(el);
    return el;
  }

  const rootBody = makeEl("body");
  const tabBoard = makeEl("button", { parent: rootBody, text: "Board" });
  const liveLabel = makeEl("span", { id: "live-label", parent: rootBody, text: "Live" });
  const searchInput = makeEl("input", { id: "f-search", parent: rootBody, attrs: { placeholder: "Search", "aria-label": "Search posts" } });
  const optFrom = makeEl("option", { parent: rootBody, text: "From anyone" });
  const optFromMember = makeEl("option", { parent: rootBody, text: "From worker-1" });
  const progText = makeEl("span", { parent: rootBody, text: "3 of 5 tasks done" });
  const coordNeeds = makeEl("span", { parent: rootBody, text: "Coordinator · 2 of 5 done · Needs you" });
  const readAgo = makeEl("span", { parent: rootBody, text: "read #12 · updated 3m ago" });
  const waitBadge = makeEl("span", { classes: ["o2-tw"], parent: rootBody, text: "Waiting on @coordinator" });
  const alertItem = makeEl("div", { parent: rootBody, text: "@worker-2 ran out of quota" });
  const hvSvg = makeEl("svg", { classes: ["hv-svg"], parent: rootBody });
  const hvText = makeEl("text", { classes: ["hv-t"], parent: hvSvg, text: "Coordinator" });
  const liveAct = makeEl("div", { classes: ["o2-mact"], parent: rootBody, text: "Read app.js" });

  // 严格隔离区：绝不可被误翻
  const msgBody = makeEl("div", { classes: ["msg-body"], parent: rootBody, text: "Board" });
  const rawPre = makeEl("pre", { id: "raw", classes: ["raw"], parent: rootBody, text: '{"status":"Waiting"}' });
  const authorSpan = makeEl("span", { classes: ["o2-mauth"], parent: rootBody, text: "Coordinator" });
  const wsTag = makeEl("span", { parent: rootBody, attrs: { "data-testid": "swarm-member-workspace" }, text: "share · ~/repo" });

  function collectAll(node, list = []) {
    list.push(node);
    if (node.textNode) list.push(node.textNode);
    for (const c of node.children || []) collectAll(c, list);
    return list;
  }

  let observerCb = null;
  const docEl = { lang: "en", nodeType: 1 };
  const fakeDoc = {
    readyState: "complete",
    title: "Swarm",
    documentElement: docEl,
    body: rootBody,
    createTreeWalker(root) {
      const items = collectAll(root);
      let idx = 0;
      return { nextNode: () => items[idx++] || null };
    },
  };

  const sandbox = {
    document: fakeDoc,
    console,
    Map,
    Set,
    Object,
    Array,
    RegExp,
    String,
    Promise,
    queueMicrotask,
    MutationObserver: class {
      constructor(cb) { observerCb = cb; }
      observe() {}
      disconnect() {}
    },
  };
  sandbox.window = sandbox;

  vm.runInNewContext(swarmCode, sandbox);

  assert.equal(fakeDoc.title, "蜂群");
  assert.equal(tabBoard.textNode.nodeValue, "公告板");
  assert.equal(liveLabel.textNode.nodeValue, "实时");
  assert.equal(searchInput.getAttribute("placeholder"), "搜索");
  assert.equal(searchInput.getAttribute("aria-label"), "搜索公告");
  assert.equal(optFrom.textNode.nodeValue, "任意发送者");
  assert.equal(optFromMember.textNode.nodeValue, "来自 worker-1");
  assert.equal(progText.textNode.nodeValue, "已完成 3 / 5 项任务");
  assert.equal(coordNeeds.textNode.nodeValue, "协调者 · 已完成 2 / 5 · 等待您确认");
  assert.equal(readAgo.textNode.nodeValue, "已读至 #12 · 3 分钟前更新");
  assert.equal(waitBadge.textNode.nodeValue, "等待 @coordinator");
  assert.equal(alertItem.textNode.nodeValue, "@worker-2 配额已耗尽");
  assert.equal(hvText.textNode.nodeValue, "协调者");
  assert.equal(liveAct.textNode.nodeValue, "正在读取 app.js");

  // 物理隔离区必须原封不动
  assert.equal(msgBody.textNode.nodeValue, "Board", "公告正文绝不可被误翻");
  assert.equal(rawPre.textNode.nodeValue, '{"status":"Waiting"}', "原始 JSON 绝不可被误翻");
  assert.equal(authorSpan.textNode.nodeValue, "Coordinator", "成员代号绝不可被误翻");
  assert.equal(wsTag.textNode.nodeValue, "share · ~/repo", "工作区路径绝不可被误翻");

  // 模拟 app.js 轮询把 liveLabel 改回 'Live'，验证微任务自动翻回 '实时'
  liveLabel.textNode.nodeValue = "Live";
  observerCb([{ type: "characterData", target: liveLabel.textNode }]);
  await new Promise((r) => queueMicrotask(r));
  assert.equal(liveLabel.textNode.nodeValue, "实时");
});

/**
 * 构造专用于验证 dom-translator.js 的内存 DOM 沙箱，支持选择器匹配、文本拼接、
 * 浮层扫描（pointerenter -> scanFloatingPortals）与 MutationObserver 回调实测。
 */
function createDomTranslatorSandbox() {
  function matchSingleSelector(el, rawSel) {
    if (!el || el.nodeType !== 1) return false;
    const sel = rawSel.trim();
    if (!sel) return false;

    // 处理后代选择器（如 '[data-testid="user-input-step"] [data-quotable="true"]'）
    const parts = sel.split(/\s+/).filter(Boolean);
    if (parts.length > 1) {
      if (!matchSimpleCompound(el, parts[parts.length - 1])) return false;
      let ancestor = el.parentElement;
      let idx = parts.length - 2;
      while (ancestor && idx >= 0) {
        if (matchSimpleCompound(ancestor, parts[idx])) idx--;
        ancestor = ancestor.parentElement;
      }
      return idx < 0;
    }
    return matchSimpleCompound(el, sel);
  }

  function matchSimpleCompound(el, compound) {
    let rest = compound;
    // 提取可选前缀标签名（如 span.truncate、input[role="combobox"]）
    const tagMatch = rest.match(/^([a-zA-Z0-9_-]+)/);
    if (tagMatch) {
      if (el.tagName !== tagMatch[1].toUpperCase()) return false;
      rest = rest.slice(tagMatch[0].length);
    }
    // 依次校验类选择器、ID 选择器与属性选择器
    const tokenRe = /(\.[a-zA-Z0-9_-]+|#[a-zA-Z0-9_-]+|\[[^\]]+\])/g;
    let matchedLen = 0;
    let m;
    while ((m = tokenRe.exec(rest)) !== null) {
      matchedLen += m[0].length;
      const tok = m[1];
      if (tok.startsWith(".")) {
        if (!el.classList.contains(tok.slice(1))) return false;
      } else if (tok.startsWith("#")) {
        if (el.id !== tok.slice(1)) return false;
      } else if (tok.startsWith("[")) {
        const inner = tok.slice(1, -1);
        const eqIdx = inner.indexOf("=");
        if (eqIdx === -1) {
          if (!el.hasAttribute(inner)) return false;
        } else {
          const isContains = inner[eqIdx - 1] === "*";
          const attrName = isContains ? inner.slice(0, eqIdx - 1) : inner.slice(0, eqIdx);
          const expected = inner.slice(eqIdx + 1).replace(/^["']|["']$/g, "");
          const actual = el.getAttribute(attrName);
          if (actual === null) return false;
          if (isContains) {
            if (!actual.includes(expected)) return false;
          } else if (actual !== expected) {
            return false;
          }
        }
      }
    }
    return matchedLen === rest.length;
  }

  function matchSelectorList(el, selectorList) {
    const list = selectorList.split(",");
    for (const part of list) {
      if (matchSingleSelector(el, part)) return true;
    }
    return false;
  }

  function linkChildren(parent) {
    for (let i = 0; i < parent.childNodes.length; i++) {
      const child = parent.childNodes[i];
      child.parentElement = parent.nodeType === 1 ? parent : null;
      child.previousSibling = i > 0 ? parent.childNodes[i - 1] : null;
      child.nextSibling = i + 1 < parent.childNodes.length ? parent.childNodes[i + 1] : null;
    }
    parent.firstChild = parent.childNodes[0] || null;
  }

  function makeText(text, parent = null) {
    const node = {
      nodeType: 3,
      nodeValue: text,
      parentElement: null,
      previousSibling: null,
      nextSibling: null,
      get textContent() {
        return this.nodeValue;
      },
      set textContent(v) {
        this.nodeValue = String(v);
      },
    };
    if (parent) parent.appendChild(node);
    return node;
  }

  function makeEl(tag, { id = "", classes = [], attrs = {}, text = null, parent = null } = {}) {
    const attrMap = new Map(Object.entries(attrs));
    const el = {
      nodeType: 1,
      tagName: tag.toUpperCase(),
      id,
      classList: { contains: (c) => classes.includes(c) },
      className: classes.join(" "),
      parentElement: null,
      previousSibling: null,
      nextSibling: null,
      childNodes: [],
      firstChild: null,
      isContentEditable: false,
      appendChild(child) {
        this.childNodes.push(child);
        linkChildren(this);
        return child;
      },
      hasAttribute: (k) => attrMap.has(k),
      getAttribute: (k) => (attrMap.has(k) ? attrMap.get(k) : null),
      setAttribute: (k, v) => attrMap.set(k, String(v)),
      contains(target) {
        let cur = target;
        while (cur) {
          if (cur === this) return true;
          cur = cur.parentElement;
        }
        return false;
      },
      closest(sel) {
        let cur = this;
        while (cur) {
          if (matchSelectorList(cur, sel)) return cur;
          cur = cur.parentElement;
        }
        return null;
      },
      querySelectorAll(sel) {
        const res = [];
        const visit = (n) => {
          for (const c of n.childNodes || []) {
            if (c.nodeType === 1) {
              if (matchSelectorList(c, sel)) res.push(c);
              visit(c);
            }
          }
        };
        visit(this);
        return res;
      },
      querySelector(sel) {
        return this.querySelectorAll(sel)[0] || null;
      },
      get textContent() {
        let out = "";
        for (const c of this.childNodes) {
          out += c.nodeType === 3 ? (c.nodeValue || "") : c.textContent;
        }
        return out;
      },
      set textContent(v) {
        this.childNodes = [];
        if (v !== "") makeText(String(v), this);
        else linkChildren(this);
      },
    };
    if (text !== null) makeText(text, el);
    if (parent) parent.appendChild(el);
    return el;
  }

  const rootHtml = makeEl("html", { attrs: { lang: "en" } });
  rootHtml.lang = "en";
  const rootBody = makeEl("body", { parent: rootHtml });

  const docListeners = new Map();
  const pendingTimers = [];
  let observerCb = null;
  let observedOptions = null;

  function collectWalkNodes(root, list = []) {
    for (const c of root.childNodes || []) {
      list.push(c);
      if (c.nodeType === 1) collectWalkNodes(c, list);
    }
    return list;
  }

  const fakeDoc = {
    nodeType: 9,
    readyState: "complete",
    documentElement: rootHtml,
    body: rootBody,
    activeElement: null,
    childNodes: [rootHtml],
    addEventListener(ev, fn) {
      if (!docListeners.has(ev)) docListeners.set(ev, []);
      docListeners.get(ev).push(fn);
    },
    removeEventListener(ev, fn) {
      const arr = docListeners.get(ev);
      if (!arr) return;
      const idx = arr.indexOf(fn);
      if (idx >= 0) arr.splice(idx, 1);
    },
    querySelectorAll(sel) {
      return rootHtml.querySelectorAll(sel);
    },
    createTreeWalker(root) {
      const items = collectWalkNodes(root);
      let i = 0;
      return { nextNode: () => items[i++] || null };
    },
  };

  let fakeNow = 1000;
  const sandbox = {
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3, DOCUMENT_NODE: 9, DOCUMENT_FRAGMENT_NODE: 11 },
    NodeFilter: { SHOW_TEXT: 4, SHOW_ELEMENT: 1 },
    MutationObserver: class {
      constructor(cb) { observerCb = cb; }
      observe(_target, opts) { observedOptions = opts; }
      disconnect() {}
    },
    document: fakeDoc,
    console,
    Date: { now: () => (fakeNow += 200) },
    Array, Map, Set, RegExp, Object, String, Math,
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: (fn) => {
      pendingTimers.push(fn);
      return pendingTimers.length;
    },
    clearTimeout: () => {},
    requestAnimationFrame: (fn) => pendingTimers.push(fn),
    addEventListener: () => {},
  };
  sandbox.window = sandbox;

  return {
    rootBody,
    fakeDoc,
    sandbox,
    makeEl,
    makeText,
    getObserver: () => ({ cb: observerCb, options: observedOptions }),
    dispatchPointerEnter(target) {
      for (const fn of docListeners.get("pointerenter") || []) {
        fn({ target });
      }
      while (pendingTimers.length > 0) {
        const fn = pendingTimers.shift();
        fn();
      }
    },
    flushAllTimers() {
      while (pendingTimers.length > 0) {
        const fn = pendingTimers.shift();
        fn();
      }
    },
  };
}

test("Antigravity 斜杠命令全面汉化：词典命中、命令名护栏、推荐卡片解封、模糊高亮与动态模板无碰撞", async () => {
  const domCode = await read("resources/antigravity/dom-translator.js");
  const env = createDomTranslatorSandbox();
  const { rootBody, makeEl, makeText } = env;

  // (a) 代表性系统斜杠命令描述与新增内置技能完整描述
  const descCases = [
    ["plan", "Plan carefully before executing a task.", "在执行任务前进行周密规划。"],
    ["compact", "Compact the conversation now (summarize history to free up the context window).", "立即压缩当前对话（总结历史记录以释放上下文窗口）。"],
    ["computer", "Invoke a computer-use agent to operate apps on this Mac.", "调用桌面操控智能体操作此 Mac 上的应用程序。"],
    ["browser-vision", "[Teamfood] Invoke a browser with computer-use tools only with experimental model.", "[内部测试] 仅使用实验性模型与桌面操控工具调用浏览器。"],
    ["deepagent", "Experimental. Invoke the deep agent to plan, build, verify complex coding tasks.", "实验性功能。调用深度智能体来规划、构建并验证复杂编程任务。"],
    ["review-agent", "Experimental. Invoke the review agent to audit code changes, surface bugs, and verify correctness.", "实验性功能。调用审查智能体审计代码变更、排查缺陷并验证正确性。"],
    ["btw", "Ask a quick question without interrupting the main conversation.", "在不打断主会话的情况下快速提问。"],
    ["automation", 'Interactive guide to design and create a scheduled background automation. Use this skill when the user wants to create an automated or recurring scheduled task (e.g. "summarize my emails every morning", "every Monday send me a to-do list"). Also triggered by the /automation slash command.', "设计并创建后台定时自动化任务的交互式指南。当用户希望创建自动或周期性执行的定时任务（例如“每天早上汇总我的邮件”、“每周一发送待办清单”）时使用此技能，也可通过 /automation Slash Command触发。"],
    ["plugin", "How to manage and create plugins — namespaced bundles of skills, agents, rules, MCP servers and hooks that install, enable and disable as a single unit. Use this skill when the user wants to enable, disable, install or uninstall a plugin, when they want to create a new plugin, or when a new customization should be packaged into a plugin rather than left loose. Also triggered by the /plugin slash command. Don't use for the underlying customization system itself — discovery roots, loading priority, or authoring a standalone skill, agent, rule, hook or MCP server outside a plugin; see the customizations guide skill for those.", "管理与创建插件的完整指南——插件是将技能、Agent、规则、MCP 服务与 Hook 打包在命名空间下的组合包，可作为整体安装、启用或禁用。当用户需要管理或创建插件时使用此技能（也可通过 /plugin Slash Command触发）。"],
    ["migrate-workflows", "Automatically migrate legacy workflows to modern skills across global and workspace configurations. Scans for existing workflows, creates target SKILL.md files, and safely archives old workflow files.", "在全局和工作区配置中自动将旧版工作流 (Workflows) 迁移为现代技能 (Skills)。自动扫描现有工作流、创建目标 SKILL.md 文件并安全归档旧工作流文件。"],
    ["agy-customizations", "Comprehensive guide and reference for the Antigravity Customization System. Use to explain how customizations work, their loading priority, discovery mechanisms, and to guide the creation of skills, rules, plugins, hooks, and MCP servers.", "Antigravity 自定义扩展系统的完整指南与参考文档。用于说明各类自定义扩展的工作原理、加载优先级与发现机制，并指导创建技能、规则、插件、钩子与 MCP 服务。"],
    ["mcp-app-development", "Build, package, and debug MCP Apps for Antigravity: MCP server tools whose results render as interactive UI in the conversation, in the side pane, or full-page from the sidebar. Use when adding a UI to an MCP tool, building or theming the app itself, packaging it as a plugin, or debugging an app that doesn't render or behave as expected.", "为 Antigravity 构建、打包并调试 MCP 应用：这类 MCP 服务工具的结果可在对话中、侧边面板或左侧边栏全页中渲染为交互式界面。适用于为 MCP 工具添加交互界面、开发或适配应用主题、打包为插件，或排查应用无法渲染及行为异常的问题。"],
    ["migrate-agent-settings", "Migrates the user's MCP servers, skills, slash commands, subagents, and instruction files from other coding agents (Claude Code, Codex, Cursor, Gemini CLI) into one new Antigravity plugin. Use when the user wants to bring over, import, or migrate their setup or config from another agent or tool. Don't use for installing Marketplace plugins or authoring a new plugin from scratch (use the plugin skill).", "将用户在其他编程智能体（Claude Code、Codex、Cursor、Gemini CLI）中的 MCP 服务、技能、斜杠命令、子智能体及指令文件迁移整合为一个新的 Antigravity 插件。适用于希望从其他智能体或工具导入、迁移配置与工作环境的场景；不适用于安装扩展市场插件或从零创建新插件（请使用 plugin 技能）。"],
    ["workflow-banner-emdash", "Workflows are changing on October 19th—stay tuned for updates. You can use the agent to migrate your workflows.", "工作流功能将于 10 月 19 日调整，敬请关注更新。您可以使用智能体迁移现有工作流。"],
    ["gdocs-official", "Read, draft, and edit docs.", "读取、起草和编辑 Google 文档。"],
  ];
  const descNodes = descCases.map(([id, en, zh]) => ({
    id,
    zh,
    el: makeEl("span", { parent: rootBody, attrs: { "data-testid": "menu-option-description" }, text: en }),
  }));

  // (b) 命令名护栏：menu-option-label、hover-card-title 与技能芯片悬停卡（umb）标题严禁被翻成中文
  const slashMenuBox = makeEl("div", { parent: rootBody, attrs: { role: "listbox", "data-mention-menu": "" } });
  const protectedCmdNames = ["goal", "browser", "plan", "plugin", "automation", "grill-me", "btw", "compact", "learn", "boost", "migrate-workflows", "deepagent", "review-agent", "browser-vision", "Browser"];
  const labelNodes = protectedCmdNames.map((name) => ({
    name,
    el: makeEl("span", { parent: slashMenuBox, attrs: { "data-testid": "menu-option-label" }, text: name }),
  }));
  const hoverTitleNodes = ["goal", "browser", "plugin", "automation", "grill-me", "btw", "Goal"].map((name) => ({
    name,
    el: makeEl("span", { parent: rootBody, attrs: { "data-testid": "hover-card-title" }, text: name }),
  }));
  // 带模糊高亮拆分的命令名同样必须保持原样
  const fuzzyCmdLabel = makeEl("span", { parent: slashMenuBox, attrs: { "data-testid": "menu-option-label" } });
  makeEl("span", { parent: fuzzyCmdLabel, attrs: { "data-testid": "fuzzy-match-highlight" }, text: "go" });
  makeText("al", fuzzyCmdLabel);

  // 技能芯片悬停卡片（umb）：小写与大写开头的自定义技能名均受保护 + 右上角 "Open <name> skill" 按钮正常翻译
  const umbCard = makeEl("div", { parent: rootBody });
  const umbHeader = makeEl("div", { parent: umbCard });
  const umbTitle = makeEl("span", { parent: umbHeader, text: "learn" });
  const umbOpenBtn = makeEl("button", { parent: umbHeader, attrs: { "aria-label": "Open learn skill" }, text: "Open" });

  const umbUpperCard = makeEl("div", { parent: rootBody });
  const umbUpperHeader = makeEl("div", { parent: umbUpperCard });
  const umbUpperTitle = makeEl("span", { parent: umbUpperHeader, text: "Browser" });
  const umbUpperOpenBtn = makeEl("button", { parent: umbUpperHeader, attrs: { "aria-label": "Open Browser skill" }, text: "Open" });

  // (c) /plugin 推荐卡片解封 vs 普通自定义扩展卡片（含实机 T4 按钮名称槽结构）隔离
  const suggestionWrapper = makeEl("div", { parent: rootBody, attrs: { "data-testid": "plugin-suggestion-card" } });
  const suggestionCard = makeEl("div", { parent: suggestionWrapper, attrs: { "data-testid": "customization-card" } });
  const sugStatus = makeEl("p", { parent: suggestionCard, text: "Disabled. Open the plugin page to finish setup." });
  const sugSignHint = makeEl("p", { parent: suggestionCard, text: "Sign in to finish setting up this plugin." });
  const sugBadge = makeEl("span", { parent: suggestionCard, text: "Local only" });
  const sugNeedLogin = makeEl("span", { parent: suggestionCard, text: "Sign in needed" });
  const sugBtn = makeEl("button", { parent: suggestionCard, text: "Sign in to Google Drive" });
  const sugCode = makeEl("code", { parent: suggestionCard, text: "antigravity-plugins-official/plugin/gdrive" });

  const normalCustCard = makeEl("div", { parent: rootBody, attrs: { "data-testid": "customization-card", "data-card-name": "Browser", role: "button" } });
  const custTitle = makeEl("h3", { parent: normalCustCard, text: "Browser" });
  const custNameSpan = makeEl("span", { parent: normalCustCard, attrs: { "data-testid": "customization-card-title" }, text: "Settings" });
  const custT4NameWrap = makeEl("div", { parent: normalCustCard, classes: ["font-medium", "text-foreground", "truncate"] });
  const custT4NameBtn = makeEl("button", { parent: custT4NameWrap, classes: ["text-left", "after:inset-0"], attrs: { type: "button" }, text: "Browser" });
  const custActionBtn = makeEl("button", { parent: normalCustCard, attrs: { type: "button" }, text: "Enable" });
  const custUserText = makeEl("p", { parent: normalCustCard, text: "My private custom skill prompt" });
  const custCode = makeEl("code", { parent: normalCustCard, text: "~/.gemini/config/skills/my-tool" });

  // 实机 T4 卡片（不带 data-card-name 时仍凭 font-medium truncate / after:inset-0 保护名称按钮与链接）
  const normalT4NoAttr = makeEl("div", { parent: rootBody, attrs: { "data-testid": "customization-card" } });
  const t4NoAttrWrap = makeEl("div", { parent: normalT4NoAttr, classes: ["font-medium", "text-foreground", "truncate"] });
  const t4NoAttrBtn = makeEl("button", { parent: t4NoAttrWrap, classes: ["after:inset-0"], text: "Settings" });

  // (d) 含 <span data-testid="fuzzy-match-highlight"> 拆分的斜杠命令描述、连续敲字局部更新与前导省略号切片
  const fuzzyDesc = makeEl("span", { parent: rootBody, attrs: { "data-testid": "menu-option-description" } });
  const fuzzyT0 = makeText("Plan carefully ", fuzzyDesc);
  const fuzzyH0Span = makeEl("span", { parent: fuzzyDesc, attrs: { "data-testid": "fuzzy-match-highlight" } });
  const fuzzyH0 = makeText("b", fuzzyH0Span);
  const fuzzyT1 = makeText("efore executing a task.", fuzzyDesc);

  const fuzzySlicedDesc = makeEl("span", { parent: rootBody, attrs: { "data-testid": "menu-option-description" } });
  makeText("…to plan, build, ", fuzzySlicedDesc);
  makeEl("span", { parent: fuzzySlicedDesc, attrs: { "data-testid": "fuzzy-match-highlight" }, text: "verify" });
  makeText(" complex coding tasks.", fuzzySlicedDesc);

  // (e) 动态正则无半英半中碰撞（含实机 D6 全部 Cron 变体）+ 单键快捷键 + 搜索空状态 + 复合内联节点 + aria-description
  const dynNodes = [
    ['Created automation "Daily Summary".', "已创建自动化任务“Daily Summary”。"],
    ["Daily at 9:00 AM", "每天 上午 9:00"],
    ["Daily at 9:00 AM and 5:00 PM", "每天 上午 9:00、下午 5:00"],
    ["Weekdays at 9:00 AM, 1:00 PM, and 5:00 PM", "工作日 上午 9:00、下午 1:00、下午 5:00"],
    ["Every 15 minutes on weekdays", "工作日每 15 分钟"],
    ["Every 15 minutes on Mon, Wed, and Fri", "周一、周三、周五每 15 分钟"],
    ["Every 2 hours on Mon, Wed, and Fri", "周一、周三、周五每 2 小时"],
    ["Every hour on weekdays", "工作日每小时"],
    ["Every hour, 9 AM to 5 PM, on weekdays", "工作日每小时（上午 9:00 至 下午 5:00）"],
    ["Next run today around 9:00 AM", "下次运行：今天 约 上午 9:00"],
    ["Today 9:00 AM", "今天 上午 9:00"],
    ["Triggered 11/25/2026, 9:00:00 AM", "触发时间：11/25/2026, 9:00:00 AM"],
    ["Plan, 2 of 5 steps done", "计划进度：已完成 2 / 5 步"],
    ["2/5 steps · 1 failed", "2/5 步 · 1 项失败"],
    ["2/5 steps. Hide plan", "2/5 步。隐藏计划"],
    ["Compacting · 1m 20s", "正在压缩上下文 · 1 分钟 20 秒"],
    ["Checkpoint #2 (Steps 0–15) (Intent Only)", "检查点 #2（步骤 0–15）（仅意图摘要）"],
    ["Credentials expire in 2d 3h. Refresh credentials to keep this automation running", "凭据将在 2 天 3 小时 后过期。请刷新凭据以保持该自动化任务正常运行"],
    ["Required to create: title, instructions", "创建前需填写：标题、指令"],
    ["Submit (↵)", "提交 (↵)"],
    ["Continue (Enter)", "继续 (Enter)"],
    ["Skip (Esc)", "跳过 (Esc)"],
    ["Skip (Esc), Skip All (Ctrl+Esc)", "跳过 (Esc)，全部跳过 (Ctrl+Esc)"],
    ["Cancel Questionnaire and Stop the Agent (Esc)", "取消问卷并停止 Agent (Esc)"],
    ["1 Help · 2 Side Questions", "1 条帮助 · 2 条旁注提问"],
    ["View 2 help items and 1 side question", "查看 2 条帮助和 1 条旁注提问"],
    ["From Swarm", "来自 Swarm"],
    ["From your workspace", "From your workspace"],
  ].map(([en, zh]) => ({ zh, el: makeEl("span", { parent: rootBody, text: en }) }));

  // 搜索空状态（有搜索词单段 + 无搜索词双段）
  const emptySearchP = makeEl("p", { parent: rootBody, attrs: { "data-testid": "sidecar-list-empty" }, text: "No automations match “daily”." });
  const emptyDefaultBox = makeEl("div", { parent: rootBody, attrs: { "data-testid": "sidecar-list-empty" } });
  const emptyDefaultP1 = makeEl("p", { parent: emptyDefaultBox, text: "No automations yet" });
  const emptyDefaultP2 = makeEl("p", { parent: emptyDefaultBox, text: "Run a prompt on a schedule, like a morning summary of yesterday's changes. Runs show up here." });

  // 复合内联节点：删除确认弹窗 + 自动化配置摘要行 + 含 <code> 的 /run-workflow 技能描述
  const delConfirm = makeEl("p", { parent: rootBody });
  makeText("Are you sure you want to delete ", delConfirm);
  makeEl("strong", { parent: delConfirm, text: "Daily Summary" });
  makeText("? This action cannot be undone.", delConfirm);

  const autoSummary = makeEl("div", { parent: rootBody });
  makeText("Runs ", autoSummary);
  makeEl("button", { parent: autoSummary, text: "Daily at 9:00 AM" });
  makeText(" in ", autoSummary);
  makeEl("button", { parent: autoSummary, text: "my-repo" });
  makeText(" with ", autoSummary);
  makeEl("button", { parent: autoSummary, text: "Flash" });
  makeText(" on this computer.", autoSummary);

  const runWorkflowMd = makeEl("p", { parent: rootBody });
  makeText("How to write and run a dynamic workflow script with the ", runWorkflowMd);
  makeEl("code", { parent: runWorkflowMd, text: "run_workflow" });
  makeText(" tool: a Python script that orchestrates many agents with ", runWorkflowMd);
  makeEl("code", { parent: runWorkflowMd, text: "agent" });
  makeText(", ", runWorkflowMd);
  makeEl("code", { parent: runWorkflowMd, text: "parallel" });
  makeText(", ", runWorkflowMd);
  makeEl("code", { parent: runWorkflowMd, text: "pipeline" });
  makeText(", and ", runWorkflowMd);
  makeEl("code", { parent: runWorkflowMd, text: "phase" });
  makeText(". Use when a task splits into many independent or staged pieces of agent work (fan out over files, modules, bugs, or review angles, then aggregate), or when the user asks for a workflow. Don't use for a single delegated task (use a subagent) or for legacy workflow files (see migrate-workflows).", runWorkflowMd);

  // aria-description 属性与按钮动作 aria-label
  const ariaDescTarget = makeEl("button", {
    parent: rootBody,
    attrs: {
      "aria-label": "Pause Daily Summary",
      "aria-description": "Creates a local automation that runs on this computer",
    },
    text: "Pause",
  });

  // 运行真实 dom-translator.js
  vm.runInNewContext(domCode, env.sandbox);

  // 验证 (a) 系统命令与内置技能完整描述
  for (const item of descNodes) {
    assert.equal(item.el.textContent, item.zh, `命令/技能描述 ${item.id} 应准确译出`);
  }

  // 验证 (b) 命令名护栏
  for (const item of labelNodes) {
    assert.equal(item.el.textContent, item.name, `menu-option-label 中的 ${item.name} 绝不可被误翻`);
  }
  for (const item of hoverTitleNodes) {
    assert.equal(item.el.textContent, item.name, `hover-card-title 中的 ${item.name} 绝不可被误翻`);
  }
  assert.equal(fuzzyCmdLabel.textContent, "goal", "带模糊高亮的斜杠命令名绝不可被误翻");
  assert.equal(umbTitle.textContent, "learn", "技能悬停卡标题命令名绝不可被误翻");
  assert.equal(umbOpenBtn.getAttribute("aria-label"), "打开 learn 技能");
  assert.equal(umbUpperTitle.textContent, "Browser", "大写开头的技能悬停卡标题同样必须受保护");
  assert.equal(umbUpperOpenBtn.getAttribute("aria-label"), "打开 Browser 技能");

  // 验证 (c) 推荐卡片解封 vs 普通自定义扩展隔离（含实机 T4 按钮名称槽）
  assert.equal(sugStatus.textContent, "已禁用。请打开插件页面以完成配置。");
  assert.equal(sugSignHint.textContent, "请登录以完成此插件的配置。");
  assert.equal(sugBadge.textContent, "仅限本地");
  assert.equal(sugNeedLogin.textContent, "需要登录");
  assert.equal(sugBtn.textContent, "登录 Google Drive");
  assert.equal(sugCode.textContent, "antigravity-plugins-official/plugin/gdrive", "推荐卡片内代码块仍须隔离");

  assert.equal(custTitle.textContent, "Browser", "普通自定义扩展卡片标题必须隔离");
  assert.equal(custNameSpan.textContent, "Settings", "普通自定义扩展卡片名称节点必须隔离");
  assert.equal(custT4NameBtn.textContent, "Browser", "实机 T4 按钮形式的扩展名绝不可被误翻");
  assert.equal(t4NoAttrBtn.textContent, "Settings", "无 data-card-name 的 T4 标题按钮同样绝不可被误翻");
  assert.equal(custActionBtn.textContent, "启用", "普通扩展卡片内的功能操作按钮仍应正常翻译");
  assert.equal(custUserText.textContent, "My private custom skill prompt", "普通自定义扩展用户文本必须隔离");
  assert.equal(custCode.textContent, "~/.gemini/config/skills/my-tool", "普通自定义扩展路径代码必须隔离");

  // 验证 (d) 模糊搜索高亮拆分描述、连续敲字 React 局部更新与前导省略号切片
  assert.equal(fuzzyDesc.textContent, "在执行任务前进行周密规划。", "被 fuzzy-match-highlight 拆分的描述应完整译为中文");
  assert.equal(fuzzySlicedDesc.textContent, "实验性功能。调用深度智能体来规划、构建并验证复杂编程任务。", "带前导省略号切片的长描述应准确还原并翻译");

  // 模拟 React 连续敲字（"b" -> "be"）：React 因 t0 未变跳过 t0，仅改写 h0="be" 与 t1="fore executing a task."
  const obs = env.getObserver();
  fuzzyH0.nodeValue = "be";
  fuzzyT1.nodeValue = "fore executing a task.";
  obs.cb([
    { type: "characterData", target: fuzzyH0 },
    { type: "characterData", target: fuzzyT1 },
  ]);
  env.flushAllTimers();
  assert.equal(fuzzyDesc.textContent, "在执行任务前进行周密规划。", "连续敲字局部更新不得拼出半中半英残骸");

  // 模拟高亮 span 内部 childList 替换且 React 跳过 t1（t1 仍为空串）并切到未收录文本，必须完整还原尾段原文
  fuzzyT0.nodeValue = "Custom prefix ";
  fuzzyH0Span.childNodes = [];
  const fuzzyH0New = makeText("be", fuzzyH0Span);
  obs.cb([
    { type: "characterData", target: fuzzyT0 },
    { type: "childList", target: fuzzyH0Span, addedNodes: [fuzzyH0New] },
  ]);
  env.flushAllTimers();
  assert.equal(fuzzyDesc.textContent, "Custom prefix before executing a task.", "未命中词典回退时不得丢弃上次清空的尾段原文");

  // 验证 (e) 动态模板、单键快捷键、空状态、复合内联与属性监听
  for (const item of dynNodes) {
    assert.equal(item.el.textContent, item.zh);
  }
  assert.equal(emptySearchP.textContent, "没有与“daily”匹配的自动化任务。");
  assert.equal(emptyDefaultP1.textContent, "暂无自动化任务");
  assert.equal(emptyDefaultP2.textContent, "按预设计划运行提示词，例如在早晨汇总昨日的代码变更。运行记录将显示在此处。");

  assert.equal(delConfirm.textContent, "确定要删除 Daily Summary 吗？此操作无法撤销。");
  assert.equal(autoSummary.textContent, "运行计划：每天 上午 9:00，所在项目：my-repo，使用模型：Flash（在此计算机上运行）。");
  assert.match(runWorkflowMd.textContent, /^如何使用 run_workflow 工具编写和运行动态工作流脚本/);

  assert.equal(ariaDescTarget.textContent, "暂停");
  assert.equal(ariaDescTarget.getAttribute("aria-label"), "暂停 Daily Summary");
  assert.equal(ariaDescTarget.getAttribute("aria-description"), "创建一个在此计算机上运行的本地自动化任务");

  // 验证 MutationObserver 监听 aria-description 属性动态更新
  assert.ok(obs.options.attributeFilter.includes("aria-description"), "MutationObserver attributeFilter 必须包含 aria-description");
  ariaDescTarget.setAttribute("aria-description", "Refresh all credentials");
  obs.cb([{ type: "attributes", target: ariaDescTarget, attributeName: "aria-description" }]);
  assert.equal(ariaDescTarget.getAttribute("aria-description"), "刷新全部凭据");

  // 验证 [data-mention-menu] 与 [role="listbox"] 浮层经 scanFloatingPortals 实时翻译且保护命令名
  const mentionPortal = makeEl("div", {
    parent: rootBody,
    attrs: { role: "listbox", "aria-label": "Mentions", "data-mention-menu": "" },
  });
  const portalCmdLabel = makeEl("span", { parent: mentionPortal, attrs: { "data-testid": "menu-option-label" }, text: "compact" });
  const portalCmdDesc = makeEl("span", {
    parent: mentionPortal,
    attrs: { "data-testid": "menu-option-description" },
    text: "Compact the conversation now (summarize history to free up the context window).",
  });
  env.dispatchPointerEnter(mentionPortal);
  assert.equal(portalCmdLabel.textContent, "compact", "浮层斜杠菜单命令名必须保持原样");
  assert.equal(portalCmdDesc.textContent, "立即压缩当前对话（总结历史记录以释放上下文窗口）。", "浮层斜杠菜单描述应由 scanFloatingPortals 实时翻译");
});

test("Antigravity v2.38.0 主界面、云端运行环境凭据、动态挂载输入框与复合删除弹窗全面回归", async () => {
  const domCode = await read("resources/antigravity/dom-translator.js");
  const env = createDomTranslatorSandbox();
  const { rootBody, makeEl, makeText } = env;

  // 1. 老大截图「运行环境 / 网络密钥 / 环境变量」全部静态与动态文案
  const screenshotTexts = [
    ["Configure global network secrets and environment variables for your cloud environments.", "为您的云端环境配置全局网络密钥和环境变量。"],
    ["Configure global network secrets and environment variables for your remote environments.", "为您的远程环境配置全局网络密钥和环境变量。"],
    ["Network secrets", "网络密钥"],
    ["+ Add secret", "+ 添加密钥"],
    ["Never exposed inside your environment. Injected by the proxy only on requests to allowed hosts.", "绝不会暴露在您的运行环境内部，仅在向允许的主机发起请求时由代理自动注入。"],
    ["No global network secrets saved yet.", "暂未保存任何全局网络密钥。"],
    ["+ Add variable", "+ 添加变量"],
    ["Available directly inside your environment. Code running in the environment can read these values.", "可在您的运行环境内部直接访问，环境中运行的代码可以读取这些值。"],
    ["No global environment variables saved yet.", "暂未保存任何全局环境变量。"],
    ["Add Network Secret", "添加网络密钥"],
    ["Add Environment Variable", "添加环境变量"],
    ["Allowed hosts", "允许的主机"],
    ["Placeholder env var", "占位环境变量"],
    ["No settings match “proxy”", "没有与“proxy”匹配的设置项"],
    ["Replace secret: OPENAI_KEY", "替换密钥：OPENAI_KEY"],
    ["Replace environment variable: APP_ENV", "替换环境变量：APP_ENV"],
    ["The cloud workspace is not running", "云端工作区当前未运行"],
    ["Controls permissions for cloud conversations.", "控制云端对话的权限策略。"],
    ["Connecting to tokyo…", "正在连接到 tokyo…"],
    // /feedback 与 5 条尾句号斜杠命令精确补齐（无残留英文句点）
    ["Send feedback or report a problem.", "发送反馈或报告问题。"],
    ["Run until the specified goal is completely finished.", "持续运行，直到指定的目标完全完成。"],
    ["Run an instruction on a recurring schedule or as a one-time timer.", "按周期计划或作为一次性定时器运行指令。"],
    ["Invoke a browser agent for web tasks.", "调用浏览器代理执行网页任务。"],
    ["Interview me to align on a plan.", "通过访谈与我对齐方案。"],
    ["Invoke a team of agents to autonomously tackle large projects.", "调用 Agent 团队自主应对大型项目。"],
    // 远程自动化 3 条旧正则半英半中碰撞修复
    ["Set up or change a remote automation in chat", "在对话中设置或修改远程自动化"],
    ["Set up remote automation in chat", "在对话中设置远程自动化"],
    ["Set up in chat", "在对话中设置"],
    // 技能筛选、插件标签页、展开更多与返回导航全中文映射
    ["Filter skills and rules: Built In", "筛选技能与规则：内置"],
    ["Accounts, setup required", "账号，需要完成配置"],
    ["See 5 more skills and rules", "再查看 5 项技能与规则"],
    ["Back to Settings", "返回设置"],
    // 带边界空格文本节点（trim 后同步命中并保留前后空白）
    ["Opened from ", "打开来源： "],
    [" · Offline", " · 离线"],
  ].map(([en, zh]) => ({ en, zh, el: makeEl("span", { parent: rootBody, text: en }) }));

  // 2. 引擎缺口 B：删除网络密钥 / 环境变量 / 远程技能复合内联弹窗（独立 "?" 与合并 "?" 两种形态）
  const delSecretSplit = makeEl("p", { parent: rootBody });
  makeText("Are you sure you want to delete", delSecretSplit);
  makeText(" ", delSecretSplit);
  makeEl("strong", { parent: delSecretSplit, text: "MySecret" });
  makeText("?", delSecretSplit);
  makeText(" ", delSecretSplit);
  makeText("Deleted secrets cannot be recovered.", delSecretSplit);

  const delEnvSplit = makeEl("p", { parent: rootBody });
  makeText("Are you sure you want to delete", delEnvSplit);
  makeText(" ", delEnvSplit);
  makeEl("strong", { parent: delEnvSplit, text: "API_HOST" });
  makeText("?", delEnvSplit);
  makeText(" ", delEnvSplit);
  makeText("Deleted environment variables cannot be recovered.", delEnvSplit);

  const delEnvMerged = makeEl("p", { parent: rootBody });
  makeText("Are you sure you want to delete ", delEnvMerged);
  makeEl("strong", { parent: delEnvMerged, text: "DB_URL" });
  makeText("? Deleted environment variables cannot be recovered.", delEnvMerged);

  const delSkillSplit = makeEl("p", { parent: rootBody });
  makeText("Are you sure you want to delete", delSkillSplit);
  makeText(" ", delSkillSplit);
  makeEl("strong", { parent: delSkillSplit, text: "my-skill" });
  makeText("?", delSkillSplit);
  makeText(" ", delSkillSplit);
  makeText("This removes it from your remote personal skills.", delSkillSplit);

  // 3. 普通自定义扩展卡片中 v2.38.0 新增 8 个短徽章放行 + 扩展名称隔离 + 扩展按钮动作属性
  const v238CustCard = makeEl("div", { parent: rootBody, attrs: { "data-testid": "customization-card", "data-card-name": "Browser" } });
  const v238NameWrap = makeEl("div", { parent: v238CustCard, classes: ["font-medium", "text-foreground", "truncate"] });
  const v238NameBtn = makeEl("button", { parent: v238NameWrap, classes: ["after:inset-0"], text: "Browser" });
  const badgeLocal = makeEl("span", { parent: v238CustCard, text: "Available Locally" });
  const badgeRemote = makeEl("span", { parent: v238CustCard, text: "Available in Remote" });
  const badgeRule = makeEl("span", { parent: v238CustCard, text: "Rule" });
  const badgeOpenSkill = makeEl("span", { parent: v238CustCard, text: "Open skill page" });

  const actionBtns = [
    ["Configure My Secret Entry", "配置 My Secret Entry"],
    ["Replace My Secret Entry", "替换 My Secret Entry"],
    ["Trust F:\\github\\repo", "信任 F:\\github\\repo"],
    ["Untrust F:\\github\\repo", "取消信任 F:\\github\\repo"],
    ["Connect Linear Workspace", "连接 Linear Workspace"],
    ["Disconnect Linear Workspace", "断开 Linear Workspace"],
  ].map(([aria, exp]) => ({
    exp,
    el: makeEl("button", { parent: rootBody, attrs: { "aria-label": aria }, text: "Open" }),
  }));

  // 4. 启动真实 dom-translator.js
  vm.runInNewContext(domCode, env.sandbox);

  for (const item of screenshotTexts) {
    assert.equal(item.el.textContent, item.zh, `文案 ${item.en} 应准确译出`);
  }
  assert.equal(delSecretSplit.textContent, "确定要删除 MySecret 吗？已删除的密钥无法恢复。");
  assert.equal(delEnvSplit.textContent, "确定要删除 API_HOST 吗？已删除的环境变量无法恢复。");
  assert.equal(delEnvMerged.textContent, "确定要删除 DB_URL 吗？已删除的环境变量无法恢复。");
  assert.equal(delSkillSplit.textContent, "确定要删除 my-skill 吗？这将从您的远程个人技能中移除它。");

  assert.equal(v238NameBtn.textContent, "Browser", "普通卡片名称按钮必须保持隔离");
  assert.equal(badgeLocal.textContent, "本地可用");
  assert.equal(badgeRemote.textContent, "远程可用");
  assert.equal(badgeRule.textContent, "规则");
  assert.equal(badgeOpenSkill.textContent, "打开技能页面");
  for (const b of actionBtns) {
    assert.equal(b.el.getAttribute("aria-label"), b.exp);
  }

  // 5. 引擎缺口 A：模拟 React 动态单独挂载 <input role="combobox" placeholder="Search settings">
  //    通过 MutationObserver childList 单独加入该 <input>，必须立即翻译其属性且绝不触碰内部子节点
  const obs = env.getObserver();
  const dynamicSearchInput = makeEl("input", {
    parent: rootBody,
    attrs: {
      type: "text",
      role: "combobox",
      "aria-label": "Search settings",
      placeholder: "Search settings",
      "data-testid": "settings-search-input",
    },
    text: "Search settings",
  });
  obs.cb([{ type: "childList", target: rootBody, addedNodes: [dynamicSearchInput] }]);
  env.flushAllTimers();

  assert.equal(dynamicSearchInput.getAttribute("placeholder"), "搜索设置", "动态单独挂载的 <input> placeholder 必须立即翻译");
  assert.equal(dynamicSearchInput.getAttribute("aria-label"), "搜索设置", "动态单独挂载的 <input> aria-label 必须立即翻译");
  assert.equal(dynamicSearchInput.textContent, "Search settings", "可编辑元素内部文本节点绝不可被篡改");
});

test("Antigravity v2.38.0 蜂群边车新增词条、复合时长/回退原因模板与 7 处物理隔离加固", async () => {
  const swarmCode = await read("resources/antigravity/swarm-translator.js");
  const env = createDomTranslatorSandbox();
  const { rootBody, makeEl, makeText } = env;
  env.fakeDoc.title = "Swarm";

  // 1. 新增静态词条与动态模板
  const cases = [
    ["Exporting…", "正在导出…"],
    ["Nothing to export yet.", "暂无可导出的内容。"],
    ["3 of 5", "3 / 5"],
    ["tasks done", "项任务已完成"],
    ["threads", "个线程"],
    ["Remote", "远程"],
    ["queued", "排队中"],
    ["archived", "已归档"],
    ["worker-1: no progress, and not waiting on the board for 2h 15m", "worker-1：暂无进展，且未在公告板等待（已持续 2 小时 15 分）"],
    ["worker-1: no progress, and not waiting on the board for 5m 12s", "worker-1：暂无进展，且未在公告板等待（已持续 5 分 12 秒）"],
    ["worker-1: no progress, and not waiting on the board for 45s", "worker-1：暂无进展，且未在公告板等待（已持续 45 秒）"],
    ["worker-1: no progress, and not waiting on the board", "worker-1：暂无进展，且未在公告板等待"],
    ["coordinator → worker-1: 3 direct, 2 via @all", "coordinator → worker-1：3 次直接提及，2 次通过 @all 广播"],
    ["worker-1 (not on the roster)", "worker-1（不在名册中）"],
    ["of 12 · #3 at 9:30 AM (+1m 05s)", "/ 共 12 条 · #3 于 9:30 AM（+1 分 05 秒）"],
    ["read #12 · updated 3m 05s ago", "已读至 #12 · 3 分 05 秒前更新"],
    ["read #12 · updated 2h 15m ago", "已读至 #12 · 2 小时 15 分前更新"],
    ["over 42s", "跨度 42 秒"],
    ["over 3m 05s", "跨度 3 分 05 秒"],
    ["over 2h 15m", "跨度 2 小时 15 分"],
    ["· 12.3 KB · 42 lines", "· 12.3 KB · 42 行"],
    ["overview · from the narrator's notes · no view.html yet", "概览 · 来自叙事者记录 · 尚无 view.html"],
    ["overview · from the narrator's notes · view.html is over 64 KB", "概览 · 来自叙事者记录 · view.html 超过 64 KB"],
    ["overview · from the narrator's notes · loading the narrator view", "概览 · 来自叙事者记录 · 正在加载叙事者视图"],
    ["overview · from the narrator's notes · the narrator's view failed (it navigated away)", "概览 · 来自叙事者记录 · 叙事者视图加载失败（页面发生了跳转）"],
    ["Copied “user feedback on card c1:”. Paste it to the coordinator on tokyo.", "已复制“user feedback on card c1:”。请粘贴给位于 tokyo 的协调者。"],
    ["Tell it “check build” to the coordinator on tokyo.", "请将“check build”告知位于 tokyo 的协调者。"],
    ["Auth · 2/4 done · @worker-1", "Auth · 已完成 2/4 · @worker-1"],
    ["Auth · no tasks", "Auth · 暂无任务"],
    // 确认普通正文中的 "on tokyo-box" 不误伤，仅多行 tooltip 生效
    ["on tokyo-box", "on tokyo-box"],
  ].map(([en, zh]) => ({ en, zh, el: makeEl("span", { parent: rootBody, text: en }) }));

  const hostTipEl = makeEl("span", { parent: rootBody, attrs: { title: "worker-1\non tokyo-box\ncreated by coordinator" } });

  // 2. 7 处新增隔离区
  const cbCard = makeEl("div", { parent: rootBody, classes: ["o2-cb"] });
  const cbTitle = makeEl("b", { parent: cbCard, text: "Board" });
  const cbSummary = makeEl("p", { parent: cbCard, text: "Running" });
  const cbWho = makeEl("span", { parent: rootBody, classes: ["o2-who"], text: "Done" });

  const thnP = makeEl("p", { parent: rootBody, classes: ["o2-thn"] });
  const thnBadge = makeEl("span", { parent: thnP, text: "Now" });
  const thnBody = makeText("Running", thnP);

  const runPh = makeEl("span", { parent: rootBody, classes: ["o2-runph"], text: "Overview" });
  const rawMeta = makeEl("div", { parent: rootBody, classes: ["raw-meta"] });
  const rawPath = makeEl("span", { parent: rawMeta, classes: ["path"], text: "Board" });
  const ovWho = makeEl("span", { parent: rootBody, classes: ["ov-who"], text: "Live" });

  const memberFilterWorker = makeEl("button", { parent: rootBody, classes: ["o2-m"] });
  const memberFilterWorkerSpan = makeEl("span", { parent: memberFilterWorker, text: "Done" });
  const memberFilterAll = makeEl("button", { parent: rootBody, classes: ["o2-m", "all"] });
  const memberFilterAllSpan = makeEl("span", { parent: memberFilterAll, text: "All" });

  const hvSvg = makeEl("svg", { parent: rootBody, classes: ["hv-svg"] });
  const hvCoord = makeEl("text", { parent: hvSvg, classes: ["hv-t"], text: "Coordinator" });
  const hvCustomThread = makeEl("text", { parent: hvSvg, classes: ["hv-t"], text: "Board" });
  const hvCount = makeEl("text", { parent: hvSvg, classes: ["hv-n"], text: "3 of 5" });

  // 注意：为极简测试沙箱兼容 :not(.all)，扩展 .o2-m:not(.all) span 校验
  const origClosest = memberFilterWorkerSpan.closest.bind(memberFilterWorkerSpan);
  memberFilterWorkerSpan.closest = (sel) => {
    if (sel.includes(".o2-m:not(.all) span") && !memberFilterWorker.classList.contains("all")) return memberFilterWorkerSpan;
    return origClosest(sel);
  };

  const swarmSandbox = {
    document: env.fakeDoc,
    console, Map, Set, Object, Array, RegExp, String, Promise, queueMicrotask,
    MutationObserver: class { observe() {} disconnect() {} },
  };
  swarmSandbox.window = swarmSandbox;
  vm.runInNewContext(swarmCode, swarmSandbox);

  for (const item of cases) {
    assert.equal(item.el.textContent, item.zh, `蜂群文案 ${item.en} 应准确译出`);
  }
  assert.equal(hostTipEl.getAttribute("title"), "worker-1\n运行于 tokyo-box\n由 coordinator 创建");

  // 7 处隔离区严格保持原样，且非隔离兄弟正常翻译
  assert.equal(cbTitle.textContent, "Board", ".o2-cb b 任务标题必须隔离");
  assert.equal(cbSummary.textContent, "Running", ".o2-cb p 任务摘要必须隔离");
  assert.equal(cbWho.textContent, "Done", ".o2-who 成员代号必须隔离");
  assert.equal(thnBadge.textContent, "当前", ".o2-thn > span 标签仍需正常翻译");
  assert.equal(thnBody.nodeValue, "Running", ".o2-thn 自由进度正文必须隔离");
  assert.equal(runPh.textContent, "Overview", ".o2-runph 自定义阶段标签必须隔离");
  assert.equal(rawPath.textContent, "Board", ".raw-meta .path 文件路径必须隔离");
  assert.equal(ovWho.textContent, "Live", ".ov-who 叙事者代号必须隔离");
  assert.equal(memberFilterWorkerSpan.textContent, "Done", "成员筛选代号必须隔离");
  assert.equal(memberFilterAllSpan.textContent, "全部", "All 按钮仍需正常翻译");
  assert.equal(hvCoord.textContent, "协调者", "中心 Coordinator 节点应正常翻译");
  assert.equal(hvCustomThread.textContent, "Board", "蜂巢图自定义线程名绝不可被误翻");
  assert.equal(hvCount.textContent, "3 / 5", "蜂巢图计数文本 .hv-n 应正常翻译");
});

test("Antigravity v2.38.0 原生菜单与系统托盘翻译：覆盖新增项、动态计数、原英文查找兼容与 macOS 更新回调保护", async () => {
  const menuCode = await read("resources/antigravity/menu-translator.js");

  const invokedActions = [];
  const fakeUpdater = {
    updateActions: {
      "Check for Updates": () => invokedActions.push("check"),
      "Checking for Updates...": undefined,
      "Downloading Update...": undefined,
      "Restart to Update": () => invokedActions.push("restart"),
    },
  };

  // 模拟真实 Electron MenuItem：原型链定义 label getter/setter 且仅拷贝标准属性（剥离 _agOrigLabel 等自定义字段）
  class FakeElectronMenuItem {
    constructor(opt) {
      this._nativeLabel = opt.label;
      this.id = opt.id;
      this.enabled = opt.enabled;
      this.click = opt.click;
      if (Array.isArray(opt.submenu)) {
        const subItems = opt.submenu.map((s) => new FakeElectronMenuItem(s));
        this.submenu = {
          items: subItems,
          insert(pos, it) {
            this.items.splice(pos, 0, it instanceof FakeElectronMenuItem ? it : new FakeElectronMenuItem(it));
          },
        };
      }
    }
    get label() {
      return this._nativeLabel;
    }
    set label(v) {
      this._nativeLabel = v;
    }
  }

  let currentAppMenu = null;
  let lastTrayMenu = null;
  const fakeMenu = {
    buildFromTemplate(tpl) {
      return {
        items: tpl.map((opt) => (opt && typeof opt === "object" ? new FakeElectronMenuItem(opt) : opt)),
      };
    },
    getApplicationMenu() {
      return currentAppMenu;
    },
    setApplicationMenu(menu) {
      currentAppMenu = menu;
    },
  };
  class FakeTray {
    setContextMenu(menu) {
      lastTrayMenu = menu;
    }
  }

  vm.runInNewContext(menuCode, {
    require: (id) => {
      if (id === "electron") return { Menu: fakeMenu, Tray: FakeTray };
      if (id === "./updater") return fakeUpdater;
      return {};
    },
    console,
  });

  // 1. 验证新增菜单、托盘模板词条与计算机操作托盘行状态后缀，且不污染调用方原 template 数组
  const rawTrayTpl = [
    { id: "running-agents", label: "No agents running", enabled: false },
    { label: "Open Antigravity" },
    { label: "Review in Hub" },
    { label: "Deny && Stop" },
    { label: "Stop" },
    { label: "Stop all agents" },
    { label: "Connection info…" },
    { label: "Quit" },
    { label: "Agent — Chrome · Needs confirmation" },
    { label: "Agent — Terminal · Needs permission" },
    { label: "Agent · You're in control" },
    { label: "Agent · Working" },
  ];
  const trayMenu = fakeMenu.buildFromTemplate(rawTrayTpl);
  assert.equal(rawTrayTpl[0].label, "No agents running", "buildFromTemplate 不得原地污染调用方传入模板");
  assert.equal(trayMenu.items[0].label, "当前无运行中的智能体");
  assert.equal(trayMenu.items[1].label, "打开 Antigravity");
  assert.equal(trayMenu.items[2].label, "在 Hub 中审查");
  assert.equal(trayMenu.items[3].label, "拒绝并停止");
  assert.equal(trayMenu.items[4].label, "停止");
  assert.equal(trayMenu.items[5].label, "停止所有智能体");
  assert.equal(trayMenu.items[6].label, "连接信息…");
  assert.equal(trayMenu.items[7].label, "退出");
  assert.equal(trayMenu.items[8].label, "Agent — Chrome · 需要确认");
  assert.equal(trayMenu.items[9].label, "Agent — Terminal · 需要权限");
  assert.equal(trayMenu.items[10].label, "Agent · 您正在控制");
  assert.equal(trayMenu.items[11].label, "Agent · 工作中");

  // 2. 验证 Tray.prototype.setContextMenu 动态接管 updateTrayAgentCount、异步插入项与 withSection 混入既有 MenuItem 实例
  const tray = new FakeTray();
  trayMenu.items[0].label = "1 agent running";
  tray.setContextMenu(trayMenu);
  assert.equal(lastTrayMenu.items[0].label, "1 个运行中的智能体");

  // 模拟 dist/tray.js withSection(menu, section, 0)：将普通模板项与既有 FakeElectronMenuItem 实例混传给 buildFromTemplate
  const withComputerSection = fakeMenu.buildFromTemplate([
    { label: "Agent — Chrome · Needs confirmation" },
    { label: "Stop all agents" },
    { type: "separator" },
    ...trayMenu.items.slice(0, 3),
  ]);
  assert.equal(withComputerSection.items[0].label, "Agent — Chrome · 需要确认");
  assert.equal(withComputerSection.items[1].label, "停止所有智能体");
  assert.equal(withComputerSection.items[3].label, "1 个运行中的智能体", "withSection 混入既有 MenuItem 实例时不得丢弃原型 label");
  assert.equal(withComputerSection.items[4].label, "打开 Antigravity", "withSection 混入既有 MenuItem 实例时不得丢弃原型 label");
  assert.equal(withComputerSection.items[5].label, "在 Hub 中审查", "withSection 混入既有 MenuItem 实例时不得丢弃原型 label");

  trayMenu.items[0].label = "3 agents running";
  trayMenu.items.push(
    new FakeElectronMenuItem({ label: "Connect to WSL" }),
    new FakeElectronMenuItem({ label: "Reopen Locally" })
  );
  tray.setContextMenu(trayMenu);
  assert.equal(lastTrayMenu.items[0].label, "3 个运行中的智能体");
  assert.equal(lastTrayMenu.items[12].label, "连接到 WSL");
  assert.equal(lastTrayMenu.items[13].label, "在本地重新打开");

  // 3. 验证真实 Electron 剥离自定义属性链路：
  //    buildFromTemplate -> setApplicationMenu -> getApplicationMenu().items.find(i => i.label === 'File')
  const rawAppTpl = [
    {
      label: "Antigravity",
      submenu: [
        {
          id: "check-for-updates",
          label: "Check for Updates",
          click(menuItem) {
            const action = fakeUpdater.updateActions[menuItem.label];
            action?.();
          },
        },
      ],
    },
    { label: "File", submenu: [{ label: "New Window" }] },
    { label: "Edit", submenu: [{ label: "Paste and Match Style" }, { label: "Delete" }] },
    { label: "Help", submenu: [{ label: "Docs" }] },
  ];
  const builtAppMenu = fakeMenu.buildFromTemplate(rawAppTpl);
  assert.equal(rawAppTpl[1].label, "File", "原应用菜单模板不得被原地改写");
  fakeMenu.setApplicationMenu(builtAppMenu);

  const liveAppMenu = fakeMenu.getApplicationMenu();
  assert.equal(liveAppMenu.items[1].label, "文件");
  assert.equal(liveAppMenu.items[2].submenu.items[0].label, "粘贴并匹配样式");
  assert.equal(liveAppMenu.items[2].submenu.items[1].label, "删除");
  assert.equal(liveAppMenu.items[3].submenu.items[0].label, "文档");

  // 模拟剥离 _agOrigLabel 后，依然能依靠中→英反向兜底表找到 'File' 与 'Help'
  delete liveAppMenu.items[1]._agOrigLabel;
  const foundFile = liveAppMenu.items.find((it) => it.label === "File");
  assert.ok(foundFile, "经 buildFromTemplate 构造且剥离自定义属性后，仍必须支持按原英文 'File' 查找到父菜单");
  foundFile.submenu.insert(1, { label: "Connect to WSL" });
  foundFile.submenu.insert(2, { label: "Reopen Locally" });
  fakeMenu.setApplicationMenu(liveAppMenu);
  assert.equal(foundFile.submenu.items[1].label, "连接到 WSL");
  assert.equal(foundFile.submenu.items[2].label, "在本地重新打开");

  // 4. 验证 dist/updater.js 直接执行 item.label = step（不重新调用 setApplicationMenu）仍实时显示中文且保留原生原型 setter 通知与点击回调
  const updateItem = liveAppMenu.items[0].submenu.items[0];
  assert.equal(updateItem.label, "检查更新");
  assert.equal(updateItem._nativeLabel, "检查更新", "原生原型 setter 必须收到翻译后的中文标签");

  updateItem.click(updateItem);
  assert.deepEqual(invokedActions, ["check"], "点击已汉化的检查更新菜单项必须触发原始英文回调");

  // 模拟 updater.js updateMenuState 直接修改 item.label（不调 setApplicationMenu）
  updateItem.label = "Checking for Updates...";
  assert.equal(updateItem.label, "正在检查更新...", "直接赋值 Checking for Updates... 必须即时显示中文");
  assert.equal(updateItem._nativeLabel, "正在检查更新...", "直接赋值必须透传至原生原型 setter");

  updateItem.label = "Restart to Update";
  assert.equal(updateItem.label, "重启以应用更新", "直接赋值 Restart to Update 必须即时显示中文");
  assert.equal(updateItem._nativeLabel, "重启以应用更新");
  updateItem.click(updateItem);
  assert.deepEqual(invokedActions, ["check", "restart"], "更新切换为重启以应用更新后点击回调同样必须生效");
});

test("Antigravity v2.41.3 全站主界面静动态词库、4 个新增与更新内置技能及斜杠命令新提示全面回归", async () => {
  const domCode = await read("resources/antigravity/dom-translator.js");
  const idx = domCode.lastIndexOf("})();");
  assert.ok(idx > 0, "dom-translator.js 必须以 IIFE 结尾");

  const noop = () => {};
  const fakeEl = () => ({
    style: {},
    setAttribute: noop,
    appendChild: noop,
    addEventListener: noop,
    querySelectorAll: () => [],
  });
  const ctx = vm.createContext({
    console,
    setTimeout: noop,
    clearTimeout: noop,
    setInterval: noop,
    clearInterval: noop,
    requestAnimationFrame: noop,
    queueMicrotask: noop,
    window: { addEventListener: noop, location: { href: "https://antigravity.local/", pathname: "/" } },
    document: {
      readyState: "loading",
      addEventListener: noop,
      documentElement: fakeEl(),
      body: fakeEl(),
      createElement: fakeEl,
      querySelector: () => null,
      querySelectorAll: () => [],
      createTreeWalker: () => ({ nextNode: () => null }),
    },
    MutationObserver: class { observe() {} disconnect() {} },
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 },
    NodeFilter: { SHOW_TEXT: 4, SHOW_ELEMENT: 1 },
    Element: class {},
    HTMLElement: class {},
    CSS: { escape: (s) => s },
    Map, Set, RegExp, Object, Array, String, Number, Boolean, Math, Date, JSON, Promise, WeakSet, WeakMap,
  });
  ctx.window.document = ctx.document;
  ctx.globalThis = ctx;
  vm.runInContext(
    `${domCode.slice(0, idx)}\nglobalThis.__AG_V2413__ = { translateString, exactMap, compiledPatterns };\n})();`,
    ctx
  );

  const { translateString, exactMap, compiledPatterns } = ctx.__AG_V2413__;
  assert.ok(exactMap.size >= 7660, `主界面精确词典应 >= 7660 条，当前 ${exactMap.size}`);
  assert.ok(compiledPatterns.length >= 1370, `主界面动态正则应 >= 1370 条，当前 ${compiledPatterns.length}`);

  const hasCJK = (s) => /[\u4e00-\u9fff]/.test(s);

  // 1. v2.41.3 代表性新增静态词条覆盖全功能域
  const staticSamples = [
    "Expand table",
    "Creating workspace…",
    "Code Preview",
    "Add a plugin",
    "Reading terminal:",
    "Side Question",
    "Computer Use",
    "Open Remote Control",
    "Open the Swarm UI",
    "Cloud automation",
    "Organization prepaid AI credits are empty",
    "This page is excluded from computer view",
  ];
  for (const s of staticSamples) {
    const tr = translateString(s);
    assert.ok(tr !== s && hasCJK(tr), `v2.41.3 静态词条未命中翻译: ${s} -> ${tr}`);
  }

  // 2. v2.41.3 代表性新增动态占位符模板（多占位符与数字占位符还原验证）
  const dynamicChecks = [
    { src: '"report.pdf" exceeds the 25 MB file size limit', mustContain: ["report.pdf", "25"] },
    { src: "Available AI Credits: 1200", mustContain: ["1200"] },
    { src: "Enabling Midnight Theme", mustContain: ["Midnight Theme"] },
    { src: "Open video 2 of 5", mustContain: ["2", "5"] },
    { src: "Hid ResearchAgent from sidebar", mustContain: ["ResearchAgent"] },
    { src: "Open Chrome DevTools plugin", mustContain: ["Chrome DevTools"] },
  ];
  for (const { src, mustContain } of dynamicChecks) {
    const tr = translateString(src);
    assert.ok(tr !== src && hasCJK(tr), `v2.41.3 动态模板未命中翻译: ${src} -> ${tr}`);
    for (const token of mustContain) {
      assert.ok(tr.includes(token), `动态模板译文丢失变量值 ${token}: ${src} -> ${tr}`);
    }
  }

  // 3. v2.41.3 4 个新增/改写内置技能完整描述 + 斜杠命令新提示（保留命令名原样）
  const skillAndSlashChecks = [
    {
      src: "Configure allowed and denied URLs for the browser subagent (invoked with /browser). Requires Google Chrome.",
      keep: "/browser",
    },
    {
      src: "Image and media attachments are not supported with /btw in remote conversations",
      keep: "/btw",
    },
    {
      src: "Create, customize, and package UI theme plugins (color palettes, syntax highlighting, and editor styling). Use when the user wants to create a new theme, customize colors or appearance, tweak an existing theme, or package a theme as a plugin.",
      keep: null,
    },
    {
      src: "Produces and verifies spreadsheets (.xlsx), documents (.docx), slide decks (.pptx), and PDFs from user requests. Use whenever the user asks to create, edit, format, or convert an Office file or PDF deliverable.",
      keep: ".xlsx",
    },
  ];
  for (const { src, keep } of skillAndSlashChecks) {
    const tr = translateString(src);
    assert.ok(tr !== src && hasCJK(tr), `v2.41.3 技能/命令提示未命中翻译: ${src.slice(0, 60)} -> ${tr}`);
    if (keep) {
      assert.ok(tr.includes(keep), `译文必须原样保留关键标识 ${keep}: ${tr}`);
    }
  }

  // 4. 专名与高危开发标识保持不误翻
  for (const keepWord of ["MCP", "OAuth", "Hooks", "Subagent"]) {
    assert.equal(translateString(keepWord), keepWord, `专名/技术标识 ${keepWord} 不得被误翻`);
  }
});

test("Antigravity v2.41.3 蜂群频道与配额新状态、原生菜单新增项与双端 customWindowControls 窗口控件锚点回归", async () => {
  // 1. 蜂群面板新增频道、配额、停止与渲染动态模板回归
  const swarmCode = await read("resources/antigravity/swarm-translator.js");
  const sIdx = swarmCode.lastIndexOf("})();");
  const noop = () => {};
  const sCtx = vm.createContext({
    console,
    setTimeout: noop,
    clearTimeout: noop,
    queueMicrotask: noop,
    window: { addEventListener: noop },
    document: { readyState: "loading", addEventListener: noop, documentElement: { lang: "en" }, body: null },
    MutationObserver: class { observe() {} disconnect() {} },
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 },
    Map, Set, RegExp, Object, Array, String, Number, Boolean, Math, Date, JSON, WeakSet, WeakMap,
  });
  sCtx.globalThis = sCtx;
  vm.runInContext(`${swarmCode.slice(0, sIdx)}\nglobalThis.__SW__ = { translateText };\n})();`, sCtx);
  const { translateText } = sCtx.__SW__;

  const swarmExpected = [
    ["Channel", "频道"],
    ["Archived channel", "已归档频道"],
    ["Posts in every channel", "所有频道中的公告"],
    ["Out of quota", "配额已耗尽"],
    ["Stopped", "已停止"],
    ["Stuck: no recent progress", "已卡住：近期无进展"],
    ["Latest action", "最近操作"],
    ["Thinking", "思考中"],
    ["Rendering swarm-graph.gif…", "正在渲染 swarm-graph.gif…"],
  ];
  for (const [en, zh] of swarmExpected) {
    assert.equal(translateText(en), zh, `蜂群词条 ${en} 译文不符`);
  }
  const stoppedNarrator = translateText("The narrator (narrator-1) was stopped. Ask the coordinator to add a new one");
  assert.ok(stoppedNarrator && stoppedNarrator.includes("narrator-1") && /已停止/.test(stoppedNarrator), `叙事者停止提示未命中: ${stoppedNarrator}`);

  // 2. 原生菜单与托盘新增项回归（Stop all desktop agents / No updates available）
  const menuCode = await read("resources/antigravity/menu-translator.js");
  const invoked = [];
  const fakeUpdater = {
    updateActions: {
      "Check for Updates": () => invoked.push("check"),
      "No updates available": () => invoked.push("none"),
    },
  };
  class FakeMenuItem {
    constructor(opts = {}) {
      this._nativeLabel = opts.label || "";
      this.id = opts.id;
      this.click = opts.click;
    }
    get label() { return this._nativeLabel; }
    set label(v) { this._nativeLabel = v; }
  }
  const fakeMenu = {
    buildFromTemplate(tpl) {
      return { items: tpl.map((x) => new FakeMenuItem(x)) };
    },
    setApplicationMenu() {},
    getApplicationMenu() { return null; },
  };
  const mCtx = vm.createContext({
    console,
    require(id) {
      if (id === "electron") return { Menu: fakeMenu, MenuItem: FakeMenuItem, Tray: class { setContextMenu() {} } };
      if (id === "./updater") return fakeUpdater;
      throw new Error(`unexpected require: ${id}`);
    },
    Object, Array, Map, Set, RegExp, String, Boolean, Error,
  });
  vm.runInContext(menuCode, mCtx);

  const built = fakeMenu.buildFromTemplate([
    { label: "Stop all desktop agents" },
    { id: "check-for-updates", label: "Check for Updates", click(it) { fakeUpdater.updateActions[it.label]?.(); } },
  ]);
  assert.equal(built.items[0].label, "停止所有桌面智能体");
  built.items[1].label = "No updates available";
  assert.equal(built.items[1].label, "暂无可用更新");
  built.items[1].click(built.items[1]);
  assert.deepEqual(invoked, ["none"], "切换至 No updates available 后点击回调必须保持联通");

  // 3. 验证视窗与苹果双端脚本对 v2.41+ dist/customWindowControls.js 锚点精准汉化
  const tempRoot = await mkdtemp(join(tmpdir(), "ag-v2413-winctrl-"));
  try {
    const sampleWinCtrl = "const WINDOW_CONTROL_LABELS = {\n    minimize: 'Minimize',\n    maximize: 'Maximize',\n    close: 'Close',\n};\n";
    const asarBuf = buildMiniAsar({
      "preload.js": "console.log('preload');\n",
      "menu.js": "console.log('menu');\n",
      "redirects.js": "exports.pluginResponse = function(r) { return r; };\n",
      "customWindowControls.js": sampleWinCtrl,
    });

    // 3a) Windows PowerShell 安装器沙箱验证
    if (process.platform === "win32") {
      const winApp = join(tempRoot, "win-ag");
      const winRes = join(winApp, "resources");
      await mkdir(winRes, { recursive: true });
      await writeFile(join(winRes, "app.asar"), asarBuf);

      const psRes = spawnSync("powershell.exe", [
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", agScriptPath(),
        "install", "zh-CN", "-AppDirOverride", winApp, "-SkipLaunch", "-SkipProcessStop",
      ], { encoding: "utf8" });
      assert.equal(psRes.status, 0, psRes.stdout + psRes.stderr);

      const patchedCtrl = await readFile(join(winRes, "app", "dist", "customWindowControls.js"), "utf8");
      assert.ok(patchedCtrl.includes("minimize: '最小化'"), "Windows 端必须汉化 customWindowControls.js 的 Minimize");
      assert.ok(patchedCtrl.includes("maximize: '最大化'"), "Windows 端必须汉化 customWindowControls.js 的 Maximize");
      assert.ok(patchedCtrl.includes("close: '关闭'"), "Windows 端必须汉化 customWindowControls.js 的 Close");
    }

    // 3b) macOS Python 补丁器就地 ASAR 差量修补验证
    const macAsar = join(tempRoot, "mac-app.asar");
    await writeFile(macAsar, asarBuf);
    const pyCheck = `
import importlib.util, pathlib, sys
repo = pathlib.Path(sys.argv[1])
asar_path = pathlib.Path(sys.argv[2])
spec = importlib.util.spec_from_file_location("ag_mac", repo / "scripts" / "patch_antigravity_macos.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
info = mod.patch_asar_in_place(asar_path, repo / "resources" / "antigravity")
assert "dist/customWindowControls.js" in info["injected"], f"missing injected target: {info['injected']}"
raw = asar_path.read_bytes()
hs, _, hdr = mod.core.read_asar_header(raw, asar_path)
ctrl = mod.core.read_asar_entry(raw, hs, hdr, "dist/customWindowControls.js").decode("utf-8")
assert "minimize: '最小化'" in ctrl and "maximize: '最大化'" in ctrl and "close: '关闭'" in ctrl, ctrl
print("MAC_WINCTRL_OK")
`;
    const pyBin = process.platform === "win32" ? "python" : "python3";
    const pyRes = spawnSync(pyBin, ["-I", "-c", pyCheck, fileURLToPath(new URL("..", import.meta.url)), macAsar], { encoding: "utf8" });
    assert.equal(pyRes.status, 0, pyRes.stdout + pyRes.stderr);
    assert.match(pyRes.stdout, /MAC_WINCTRL_OK/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("Antigravity v2.43.1 全站静动态词库、ICU 复数展开、memory 内置技能与蜂群导出新模板全面回归", async () => {
  const domCode = await read("resources/antigravity/dom-translator.js");
  assert.match(domCode, /const CURRENT_PATCH_VERSION = 440;/, "v2.43.1 补丁版本号必须递增至 440");
  const idx = domCode.lastIndexOf("})();");
  assert.ok(idx > 0);
  const noop = () => {};
  const fakeEl = () => ({
    nodeType: 1, tagName: "DIV", childNodes: [], children: [],
    getAttribute: () => null, setAttribute: noop, hasAttribute: () => false,
    closest: () => null, querySelector: () => null, querySelectorAll: () => [],
    addEventListener: noop, removeEventListener: noop,
    classList: { contains: () => false },
  });
  const ctx = vm.createContext({
    console,
    setTimeout: noop, clearTimeout: noop, setInterval: noop, clearInterval: noop,
    requestAnimationFrame: noop, queueMicrotask: noop,
    window: { addEventListener: noop, removeEventListener: noop, location: { href: "https://antigravity.local/", pathname: "/" } },
    document: {
      readyState: "loading", addEventListener: noop, removeEventListener: noop,
      documentElement: fakeEl(), body: fakeEl(), createElement: fakeEl,
      querySelector: () => null, querySelectorAll: () => [],
      createTreeWalker: () => ({ nextNode: () => null }),
    },
    MutationObserver: class { observe() {} disconnect() {} },
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 },
    NodeFilter: { SHOW_TEXT: 4, SHOW_ELEMENT: 1 },
    Element: class {}, HTMLElement: class {},
    CSS: { escape: (s) => s },
    Map, Set, RegExp, Object, Array, String, Number, Boolean, Math, Date, JSON, Promise, WeakSet, WeakMap,
  });
  ctx.window.document = ctx.document;
  ctx.globalThis = ctx;
  vm.runInContext(
    `${domCode.slice(0, idx)}\nglobalThis.__AG_V2431__ = { translateString, exactMap, compiledPatterns };\n})();`,
    ctx
  );

  const { translateString, exactMap, compiledPatterns } = ctx.__AG_V2431__;
  assert.ok(exactMap.size >= 7900, `v2.43.1 主界面精确词典应 >= 7900 条，当前 ${exactMap.size}`);
  assert.ok(compiledPatterns.length >= 1540, `v2.43.1 主界面动态正则应 >= 1540 条，当前 ${compiledPatterns.length}`);
  const hasCJK = (s) => /[\u4e00-\u9fff]/.test(s);

  // 1. v2.43.1 代表性新增静态词条与修正词条（严禁出现「您」与「AI 点数」）
  const staticSamples = [
    "This host cannot create a workspace there.",
    "Checking Remote Control…",
    "You are subscribed to the best Google Workspace plan.",
    "New Conversation in Separate Cloud Environment",
    "Not in Workspace",
    "Change permissions on the remote computer",
    "Enjoy the reset!",
    "Happy holidays.",
    "Hide holiday hat",
    "Notebook",
    "Marketplaces",
    "Auto-updated",
    "Unpairing…",
  ];
  for (const s of staticSamples) {
    const tr = translateString(s);
    assert.ok(tr !== s && hasCJK(tr), `v2.43.1 静态词条未命中翻译: ${s} -> ${tr}`);
    assert.ok(!tr.includes("您"), `v2.43.1 新增译文禁止含「您」: ${s} -> ${tr}`);
    assert.ok(!/AI\s*点数/.test(tr), `v2.43.1 新增译文禁止用「AI 点数」: ${s} -> ${tr}`);
  }
  assert.equal(translateString("Notebook"), "笔记本");

  // 2. v2.43.1 新增动态占位符模板（含精准数值/时间/配额窗/多变量与术语统一）
  const dynamicChecks = [
    {
      src: "Chrome can't be controlled by Computer Use. Browser Use is disabled by your organization's administrator.",
      mustContain: ["Chrome", "计算机操作"],
      forbid: ["您"],
    },
    {
      src: "You have hit your weekly limit, it refreshes in 2d 5h. If on a supported paid plan, you can use AI credits in the interim or upgrade to a higher tier.",
      mustContain: ["2d 5h", "AI 积分"],
      forbid: ["您", "AI 点数"],
    },
    { src: "Plugins (12)", mustContain: ["12"] },
    { src: "Subagents (3)", mustContain: ["3"] },
    { src: "Thinking (18s)…", mustContain: ["18"] },
    { src: "01:23 of 05:00", mustContain: ["01:23", "05:00"] },
    { src: "3 of 50+", mustContain: ["3", "50+"] },
    { src: "Gemini 5h", mustContain: ["5h", "配额"] },
    { src: "run_command or view_file", mustContain: ["run_command", "view_file", "或"] },
    { src: "at 3:45 PM", mustContain: ["于 下午 3:45"] },
    { src: "at 09:30 AM", mustContain: ["于 上午 09:30"] },
    { src: "at 15:45", mustContain: ["于 15:45"] },
    { src: "Make default: work@example.com", mustContain: ["设为默认", "work@example.com"] },
    { src: "Up 2h 15m", mustContain: ["已运行", "2 小时 15 分钟"] },
    { src: "Tot: 1.2K/450 $0.05", mustContain: ["总计", "1.2K/450", "$0.05"] },
    { src: "Expires in 3 hours", mustContain: ["3 hours", "过期"] },
  ];
  for (const { src, mustContain, forbid = [] } of dynamicChecks) {
    const tr = translateString(src);
    assert.ok(tr !== src && hasCJK(tr), `v2.43.1 动态模板未命中翻译: ${src} -> ${tr}`);
    for (const tok of mustContain) {
      assert.ok(tr.includes(tok), `动态模板译文缺少预期片段 ${tok}: ${src} -> ${tr}`);
    }
    for (const bad of forbid) {
      assert.ok(!tr.includes(bad), `动态模板译文出现禁用词 ${bad}: ${src} -> ${tr}`);
    }
  }

  // 3. ICU 复数展开双形态回归（单数与复数均须准确译出）
  const icuPairs = [
    ["1 running", "4 running"],
    ["1 cookie", "8 cookies"],
    ["1 Attached", "3 Attached"],
    ["1 app", "6 apps"],
  ];
  for (const [singular, plural] of icuPairs) {
    const trS = translateString(singular);
    const trP = translateString(plural);
    assert.ok(trS !== singular && hasCJK(trS), `ICU 单数形态未命中: ${singular} -> ${trS}`);
    assert.ok(trP !== plural && hasCJK(trP), `ICU 复数形态未命中: ${plural} -> ${trP}`);
  }

  // 4. v2.43.1 新增 memory 内置技能描述回归
  const memorySkill = "Review, understand, update, or delete what the agent remembers across chats.";
  const memoryTr = translateString(memorySkill);
  assert.ok(memoryTr !== memorySkill && hasCJK(memoryTr), `memory 内置技能描述未命中: ${memoryTr}`);

  // 5. 高危防误翻护栏：模型名、普通英文短语与受保护专名绝不得被新正则误伤
  for (const safeText of [
    "MCP",
    "OAuth",
    "Hooks",
    "Subagent",
    "Gemini 2.5 Pro",
    "king of hearts",
    "red or blue",
    "at the top of the file",
  ]) {
    assert.equal(translateString(safeText), safeText, `护栏文本不得被新正则误翻: ${safeText}`);
  }

  // 6. 蜂群边车 v2.43.1 新增导出文件名模板回归
  const swarmCode = await read("resources/antigravity/swarm-translator.js");
  assert.match(swarmCode, /const SWARM_ZH_VERSION = 130;/, "蜂群翻译器版本号必须递增至 130");
  const sIdx = swarmCode.lastIndexOf("})();");
  const sCtx = vm.createContext({
    console,
    setTimeout: noop, clearTimeout: noop, queueMicrotask: noop,
    window: { addEventListener: noop },
    document: { readyState: "loading", addEventListener: noop, documentElement: { lang: "en" }, body: null },
    MutationObserver: class { observe() {} disconnect() {} },
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 },
    Map, Set, RegExp, Object, Array, String, Number, Boolean, Math, Date, JSON, WeakSet, WeakMap,
  });
  sCtx.globalThis = sCtx;
  vm.runInContext(`${swarmCode.slice(0, sIdx)}\nglobalThis.__SW2431__ = { translateText };\n})();`, sCtx);
  assert.equal(sCtx.__SW2431__.translateText("Exporting 50%"), "正在导出 50%");
  assert.equal(sCtx.__SW2431__.translateText("Exporting swarm-graph.gif…"), "正在导出 swarm-graph.gif…");
});

test("Antigravity v2.43.1 Windows 超长路径（>280 字符深层文件）ASAR 解包、幂等重装与无损卸载回归", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "ag-v2431-longpath-"));
  try {
    // 构造较深目录 + 复刻 v2.43.1 chrome-devtools-mcp 146 字符深层文件，使目标落盘路径超过 Windows 260 字符 MAX_PATH
    const appDir = join(tempRoot, "very_long_user_workspace_prefix_for_max_path_regression_0123456789", "antigravity");
    const resDir = join(appDir, "resources");
    await mkdir(resDir, { recursive: true });

    const deepRelParts = [
      "node_modules", "chrome-devtools-mcp", "build", "src", "third_party", "issue-descriptions",
      "emailVerificationRequestEmailVerificationWellKnownInvalidContentType.md",
    ];
    const preloadBuf = Buffer.from("console.log('preload-lp');\n", "utf8");
    const menuBuf = Buffer.from("console.log('menu-lp');\n", "utf8");
    const deepBuf = Buffer.from("# long path regression payload\n", "utf8");

    const filesTree = {
      dist: {
        files: {
          "preload.js": { size: preloadBuf.length, offset: "0" },
          "menu.js": { size: menuBuf.length, offset: String(preloadBuf.length) },
        },
      },
    };
    let cur = filesTree;
    for (let i = 0; i < deepRelParts.length - 1; i++) {
      const seg = deepRelParts[i];
      cur[seg] = { files: {} };
      cur = cur[seg].files;
    }
    cur[deepRelParts[deepRelParts.length - 1]] = {
      size: deepBuf.length,
      offset: String(preloadBuf.length + menuBuf.length),
    };

    const headerJsonBuf = Buffer.from(JSON.stringify({ files: filesTree }), "utf8");
    const alignedHeaderLen = Math.ceil(headerJsonBuf.length / 4) * 4;
    const headerPadded = Buffer.alloc(alignedHeaderLen, 0);
    headerJsonBuf.copy(headerPadded);
    const headerBuf = Buffer.alloc(16);
    headerBuf.writeUInt32LE(4, 0);
    headerBuf.writeUInt32LE(8 + alignedHeaderLen, 4);
    headerBuf.writeUInt32LE(4 + alignedHeaderLen, 8);
    headerBuf.writeUInt32LE(headerJsonBuf.length, 12);
    const asarBuf = Buffer.concat([headerBuf, headerPadded, preloadBuf, menuBuf, deepBuf]);
    const asarPath = join(resDir, "app.asar");
    await writeFile(asarPath, asarBuf);

    const expectedDeepPath = join(resDir, "app", ...deepRelParts);
    assert.ok(expectedDeepPath.length > 280, `测试夹具深层路径长度须 > 280，当前 ${expectedDeepPath.length}`);

    const runPs = (action) => spawnSync("powershell.exe", [
      "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", agScriptPath(),
      action, "zh-CN", "-AppDirOverride", appDir, "-SkipLaunch", "-SkipProcessStop",
    ], { encoding: "utf8" });

    // 1. 首次安装（含 >280 字符深层文件解包）
    const r1 = runPs("install");
    assert.equal(r1.status, 0, r1.stdout + r1.stderr);
    const deepContent = await readFile(`\\\\?\\${expectedDeepPath}`, "utf8");
    assert.equal(deepContent, "# long path regression payload\n");

    // 2. 二次幂等安装
    const r2 = runPs("install");
    assert.equal(r2.status, 0, r2.stdout + r2.stderr);

    // 3. 无损卸载（必须能递归删净 >280 字符深层目录并恢复原 app.asar）
    const r3 = runPs("uninstall");
    assert.equal(r3.status, 0, r3.stdout + r3.stderr);
    await assert.rejects(() => stat(join(resDir, "app")), "卸载后解包 app 目录应彻底清除");
    const restoredBuf = await readFile(asarPath);
    assert.equal(Buffer.compare(restoredBuf, asarBuf), 0, "无损还原后 app.asar 应逐字节一致");
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

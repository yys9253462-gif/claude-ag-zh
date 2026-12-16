import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { spawn, spawnSync } from "node:child_process";

function spawnAsync(command, args, options = {}) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { windowsHide: true, shell: false, ...options });
    let stdout = "";
    let stderr = "";
    child.stdout?.setEncoding("utf8");
    child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", (d) => { stdout += d; });
    child.stderr?.on("data", (d) => { stderr += d; });
    child.on("error", (err) => resolve({ status: -1, stdout, stderr: err.message }));
    child.on("close", (code) => resolve({ status: code ?? -1, stdout, stderr }));
  });
}
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";
import { createApp } from "../lib/server.mjs";
import {
  compareVersion,
  createUpdater,
  extractZipSafely,
  validateDownloadUrl,
  validateManifestUrl,
} from "../lib/updater.mjs";

const REPO_ROOT = fileURLToPath(new URL("..", import.meta.url));
const PYTHON = process.platform === "win32" ? "python" : "python3";

// 构造最小合规或恶意 ZIP 字节流（纯 Node 标准库，无需外部压缩工具）
function buildZip(entries) {
  const crcTable = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    crcTable[i] = c >>> 0;
  }
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };

  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const { name, content } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const raw = Buffer.isBuffer(content) ? content : Buffer.from(String(content), "utf8");
    const comp = deflateRawSync(raw);
    const crc = crc32(raw);

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x0800, 6);
    lh.writeUInt16LE(8, 8);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, comp);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0x0800, 8);
    cd.writeUInt16LE(8, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(raw.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += lh.length + nameBuf.length + comp.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function buildValidPayloadZip(markerText = "v0.10.0-hot") {
  return buildZip([
    { name: "scripts/install_windows.ps1", content: `# ${markerText}\n` },
    { name: "scripts/install_antigravity_windows.ps1", content: `# ${markerText}\n` },
    { name: "scripts/patch_claude_zh_cn.py", content: `# ${markerText}\n` },
    { name: "scripts/patch_antigravity_macos.py", content: `# ${markerText}\n` },
    { name: "resources/frontend-zh-CN.json", content: `{"k":"${markerText}"}\n` },
    { name: "resources/desktop-zh-CN.json", content: `{"k":"${markerText}"}\n` },
    { name: "resources/frontend-hardcoded-zh-CN.json", content: `{"A":"${markerText}"}\n` },
    { name: "resources/release.json", content: `{"repo":"yys9253462-gif/claude-ag-zh","release":"0.10.0"}\n` },
    { name: "resources/antigravity/dom-translator.js", content: `// ${markerText}\n` },
    { name: "resources/antigravity/menu-translator.js", content: `// ${markerText}\n` },
    { name: "resources/antigravity/swarm-translator.js", content: `// ${markerText}\n` },
    { name: "resources/antigravity/swarm-redirects-hook.js", content: `// ${markerText}\n` },
  ]);
}

async function startMockUpdateServer(routes) {
  const srv = createServer((req, res) => {
    const handler = routes[req.url];
    if (!handler) {
      res.writeHead(404);
      res.end("not found");
      return;
    }
    handler(req, res);
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => srv.close(resolve)),
  };
}

test("语义化版本比较与更新源安全白名单校验正确拦截恶意地址", () => {
  assert.ok(compareVersion("0.10.0", "0.9.0") > 0, "0.10.0 必须大于 0.9.0（非字典序）");
  assert.equal(compareVersion("v0.9.0+1efb9f2", "0.9.0"), 0, "自动忽略 v 前缀与提交元数据");
  assert.ok(compareVersion("1.0.0", "0.9.9") > 0);

  const okManifest = validateManifestUrl("https://github.com/yys9253462-gif/claude-ag-zh/releases/latest/download/update-manifest.json", false);
  assert.equal(okManifest.hostname, "github.com");

  assert.throws(() => validateManifestUrl("http://github.com/a/b", false), /HTTPS/);
  assert.throws(() => validateManifestUrl("https://evil.example.com/update-manifest.json", false), /受信任/);
  assert.throws(() => validateDownloadUrl("https://evil.example.com/payload.zip", okManifest, false), /不受信任/);
  assert.throws(() => validateDownloadUrl("http://objects.githubusercontent.com/payload.zip", okManifest, false), /HTTPS/);
  assert.equal(
    validateDownloadUrl("https://release-assets.githubusercontent.com/payload.zip", okManifest, false).hostname,
    "release-assets.githubusercontent.com"
  );
});

test("generate_update_manifest.py 生成合规清单并正确计算 SHA-256 与摘要", async () => {
  const dir = await mkdtemp(join(tmpdir(), "claude-zh-manifest-gen-"));
  try {
    const zipBuf = buildValidPayloadZip("manifest-gen");
    const zipPath = join(dir, "payload.zip");
    const outPath = join(dir, "update-manifest.json");
    await writeFile(zipPath, zipBuf);
    const expectedSha = createHash("sha256").update(zipBuf).digest("hex");

    const res = spawnSync(
      PYTHON,
      [
        "-I", "-B", "-X", "utf8",
        join(REPO_ROOT, "scripts", "generate_update_manifest.py"),
        "--version", "0.10.0",
        "--min-shell-version", "0.9.0",
        "--payload", zipPath,
        "--changelog", join(REPO_ROOT, "CHANGELOG.md"),
        "--note", "新增在线识别与 8MB 热更新接口",
        "--output", outPath,
      ],
      { encoding: "utf8" }
    );
    assert.equal(res.status, 0, `生成清单失败:\n${res.stdout}\n${res.stderr}`);
    const bytes = await readFile(outPath);
    assert.ok(!bytes.includes(0x0d), "生成的 update-manifest.json 必须为纯 LF");
    const manifest = JSON.parse(bytes.toString("utf8"));
    assert.equal(manifest.schema_version, 1);
    assert.equal(manifest.version, "0.10.0");
    assert.equal(manifest.min_shell_version, "0.9.0");
    assert.equal(manifest.payload.sha256, expectedSha);
    assert.equal(manifest.payload.size, zipBuf.length);
    assert.deepEqual(manifest.notes, ["新增在线识别与 8MB 热更新接口"]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("Node 网页端 updater + /api/update/* 端到端热更新、外壳升级提示、防篡改与防路径穿越", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "claude-zh-web-updater-"));
  const updatesDir = join(workDir, "updates");
  const goodZip = buildValidPayloadZip("v0.10.0-web-hot");
  const goodSha = createHash("sha256").update(goodZip).digest("hex");
  const badZipSlip = buildZip([
    { name: "../escaped.txt", content: "pwn" },
    { name: "scripts/install_windows.ps1", content: "x" },
  ]);
  const badZipSlipSha = createHash("sha256").update(badZipSlip).digest("hex");

  let currentManifest = null;
  let currentPayload = goodZip;

  const mock = await startMockUpdateServer({
    "/update-manifest.json": (_req, res) => {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(currentManifest));
    },
    "/payload.zip": (_req, res) => {
      res.writeHead(200, { "content-type": "application/zip", "content-length": String(currentPayload.length) });
      res.end(currentPayload);
    },
  });

  try {
    // 1) 正常可热更新 -> 下载校验 -> 原子生效 -> 再次检查变为已是最新
    currentManifest = {
      schema_version: 1,
      repo: "yys9253462-gif/claude-ag-zh",
      version: "0.10.0",
      tag: "v0.10.0",
      min_shell_version: "0.9.0",
      release_url: `${mock.baseUrl}/releases/v0.10.0`,
      notes: ["全量更新词库与热更新能力"],
      payload: { filename: "payload.zip", url: `${mock.baseUrl}/payload.zip`, sha256: goodSha, size: goodZip.length },
    };

    const updater = createUpdater({
      root: REPO_ROOT,
      updatesDir,
      manifestUrl: `${mock.baseUrl}/update-manifest.json`,
      shellVersion: "0.9.0",
    });
    const fakeRunner = {
      snapshot: () => ({ platform: "win32", supported: true, busy: false, task: null, result: null }),
      detect: async () => ({ installed: true }),
      begin: () => { throw new Error("not used"); },
      active: null,
    };
    const app = createApp({ updater, runner: fakeRunner, token: "test-token-123" });
    const started = await app.listen(0);
    const baseAppUrl = `http://127.0.0.1:${started.port}`;
    const headers = { "x-claude-zh-token": "test-token-123" };

    try {
      // 未带口令必须拒绝 403
      assert.equal((await fetch(`${baseAppUrl}/api/update/check`)).status, 403);
      assert.equal((await fetch(`${baseAppUrl}/api/update/apply`, { method: "POST" })).status, 403);

      // 带口令检查更新 -> 识别可热更新
      const chkRes = await fetch(`${baseAppUrl}/api/update/check`, { headers });
      assert.equal(chkRes.status, 200);
      const chk = await chkRes.json();
      assert.equal(chk.status, "hot_update_available");
      assert.equal(chk.latestVersion, "0.10.0");
      assert.equal(chk.effectiveVersion, "0.9.0");

      // 任务执行中时禁止热更（409 互斥）
      fakeRunner.active = { id: "t1" };
      const busyRes = await fetch(`${baseAppUrl}/api/update/apply`, { method: "POST", headers });
      assert.equal(busyRes.status, 409);
      fakeRunner.active = null;

      // 执行一键热更新
      const applyRes = await fetch(`${baseAppUrl}/api/update/apply`, { method: "POST", headers });
      assert.equal(applyRes.status, 200);
      const applied = await applyRes.json();
      assert.equal(applied.ok, true);
      assert.equal(applied.version, "0.10.0");
      assert.equal(applied.sha256, goodSha);
      assert.equal(await updater.resolvePayloadRoot(), applied.payloadRoot);

      // 核验落地内容确为新版热更包
      const hotScript = await readFile(join(applied.payloadRoot, "scripts", "install_windows.ps1"), "utf8");
      assert.match(hotScript, /v0\.10\.0-web-hot/);

      // 再次检查更新变为 up_to_date，/api/state 反映热更版本
      const chk2 = await (await fetch(`${baseAppUrl}/api/update/check`, { headers })).json();
      assert.equal(chk2.status, "up_to_date");
      assert.equal(chk2.effectiveVersion, "0.10.0");
      assert.equal(chk2.hotUpdated, true);

      const st = await (await fetch(`${baseAppUrl}/api/state`, { headers })).json();
      assert.equal(st.versionState.effectiveVersion, "0.10.0");
      assert.equal(st.versionState.hotUpdated, true);

      // 2) 外壳大版本升级（min_shell_version > shellVersion）必须提示 shell_update_required
      currentManifest = { ...currentManifest, version: "1.0.0", min_shell_version: "1.0.0" };
      const chkShell = await (await fetch(`${baseAppUrl}/api/update/check`, { headers })).json();
      assert.equal(chkShell.status, "shell_update_required");

      // 3) SHA-256 篡改必须拒绝且绝不破坏已生效的 0.10.0
      currentManifest = {
        ...currentManifest,
        version: "0.11.0",
        min_shell_version: "0.9.0",
        payload: { filename: "payload.zip", url: `${mock.baseUrl}/payload.zip`, sha256: "0".repeat(64), size: goodZip.length },
      };
      const tamperRes = await fetch(`${baseAppUrl}/api/update/apply`, { method: "POST", headers });
      assert.ok(tamperRes.status >= 400);
      assert.equal((await updater.getVersionState()).effectiveVersion, "0.10.0", "失败时不得破坏既有热更版本");

      // 4) Zip Slip 路径穿越压缩包必须被硬拦截
      currentPayload = badZipSlip;
      currentManifest = {
        ...currentManifest,
        version: "0.12.0",
        min_shell_version: "0.9.0",
        payload: { filename: "payload.zip", url: `${mock.baseUrl}/payload.zip`, sha256: badZipSlipSha, size: badZipSlip.length },
      };
      const slipRes = await fetch(`${baseAppUrl}/api/update/apply`, { method: "POST", headers });
      assert.ok(slipRes.status >= 400);
      await assert.rejects(() => readFile(join(updatesDir, "escaped.txt")), "绝不允许路径穿越写到目标目录外");
    } finally {
      await started.close();
    }

    // 直接测试 extractZipSafely 拦截绝对路径与 ..
    await assert.rejects(() => extractZipSafely(badZipSlip, join(workDir, "slip-out")), /不安全的压缩包路径|路径穿越/);
  } finally {
    await mock.close();
    await rm(workDir, { recursive: true, force: true });
  }
});

test("macOS 端 updater.py 端到端热更新、resolve-root 生效、防篡改与防路径穿越", async () => {
  const workDir = await mkdtemp(join(tmpdir(), "claude-zh-mac-updater-"));
  const updatesDir = join(workDir, "updates");
  const goodZip = buildValidPayloadZip("v0.10.0-mac-hot");
  const goodSha = createHash("sha256").update(goodZip).digest("hex");
  const slipZip = buildZip([{ name: "../../evil.py", content: "x" }]);
  const slipSha = createHash("sha256").update(slipZip).digest("hex");

  let currentManifest = null;
  let currentPayload = goodZip;

  const mock = await startMockUpdateServer({
    "/update-manifest.json": (_req, res) => {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(currentManifest));
    },
    "/payload.zip": (_req, res) => {
      res.writeHead(200, { "content-type": "application/zip", "content-length": String(currentPayload.length) });
      res.end(currentPayload);
    },
  });

  const runMacUpdater = (extraArgs) =>
    spawnAsync(
      PYTHON,
      [
        "-I", "-B", "-X", "utf8",
        join(REPO_ROOT, "macos", "updater.py"),
        "--bundled-root", REPO_ROOT,
        "--updates-dir", updatesDir,
        "--manifest-url", `${mock.baseUrl}/update-manifest.json`,
        "--shell-version", "0.9.0",
        ...extraArgs,
      ],
      { encoding: "utf8" }
    );

  try {
    currentManifest = {
      schema_version: 1,
      repo: "yys9253462-gif/claude-ag-zh",
      version: "0.10.0",
      tag: "v0.10.0",
      min_shell_version: "0.9.0",
      release_url: `${mock.baseUrl}/releases/v0.10.0`,
      notes: ["macOS 在线热更新测试"],
      payload: { filename: "payload.zip", url: `${mock.baseUrl}/payload.zip`, sha256: goodSha, size: goodZip.length },
    };

    // 初始 resolve-root 返回 bundled root
    const r0 = await runMacUpdater(["--resolve-root"]);
    assert.equal(r0.status, 0);
    assert.equal(r0.stdout.trim().toLowerCase(), REPO_ROOT.replace(/[\\/]+$/, "").toLowerCase());

    // 检查更新 -> hot_update_available
    const r1 = await runMacUpdater(["--check", "--json"]);
    assert.equal(r1.status, 0, r1.stderr);
    assert.equal(JSON.parse(r1.stdout).status, "hot_update_available");

    // 执行热更新 -> 成功且 resolve-root 指向热更目录
    const r2 = await runMacUpdater(["--apply", "--json"]);
    assert.equal(r2.status, 0, r2.stderr);
    const applied = JSON.parse(r2.stdout);
    assert.equal(applied.ok, true);
    assert.equal(applied.version, "0.10.0");

    const r3 = await runMacUpdater(["--resolve-root"]);
    assert.equal(r3.status, 0);
    assert.equal(r3.stdout.trim().toLowerCase(), applied.payload_root.toLowerCase());

    // 外壳版本升级至 0.11.0 后，自动放弃过时的 0.10.0 热更目录回退到内嵌包
    const rNewShell = await spawnAsync(
      PYTHON,
      [
        "-I", "-B", "-X", "utf8",
        join(REPO_ROOT, "macos", "updater.py"),
        "--bundled-root", REPO_ROOT,
        "--updates-dir", updatesDir,
        "--shell-version", "0.11.0",
        "--resolve-root",
      ],
      { encoding: "utf8" }
    );
    assert.equal(rNewShell.status, 0);
    assert.equal(rNewShell.stdout.trim().toLowerCase(), REPO_ROOT.replace(/[\\/]+$/, "").toLowerCase());

    // SHA-256 篡改必须失败（退出码 1）
    currentManifest = {
      ...currentManifest,
      version: "0.12.0",
      payload: { filename: "payload.zip", url: `${mock.baseUrl}/payload.zip`, sha256: "f".repeat(64), size: goodZip.length },
    };
    const rTamper = await runMacUpdater(["--apply", "--json"]);
    assert.equal(rTamper.status, 1);
    assert.match(rTamper.stdout, /SHA-256/);

    // Zip Slip 路径穿越必须失败（退出码 1）
    currentPayload = slipZip;
    currentManifest = {
      ...currentManifest,
      version: "0.13.0",
      payload: { filename: "payload.zip", url: `${mock.baseUrl}/payload.zip`, sha256: slipSha, size: slipZip.length },
    };
    const rSlip = await runMacUpdater(["--apply", "--json"]);
    assert.equal(rSlip.status, 1);
    assert.match(rSlip.stdout, /不安全的压缩包路径|路径穿越/);
  } finally {
    await mock.close();
    await rm(workDir, { recursive: true, force: true });
  }
});

test("Windows 独立单文件可执行程序真实黑盒端到端热更新、校验拦截与免重启切换", async (t) => {
  if (process.platform !== "win32") {
    t.skip("仅在 Windows 环境验证独立版 C# 热更新黑盒链路");
    return;
  }

  const workDir = await mkdtemp(join(tmpdir(), "claude-zh-win-updater-"));
  const updatesDir = join(workDir, "updates");
  const buildOut = join(workDir, "bin");
  const goodZip = buildValidPayloadZip("v0.10.0-win-hot");
  const goodSha = createHash("sha256").update(goodZip).digest("hex");

  let currentManifest = null;
  let currentPayload = goodZip;

  const mock = await startMockUpdateServer({
    "/update-manifest.json": (_req, res) => {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(currentManifest));
    },
    "/payload.zip": (_req, res) => {
      res.writeHead(200, { "content-type": "application/zip", "content-length": String(currentPayload.length) });
      res.end(currentPayload);
    },
  });

  try {
    const buildRes = spawnSync(
      "dotnet",
      ["build", "standalone/ClaudeZhStandalone.csproj", "-c", "Release", "-p:EnableDefaultItems=true", "-o", buildOut],
      { cwd: REPO_ROOT, encoding: "utf8", timeout: 120_000 }
    );
    assert.equal(buildRes.status, 0, `编译独立版失败:\n${buildRes.stdout}\n${buildRes.stderr}`);
    const exePath = join(buildOut, "ClaudeDesktop-ZH-CN.exe");

    const baseEnv = {
      ...process.env,
      CLAUDE_ZH_UPDATE_DIR: updatesDir,
      CLAUDE_ZH_UPDATE_MANIFEST_URL: `${mock.baseUrl}/update-manifest.json`,
      CLAUDE_ZH_SHELL_VERSION_OVERRIDE: "0.9.0",
    };

    currentManifest = {
      schema_version: 1,
      repo: "yys9253462-gif/claude-ag-zh",
      version: "0.10.0",
      tag: "v0.10.0",
      min_shell_version: "0.9.0",
      release_url: `${mock.baseUrl}/releases/v0.10.0`,
      notes: ["视窗单文件热更新端到端实测"],
      payload: { filename: "payload.zip", url: `${mock.baseUrl}/payload.zip`, sha256: goodSha, size: goodZip.length },
    };

    // 1) --check-update-json 检出可热更新
    const c1 = await spawnAsync(exePath, ["--check-update-json"], { env: baseEnv, encoding: "utf8", timeout: 30_000 });
    assert.equal(c1.status, 0, `检查失败:\n${c1.stdout}\n${c1.stderr}`);
    const checkObj = JSON.parse(c1.stdout.trim());
    assert.equal(checkObj.status, "hot_update_available");
    assert.equal(checkObj.latest_version, "0.10.0");

    // 2) --apply-update-json 真实下载、校验 SHA-256、安全解压并验证 Installer.PayloadRoot 原地切换
    const a1 = await spawnAsync(exePath, ["--apply-update-json"], { env: baseEnv, encoding: "utf8", timeout: 30_000 });
    assert.equal(a1.status, 0, `热更新失败:\n${a1.stdout}\n${a1.stderr}`);
    const applied = JSON.parse(a1.stdout.trim());
    assert.equal(applied.ok, true);
    assert.equal(applied.version, "0.10.0");
    assert.equal(applied.active_payload_root.toLowerCase(), applied.payload_root.toLowerCase());
    const scriptContent = await readFile(join(applied.payload_root, "scripts", "install_windows.ps1"), "utf8");
    assert.match(scriptContent, /v0\.10\.0-win-hot/);

    // 3) 再次检查已是最新且 hot_updated = true
    const c2 = await spawnAsync(exePath, ["--check-update-json"], { env: baseEnv, encoding: "utf8", timeout: 30_000 });
    assert.equal(c2.status, 0);
    const checkObj2 = JSON.parse(c2.stdout.trim());
    assert.equal(checkObj2.status, "up_to_date");
    assert.equal(checkObj2.effective_version, "0.10.0");
    assert.equal(checkObj2.hot_updated, true);

    // 4) SHA-256 篡改硬拦截（退出码 1）
    currentManifest = {
      ...currentManifest,
      version: "0.11.0",
      payload: { filename: "payload.zip", url: `${mock.baseUrl}/payload.zip`, sha256: "a".repeat(64), size: goodZip.length },
    };
    const aBad = await spawnAsync(exePath, ["--apply-update-json"], { env: baseEnv, encoding: "utf8", timeout: 30_000 });
    assert.equal(aBad.status, 1);
    assert.match(aBad.stdout, /SHA-256/);

    // 5) 外壳大版本需要更新主程序 -> shell_update_required
    currentManifest = { ...currentManifest, version: "1.0.0", min_shell_version: "1.0.0" };
    const cShell = await spawnAsync(exePath, ["--check-update-json"], { env: baseEnv, encoding: "utf8", timeout: 30_000 });
    assert.equal(cShell.status, 0);
    assert.equal(JSON.parse(cShell.stdout.trim()).status, "shell_update_required");
  } finally {
    await mock.close();
    await rm(workDir, { recursive: true, force: true });
  }
});

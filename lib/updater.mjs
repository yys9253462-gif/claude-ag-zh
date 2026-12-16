// 统一在线更新识别与 8MB 载荷包热更新模块（纯 Node.js 标准库，零外部依赖）。
// 强制要求受信任 HTTPS 来源、逐字节 SHA-256 校验、防 Zip Slip 路径穿越安全解压与原子目录切换。
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";

const DEFAULT_ROOT = fileURLToPath(new URL("..", import.meta.url));
export const DEFAULT_REPO = "yys9253462-gif/claude-ag-zh";
export const DEFAULT_MANIFEST_URL = `https://github.com/${DEFAULT_REPO}/releases/latest/download/update-manifest.json`;

const MAX_MANIFEST_BYTES = 256 * 1024;
const MAX_PAYLOAD_BYTES = 64 * 1024 * 1024;
const MAX_UNZIPPED_BYTES = 160 * 1024 * 1024;
const MAX_REDIRECTS = 8;
const SHA256_RE = /^[0-9a-f]{64}$/;
const SEMVER_RE = /^[vV]?(\d+)\.(\d+)\.(\d+)/;

const REQUIRED_PAYLOAD_FILES = [
  "scripts/install_windows.ps1",
  "scripts/install_antigravity_windows.ps1",
  "resources/frontend-zh-CN.json",
  "resources/desktop-zh-CN.json",
  "resources/frontend-hardcoded-zh-CN.json",
  "resources/antigravity/dom-translator.js",
  "resources/antigravity/menu-translator.js",
  "resources/antigravity/swarm-translator.js",
  "resources/antigravity/swarm-redirects-hook.js",
];

// 兼容 Node 20/22 的纯 JS CRC32 表，用于校验解压后每条 ZIP 文件完整性
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function parseVersion(raw) {
  if (typeof raw !== "string") return null;
  const m = SEMVER_RE.exec(raw.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function normalizeVersion(raw) {
  const p = parseVersion(raw);
  return p ? `${p[0]}.${p[1]}.${p[2]}` : null;
}

export function compareVersion(a, b) {
  const pa = parseVersion(a) || [0, 0, 0];
  const pb = parseVersion(b) || [0, 0, 0];
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

function isTrustedGitHubHost(host) {
  const h = String(host || "").toLowerCase();
  return (
    h === "github.com" ||
    h === "raw.githubusercontent.com" ||
    h === "objects.githubusercontent.com" ||
    h === "release-assets.githubusercontent.com" ||
    h.endsWith(".githubusercontent.com")
  );
}

function isLoopbackHost(host) {
  const h = String(host || "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "[::1]" || h === "::1";
}

export function validateManifestUrl(rawUrl, isCustomOverride) {
  let uri;
  try {
    uri = new URL(rawUrl);
  } catch {
    throw new Error("更新清单地址格式无效。");
  }
  if (isCustomOverride) {
    if (uri.protocol === "https:") return uri;
    if (uri.protocol === "http:" && isLoopbackHost(uri.hostname)) return uri;
    throw new Error("自定义更新源仅允许 HTTPS 地址或本机回环测试地址。");
  }
  if (uri.protocol !== "https:" || !isTrustedGitHubHost(uri.hostname)) {
    throw new Error("默认更新源仅允许受信任的 HTTPS 地址。");
  }
  return uri;
}

export function validateDownloadUrl(rawUrl, manifestUri, isCustomOverride) {
  let uri;
  try {
    uri = new URL(rawUrl);
  } catch {
    throw new Error("下载地址格式无效。");
  }
  if (uri.protocol === "https:") {
    if (isTrustedGitHubHost(uri.hostname)) return uri;
    if (isCustomOverride && uri.hostname.toLowerCase() === manifestUri.hostname.toLowerCase()) return uri;
    throw new Error(`拒绝从不受信任的域名下载：${uri.hostname}`);
  }
  if (
    isCustomOverride &&
    uri.protocol === "http:" &&
    isLoopbackHost(uri.hostname) &&
    uri.hostname.toLowerCase() === manifestUri.hostname.toLowerCase()
  ) {
    return uri;
  }
  throw new Error("载荷包下载地址必须使用受信任的 HTTPS 协议。");
}

function defaultUpdatesDir() {
  if (process.env.CLAUDE_ZH_UPDATE_DIR?.trim()) {
    return resolve(process.env.CLAUDE_ZH_UPDATE_DIR.trim());
  }
  if (process.platform === "win32" && process.env.LOCALAPPDATA) {
    return join(process.env.LOCALAPPDATA, "ClaudeDesktop-ZH-CN", "updates");
  }
  return join(homedir(), ".local", "share", "claude-desktop-zh-cn", "updates");
}

export function hasCompletePayload(dir) {
  if (!dir || !existsSync(join(dir, ".complete"))) return false;
  for (const rel of REQUIRED_PAYLOAD_FILES) {
    if (!existsSync(join(dir, ...rel.split("/")))) return false;
  }
  return true;
}

/**
 * 纯 Node.js 安全 ZIP 解压器：解析中央目录，校验 CRC32，严格拦截路径穿越与 Zip Bomb。
 */
export async function extractZipSafely(zipBuffer, destDir) {
  const buf = Buffer.isBuffer(zipBuffer) ? zipBuffer : Buffer.from(zipBuffer);
  // 从末尾向前查找 EOCD（0x06054b50）
  const minEocdOffset = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minEocdOffset; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) throw new Error("压缩包格式无效：未找到 ZIP 中央目录结束标记。");

  const entryCount = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (cdOffset + cdSize > buf.length) throw new Error("压缩包中央目录越界，文件可能已截断。");

  await mkdir(destDir, { recursive: true });
  const destFull = resolve(destDir) + sep;
  let totalUnzipped = 0;
  let pos = cdOffset;

  for (let idx = 0; idx < entryCount; idx++) {
    if (pos + 46 > buf.length || buf.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error("压缩包中央目录条目签名损坏。");
    }
    const flags = buf.readUInt16LE(pos + 8);
    const method = buf.readUInt16LE(pos + 10);
    const expectedCrc = buf.readUInt32LE(pos + 16);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);
    const rawName = buf.subarray(pos + 46, pos + 46 + nameLen).toString((flags & 0x800) ? "utf8" : "utf8");
    pos += 46 + nameLen + extraLen + commentLen;

    if (!rawName) continue;
    const slashNorm = rawName.replaceAll("\\", "/");
    if (slashNorm.startsWith("/") || slashNorm.includes(":") || slashNorm.split("/").includes("..")) {
      throw new Error(`检测到不安全的压缩包路径：${rawName}`);
    }
    const targetPath = resolve(destDir, normalize(slashNorm));
    if (!targetPath.startsWith(destFull)) {
      throw new Error(`检测到压缩包路径穿越攻击：${rawName}`);
    }
    if (slashNorm.endsWith("/")) {
      await mkdir(targetPath, { recursive: true });
      continue;
    }

    if (localHeaderOffset + 30 > buf.length || buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`压缩包本地文件头损坏：${rawName}`);
    }
    const lhNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lhExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
    if (dataStart + compSize > buf.length) {
      throw new Error(`压缩包条目数据越界：${rawName}`);
    }
    const compData = buf.subarray(dataStart, dataStart + compSize);
    let content;
    if (method === 0) {
      content = compData;
    } else if (method === 8) {
      content = inflateRawSync(compData, { maxOutputLength: MAX_UNZIPPED_BYTES });
    } else {
      throw new Error(`不支持的 ZIP 压缩算法 (${method})：${rawName}`);
    }
    if (content.length !== uncompSize) {
      throw new Error(`压缩包条目解压大小不匹配：${rawName}`);
    }
    totalUnzipped += content.length;
    if (totalUnzipped > MAX_UNZIPPED_BYTES) {
      throw new Error("压缩包解压总大小超出安全上限。");
    }
    if (crc32(content) !== expectedCrc) {
      throw new Error(`压缩包条目 CRC32 校验失败：${rawName}`);
    }
    await mkdir(dirname(targetPath), { recursive: true });
    await writeFile(targetPath, content);
  }
}

async function readResponseWithLimit(res, maxBytes) {
  const cl = Number(res.headers.get("content-length") || 0);
  if (cl > maxBytes) throw new Error("远端响应体积超出安全上限。");
  if (!res.body) {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) throw new Error("远端响应体积超出安全上限。");
    return Buffer.from(ab);
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of res.body) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += b.length;
    if (total > maxBytes) throw new Error("远端响应体积超出安全上限。");
    chunks.push(b);
  }
  return Buffer.concat(chunks, total);
}

async function fetchValidated(initialUri, manifestUri, isCustomOverride, fetchImpl, timeoutMs) {
  let current = initialUri;
  for (let hop = 0; hop < MAX_REDIRECTS; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetchImpl(current.href, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: { "user-agent": "claude-ag-zh-updater/1" },
      });
    } finally {
      clearTimeout(timer);
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get("location");
      if (!loc) throw new Error("更新服务返回了空重定向地址。");
      const next = new URL(loc, current);
      current = validateDownloadUrl(next.href, manifestUri, isCustomOverride);
      continue;
    }
    return res;
  }
  throw new Error("更新下载重定向次数过多。");
}

export function createUpdater({
  root = DEFAULT_ROOT,
  updatesDir = null,
  manifestUrl = null,
  shellVersion = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
} = {}) {
  let updating = false;
  let lastCheck = null;

  async function readShellVersion() {
    if (shellVersion) return normalizeVersion(shellVersion) || "0.9.0";
    if (process.env.CLAUDE_ZH_SHELL_VERSION_OVERRIDE?.trim()) {
      const v = normalizeVersion(process.env.CLAUDE_ZH_SHELL_VERSION_OVERRIDE);
      if (v) return v;
    }
    try {
      const meta = JSON.parse(await readFile(join(root, "resources", "release.json"), "utf8"));
      return normalizeVersion(meta.release) || "0.9.0";
    } catch {
      return "0.9.0";
    }
  }

  async function resolveManifestConfig() {
    if (manifestUrl) return { url: String(manifestUrl).trim(), isCustom: true };
    if (process.env.CLAUDE_ZH_UPDATE_MANIFEST_URL?.trim()) {
      return { url: process.env.CLAUDE_ZH_UPDATE_MANIFEST_URL.trim(), isCustom: true };
    }
    try {
      const meta = JSON.parse(await readFile(join(root, "resources", "release.json"), "utf8"));
      if (typeof meta.manifest_url === "string" && meta.manifest_url.trim()) {
        return { url: meta.manifest_url.trim(), isCustom: false };
      }
    } catch {
      // ignore
    }
    return { url: DEFAULT_MANIFEST_URL, isCustom: false };
  }

  function getUpdatesDir() {
    return updatesDir ? resolve(updatesDir) : defaultUpdatesDir();
  }

  async function resolveActiveHotUpdate() {
    const shellVer = await readShellVersion();
    const base = getUpdatesDir();
    try {
      const rec = JSON.parse(await readFile(join(base, "active.json"), "utf8"));
      const normVer = normalizeVersion(rec?.version);
      if (!normVer || compareVersion(normVer, shellVer) <= 0) return null;
      const candidate = resolve(base, normVer);
      if (!candidate.startsWith(resolve(base) + sep)) return null;
      if (!hasCompletePayload(candidate)) return null;
      return { version: normVer, root: candidate, sha256: rec.sha256 || "" };
    } catch {
      return null;
    }
  }

  async function getVersionState() {
    const shellVer = await readShellVersion();
    const active = await resolveActiveHotUpdate();
    return {
      shellVersion: shellVer,
      effectiveVersion: active ? active.version : shellVer,
      hotUpdated: Boolean(active),
      payloadRoot: active ? active.root : root,
    };
  }

  async function resolvePayloadRoot() {
    const active = await resolveActiveHotUpdate();
    return active ? active.root : root;
  }

  async function check() {
    const state = await getVersionState();
    const { url: rawUrl, isCustom } = await resolveManifestConfig();
    try {
      const manifestUri = validateManifestUrl(rawUrl, isCustom);
      const res = await fetchValidated(manifestUri, manifestUri, isCustom, fetchImpl, timeoutMs);
      if (!res.ok) {
        const out = {
          status: "error",
          ...state,
          latestVersion: null,
          minShellVersion: null,
          releaseUrl: null,
          payloadSize: 0,
          notes: [],
          message: `更新源返回状态码 ${res.status}，可继续离线使用。`,
        };
        lastCheck = out;
        return out;
      }
      const rawBuf = await readResponseWithLimit(res, MAX_MANIFEST_BYTES);
      const manifest = JSON.parse(rawBuf.toString("utf8"));
      if (manifest?.schema_version !== 1) {
        throw new Error(`不支持的更新清单格式版本：${manifest?.schema_version}`);
      }
      const latestVer = normalizeVersion(manifest.version);
      if (!latestVer) throw new Error("更新清单中的版本号无效。");
      const minShell = normalizeVersion(manifest.min_shell_version) || latestVer;
      const notes = Array.isArray(manifest.notes) ? manifest.notes.filter((x) => typeof x === "string") : [];
      const payloadSize = Number(manifest.payload?.size || 0);

      let out;
      if (compareVersion(latestVer, state.effectiveVersion) <= 0) {
        out = {
          status: "up_to_date",
          ...state,
          latestVersion: latestVer,
          minShellVersion: minShell,
          releaseUrl: manifest.release_url || null,
          payloadSize,
          notes,
          message: `当前已是最新版本（v${state.effectiveVersion}）。`,
          _manifest: manifest,
        };
      } else if (compareVersion(minShell, state.shellVersion) > 0 || !manifest.payload?.url) {
        out = {
          status: "shell_update_required",
          ...state,
          latestVersion: latestVer,
          minShellVersion: minShell,
          releaseUrl: manifest.release_url || `https://github.com/${DEFAULT_REPO}/releases/latest`,
          payloadSize,
          notes,
          message: `发现新版主程序 v${latestVer}（外壳升级，需下载新版程序）。`,
          _manifest: manifest,
        };
      } else {
        const sizeMb = payloadSize > 0 ? `${(payloadSize / 1024 / 1024).toFixed(1)} MB` : "约 8 MB";
        out = {
          status: "hot_update_available",
          ...state,
          latestVersion: latestVer,
          minShellVersion: minShell,
          releaseUrl: manifest.release_url || `https://github.com/${DEFAULT_REPO}/releases/latest`,
          payloadSize,
          notes,
          message: `发现新版本 v${latestVer}（载荷包 ${sizeMb}，支持一键免重启热更新）。`,
          _manifest: manifest,
        };
      }
      lastCheck = out;
      return out;
    } catch (error) {
      const out = {
        status: "error",
        ...state,
        latestVersion: null,
        minShellVersion: null,
        releaseUrl: null,
        payloadSize: 0,
        notes: [],
        message: `未能连接更新源：${error.message}`,
      };
      lastCheck = out;
      return out;
    }
  }

  async function applyLatestHotUpdate() {
    if (updating) throw Object.assign(new Error("已有在线更新正在执行，请稍候。"), { status: 409 });
    updating = true;
    try {
      const checked = await check();
      if (checked.status === "up_to_date") {
        return { ok: true, alreadyLatest: true, version: checked.effectiveVersion, message: checked.message, versionState: await getVersionState() };
      }
      if (checked.status !== "hot_update_available" || !checked._manifest) {
        throw Object.assign(new Error(checked.message || "当前无法执行热更新。"), { status: 400 });
      }
      const manifest = checked._manifest;
      const targetVer = normalizeVersion(manifest.version);
      const payload = manifest.payload;
      const expectedSha = String(payload?.sha256 || "").trim().toLowerCase();
      if (!SHA256_RE.test(expectedSha)) {
        throw new Error("更新清单中的 SHA-256 校验和格式非法。");
      }

      const { url: rawManifestUrl, isCustom } = await resolveManifestConfig();
      const manifestUri = validateManifestUrl(rawManifestUrl, isCustom);
      const downloadUri = validateDownloadUrl(payload.url, manifestUri, isCustom);

      const res = await fetchValidated(downloadUri, manifestUri, isCustom, fetchImpl, 180_000);
      if (!res.ok) throw new Error(`下载失败，远端返回状态码 ${res.status}。`);
      const zipBuf = await readResponseWithLimit(res, MAX_PAYLOAD_BYTES);

      if (payload.size > 0 && zipBuf.length !== Number(payload.size)) {
        throw new Error(`文件字节数不匹配：期望 ${payload.size} 字节，实际 ${zipBuf.length} 字节。`);
      }

      const actualSha = createHash("sha256").update(zipBuf).digest("hex");
      if (!timingSafeEqual(Buffer.from(actualSha, "ascii"), Buffer.from(expectedSha, "ascii"))) {
        throw new Error(`SHA-256 校验失败（远端包可能已损坏或被篡改）。`);
      }

      const base = getUpdatesDir();
      await mkdir(base, { recursive: true });
      const stagingDir = join(base, `${targetVer}.tmp-${randomUUID()}`);
      const finalDir = join(base, targetVer);

      try {
        await extractZipSafely(zipBuf, stagingDir);
        await writeFile(join(stagingDir, ".complete"), actualSha, "utf8");
        if (!hasCompletePayload(stagingDir)) {
          throw new Error("热更新包缺少必备核心脚本或中文词库文件，已取消应用。");
        }
        if (existsSync(finalDir)) {
          const oldDir = join(base, `${targetVer}.old-${randomUUID()}`);
          await rename(finalDir, oldDir);
          await rm(oldDir, { recursive: true, force: true }).catch(() => {});
        }
        await rename(stagingDir, finalDir);

        const activeRec = {
          version: targetVer,
          sha256: actualSha,
          shell_version: await readShellVersion(),
          updated_at: new Date().toISOString(),
        };
        const activeTmp = join(base, `active.json.tmp-${randomUUID()}`);
        await writeFile(activeTmp, `${JSON.stringify(activeRec, null, 2)}\n`, "utf8");
        await rename(activeTmp, join(base, "active.json"));

        // 清理陈旧版本热更目录
        const entries = await readdir(base, { withFileTypes: true }).catch(() => []);
        for (const ent of entries) {
          if (!ent.isDirectory()) continue;
          if (ent.name === targetVer || ent.name.includes(".tmp-")) continue;
          await rm(join(base, ent.name), { recursive: true, force: true }).catch(() => {});
        }
      } finally {
        await rm(stagingDir, { recursive: true, force: true }).catch(() => {});
      }

      const versionState = await getVersionState();
      return {
        ok: true,
        version: targetVer,
        sha256: actualSha,
        payloadRoot: finalDir,
        message: `已成功热更新至 v${targetVer} 并即时生效。`,
        versionState,
      };
    } finally {
      updating = false;
    }
  }

  function publicCheckView(rec) {
    if (!rec) return null;
    const { _manifest, ...rest } = rec;
    return rest;
  }

  return {
    check: async () => publicCheckView(await check()),
    applyLatestHotUpdate,
    getVersionState,
    resolvePayloadRoot,
    get updating() { return updating; },
    get lastCheck() { return publicCheckView(lastCheck); },
  };
}

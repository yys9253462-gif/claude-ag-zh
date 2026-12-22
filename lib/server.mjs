// 仅监听回环地址。状态和控制接口需要随机口令；跨源、Host 伪造和简单 GET 写操作均拒绝。
import { createServer } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { dirname, extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { createRunner } from "./runner.mjs";
import { createUpdater } from "./updater.mjs";

const UI_ROOT = dirname(fileURLToPath(import.meta.url));
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
};
const HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "content-security-policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http://127.0.0.1:* http://localhost:* https://127.0.0.1:* https://localhost:*; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors *",
};

export function sameSecret(received, expected) {
  const a = Buffer.from(String(received || ""));
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function allowedOrigin(origin, own) {
  return origin === undefined || origin === "null" || own.has(origin);
}

export function createApp({ updater = createUpdater(), runner = createRunner({ resolvePayloadRoot: () => updater.resolvePayloadRoot() }), token = randomBytes(32).toString("hex") } = {}) {
  let own = new Set();
  let hosts = new Set();
  let listening = false;

  async function readJson(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 8192) throw Object.assign(new Error("请求过大。"), { status: 413 });
      chunks.push(chunk);
    }
    try { return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"); }
    catch { throw Object.assign(new Error("请求必须是 JSON。"), { status: 400 }); }
  }

  function corsHeaders(req, path) {
    if (!path.startsWith("/api/")) return {};
    const origin = req.headers.origin;
    if (origin !== undefined && allowedOrigin(origin, own)) {
      return {
        "access-control-allow-origin": origin,
        vary: "Origin",
      };
    }
    return { vary: "Origin" };
  }

  function send(req, res, status, body, type = "application/json; charset=utf-8", path = "") {
    const data = typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body);
    res.writeHead(status, {
      ...HEADERS,
      ...corsHeaders(req, path),
      "content-type": type,
      "content-length": Buffer.byteLength(data),
      "cache-control": "no-store",
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    res.end(data);
  }

  async function handle(req, res) {
    let path;
    try {
      path = new URL(req.url || "/", "http://127.0.0.1").pathname;
    } catch {
      return send(req, res, 400, { error: "请求地址无效。" });
    }
    if (!listening) return send(req, res, 503, { error: "本机助手尚未监听，请稍后重试。" }, undefined, path);
    if (!hosts.has(String(req.headers.host || "").toLowerCase())) return send(req, res, 403, { error: "Host 不属于本机助手。" }, undefined, path);
    if (!allowedOrigin(req.headers.origin, own)) return send(req, res, 403, { error: "拒绝跨源请求。" }, undefined, path);
    if (req.method === "OPTIONS" && path.startsWith("/api/")) {
      res.writeHead(204, {
        ...corsHeaders(req, path),
        "access-control-allow-headers": "content-type, x-claude-zh-token",
        "access-control-allow-methods": "GET,POST,OPTIONS",
        "access-control-max-age": "300",
      });
      return res.end();
    }
    if (path.startsWith("/api/") && !sameSecret(req.headers["x-claude-zh-token"], token)) {
      return send(req, res, 403, { error: "会话口令无效，请重新打开页面。", reload: true }, undefined, path);
    }
    try {
      if (path === "/api/state" && req.method === "GET") {
        const detected = await runner.detect().catch((error) => ({ installed: false, error: error.message }));
        const versionState = await updater.getVersionState().catch(() => null);
        return send(req, res, 200, {
          ...runner.snapshot(),
          detected,
          upstream: "1.4.23",
          versionState,
          updating: updater.updating,
        }, undefined, path);
      }
      if (path === "/api/update/check" && req.method === "GET") {
        const result = await updater.check();
        return send(req, res, 200, result, undefined, path);
      }
      if (path === "/api/claude/check-update" && req.method === "GET") {
        const result = await runner.checkClaudeOfficialUpdate();
        return send(req, res, 200, result, undefined, path);
      }
      if (path === "/api/update/apply" && req.method === "POST") {
        if (runner.active) {
          return send(req, res, 409, { error: "已有安装或恢复任务正在执行，请结束后再更新。" }, undefined, path);
        }
        const applied = await updater.applyLatestHotUpdate();
        return send(req, res, 200, applied, undefined, path);
      }
      if (path === "/api/task" && req.method === "POST") {
        if (updater.updating) {
          return send(req, res, 409, { error: "正在下载并校验汉化更新包，请稍候完成后再操作。" }, undefined, path);
        }
        const body = await readJson(req);
        return send(req, res, 202, runner.begin({
          target: body.target || "claude",
          action: body.action,
          language: body.language,
          elevated: body.elevated === true,
          allowTakeOwnership: body.allowTakeOwnership === true,
          keepAutoUpdates: body.keepAutoUpdates === true,
        }), undefined, path);
      }
      if (path.startsWith("/api/")) return send(req, res, 404, { error: "没有这个接口。" }, undefined, path);
      if (req.method !== "GET" && req.method !== "HEAD") return send(req, res, 405, { error: "不支持的请求方法。" }, undefined, path);

      let relative;
      try { relative = decodeURIComponent(path); } catch { return send(req, res, 400, { error: "路径无效。" }, undefined, path); }
      if (relative.includes("\0") || relative.includes("\\")) return send(req, res, 403, { error: "路径无效。" }, undefined, path);
      const file = resolve(UI_ROOT, `.${relative === "/" ? "/index.html" : relative}`);
      if (file !== UI_ROOT && !file.startsWith(UI_ROOT + sep)) return send(req, res, 403, { error: "路径越界。" }, undefined, path);
      const info = await stat(file).catch(() => null);
      if (!info?.isFile()) return send(req, res, 404, { error: "文件不存在。" }, undefined, path);
      let data = await readFile(file);
      if (file === resolve(UI_ROOT, "index.html")) {
        const baseHref = new URL("/", `http://${req.headers.host}`).href;
        data = Buffer.from(data.toString("utf8")
          .replace("__CLAUDE_ZH_TOKEN__", () => token)
          .replace("__CLAUDE_ZH_BASE__", () => baseHref));
      }
      return send(req, res, 200, data, TYPES[extname(file)] || "application/octet-stream", path);
    } catch (error) {
      return send(req, res, error.status || 400, { ...runner.snapshot(), error: error.message }, undefined, path);
    }
  }

  return {
    async listen(port = 3485) {
      if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("端口无效。");
      const server = createServer(handle);
      await new Promise((resolveListen, reject) => {
        server.once("error", reject);
        server.listen(port, "127.0.0.1", resolveListen);
      });
      const actualPort = server.address().port;
      own = new Set([`http://127.0.0.1:${actualPort}`, `http://localhost:${actualPort}`]);
      hosts = new Set([`127.0.0.1:${actualPort}`, `localhost:${actualPort}`]);
      listening = true;
      return { port: actualPort, server, close: () => new Promise((done) => { listening = false; server.closeAllConnections?.(); server.close(done); }) };
    },
    handle,
  };
}

export async function startServer({ port = 3485, runner } = {}) {
  const app = createApp({ runner });
  return app.listen(port);
}

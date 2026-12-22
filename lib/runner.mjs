// Windows 执行器：参数固定，不接受网页传入 PowerShell 命令、路径或密钥。
// 每个任务复制完整上游包到用户临时目录，避免权限提升时访问插件缓存目录。
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { cp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const LANGS = new Set(["zh-CN", "zh-TW", "zh-HK"]);
const TARGETS = new Set(["claude", "antigravity"]);
const MAX_LIVE_OUTPUT = 64000;
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function run(command, args, options = {}) {
  const { onOutput, ...spawnOptions } = options;
  return new Promise((resolveRun) => {
    const child = spawn(command, args, {
      windowsHide: true,
      shell: false,
      ...spawnOptions,
      env: {
        ...process.env,
        PYTHONIOENCODING: "utf-8",
        PYTHONUTF8: "1",
        ...spawnOptions.env,
      },
    });
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    let output = "";
    const pushChunk = (data) => {
      output += data;
      onOutput?.(data);
    };
    child.stdout.on("data", pushChunk);
    child.stderr.on("data", pushChunk);
    child.on("error", (error) => resolveRun({ code: -1, output: error.message }));
    child.on("close", (code) => resolveRun({ code, output }));
  });
}

function psQuote(value) {
  return `'${String(value).replaceAll("'", "''")}'`;
}

// 按 Windows CommandLineToArgvW 规范对 Start-Process -ArgumentList 参数加双引号，
// 正确转义反斜杠与闭合引号，避免以反斜杠结尾的路径吞掉闭合引号。
function quoteWinArg(value) {
  const s = String(value);
  if (s.length > 0 && !/[\s"]/.test(s)) return s;
  let out = '"';
  let backslashes = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === "\\") {
      backslashes++;
    } else if (ch === '"') {
      out += "\\".repeat(backslashes * 2 + 1) + '"';
      backslashes = 0;
    } else {
      out += "\\".repeat(backslashes) + ch;
      backslashes = 0;
    }
  }
  out += "\\".repeat(backslashes * 2) + '"';
  return out;
}

function buildElevatedWrapperScript({ installer, isAntigravity, task, log }) {
  const lines = [
    "param([string]$OriginalUserSid = '', [switch]$AllowTakeOwnership, [switch]$KeepAutoUpdates)",
    "$ErrorActionPreference = 'Stop'",
    "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()",
    `$env:CLAUDE_ZH_STAGE_LOG = ${psQuote(log)}`,
    "$env:CLAUDE_ZH_SKIP_UPDATE_CHECK = '1'",
    "$env:PYTHONUTF8 = '1'",
    "$env:PYTHONIOENCODING = 'utf-8'",
    "if ($OriginalUserSid) { $env:CLAUDE_ZH_ORIGINAL_USER_SID = $OriginalUserSid }",
  ];
  if (isAntigravity) {
    lines.push(
      "$scriptParams = @{",
      `    Action = ${psQuote(task.action)}`,
      `    Language = ${psQuote(task.language)}`,
      `    OriginalLocalAppData = ${psQuote(process.env.LOCALAPPDATA || "")}`,
      `    StageLogPath = ${psQuote(log)}`,
      "}",
      `& ${psQuote(installer)} @scriptParams`,
      "exit $LASTEXITCODE"
    );
  } else {
    lines.push(
      "$scriptParams = @{",
      `    Action = ${psQuote(task.action)}`,
      `    Language = ${psQuote(task.language)}`,
      "    OriginalUserSid = $OriginalUserSid",
      `    OriginalUserProfile = ${psQuote(process.env.USERPROFILE || "")}`,
      `    OriginalAppData = ${psQuote(process.env.APPDATA || "")}`,
      `    OriginalLocalAppData = ${psQuote(process.env.LOCALAPPDATA || "")}`,
      `    StageLogPath = ${psQuote(log)}`,
      "    SkipUpdateCheck = $true",
      "}",
      "if ($AllowTakeOwnership) { $scriptParams['AllowTakeOwnership'] = $true }",
      "if ($KeepAutoUpdates) { $scriptParams['KeepAutoUpdates'] = $true }",
      `& ${psQuote(installer)} @scriptParams`,
      "exit $LASTEXITCODE"
    );
  }
  return "\uFEFF" + lines.join("\r\n") + "\r\n";
}

function normalizeVersionTuple(raw) {
  if (typeof raw !== "string") return null;
  const m = raw.trim().match(/^[vV]?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] ? Number(m[4]) : 0];
}

function compareVersionTuples(a, b) {
  for (let i = 0; i < 4; i++) {
    if (a[i] !== b[i]) return a[i] > b[i] ? 1 : -1;
  }
  return 0;
}

export function assertTrustedOfficialClaudeUrl(rawUrl, kind = "api", { allowLoopback = false } = {}) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) throw new Error("官方更新地址为空。");
  let parsed;
  try { parsed = new URL(rawUrl.trim()); }
  catch { throw new Error(`官方更新地址格式非法：${rawUrl}`); }
  if (parsed.username || parsed.password) throw new Error(`拒绝包含内嵌凭据的不安全地址：${parsed.hostname}`);
  const isLoopback = parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "::1";
  if (isLoopback && allowLoopback) {
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new Error("本地测试地址仅允许 HTTP/HTTPS。");
    return parsed;
  }
  if (parsed.protocol !== "https:") throw new Error(`官方更新地址必须使用加密 HTTPS 协议：${rawUrl}`);
  if (kind === "api") {
    if (parsed.hostname.toLowerCase() !== "api.anthropic.com") throw new Error(`官方更新查询主机不在白名单：${parsed.hostname}`);
  } else {
    if (parsed.hostname.toLowerCase() !== "downloads.claude.ai") throw new Error(`官方安装包下载主机不在白名单：${parsed.hostname}`);
    if (!parsed.pathname.toLowerCase().startsWith("/releases/") || !parsed.pathname.toLowerCase().endsWith(".msix")) {
      throw new Error(`官方安装包路径不符合 MSIX 规范：${parsed.pathname}`);
    }
  }
  return parsed;
}

export function createRunner({
  platform = process.platform,
  root = ROOT,
  stateDir = join(tmpdir(), "magpie-claude-desktop-zh-cn"),
  execute = run,
  sleep = wait,
  now = () => new Date().toISOString(),
  resolvePayloadRoot = null,
  fetchImpl = globalThis.fetch,
  officialUpdateApiUrl = "",
} = {}) {
  let active = null;
  let lastResult = null;
  let detection = null;

  function snapshot() {
    return {
      platform,
      supported: platform === "win32",
      busy: Boolean(active),
      task: active ? {
        id: active.id,
        target: active.target,
        action: active.action,
        language: active.language,
        elevated: active.elevated,
        startedAt: active.startedAt,
        output: active.output.slice(-16000),
        elevatedNotice: active.elevated
          ? "Windows 可能已显示 UAC 提示。安装会在另一个 PowerShell 窗口执行；完成后请回到这里刷新。"
          : "",
      } : null,
      result: lastResult,
    };
  }

  async function detect() {
    detection ??= detectUncached().finally(() => { detection = null; });
    return detection;
  }

  async function detectUncached() {
    if (platform !== "win32") {
      return { installed: false, platform, message: "此插件只能修改运行它的 Windows 电脑上的 Claude Desktop。Linux 服务器版 Magpie 无法修改你的 Windows 客户端。" };
    }
    const script = `[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); $OutputEncoding=[System.Text.UTF8Encoding]::new(); $p = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Claude' -or $_.Name -eq 'AnthropicPBC.Claude' } | Select-Object -First 1; $auBlocked = $false; try { $hkcuVal = (Get-ItemProperty -LiteralPath 'HKCU:\\SOFTWARE\\Policies\\Claude' -Name 'disableAutoUpdates' -ErrorAction SilentlyContinue).disableAutoUpdates; if ($hkcuVal -eq 1) { $auBlocked = $true } } catch {}; $svcRunning = $false; try { $svc = Get-Service -Name 'CoworkVMService' -ErrorAction SilentlyContinue; if ($svc -and $svc.Status -ne 'Stopped') { $svcRunning = $true } } catch {}; $pendingVer = ''; if ($p) { try { $curVer = [Version]$p.Version.ToString(); $fam = [string]$p.PackageFamilyName; $famPre = if ($fam.Contains('_')) { $fam.Substring(0, $fam.LastIndexOf('_')) } else { '' }; $pubSuf = if ($fam.Contains('_')) { $fam.Substring($fam.LastIndexOf('_') + 1) } else { '' }; $bestVer = $curVer; $repoKey = 'HKLM:\\SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages'; if (Test-Path -LiteralPath $repoKey) { foreach ($k in (Get-ChildItem -LiteralPath $repoKey -ErrorAction SilentlyContinue)) { $m = [regex]::Match($k.PSChildName, '^([^_]+)_(\\d+\\.\\d+\\.\\d+\\.\\d+)_[^_]+__([A-Za-z0-9]+)$'); if (-not $m.Success) { continue }; if ($famPre -and $m.Groups[1].Value -ine $famPre) { continue }; if ($pubSuf -and $m.Groups[3].Value -ine $pubSuf) { continue }; $cv = $null; if ([Version]::TryParse($m.Groups[2].Value, [ref]$cv) -and $cv -gt $bestVer) { $mf = Join-Path (Join-Path $env:ProgramFiles 'WindowsApps') (Join-Path $k.PSChildName 'AppxManifest.xml'); if (Test-Path -LiteralPath $mf -PathType Leaf) { $bestVer = $cv } } } }; if ($bestVer -gt $curVer) { $pendingVer = $bestVer.ToString() } } catch {} }; $claude = if ($p) { [pscustomobject]@{ installed=$true; kind='Microsoft Store / MSIX'; version=$p.Version.ToString(); path=$p.InstallLocation; packageFamilyName=$p.PackageFamilyName; autoUpdateBlocked=$auBlocked; pendingUpdateVersion=$pendingVer; coworkServiceRunning=$svcRunning; needsElevationHint=([bool]$pendingVer -or $svcRunning) } } else { [pscustomobject]@{ installed=$false; autoUpdateBlocked=$auBlocked; pendingUpdateVersion=''; coworkServiceRunning=$svcRunning; needsElevationHint=$false; message='未检测到 Microsoft Store 版；安装时也会检查官网安装版。' } }; $agDir = Join-Path $env:LOCALAPPDATA 'Programs\\antigravity'; $agExe = Join-Path $agDir 'Antigravity.exe'; $agRes = Join-Path $agDir 'resources'; $agAsar = Join-Path $agRes 'app.asar'; $agDis = Join-Path $agRes 'app.asar.disabled'; $agApp = Join-Path $agRes 'app'; $agInstalled = (Test-Path -LiteralPath $agExe) -or (Test-Path -LiteralPath $agAsar) -or (Test-Path -LiteralPath $agDis); $agPatched = (Test-Path -LiteralPath $agDis) -and (Test-Path -LiteralPath $agApp); $agVer = ''; if (Test-Path -LiteralPath $agExe) { try { $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($agExe); $agVer = if ($vi.ProductVersion) { $vi.ProductVersion } else { $vi.FileVersion } } catch {} }; $agKind = if ($agPatched) { '已汉化 (app 目录)' } else { '桌面安装版' }; $ag = if ($agInstalled) { [pscustomobject]@{ installed=$true; patched=$agPatched; kind=$agKind; version=$agVer; path=$agDir } } else { [pscustomobject]@{ installed=$false; patched=$false; message='未在默认用户目录检测到 Antigravity。' } }; [pscustomobject]@{ claude=$claude; antigravity=$ag } | ConvertTo-Json -Compress -Depth 4`;
    const result = await execute("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script]);
    if (result.code !== 0) return { installed: false, error: result.output.slice(-1000) };
    try {
      const parsed = JSON.parse(result.output.trim());
      if (parsed && parsed.claude && parsed.antigravity) {
        return { platform, ...parsed.claude, targets: parsed };
      }
      return { platform, ...parsed };
    }
    catch { return { installed: false, error: "无法解析客户端安装信息。" }; }
  }

  async function checkClaudeOfficialUpdate() {
    if (platform !== "win32") {
      return { status: "unsupported", message: "仅支持在安装 Claude Desktop 的 Windows 本机检查官方升级。" };
    }
    const det = await detect().catch(() => ({}));
    const claudeDet = det?.targets?.claude || det || {};
    const currentVersion = String(claudeDet.version || "");
    const pendingVersion = String(claudeDet.pendingUpdateVersion || "");
    const curTuple = normalizeVersionTuple(currentVersion);
    const pendingTuple = normalizeVersionTuple(pendingVersion);

    const apiOverride = (officialUpdateApiUrl || process.env.CLAUDE_ZH_OFFICIAL_UPDATE_API_URL || "").trim();
    const allowLoopback = Boolean(apiOverride);
    const arch = process.arch === "arm64" ? "arm64" : "x64";
    const queryVer = curTuple ? curTuple.join(".") : "0.0.0.0";
    const initialUrl = apiOverride || `https://api.anthropic.com/api/desktop/win32/${arch}/msix/update?device_id=${encodeURIComponent(randomUUID())}&version=${encodeURIComponent(queryVer)}&os_version=10.0.26100`;

    async function fetchViaWinSystemProxy(url) {
      const psFetch = `[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12 } catch {}; $u=[Uri]${psQuote(url)}; if ($u.Scheme -ne 'https' -or $u.Host -ine 'api.anthropic.com') { throw 'blocked' }; $req=[System.Net.HttpWebRequest]::Create($u); $req.AllowAutoRedirect=$false; $req.Timeout=18000; $req.UserAgent='ClaudeDesktop-ZH-CN-SafeUpgrader/1.0'; $res=[System.Net.HttpWebResponse]$req.GetResponse(); try { if ([int]$res.StatusCode -eq 204) { Write-Output '__HTTP_204__' } else { $sr=New-Object System.IO.StreamReader($res.GetResponseStream(),[System.Text.Encoding]::UTF8); Write-Output $sr.ReadToEnd() } } finally { $res.Close() }`;
      const psRes = await execute("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", psFetch]);
      if (psRes.code !== 0) return null;
      const out = (psRes.output || "").trim();
      if (out === "__HTTP_204__") return { status: 204, text: "" };
      return out ? { status: 200, text: out } : null;
    }

    async function fetchOfficialText(url) {
      let currentUrl = url;
      const canUseSystemProxy = fetchImpl === globalThis.fetch && !allowLoopback && platform === "win32";
      for (let hop = 0; hop <= 3; hop++) {
        assertTrustedOfficialClaudeUrl(currentUrl, "api", { allowLoopback });
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 18000);
        let response;
        try {
          response = await fetchImpl(currentUrl, {
            method: "GET",
            redirect: "manual",
            signal: ctrl.signal,
            headers: { "user-agent": "ClaudeDesktop-ZH-CN-SafeUpgrader/1.0" },
          });
        } catch (fetchErr) {
          // Node.js 原生 fetch 默认不继承 Windows 系统代理；非回环默认官方源遇网络异常时回退走系统代理栈
          if (canUseSystemProxy) {
            const proxied = await fetchViaWinSystemProxy(currentUrl);
            if (proxied) return proxied;
          }
          throw fetchErr;
        } finally {
          clearTimeout(timer);
        }
        if ([301, 302, 303, 307, 308].includes(response.status)) {
          const loc = response.headers?.get?.("location");
          if (!loc) throw new Error(`官方更新接口返回空重定向（HTTP ${response.status}）。`);
          currentUrl = new URL(loc, currentUrl).href;
          continue;
        }
        if (response.status === 403 && canUseSystemProxy) {
          // 直连被地区策略返回 403 时，自动改走 Windows 系统代理栈重查官方接口
          const proxied = await fetchViaWinSystemProxy(currentUrl);
          if (proxied) return proxied;
        }
        if (response.status === 204) return { status: 204, text: "" };
        if (!response.ok) throw new Error(`官方更新接口返回 HTTP ${response.status}`);
        return { status: response.status, text: await response.text() };
      }
      throw new Error("官方更新接口重定向次数超过上限。");
    }

    try {
      const fetched = await fetchOfficialText(initialUrl);
      if (fetched.status === 204) {
        if (pendingVersion) {
          return { status: "pending_ready", currentVersion, latestVersion: pendingVersion, pendingVersion, downloadUrl: "", sha256: "", size: 0, message: `本机已就绪挂起官方新版 ${pendingVersion}，可一键免重下切换并自动重汉化。` };
        }
        return { status: "up_to_date", currentVersion, latestVersion: currentVersion, pendingVersion, downloadUrl: "", sha256: "", size: 0, message: currentVersion ? `当前 Claude（${currentVersion}）已是官方最新。` : "当前已是最新。" };
      }
      const rawText = fetched.text;
      if (Buffer.byteLength(rawText, "utf8") > 512 * 1024) throw new Error("官方更新响应体积异常超限。");
      const json = JSON.parse(rawText);
      const latestRaw = String(json?.currentRelease || json?.version || "");
      const latestTuple = normalizeVersionTuple(latestRaw);
      if (!latestTuple) throw new Error(`官方更新接口未返回有效版本号：${latestRaw}`);
      const latestVersion = latestTuple.join(".");
      const relList = Array.isArray(json?.releases) ? json.releases : [];
      const picked = relList.find((r) => String(r?.version || "") === latestRaw) || relList[0];
      const updateTo = picked?.updateTo || {};
      const downloadUrl = typeof updateTo.url === "string" ? updateTo.url : "";
      const sha256 = typeof updateTo.sha256 === "string" ? updateTo.sha256.trim().toLowerCase() : "";
      const size = Number.isFinite(Number(updateTo.size)) ? Number(updateTo.size) : 0;
      if (downloadUrl) assertTrustedOfficialClaudeUrl(downloadUrl, "download", { allowLoopback });

      if (pendingTuple && compareVersionTuples(pendingTuple, latestTuple) >= 0) {
        return { status: "pending_ready", currentVersion, latestVersion, pendingVersion, downloadUrl, sha256, size, message: `本机已就绪官方新版 ${pendingVersion}（待切换），点击一键安全升级可免重下切换并自动重汉化。` };
      }
      if (!curTuple || compareVersionTuples(latestTuple, curTuple) > 0) {
        const sizeMb = size > 0 ? `，约 ${Math.round(size / 1024 / 1024)} MB` : "";
        return { status: "update_available", currentVersion, latestVersion, pendingVersion, downloadUrl, sha256, size, message: `发现 Claude 官方新版 ${latestVersion}（当前 ${currentVersion || "未知"}${sizeMb}），可一键安全升级并自动重新汉化。` };
      }
      return { status: "up_to_date", currentVersion, latestVersion, pendingVersion, downloadUrl, sha256, size, message: `当前 Claude Desktop（${currentVersion}）已是官方最新正式版。` };
    } catch (error) {
      if (pendingVersion) {
        return { status: "pending_ready", currentVersion, latestVersion: pendingVersion, pendingVersion, downloadUrl: "", sha256: "", size: 0, message: `本机已就绪挂起官方新版 ${pendingVersion}，点击一键安全升级可安全切换并自动重汉化。` };
      }
      return { status: "error", currentVersion, latestVersion: "", pendingVersion, downloadUrl: "", sha256: "", size: 0, message: `检查 Claude 官方版本失败：${error.message}` };
    }
  }

  function begin({ target = "claude", action, language, elevated = false, allowTakeOwnership = false, keepAutoUpdates = false }) {
    if (!TARGETS.has(target)) throw new Error("目标应用必须是 claude 或 antigravity。");
    if (!["install", "uninstall", "upgrade-claude"].includes(action)) throw new Error("不支持的操作。");
    if (!LANGS.has(language)) throw new Error("语言必须是 zh-CN、zh-TW 或 zh-HK。");
    if (target === "antigravity" && language !== "zh-CN") throw new Error("Antigravity 当前仅支持简体中文（zh-CN）。");
    if (target === "antigravity" && action === "upgrade-claude") throw new Error("Antigravity 不支持 Claude 官方版安全升级操作。");
    if (platform !== "win32") throw new Error("只能在 Windows 本机执行。");
    if (active) throw new Error("已有任务在执行，请等待完成。");
    if (action === "uninstall" && allowTakeOwnership) throw new Error("恢复时不能额外接管目录所有权。");
    if (target === "antigravity" && allowTakeOwnership) throw new Error("Antigravity 不需要接管 WindowsApps 目录所有权。");
    const effectiveKeepAutoUpdates = target === "claude" && (action === "install" || action === "upgrade-claude") && keepAutoUpdates === true;
    active = {
      id: randomUUID(), target, action, language, elevated, allowTakeOwnership, keepAutoUpdates: effectiveKeepAutoUpdates,
      startedAt: now(), output: "",
    };
    // 立即开始准备；begin 返回 busy=true，测试和调用方都能等待 idle。
    const task = active;
    const done = perform(task).catch((error) => finish(task, { ok: false, error: error.message }));
    task.done = done;
    return snapshot();
  }

  function finish(task, result) {
    lastResult = {
      target: task.target,
      action: task.action,
      language: task.language,
      ...result,
      finishedAt: now(),
    };
    active = null;
    return lastResult;
  }

  async function pruneOldTaskPayloads(tasksRoot, currentTaskId) {
    const entries = await readdir(tasksRoot, { withFileTypes: true }).catch(() => []);
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.name === currentTaskId) continue;
      await rm(join(tasksRoot, entry.name, "payload"), { recursive: true, force: true }).catch(() => {});
    }
  }

  async function perform(task) {
    const tasksRoot = join(stateDir, "tasks");
    const base = join(tasksRoot, task.id);
    const stage = join(base, "payload");
    const log = join(base, "result.log");
    await mkdir(stage, { recursive: true });
    await pruneOldTaskPayloads(tasksRoot, task.id);
    const sourceRoot = (typeof resolvePayloadRoot === "function" ? await resolvePayloadRoot().catch(() => root) : null) || root;
    const isAntigravity = task.target === "antigravity";
    if (isAntigravity) {
      await mkdir(join(stage, "scripts"), { recursive: true });
      await cp(join(sourceRoot, "scripts", "install_antigravity_windows.ps1"), join(stage, "scripts", "install_antigravity_windows.ps1"));
      await cp(join(sourceRoot, "resources", "antigravity"), join(stage, "resources", "antigravity"), { recursive: true });
    } else {
      await cp(join(sourceRoot, "scripts"), join(stage, "scripts"), { recursive: true });
      await cp(join(sourceRoot, "resources"), join(stage, "resources"), { recursive: true });
    }
    const installer = join(stage, "scripts", isAntigravity ? "install_antigravity_windows.ps1" : "install_windows.ps1");
    const args = isAntigravity
      ? [
          "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", installer,
          task.action, task.language,
          "-OriginalLocalAppData", process.env.LOCALAPPDATA || "",
          "-StageLogPath", log,
        ]
      : [
          "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", installer,
          task.action, task.language,
          "-OriginalUserProfile", process.env.USERPROFILE || "",
          "-OriginalAppData", process.env.APPDATA || "",
          "-OriginalLocalAppData", process.env.LOCALAPPDATA || "",
          "-StageLogPath", log,
          "-SkipUpdateCheck",
        ];
    if (!isAntigravity && task.allowTakeOwnership) args.push("-AllowTakeOwnership");
    if (!isAntigravity && task.keepAutoUpdates) args.push("-KeepAutoUpdates");
    const commonEnv = {
      ...process.env,
      CLAUDE_ZH_SKIP_UPDATE_CHECK: "1",
      CLAUDE_ZH_STAGE_LOG: log,
      PYTHONIOENCODING: "utf-8",
      PYTHONUTF8: "1",
    };

    const appendLive = (chunk) => {
      if (!chunk || active !== task) return;
      task.output = (task.output + chunk).slice(-MAX_LIVE_OUTPUT);
    };

    if (!task.elevated) {
      const result = await execute("powershell.exe", args, { env: commonEnv, onOutput: appendLive });
      const output = result.output || "";
      await writeFile(log, output, "utf8");
      finish(task, { ok: result.code === 0, code: result.code, output: output.slice(-30000), log, elevated: false });
      return;
    }

    // 提权执行：生成 UTF-8 BOM 包装脚本以哈希表传参并设置环境变量，
    // 外层在原普通用户上下文中读取真实 SID 并转发，杜绝跨账户丢失 SID/环境变量及路径反斜杠转义问题。
    const wrapperPath = join(base, "elevated-wrapper.ps1");
    await writeFile(wrapperPath, buildElevatedWrapperScript({ installer, isAntigravity, task, log }), "utf8");

    const wrapperArgs = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", quoteWinArg(wrapperPath)];
    if (!isAntigravity && task.allowTakeOwnership) wrapperArgs.push("-AllowTakeOwnership");
    if (!isAntigravity && task.keepAutoUpdates) wrapperArgs.push("-KeepAutoUpdates");
    const psArgs = wrapperArgs.map(psQuote).join(",");
    const driver = `$ErrorActionPreference='Stop'; $sid = try { [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { '' }; $a=@(${psArgs}); if ($sid) { $a += @('-OriginalUserSid', $sid) }; $env:CLAUDE_ZH_STAGE_LOG=${psQuote(log)}; $p=Start-Process -FilePath 'powershell.exe' -ArgumentList $a -Verb RunAs -Wait -PassThru; exit $p.ExitCode`;

    let pumping = true;
    const pumpPromise = (async () => {
      while (pumping) {
        await sleep(500);
        if (!pumping || active !== task) break;
        const latest = await readFile(log, "utf8").catch(() => "");
        if (latest) task.output = latest.slice(-MAX_LIVE_OUTPUT);
      }
    })();

    let launch;
    try {
      launch = await execute("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", driver], { env: commonEnv });
    } finally {
      pumping = false;
      await pumpPromise.catch(() => {});
    }

    if (launch.code !== 0) {
      const partialLog = await readFile(log, "utf8").catch(() => "");
      const combinedOutput = partialLog || launch.output || "";
      finish(task, { ok: false, code: launch.code, output: combinedOutput.slice(-30000), error: "提权安装未完成。若你取消了 UAC，可重新点击安装。", log, elevated: true });
      return;
    }
    // 管理员窗口的输出不会自动回到插件。若安装器未写 stage 日志，读取它自己的 transcript。
    let output = "";
    for (let i = 0; i < 10 && !output; i++) {
      output = await readFile(log, "utf8").catch(() => readFile(join(stage, "scripts", "install-windows.log"), "utf8").catch(() => ""));
      if (!output) await sleep(500);
    }
    finish(task, { ok: true, code: launch.code, output: output.slice(-30000), log, elevated: true });
  }

  return { snapshot, detect, checkClaudeOfficialUpdate, begin, stateDir, get active() { return active; } };
}

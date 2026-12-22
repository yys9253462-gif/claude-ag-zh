const $ = (id) => document.getElementById(id);
const token = document.querySelector('meta[name="claude-zh-token"]').content;
const base = document.querySelector('meta[name="claude-zh-base"]').content.replace(/\/$/, "");
let state = null;
let busy = false;
let timer = null;
let currentTarget = "claude";
let lastHandledPermFailureAt = "";
let autoCheckedElevationForPending = false;
let claudeOfficialInfo = null;

async function api(path, options = {}) {
  const response = await fetch(`${base}${path}`, {
    ...options,
    headers: {
      "content-type": "application/json",
      "x-claude-zh-token": token,
      ...options.headers,
    },
  });
  const data = await response.json().catch(() => ({ error: "无法解析本机响应。" }));
  if (!response.ok) {
    const error = new Error(data.error || `请求失败 (${response.status})`);
    error.data = data;
    throw error;
  }
  return data;
}

function setStatus(text, kind = "") {
  $("status").textContent = text;
  $("status").dataset.kind = kind;
}

function getTargetDetected(data) {
  if (data?.detected?.targets?.[currentTarget]) {
    return data.detected.targets[currentTarget];
  }
  return currentTarget === "claude" ? (data?.detected || {}) : { installed: false };
}

function updateTargetUI() {
  const isAg = currentTarget === "antigravity";
  $("confirm-box").hidden = true;
  $("target-claude").classList.toggle("active", !isAg);
  $("target-antigravity").classList.toggle("active", isAg);
  $("version-label").textContent = isAg ? "Antigravity 版本" : "Claude 版本";
  $("upstream-source").textContent = isAg ? "MIMICTE/Antigravity-zh-CN · v2.21.1" : "javaht/claude-desktop-zh-cn · 1.4.23";
  $("lang-tw-row").hidden = isAg;
  $("lang-hk-row").hidden = isAg;
  if ($("block-auto-update-row")) $("block-auto-update-row").hidden = isAg;
  if ($("upgrade-claude")) $("upgrade-claude").hidden = isAg;
  if ($("claude-official-hint")) $("claude-official-hint").hidden = isAg || !claudeOfficialInfo?.message;
  $("advanced").hidden = isAg;
  $("post-install-hint").textContent = isAg
    ? "Antigravity 上游目前仅提供简体中文（zh-CN），注入后将自动加载中文界面。"
    : "安装后若未自动切换，请在 Claude 左下角 Language 中选择中文。";

  if (isAg) {
    document.querySelector('input[name="language"][value="zh-CN"]').checked = true;
    $("elevated").checked = false;
    $("take-ownership").checked = false;
    $("take-ownership").disabled = true;
  }
  if (state) render(state);
}

function formatResultTitle(result) {
  if (!result || !result.action) return "最近一次任务";
  const targetName = result.target === "antigravity" ? "Antigravity" : "Claude";
  const actionLabel = result.action === "upgrade-claude" ? "安全升级并汉化" : result.action === "install" ? "安装" : "恢复";
  return result.language
    ? `${targetName} · ${actionLabel} · ${result.language}（最近一次）`
    : `${targetName} · ${actionLabel}（最近一次）`;
}

function render(data) {
  state = data;
  busy = Boolean(data.busy || data.updating);
  if (data.versionState) renderVersionState(data.versionState);
  const det = getTargetDetected(data);
  const isAg = currentTarget === "antigravity";
  const targetLabel = isAg ? "Antigravity" : "Claude";

  $("platform").textContent = data.platform === "win32" ? `Windows (${data.platform})` : data.platform;
  $("support").textContent = data.supported ? "本机可执行" : "当前主机不支持";
  $("version").textContent = det?.version || (det?.installed ? "已安装，读取版本失败" : "未检测到");
  $("kind").textContent = det?.kind || "—";
  $("detect-message").textContent = det?.message || det?.error || (!isAg && det?.pendingUpdateVersion
    ? `检测到挂起中的新版本（${det.pendingUpdateVersion}）可能导致旧版打不开；建议保持勾选「使用管理员权限执行安装器」后点击安装或恢复以自动完成切换修复。`
    : (data.supported
      ? `点击安装后才会修改 ${targetLabel}；当前仅完成环境检测。`
      : `请在安装 ${targetLabel} 的 Windows 电脑上运行 Magpie 与本插件。`));
  if (!isAg && det?.pendingUpdateVersion && !autoCheckedElevationForPending) {
    autoCheckedElevationForPending = true;
    $("advanced").open = true;
    $("elevated").checked = true;
    $("take-ownership").disabled = false;
  }
  $("install").disabled = busy || !data.supported;
  if ($("upgrade-claude")) $("upgrade-claude").disabled = busy || !data.supported;
  $("uninstall").disabled = busy || !data.supported;
  $("refresh").disabled = false;
  $("task-card").hidden = !data.task && !data.result;

  const task = data.task;
  const result = data.result;
  $("task-tag").textContent = task ? "执行中" : result?.ok ? "已完成" : "未完成";
  const taskTargetName = task?.target === "antigravity" ? "Antigravity" : "Claude";
  const taskActionLabel = task?.action === "upgrade-claude" ? "安全升级并汉化" : task?.action === "install" ? "安装" : "恢复";
  $("task-title").textContent = task
    ? `${taskTargetName} · ${taskActionLabel} · ${task.language}`
    : formatResultTitle(result);
  $("task-message").textContent = task
    ? (task.elevatedNotice || `正在关闭 ${taskTargetName}、备份并写入中文资源，请稍候。`)
    : result?.error || (result?.ok ? "执行器已返回成功。请检查目标客户端的实际界面。" : "安装器返回失败，请查看日志；不要反复重试同一错误。");

  const resultForClaude = !result?.target || result.target === "claude";
  const permissionFailure = Boolean(result) && !result.ok && resultForClaude && /写入权限|Access.*denied|拒绝访问|AllowTakeOwnership|无法写入|0x80073D02|0x80070005|CoworkVMService|挂起更新|管理员权限/i.test(result.output || "");
  $("permission-help").hidden = isAg || !permissionFailure;
  if (!isAg && permissionFailure && result.finishedAt && result.finishedAt !== lastHandledPermFailureAt) {
    lastHandledPermFailureAt = result.finishedAt;
    $("advanced").open = true;
    $("elevated").checked = true;
    $("take-ownership").disabled = false;
    setStatus("检测到权限不足或需要管理员权限停止 CoworkVMService 以完成挂起更新切换。已为你勾选管理员权限，请重新点击执行。", "error");
  }
  $("log").textContent = task?.output || result?.output || (task ? "正在准备独立安装目录…" : "没有可显示的日志。");
  if (result?.finishedAt) $("task-foot").textContent = `结束时间：${result.finishedAt} · 结果仅表示执行器退出状态，不代表中文界面已经目视验证。`;
}

async function load() {
  try { render(await api("/api/state")); }
  catch (error) { setStatus(error.message, "error"); }
}

async function start(action) {
  if (busy) return;
  const isAg = currentTarget === "antigravity";
  if (action === "upgrade-claude" && !isAg) {
    $("advanced").open = true;
    $("elevated").checked = true;
    $("take-ownership").disabled = false;
  }
  const elevated = isAg ? false : $("elevated").checked;
  const takeOwnership = isAg ? false : $("take-ownership").checked;
  const keepAutoUpdates = isAg || (action !== "install" && action !== "upgrade-claude") ? false : ($("block-auto-update") ? !$("block-auto-update").checked : false);
  const language = isAg ? "zh-CN" : (document.querySelector('input[name="language"]:checked')?.value || "zh-CN");
  if (action === "uninstall") $("take-ownership").checked = false;
  const actionName = action === "upgrade-claude" ? "安全升级官方版并自动汉化" : action === "install" ? "安装中文补丁" : "恢复官方文件";
  const targetName = isAg ? "Antigravity" : "Claude Desktop";
  const warnings = [action === "upgrade-claude"
    ? "将通过管理员权限关闭 Claude 与后台服务 CoworkVMService，校验 Anthropic 官方签名与 SHA-256 后安全升级到最新官方版（若本机已有挂起新版则免重下切换），并自动重新注入中文补丁。请先保存当前工作。"
    : action === "install"
      ? `将关闭并重新打开 ${targetName}，修改其本地资源并保留备份。请先保存当前工作。`
      : `将关闭 ${targetName}，并使用已有备份恢复官方文件。`];
  if (!isAg && (action === "install" || action === "upgrade-claude") && !keepAutoUpdates) warnings.push("将写入官方用户级策略暂停后台偷更（不影响第三方中转与本地配置，卸载时自动恢复）。");
  if (!isAg && (action === "install" || action === "upgrade-claude") && keepAutoUpdates) warnings.push("风险提醒：你已取消暂停后台自动更新；微软商店版 Claude 后台升级会把已汉化的旧版核心文件清零导致无法打开，届时需以管理员权限重新运行本工具完成切换。");
  if (elevated) warnings.push("将弹出 Windows UAC 提示，并在管理员 PowerShell 窗口执行。插件无法替你确认 UAC。");
  if (takeOwnership) warnings.push("将在写入受保护目录时临时接管所有权，并在完成后自动归还给 TrustedInstaller。");
  $("confirm-text").textContent = warnings.join(" ");
  $("confirm-box").hidden = false;
  $("confirm-action").textContent = `确认${actionName}`;
  $("confirm-action").onclick = () => run(action, { target: currentTarget, language, elevated, takeOwnership, keepAutoUpdates, actionName });
  $("confirm-action").focus();
}

async function run(action, { target, language, elevated, takeOwnership, keepAutoUpdates, actionName }) {
  if (busy) return;
  $("confirm-box").hidden = true;
  setStatus("正在启动本机安装器…");
  $("install").disabled = $("uninstall").disabled = true;
  try {
    render(await api("/api/task", {
      method: "POST",
      body: JSON.stringify({ target, action, language, elevated, allowTakeOwnership: takeOwnership, keepAutoUpdates }),
    }));
    setStatus(`${actionName}已开始。`, "");
  } catch (error) {
    setStatus(error.message, "error");
    if (error.data) render(error.data);
    await load();
  }
}

$("target-claude").addEventListener("click", () => { currentTarget = "claude"; updateTargetUI(); });
$("target-antigravity").addEventListener("click", () => { currentTarget = "antigravity"; updateTargetUI(); });
$("install").addEventListener("click", () => start("install"));
$("upgrade-claude")?.addEventListener("click", () => start("upgrade-claude"));
$("uninstall").addEventListener("click", () => start("uninstall"));
let updateInfo = null;
let updateBusy = false;

function renderVersionState(vs) {
  if (!vs || !$("pack-version")) return;
  $("pack-version").textContent = vs.hotUpdated
    ? `v${vs.effectiveVersion}（已热更，内置外壳 v${vs.shellVersion}）`
    : `v${vs.effectiveVersion}`;
}

function renderUpdateBanner(info) {
  updateInfo = info;
  const banner = $("update-banner");
  if (!banner) return;
  if (!info || info.status === "up_to_date" || info.status === "error") {
    banner.hidden = true;
    return;
  }
  const link = $("update-release-link");
  if (info.releaseUrl) {
    link.href = info.releaseUrl;
    link.hidden = false;
  } else {
    link.hidden = true;
  }
  const summary = Array.isArray(info.notes) && info.notes.length ? ` · ${info.notes[0]}` : "";
  if (info.status === "hot_update_available") {
    const sizeMb = info.payloadSize > 0 ? `${(info.payloadSize / 1024 / 1024).toFixed(1)} MB` : "约 8 MB";
    $("update-banner-title").textContent = `发现新版本 v${info.latestVersion}（资源包 ${sizeMb}，免重下整包）`;
    $("update-banner-text").textContent = `${info.message}${summary}`;
    $("update-apply").hidden = false;
    $("update-apply").disabled = busy || updateBusy;
    banner.hidden = false;
  } else if (info.status === "shell_update_required") {
    $("update-banner-title").textContent = `发现新版主程序 v${info.latestVersion}`;
    $("update-banner-text").textContent = `${info.message}${summary}`;
    $("update-apply").hidden = true;
    banner.hidden = false;
  }
}

async function checkUpdates(silent = false) {
  if (updateBusy) return;
  const btn = $("check-update");
  if (btn) { btn.disabled = true; if (!silent) btn.textContent = "检查中…"; }
  try {
    const info = await api("/api/update/check");
    renderVersionState(info);
    renderUpdateBanner(info);
    if (!silent) {
      setStatus(info.message, info.status === "error" ? "error" : "ok");
    }
  } catch (error) {
    if (!silent) setStatus(`检查更新失败：${error.message}`, "error");
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = "检查更新"; }
  }
}

async function applyHotUpdate() {
  if (busy || updateBusy) return;
  updateBusy = true;
  $("update-apply").disabled = true;
  $("install").disabled = $("uninstall").disabled = true;
  setStatus("正在下载最新汉化资源包并校验 SHA-256，请稍候…");
  try {
    const res = await api("/api/update/apply", { method: "POST", body: "{}" });
    if (res.versionState) renderVersionState(res.versionState);
    $("update-banner").hidden = true;
    setStatus(res.message || "在线热更新完成，可直接点击安装中文补丁。", "ok");
    await load();
  } catch (error) {
    setStatus(`热更新失败：${error.message}`, "error");
  } finally {
    updateBusy = false;
    $("update-apply").disabled = false;
    await load();
  }
}

async function checkClaudeOfficial() {
  try {
    const info = await api("/api/claude/check-update");
    claudeOfficialInfo = info;
    const hint = $("claude-official-hint");
    const btn = $("upgrade-claude");
    if (hint && info?.message && currentTarget === "claude") {
      hint.textContent = info.message;
      hint.hidden = false;
    }
    if (btn) {
      btn.textContent = (info?.status === "update_available" || info?.status === "pending_ready") && info.latestVersion
        ? `安全升级官方版 (${info.latestVersion})`
        : "安全升级官方版";
    }
  } catch {}
}

$("refresh").addEventListener("click", () => { load().then(() => checkClaudeOfficial()); });
$("check-update")?.addEventListener("click", () => checkUpdates(false));
$("update-apply")?.addEventListener("click", applyHotUpdate);
$("cancel-action").addEventListener("click", () => { $("confirm-box").hidden = true; });
$("elevated").addEventListener("change", () => {
  $("take-ownership").disabled = !$("elevated").checked;
  if (!$("elevated").checked) $("take-ownership").checked = false;
});
updateTargetUI();
load().then(() => { checkUpdates(true); checkClaudeOfficial(); });
timer = setInterval(() => { if (busy) load(); }, 2000);
addEventListener("pagehide", () => clearInterval(timer));

import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRunner } from "../lib/runner.mjs";

const REPO_ROOT = fileURLToPath(new URL("..", import.meta.url));
const INSTALLER_PATH = join(REPO_ROOT, "scripts", "install_windows.ps1");

// 从 install_windows.ps1 中按 AST 提取指定函数集合到临时脚本并执行，确保真实测试生产代码而非复制品。
function runExtractedPs(functionNames, bodyScript, envOverrides = {}) {
  const harness = `
$ErrorActionPreference = 'Stop'
$scriptPath = '${INSTALLER_PATH.replaceAll("'", "''")}'
$raw = Get-Content -LiteralPath $scriptPath -Raw -Encoding UTF8
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($raw, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw "Parse errors: $($errors[0])" }
$wanted = @(${functionNames.map((n) => `'${n}'`).join(", ")})
$funcs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ($wanted -contains $n.Name) }, $true)
foreach ($f in $funcs) { Invoke-Expression $f.Extent.Text }
${bodyScript}
`;
  return spawnSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", harness],
    {
      encoding: "utf8",
      windowsHide: true,
      env: { ...process.env, ...envOverrides },
    }
  );
}

test("防后台偷更官方策略全生命周期：仅写纯净官方键、完整保留原值/企业策略并支持精确还原", async (t) => {
  if (process.platform !== "win32") {
    t.skip("仅在 Windows 平台执行真实注册表隔离测试");
    return;
  }

  const workDir = await mkdtemp(join(tmpdir(), "claude-zh-policy-"));
  const testGuid = `ClaudeZhTest_${Date.now()}_${Math.random().toString(16).slice(2, 10)}`;
  const regRoot = `HKCU:\\Software\\${testGuid}`;
  const userPolicy = `${regRoot}\\UserPolicies\\Claude`;
  const hklmPolicy = `${regRoot}\\MachinePolicies\\Claude`;
  const stateFile = join(workDir, "autoupdate-policy-state.json");

  const psBody = `
$OriginalUserSid = ''
$OriginalLocalAppData = '${workDir.replaceAll("'", "''")}'
$script:TakenOwnershipPaths = New-Object System.Collections.Generic.List[string]

try {
  # 场景 1：全新环境（无键无值）-> 写入纯官方 disableAutoUpdates=1 -> 回读校验 -> 精确还原删除空键
  $r1 = Apply-ClaudeAutoUpdateProtection
  if ($r1.Action -ne 'applied' -or -not $r1.EffectiveDisabled) { throw "S1 apply failed: $($r1 | ConvertTo-Json -Compress)" }
  $vals = @(Get-RegistryCustomValueNames '${userPolicy}')
  if ($vals.Count -ne 1 -or $vals[0] -ne 'disableAutoUpdates') {
    throw "S1 polluted registry key with non-official names: $($vals -join ',')"
  }
  $k = Get-Item -LiteralPath '${userPolicy}'
  if ($k.GetValue('disableAutoUpdates') -ne 1 -or [string]$k.GetValueKind('disableAutoUpdates') -ne 'DWord') {
    throw "S1 wrong value or kind"
  }
  $u1 = Restore-ClaudeAutoUpdateProtection
  if ($u1.Action -ne 'restored') { throw "S1 restore failed: $($u1 | ConvertTo-Json -Compress)" }
  if (Test-Path -LiteralPath '${userPolicy}') { throw "S1 empty key not cleaned up" }

  # 场景 2：用户汉化前已自设 disableAutoUpdates=0 -> 汉化改为 1 -> 卸载精准还原为 0
  New-Item -Path '${userPolicy}' -Force | Out-Null
  New-ItemProperty -Path '${userPolicy}' -Name 'disableAutoUpdates' -Value 0 -PropertyType DWord -Force | Out-Null
  $r2 = Apply-ClaudeAutoUpdateProtection
  if ($r2.Action -ne 'applied') { throw "S2 apply failed" }
  if ((Get-ItemProperty -LiteralPath '${userPolicy}' -Name 'disableAutoUpdates').disableAutoUpdates -ne 1) { throw "S2 not set to 1" }
  $u2 = Restore-ClaudeAutoUpdateProtection
  if ($u2.Action -ne 'restored') { throw "S2 restore failed" }
  if ((Get-ItemProperty -LiteralPath '${userPolicy}' -Name 'disableAutoUpdates').disableAutoUpdates -ne 0) { throw "S2 did not restore original 0" }
  Remove-Item -LiteralPath '${userPolicy}' -Recurse -Force

  # 场景 3：无快照时绝不误删用户自己原本设置的 disableAutoUpdates=1
  New-Item -Path '${userPolicy}' -Force | Out-Null
  New-ItemProperty -Path '${userPolicy}' -Name 'disableAutoUpdates' -Value 1 -PropertyType DWord -Force | Out-Null
  $u3 = Restore-ClaudeAutoUpdateProtection -QuietIfAbsent
  if ($u3.Action -ne 'no_snapshot') { throw "S3 expected no_snapshot" }
  if ((Get-ItemProperty -LiteralPath '${userPolicy}' -Name 'disableAutoUpdates').disableAutoUpdates -ne 1) { throw "S3 wrongly deleted user policy" }
  Remove-Item -LiteralPath '${userPolicy}' -Recurse -Force

  # 场景 4：传入 -KeepAutoUpdates 时不写入，且会还原此前本工具写过的策略
  [void](Apply-ClaudeAutoUpdateProtection)
  $r4 = Apply-ClaudeAutoUpdateProtection -KeepAutoUpdates
  if ($r4.Action -ne 'kept' -or -not $r4.RestoredPrevious) { throw "S4 keepAutoUpdates failed: $($r4 | ConvertTo-Json -Compress)" }
  if (Test-Path -LiteralPath '${userPolicy}') { throw "S4 policy key should have been removed" }

  # 场景 5：HKLM 机器级策略已存在其他企业键 -> 识别 HklmBlocksHkcu 绝不擅改 HKLM
  New-Item -Path '${hklmPolicy}' -Force | Out-Null
  New-ItemProperty -Path '${hklmPolicy}' -Name 'isDesktopExtensionEnabled' -Value 0 -PropertyType DWord -Force | Out-Null
  $st5 = Get-ClaudeAutoUpdatePolicyStatus
  if (-not $st5.HklmBlocksHkcu -or $st5.EffectiveDisabled) { throw "S5 HklmBlocksHkcu wrong: $($st5 | ConvertTo-Json -Compress)" }
  $r5 = Apply-ClaudeAutoUpdateProtection
  if ($r5.Action -ne 'blocked_by_hklm') { throw "S5 expected blocked_by_hklm, got $($r5.Action)" }

  # 场景 6：HKLM 本身已设 disableAutoUpdates=1 -> 返回 already_hklm
  New-ItemProperty -Path '${hklmPolicy}' -Name 'disableAutoUpdates' -Value 1 -PropertyType DWord -Force | Out-Null
  $r6 = Apply-ClaudeAutoUpdateProtection
  if ($r6.Action -ne 'already_hklm' -or -not $r6.EffectiveDisabled) { throw "S6 expected already_hklm" }

  Write-Output 'POLICY_LIFECYCLE_ALL_OK'
} finally {
  Remove-Item -LiteralPath '${regRoot}' -Recurse -Force -ErrorAction SilentlyContinue
}
`;

  try {
    const res = runExtractedPs(
      [
        "Save-JsonNoBom",
        "Get-BackupRoot",
        "Get-ClaudePolicyRegistryPath",
        "Get-ClaudeMachinePolicyRegistryPath",
        "Get-ClaudeAutoUpdatePolicyStatePaths",
        "Get-RegistryCustomValueNames",
        "Get-ClaudeAutoUpdatePolicyStatus",
        "Apply-ClaudeAutoUpdateProtection",
        "Restore-ClaudeAutoUpdateProtection",
      ],
      psBody,
      {
        CLAUDE_ZH_POLICY_REG_PATH: userPolicy,
        CLAUDE_ZH_POLICY_HKLM_PATH: hklmPolicy,
        CLAUDE_ZH_POLICY_STATE_FILE: stateFile,
      }
    );
    assert.equal(res.status, 0, `策略全生命周期测试失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /POLICY_LIFECYCLE_ALL_OK/);
  } finally {
    await rm(workDir, { recursive: true, force: true });
  }
});

test("MSIX 挂起延迟更新态检测（0x200000）精准识别更高版本待注册目录并过滤无关包", async (t) => {
  if (process.platform !== "win32") {
    t.skip("仅在 Windows 平台执行 PowerShell 挂起更新检测测试");
    return;
  }

  const fakeWinApps = await mkdtemp(join(tmpdir(), "claude-zh-winapps-"));
  try {
    const oldPkg = join(fakeWinApps, "Claude_19.28495.1.0_x64__pzs8sxrjxfjjc");
    const newPkg = join(fakeWinApps, "Claude_19.39161.0.0_x64__pzs8sxrjxfjjc");
    const foreignPkg = join(fakeWinApps, "OtherVendor_99.0.0.0_x64__otherpub12345");
    await mkdir(join(oldPkg, "app", "resources"), { recursive: true });
    await mkdir(join(newPkg, "app", "resources"), { recursive: true });
    await mkdir(foreignPkg, { recursive: true });
    await writeFile(join(newPkg, "AppxManifest.xml"), "<Package/>", "utf8");
    await writeFile(join(foreignPkg, "AppxManifest.xml"), "<Package/>", "utf8");

    const psBody = `
$subkeys = @(
  'Claude_19.28495.1.0_x64__pzs8sxrjxfjjc',
  'Claude_19.39161.0.0_x64__pzs8sxrjxfjjc',
  'OtherVendor_99.0.0.0_x64__otherpub12345'
)
$hit = Get-ClaudePendingMsixUpdate -ActiveVersion '19.28495.1.0' -ActiveLocation '${oldPkg.replaceAll("'", "''")}' -PackageFamilyName 'Claude_pzs8sxrjxfjjc' -RepositorySubkeys $subkeys -WindowsAppsRoot '${fakeWinApps.replaceAll("'", "''")}'
if (-not $hit.HasPendingUpdate) { throw "Expected HasPendingUpdate=true" }
if ($hit.PendingVersion -ne '19.39161.0.0') { throw "Expected 19.39161.0.0, got $($hit.PendingVersion)" }
if (-not $hit.ActiveBroken) { throw "Expected ActiveBroken=true when old ion-dist.asar missing" }

# 已经是最新 19.39161.0.0 时不得误报有挂起更新（即便有 OtherVendor 99.0.0.0）
$none = Get-ClaudePendingMsixUpdate -ActiveVersion '19.39161.0.0' -ActiveLocation '${newPkg.replaceAll("'", "''")}' -PackageFamilyName 'Claude_pzs8sxrjxfjjc' -RepositorySubkeys $subkeys -WindowsAppsRoot '${fakeWinApps.replaceAll("'", "''")}'
if ($none.HasPendingUpdate) { throw "Should not report pending update when already latest" }

Write-Output 'PENDING_MSIX_DETECT_OK'
`;
    const res = runExtractedPs(["Get-FrontendBundleMode", "Test-FrontendBundleAvailable", "Get-ClaudePendingMsixUpdate"], psBody);
    assert.equal(res.status, 0, `挂起更新检测失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /PENDING_MSIX_DETECT_OK/);
  } finally {
    await rm(fakeWinApps, { recursive: true, force: true });
  }
});

test("权限所有权归还、服务先启后开桌面端与 taskkill 隔离错误偏好契约成立", async () => {
  const script = (await readFile(INSTALLER_PATH, "utf8")).replaceAll("\r\n", "\n");

  // 1. 确认内联 C# 包含 PrivilegeHelper 且按需开启 SeRestorePrivilege
  assert.match(script, /public static class PrivilegeHelper/);
  assert.match(script, /EnablePrivilege\("SeRestorePrivilege"\)/);

  // 2. 确认安装主流程执行顺序：先自愈挂起更新 -> 安装补丁 -> 开启防偷更 -> 归还所有权 -> 先启 CoworkVMService 再重启桌面端
  const idxSwitch = script.indexOf('switch ($Action) {');
  const switchBlock = script.slice(idxSwitch, idxSwitch + 400);
  assert.ok(
    switchBlock.indexOf("Resolve-ClaudePendingMsixUpdate") < switchBlock.indexOf("Invoke-PreInstallCleanup"),
    "install 分支必须先执行 Resolve-ClaudePendingMsixUpdate，防止挂起态在预清理阶段报错"
  );

  const installBody = script.slice(script.indexOf("function Install-WindowsLanguagePack"), script.indexOf("function Uninstall-WindowsLanguagePack"));
  const iLocale = installBody.indexOf("Set-ClaudeLocale");
  const iAuto = installBody.indexOf("Apply-ClaudeAutoUpdateProtection");
  const iOwner = installBody.indexOf("Restore-WindowsAppsOwnership");
  const iRestart = installBody.indexOf("Restart-Claude $claudePath -StartCoworkFirst");
  assert.ok(iLocale > 0 && iAuto > iLocale && iOwner > iAuto && iRestart > iOwner, "安装收尾顺序必须为：写语言 -> 防偷更 -> 归还所有权 -> 先启服务再启桌面端");

  // 3. 确认卸载流程还原自动更新策略并归还所有权（包括无补丁短路分支也还原防偷更策略）
  const uninstallBody = script.slice(script.indexOf("function Uninstall-WindowsLanguagePack"), script.indexOf("function Remove-LegacyFridaResident"));
  assert.match(uninstallBody, /Restore-ClaudeAutoUpdateProtection -ResourcesPath \$resourcesPath -QuietIfAbsent/);
  assert.match(uninstallBody, /Restore-ClaudeAutoUpdateProtection -ResourcesPath \$resourcesPath/);
  assert.match(uninstallBody, /Restore-WindowsAppsOwnership -ResourcesPath \$resourcesPath/);

  // 4. 确认 Restart-Claude 先启动 CoworkVMService 再通过 AppX 激活桌面端
  const restartBody = script.slice(script.indexOf("function Restart-Claude"), script.indexOf("function Install-WindowsLanguagePack"));
  assert.ok(
    restartBody.indexOf("Start-CoworkVMService") > restartBody.indexOf("Stop-ClaudeProcesses") &&
    restartBody.indexOf("Start-CoworkVMService") < restartBody.indexOf("shell:AppsFolder"),
    "Restart-Claude 必须在 Stop-ClaudeProcesses 之后、AppX 激活之前先启动 CoworkVMService"
  );

  // 5. 确认 taskkill 临时隔离了 ErrorActionPreference = 'Continue'
  const stopBody = script.slice(script.indexOf("function Stop-ClaudeProcessesGracefully"), script.indexOf("function Stop-ClaudeProcesses {"));
  assert.match(stopBody, /\$ErrorActionPreference = "Continue"[\s\S]{0,160}& taskkill \/PID/);
});

test("网页端执行器 Runner 默认不传 -KeepAutoUpdates（启用防偷更），勾选保留更新时直连与提权包装脚本均透传", async () => {
  const dir = await mkdtemp(join(tmpdir(), "claude-zh-runner-au-"));
  const calls = [];
  try {
    const runner = createRunner({
      platform: "win32",
      stateDir: dir,
      execute: async (command, args) => {
        calls.push({ command, args });
        return { code: 0, output: "ok" };
      },
      sleep: async () => {},
    });

    // 1. 默认安装：不得包含 -KeepAutoUpdates（即默认开启防偷更）
    runner.begin({ target: "claude", action: "install", language: "zh-CN", elevated: false });
    await runner.active.done;
    assert.equal(calls[0].args.includes("-KeepAutoUpdates"), false, "默认安装不应传 -KeepAutoUpdates");

    // 2. 显式保留官方自动更新（直连）：必须透传 -KeepAutoUpdates
    runner.begin({ target: "claude", action: "install", language: "zh-CN", elevated: false, keepAutoUpdates: true });
    await runner.active.done;
    assert.equal(calls[1].args.includes("-KeepAutoUpdates"), true, "显式 keepAutoUpdates=true 时直连必须透传 -KeepAutoUpdates");

    // 3. 显式保留官方自动更新（提权包装脚本）：driver 与 wrapper 均包含 KeepAutoUpdates
    runner.begin({ target: "claude", action: "install", language: "zh-CN", elevated: true, keepAutoUpdates: true });
    await runner.active.done;
    const driverCmd = calls[2].args.join(" ");
    assert.match(driverCmd, /-KeepAutoUpdates/, "提权外层驱动必须转发 -KeepAutoUpdates");

    // 4. 卸载与 Antigravity 不透传 -KeepAutoUpdates
    runner.begin({ target: "claude", action: "uninstall", language: "zh-CN", elevated: false, keepAutoUpdates: true });
    await runner.active.done;
    assert.equal(calls[3].args.includes("-KeepAutoUpdates"), false, "卸载不应透传 -KeepAutoUpdates");

    runner.begin({ target: "antigravity", action: "install", language: "zh-CN", elevated: false, keepAutoUpdates: true });
    await runner.active.done;
    assert.equal(calls[4].args.includes("-KeepAutoUpdates"), false, "Antigravity 不应透传 -KeepAutoUpdates");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("非管理员视图下 SYSTEM 服务仍在运行时 Stop-ClaudeProcessesGracefully 不得早退，必须调用停服并返回未停止", async (t) => {
  if (process.platform !== "win32") {
    t.skip("仅在 Windows 平台执行 PowerShell 停服状态机测试");
    return;
  }

  const psBody = `
$script:StopServiceCalls = 0
$script:SimServiceRunning = $true
$script:SimStopSucceeds = $false

function Write-Host { param([Parameter(ValueFromRemainingArguments=$true)]$Args) }
function Get-ClaudeDesktopProcesses { return @() }
function Get-ClaudeCoworkProcesses { return @() }
function Get-ClaudeAuxiliaryPackageProcesses { return @() }
function Test-IsAdministrator { return $false }
function Get-CoworkVMServiceStatus {
  $st = if ($script:SimServiceRunning) { 'Running' } else { 'Stopped' }
  return [ordered]@{ Available=$true; Found=$true; Status=$st; Running=$script:SimServiceRunning }
}
function Stop-CoworkVMService {
  $script:StopServiceCalls++
  if ($script:SimStopSucceeds) {
    $script:SimServiceRunning = $false
    return [ordered]@{ Found=$true; WasRunning=$true; Stopped=$true; AccessDenied=$false; Error='' }
  }
  return [ordered]@{ Found=$true; WasRunning=$true; Stopped=$false; AccessDenied=$true; Error='Access is denied' }
}

# 场景 1：桌面进程与普通视图进程数均为 0，但 CoworkVMService 仍在运行且无权限停止 -> 绝不能早退返回 $true
$r1 = Stop-ClaudeProcessesGracefully -TimeoutSeconds 1
if ($r1 -ne $false) { throw "Expected false when CoworkVMService still running, got $r1" }
if ($script:StopServiceCalls -lt 1) { throw "Expected Stop-CoworkVMService to be called, got $script:StopServiceCalls" }

# 场景 2：允许停止服务 -> 调用停服后服务停止 -> 返回 $true
$script:StopServiceCalls = 0
$script:SimServiceRunning = $true
$script:SimStopSucceeds = $true
$r2 = Stop-ClaudeProcessesGracefully -TimeoutSeconds 1
if ($r2 -ne $true) { throw "Expected true after CoworkVMService stopped, got $r2" }
if ($script:StopServiceCalls -lt 1) { throw "Expected Stop-CoworkVMService called in S2" }

Write-Output 'STOP_SERVICE_GUARD_OK'
`;

  const res = runExtractedPs(["Wait-ProcessesExit", "Stop-ClaudeProcessesGracefully"], psBody);
  assert.equal(res.status, 0, `停服状态机测试失败:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /STOP_SERVICE_GUARD_OK/);
});

test("挂起延迟更新自愈：非管理员停不了服务时抛出明确提权异常，管理员遇 0x80073D02 时带 -ForceApplicationShutdown 自动重试成功", async (t) => {
  if (process.platform !== "win32") {
    t.skip("仅在 Windows 平台执行 PowerShell 挂起更新自愈行为测试");
    return;
  }

  const psBody = `
$script:IsAdmin = $false
$script:SvcRunning = $true
$script:AddAppxCalls = 0
$script:StopCalls = 0
$script:SawForceShutdown = $false
$script:ActiveVerNow = '19.39161.1.0'

function Write-Host { param([Parameter(ValueFromRemainingArguments=$true)]$Args) }
function Test-IsAdministrator { return $script:IsAdmin }
function Get-ClaudeCoworkProcesses { return @() }
function Get-CoworkVMServiceStatus {
  $st = if ($script:SvcRunning) { 'Running' } else { 'Stopped' }
  return [ordered]@{ Available=$true; Found=$true; Status=$st; Running=$script:SvcRunning }
}
function Stop-ClaudeProcesses { $script:StopCalls++ }
function Get-ClaudePendingMsixUpdate {
  return [ordered]@{
    HasPendingUpdate = $true
    ActiveVersion = '19.39161.1.0'
    ActiveLocation = 'C:\\Fake\\Old'
    ActiveStatus = 'Ok'
    ActiveBroken = $true
    PendingVersion = '19.39161.4.0'
    PendingPackageFullName = 'Claude_19.39161.4.0_x64__pzs8sxrjxfjjc'
    PendingLocation = 'C:\\Fake\\New'
    PendingManifestPath = 'C:\\Fake\\New\\AppxManifest.xml'
  }
}
function Get-ClaudeAppxPackages {
  return @([pscustomobject]@{ Version = $script:ActiveVerNow })
}
function Add-AppxPackage {
  param([switch]$Register, [switch]$DisableDevelopmentMode, [switch]$ForceApplicationShutdown, [string]$Path, [string]$ErrorAction)
  $script:AddAppxCalls++
  if ($ForceApplicationShutdown.IsPresent) { $script:SawForceShutdown = $true }
  if ($script:AddAppxCalls -eq 1) {
    throw '部署失败，原因是 HRESULT: 0x80073D02, 无法安装程序包，原因是它修改的资源当前正在使用中。'
  }
  $script:ActiveVerNow = '19.39161.4.0'
}

# 场景 1：非管理员且服务仍在运行 -> 必须直接抛出含提权关键词的异常，不得盲目调用 Add-AppxPackage
$caught = ''
try {
  [void](Resolve-ClaudePendingMsixUpdate)
} catch {
  $caught = $_.Exception.Message
}
if ($caught -notmatch '管理员权限' -or $caught -notmatch 'CoworkVMService' -or $caught -notmatch '0x80073D02') {
  throw "S1 expected elevation error with keywords, got: $caught"
}
if ($script:AddAppxCalls -ne 0) {
  throw "S1 should not call Add-AppxPackage when non-admin cannot stop service, called $($script:AddAppxCalls)"
}

# 场景 2：管理员且首次撞 0x80073D02 -> 再次强停后自动带 -ForceApplicationShutdown 重试并切换成功
$script:IsAdmin = $true
$script:SvcRunning = $false
$script:StopCalls = 0
$script:AddAppxCalls = 0
$ok = Resolve-ClaudePendingMsixUpdate
if ($ok -ne $true) { throw "S2 expected true after retry, got $ok" }
if ($script:AddAppxCalls -ne 2) { throw "S2 expected 2 Add-AppxPackage attempts, got $($script:AddAppxCalls)" }
if ($script:StopCalls -lt 2) { throw "S2 expected Stop-ClaudeProcesses retry call, got $($script:StopCalls)" }
if (-not $script:SawForceShutdown) { throw "S2 expected -ForceApplicationShutdown on Add-AppxPackage" }

Write-Output 'PENDING_RESOLVE_BEHAVIOR_OK'
`;

  const res = runExtractedPs(["Resolve-ClaudePendingMsixUpdate"], psBody);
  assert.equal(res.status, 0, `挂起更新自愈测试失败:\n${res.stdout}\n${res.stderr}`);
  assert.match(res.stdout, /PENDING_RESOLVE_BEHAVIOR_OK/);
});

test("0 字节截断损坏的 app.asar 被准确判为 ActiveBroken，且卸载分支也先执行挂起更新自愈", async (t) => {
  const script = (await readFile(INSTALLER_PATH, "utf8")).replaceAll("\r\n", "\n");
  const idxSwitch = script.indexOf("switch ($Action) {");
  const switchBlock = script.slice(idxSwitch, idxSwitch + 500);
  assert.match(
    switchBlock,
    /"uninstall"\s*\{\s*\[void\]\(Resolve-ClaudePendingMsixUpdate\)\s*Uninstall-WindowsLanguagePack\s*\}/,
    "uninstall 分支必须先自愈挂起更新再执行卸载，避免旧包 0 字节损坏导致恢复卡死"
  );

  if (process.platform !== "win32") {
    t.skip("仅在 Windows 平台执行 0 字节损坏归档判定测试");
    return;
  }

  const fakeWinApps = await mkdtemp(join(tmpdir(), "claude-zh-zero-asar-"));
  try {
    const oldPkg = join(fakeWinApps, "Claude_19.39161.1.0_x64__pzs8sxrjxfjjc");
    const newPkg = join(fakeWinApps, "Claude_19.39161.4.0_x64__pzs8sxrjxfjjc");
    await mkdir(join(oldPkg, "app", "resources", "ion-dist", "assets"), { recursive: true });
    await mkdir(join(newPkg, "app", "resources"), { recursive: true });
    // 故意制造 app.asar 为 0 字节（同时给目录模式前端，测试仍能单靠 app.asar 0 字节识别 ActiveBroken）
    await writeFile(join(oldPkg, "app", "resources", "app.asar"), Buffer.alloc(0));
    await writeFile(join(oldPkg, "app", "resources", "ion-dist", "index.html"), "<html></html>", "utf8");
    await writeFile(join(newPkg, "AppxManifest.xml"), "<Package/>", "utf8");

    const psBody = `
function Resolve-FrontendAssetsDir { param([string]$r) return (Join-Path $r 'ion-dist\\assets') }
$hit = Get-ClaudePendingMsixUpdate -ActiveVersion '19.39161.1.0' -ActiveLocation '${oldPkg.replaceAll("'", "''")}' -PackageFamilyName 'Claude_pzs8sxrjxfjjc' -RepositorySubkeys @('Claude_19.39161.1.0_x64__pzs8sxrjxfjjc', 'Claude_19.39161.4.0_x64__pzs8sxrjxfjjc') -WindowsAppsRoot '${fakeWinApps.replaceAll("'", "''")}'
if (-not $hit.HasPendingUpdate -or $hit.PendingVersion -ne '19.39161.4.0') { throw "Expected pending 19.39161.4.0" }
if (-not $hit.ActiveBroken) { throw "Expected ActiveBroken=true for 0-byte app.asar" }
Write-Output 'ZERO_APP_ASAR_BROKEN_OK'
`;
    const res = runExtractedPs(["Get-FrontendBundleMode", "Test-FrontendBundleAvailable", "Get-ClaudePendingMsixUpdate"], psBody);
    assert.equal(res.status, 0, `0 字节损坏归档判定失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /ZERO_APP_ASAR_BROKEN_OK/);
  } finally {
    await rm(fakeWinApps, { recursive: true, force: true });
  }
});

test("单文件端与网页端同步具备 HKLM 挂起识别、服务探测前置提权、0 字节过滤与 0x80073D02 自动提权", async () => {
  const program = (await readFile(join(REPO_ROOT, "standalone", "Program.cs"), "utf8")).replaceAll("\r\n", "\n");
  const mainForm = (await readFile(join(REPO_ROOT, "standalone", "MainForm.cs"), "utf8")).replaceAll("\r\n", "\n");
  const appJs = (await readFile(join(REPO_ROOT, "lib", "app.js"), "utf8")).replaceAll("\r\n", "\n");
  const runnerJs = (await readFile(join(REPO_ROOT, "lib", "runner.mjs"), "utf8")).replaceAll("\r\n", "\n");

  // 1. Program.cs 必须读取 HKLM PackageRepository 识别延迟注册挂起包，且用 advapi32 查 CoworkVMService
  assert.match(program, /PackageRepository\\Packages/, "单文件端必须扫描 HKLM PackageRepository 识别延迟挂起新包");
  assert.match(program, /IsCoworkServiceRunning\(\)/, "单文件端必须具备 CoworkVMService 状态探测");
  assert.match(program, /QueryServiceStatus/, "单文件端必须通过低权限 SERVICE_QUERY_STATUS 探测系统服务");

  // 2. HasValidFrontendBundle 必须过滤 0 字节损坏 ion-dist.asar
  const bundleStart = program.indexOf("HasValidFrontendBundle(string resourcesDir)");
  const bundleBody = program.slice(bundleStart, bundleStart + 650);
  assert.match(bundleBody, /new FileInfo\(asarPath\)\.Length > 16/, "HasValidFrontendBundle 必须拒绝 0 字节或损坏的 ion-dist.asar");

  // 3. ShouldElevateUpfront 必须对挂起更新、0 字节损坏和运行中 CoworkVMService 前置 UAC 提权
  const upfrontStart = program.indexOf("ShouldElevateUpfront(string action");
  const upfrontBody = program.slice(upfrontStart, upfrontStart + 1600);
  assert.match(upfrontBody, /stab\.PendingUpdateVersion/, "存在挂起更新时必须前置提权");
  assert.match(upfrontBody, /stab\.ActiveArchiveBroken/, "核心归档 0 字节损坏时必须前置提权");
  assert.match(upfrontBody, /stab\.CoworkServiceRunning/, "商店版 CoworkVMService 运行中时必须前置提权");

  // 4. NeedsElevation 必须覆盖 0x80073D02 / 0x80070005 / CoworkVMService / 挂起更新 / 管理员权限
  const needsStart = program.indexOf("NeedsElevation(string output)");
  const needsEnd = program.indexOf("IsCurrentProcessElevated()", needsStart);
  const needsBody = program.slice(needsStart, needsEnd);
  for (const kw of ["0x80073D02", "0x80070005", "CoworkVMService", "挂起更新", "管理员权限"]) {
    assert.ok(needsBody.includes(kw), `NeedsElevation 必须识别提权信号关键词: ${kw}`);
  }

  // 5. MainForm.cs 取消勾选防偷更时必须二次确认提醒风险
  assert.match(mainForm, /blockAutoUpdate\.CheckedChanged/, "单文件界面取消防偷更时应触发风险确认");
  assert.match(mainForm, /取消防偷更保护风险提醒/, "单文件界面应明确告知商店版更新清零文件风险");

  // 6. 网页端 runner.mjs 与 app.js 同步探测挂起更新/服务并在遇 0x80073D02 或挂起态时引导提权
  assert.match(runnerJs, /PackageRepository\\\\Packages/, "网页端探测必须扫描 HKLM PackageRepository");
  assert.match(runnerJs, /CoworkVMService/, "网页端探测必须检查 CoworkVMService 状态");
  assert.match(appJs, /0x80073D02/, "网页端失败识别正则必须包含 0x80073D02");
  assert.match(appJs, /CoworkVMService/, "网页端失败识别正则必须包含 CoworkVMService");
  assert.match(appJs, /pendingUpdateVersion/, "网页端检测到挂起更新时必须给出提示并勾选提权");
});

test("网页端真实探测脚本在 Windows PowerShell 5.1 下零语法报错并返回合法结构", async (t) => {
  if (process.platform !== "win32") {
    t.skip("仅在 Windows 平台执行真实 PowerShell 5.1 探测验证");
    return;
  }
  const runner = createRunner();
  const det = await runner.detect();
  assert.equal(det.error, undefined, `detect() 不应返回解析错误: ${det.error}`);
  assert.equal(det.platform, "win32");
  assert.ok(det.targets && det.targets.claude && det.targets.antigravity, "detect() 必须返回 claude 与 antigravity 双目标结构");
  assert.equal(typeof det.targets.claude.coworkServiceRunning, "boolean", "必须返回 coworkServiceRunning 布尔状态");
  assert.equal(typeof det.targets.claude.pendingUpdateVersion, "string", "必须返回 pendingUpdateVersion 字符串");
});

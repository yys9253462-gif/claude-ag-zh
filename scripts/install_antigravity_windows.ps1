# Antigravity 桌面端简体中文补丁安装与还原脚本（纯 PowerShell，零 Python 依赖）
# 基于 MIMICTE/Antigravity-zh-CN (MIT) 的补丁逻辑与资源实现

param(
    [Parameter(Position = 0)]
    [ValidateSet("install", "uninstall")]
    [string]$Action = "install",

    [Parameter(Position = 1)]
    [string]$Language = "zh-CN",

    [string]$OriginalLocalAppData = "",
    [string]$AppDirOverride = "",
    [string]$StageLogPath = "",
    [switch]$SkipLaunch,
    [switch]$SkipProcessStop,
    [switch]$SelfTest
)

$ErrorActionPreference = "Stop"

function Disable-ConsoleQuickEdit {
    try {
        if ([Console]::IsInputRedirected) { return }
        if (-not ("ClaudeZh.ConsoleModeHelper" -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace ClaudeZh {
    public static class ConsoleModeHelper {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

        public static void DisableQuickEdit() {
            IntPtr handle = GetStdHandle(-10);
            if (handle == IntPtr.Zero || handle == new IntPtr(-1)) return;
            uint mode;
            if (!GetConsoleMode(handle, out mode)) return;
            mode &= ~0x0040u; // ENABLE_QUICK_EDIT_MODE
            mode |= 0x0080u;  // ENABLE_EXTENDED_FLAGS
            SetConsoleMode(handle, mode);
        }
    }
}
"@ -ErrorAction Stop | Out-Null
        }
        [ClaudeZh.ConsoleModeHelper]::DisableQuickEdit()
    } catch {}
}
Disable-ConsoleQuickEdit


try {
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
} catch {}

if (-not $StageLogPath -and $env:CLAUDE_ZH_STAGE_LOG) {
    $StageLogPath = $env:CLAUDE_ZH_STAGE_LOG
}

function Write-Host {
    param(
        [Parameter(Position = 0, ValueFromPipeline = $true)]
        [object]$Object = "",
        [System.ConsoleColor]$ForegroundColor,
        [System.ConsoleColor]$BackgroundColor,
        [switch]$NoNewline
    )
    process {
        $text = if ($null -eq $Object) { "" } else { [string]$Object }
        try {
            $params = @{ Object = $text }
            if ($PSBoundParameters.ContainsKey("ForegroundColor")) { $params.ForegroundColor = $ForegroundColor }
            if ($PSBoundParameters.ContainsKey("BackgroundColor")) { $params.BackgroundColor = $BackgroundColor }
            if ($NoNewline) { $params.NoNewline = $true }
            Microsoft.PowerShell.Utility\Write-Host @params
        } catch {
            # 输出通道彻底不可用时静默忽略，避免管道断开抛 0xE9 中断安装流程
        }
        if ($script:StageLogPath) {
            try {
                $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
                [System.IO.File]::AppendAllText($script:StageLogPath, $text + "`r`n", $utf8NoBom)
            } catch {}
        }
    }
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$AntigravityResDir = Join-Path $RepoRoot "resources\antigravity"
$DomTranslatorPath = Join-Path $AntigravityResDir "dom-translator.js"
$MenuTranslatorPath = Join-Path $AntigravityResDir "menu-translator.js"
$SwarmTranslatorPath = Join-Path $AntigravityResDir "swarm-translator.js"
$SwarmHookPath = Join-Path $AntigravityResDir "swarm-redirects-hook.js"

if ($Language -ne "zh-CN") {
    Write-Host "[错误] Antigravity 汉化当前仅支持简体中文（zh-CN），不支持: $Language" -ForegroundColor Red
    exit 1
}

function Resolve-AntigravityAppDir {
    if ($AppDirOverride) {
        return $AppDirOverride
    }
    $localApp = if ($OriginalLocalAppData) { $OriginalLocalAppData } else { $env:LOCALAPPDATA }
    if (-not $localApp) {
        return ""
    }
    return (Join-Path $localApp "Programs\antigravity")
}

$AppDir = Resolve-AntigravityAppDir
$ResourcesDir = if ($AppDir) { Join-Path $AppDir "resources" } else { "" }
$AsarPath = if ($ResourcesDir) { Join-Path $ResourcesDir "app.asar" } else { "" }
$DisabledAsarPath = if ($AsarPath) { "$AsarPath.disabled" } else { "" }
$LanguageServerPath = if ($ResourcesDir) { Join-Path $ResourcesDir "bin\language_server.exe" } else { "" }
$LanguageServerOrigPath = if ($LanguageServerPath) { "$LanguageServerPath.orig" } else { "" }
$UnpackedAppDir = if ($ResourcesDir) { Join-Path $ResourcesDir "app" } else { "" }
$ExePath = if ($AppDir) { Join-Path $AppDir "Antigravity.exe" } else { "" }

function Invoke-WithTargetMutex {
    param([scriptblock]$Body)

    $normalizedTarget = if ($AppDir) { [System.IO.Path]::GetFullPath($AppDir).ToLowerInvariant() } else { "default" }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($normalizedTarget))
    } finally {
        $sha.Dispose()
    }
    $suffix = [System.BitConverter]::ToString($hashBytes, 0, 8).Replace("-", "")
    $mutexName = "Local\ClaudeZh-Antigravity-$suffix"
    $mutex = New-Object System.Threading.Mutex($false, $mutexName)
    $acquired = $false
    try {
        try {
            $acquired = $mutex.WaitOne(0)
        } catch [System.Threading.AbandonedMutexException] {
            $acquired = $true
        }
        if (-not $acquired) {
            throw "另一个 Antigravity 中文补丁任务正在运行，请等待其完成后再试。"
        }
        & $Body
    } finally {
        if ($acquired) {
            try { $mutex.ReleaseMutex() } catch {}
        }
        $mutex.Dispose()
    }
}

function Get-AntigravityStatus {
    $installed = $false
    $patched = $false
    $version = ""

    if ($ExePath -and (Test-Path -LiteralPath $ExePath)) {
        $installed = $true
        try {
            $verInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($ExePath)
            if ($verInfo.ProductVersion) { $version = $verInfo.ProductVersion }
            elseif ($verInfo.FileVersion) { $version = $verInfo.FileVersion }
        } catch {}
    } elseif ($AsarPath -and ((Test-Path -LiteralPath $AsarPath) -or (Test-Path -LiteralPath $DisabledAsarPath))) {
        $installed = $true
    }

    if ($DisabledAsarPath -and (Test-Path -LiteralPath $DisabledAsarPath) -and $UnpackedAppDir -and (Test-Path -LiteralPath $UnpackedAppDir)) {
        $patched = $true
    }

    return [pscustomobject]@{
        installed = $installed
        patched = $patched
        version = $version
        appDir = $AppDir
        asarExists = [bool]($AsarPath -and (Test-Path -LiteralPath $AsarPath))
        disabledAsarExists = [bool]($DisabledAsarPath -and (Test-Path -LiteralPath $DisabledAsarPath))
        unpackedExists = [bool]($UnpackedAppDir -and (Test-Path -LiteralPath $UnpackedAppDir))
    }
}

function Invoke-SelfTest {
    Write-Host "[自检] 模式: 只读自检（不关闭 Antigravity，不写入任何文件）"
    if (-not (Test-Path -LiteralPath $DomTranslatorPath)) {
        Write-Host "[错误] 缺少内嵌资源: $DomTranslatorPath" -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Path -LiteralPath $MenuTranslatorPath)) {
        Write-Host "[错误] 缺少内嵌资源: $MenuTranslatorPath" -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Path -LiteralPath $SwarmTranslatorPath)) {
        Write-Host "[错误] 缺少内嵌资源: $SwarmTranslatorPath" -ForegroundColor Red
        exit 1
    }
    if (-not (Test-Path -LiteralPath $SwarmHookPath)) {
        Write-Host "[错误] 缺少内嵌资源: $SwarmHookPath" -ForegroundColor Red
        exit 1
    }
    $st = Get-AntigravityStatus
    Write-Host "[自检] 动作: $Action | 语言: $Language"
    Write-Host "[自检] 目标目录: $($st.appDir)"
    Write-Host "[自检] 已安装: $($st.installed) | 已汉化: $($st.patched) | 版本: $($st.version)"
    Write-Host "[自检] 资源文件就绪，只读自检通过。"
    exit 0
}

if ($SelfTest) {
    Invoke-SelfTest
}

function Stop-AntigravityLanguageServer {
    if ($SkipProcessStop -or $AppDirOverride -or -not $LanguageServerPath -or -not (Test-Path -LiteralPath $LanguageServerPath)) {
        return
    }
    $lsNorm = [System.IO.Path]::GetFullPath($LanguageServerPath)
    $findOwnLs = {
        @(Get-Process -Name "language_server" -ErrorAction SilentlyContinue | Where-Object {
            try { $_.Path -and [string]::Equals([System.IO.Path]::GetFullPath($_.Path), $lsNorm, [System.StringComparison]::OrdinalIgnoreCase) } catch { $false }
        })
    }
    $lsWait = (Get-Date).AddSeconds(3)
    while ((Get-Date) -lt $lsWait) {
        if ((& $findOwnLs).Count -eq 0) { return }
        Start-Sleep -Milliseconds 150
    }
    $lsRem = & $findOwnLs
    foreach ($lp in $lsRem) {
        try { Stop-Process -Id $lp.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
    if ($lsRem.Count -gt 0) { Start-Sleep -Milliseconds 300 }
}

function Stop-AntigravityProcesses {
    if ($SkipProcessStop -or $AppDirOverride) {
        Write-Host "[跳过] 沙箱或指定跳过模式，不关闭本机 Antigravity 进程。"
        return
    }
    $procs = @(Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
        Stop-AntigravityLanguageServer
        return
    }
    Write-Host "[执行] 正在关闭运行中的 Antigravity 进程（共 $($procs.Count) 个）..."
    foreach ($p in $procs) {
        try {
            if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
                $null = $p.CloseMainWindow()
            }
        } catch {}
    }

    $deadline = (Get-Date).AddSeconds(4)
    while ((Get-Date) -lt $deadline) {
        $alive = @(Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue)
        if ($alive.Count -eq 0) { Stop-AntigravityLanguageServer; return }
        Start-Sleep -Milliseconds 150
    }

    $remaining = @(Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue)
    foreach ($p in $remaining) {
        try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
    }

    $killDeadline = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $killDeadline) {
        $alive = @(Get-Process -Name "Antigravity" -ErrorAction SilentlyContinue)
        if ($alive.Count -eq 0) { Stop-AntigravityLanguageServer; return }
        Start-Sleep -Milliseconds 150
    }
    throw "无法完全关闭 Antigravity.exe，请手动完全退出后重试。"
}

function ConvertTo-LongPath {
    param([string]$Path)
    if (-not $Path) { return $Path }
    $normalized = $Path.Replace('/', '\')
    if ($normalized.StartsWith('\\?\')) { return $normalized }
    if ($normalized.StartsWith('\\')) { return '\\?\UNC\' + $normalized.Substring(2) }
    return '\\?\' + $normalized
}

function Remove-DirectorySafe {
    param([string]$DirPath)
    if (-not $DirPath) { return }
    $lp = ConvertTo-LongPath $DirPath
    if (-not [System.IO.Directory]::Exists($lp)) { return }
    try {
        [System.IO.Directory]::Delete($lp, $true)
        return
    } catch {}
    # 清除潜在只读属性后重试，兜底超长路径目录删除
    try {
        foreach ($f in [System.IO.Directory]::EnumerateFiles($lp, '*', [System.IO.SearchOption]::AllDirectories)) {
            try { [System.IO.File]::SetAttributes($f, [System.IO.FileAttributes]::Normal) } catch {}
        }
        [System.IO.Directory]::Delete($lp, $true)
        return
    } catch {}
    Remove-Item -LiteralPath $DirPath -Recurse -Force
}

function Expand-AsarNode {
    param(
        [System.IO.Stream]$Stream,
        [long]$BaseOffset,
        [object]$Node,
        [string]$DestRoot,
        [string]$ArchivePath,
        [string]$RelativePrefix,
        [byte[]]$Buffer
    )
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $currentDir = if ($RelativePrefix) { $DestRoot + $sep + $RelativePrefix } else { $DestRoot }
    $currentDirLong = ConvertTo-LongPath $currentDir
    if (-not [System.IO.Directory]::Exists($currentDirLong)) {
        $null = [System.IO.Directory]::CreateDirectory($currentDirLong)
    }
    $rootPrefix = $DestRoot + $sep
    foreach ($prop in $Node.PSObject.Properties) {
        $name = [string]$prop.Name
        if (-not $name -or $name -in @(".", "..") -or $name.IndexOfAny([char[]]@('/', '\')) -ge 0) {
            throw "ASAR 包含不安全条目名称: $name"
        }
        $relative = if ($RelativePrefix) { $RelativePrefix + $sep + $name } else { $name }
        # 每个路径段已严格拦截 . / .. / 分隔符，直接拼接既杜绝越界又绕开 .NET 4.x GetFullPath 的 260 字符上限
        $targetPath = $DestRoot + $sep + $relative
        if (-not $targetPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "ASAR 条目路径越界: $relative"
        }
        $targetLong = ConvertTo-LongPath $targetPath

        $info = $prop.Value
        if ($null -ne $info.PSObject.Properties["files"]) {
            Expand-AsarNode -Stream $Stream -BaseOffset $BaseOffset -Node $info.files -DestRoot $DestRoot -ArchivePath $ArchivePath -RelativePrefix $relative -Buffer $Buffer
            continue
        }
        if ($null -ne $info.PSObject.Properties["link"]) {
            throw "ASAR 包含不支持的符号链接条目: $relative"
        }

        $parentLong = ConvertTo-LongPath $currentDir
        if (-not [System.IO.Directory]::Exists($parentLong)) {
            $null = [System.IO.Directory]::CreateDirectory($parentLong)
        }

        if ($null -ne $info.PSObject.Properties["unpacked"] -and [bool]$info.unpacked) {
            $unpackedRoot = [System.IO.Path]::GetFullPath(($ArchivePath + ".unpacked")).TrimEnd('\', '/')
            if (-not [System.IO.Directory]::Exists((ConvertTo-LongPath $unpackedRoot))) {
                $fallbackUnpacked = Join-Path (Split-Path -Parent $ArchivePath) "app.asar.unpacked"
                if ([System.IO.Directory]::Exists((ConvertTo-LongPath $fallbackUnpacked))) {
                    $unpackedRoot = [System.IO.Path]::GetFullPath($fallbackUnpacked).TrimEnd('\', '/')
                }
            }
            $unpackedSource = $unpackedRoot + $sep + $relative
            if (-not $unpackedSource.StartsWith($unpackedRoot + $sep, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "ASAR unpacked 路径越界: $relative"
            }
            $unpackedSourceLong = ConvertTo-LongPath $unpackedSource
            if (-not [System.IO.File]::Exists($unpackedSourceLong)) {
                throw "缺少 ASAR unpacked 外部文件: $unpackedSource"
            }
            [System.IO.File]::Copy($unpackedSourceLong, $targetLong, $true)
            continue
        }

        if ($null -ne $info.PSObject.Properties["offset"]) {
            $offset = [int64]$info.offset
            $size = [int64]$info.size
            if ($offset -lt 0 -or $size -lt 0 -or ($BaseOffset + $offset + $size) -gt $Stream.Length) {
                throw "ASAR 条目数据边界无效: $relative (offset=$offset, size=$size, stream=$($Stream.Length))"
            }
            $Stream.Position = $BaseOffset + $offset
            $outStream = [System.IO.File]::Open($targetLong, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $remaining = $size
                while ($remaining -gt 0) {
                    $chunk = [int][Math]::Min([int64]$Buffer.Length, $remaining)
                    $read = $Stream.Read($Buffer, 0, $chunk)
                    if ($read -le 0) {
                        throw "ASAR 条目内容提前结束: $relative"
                    }
                    $outStream.Write($Buffer, 0, $read)
                    $remaining -= $read
                }
            } finally {
                $outStream.Dispose()
            }
        }
    }
}

function Expand-AsarArchive {
    param(
        [string]$ArchivePath,
        [string]$DestDir
    )
    $fullDest = [System.IO.Path]::GetFullPath($DestDir).TrimEnd('\', '/')
    $fs = [System.IO.File]::Open($ArchivePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    $reader = [System.IO.BinaryReader]::new($fs)
    try {
        if ($fs.Length -lt 16) {
            throw "ASAR 文件体积异常 ($($fs.Length) bytes)"
        }
        $magic = $reader.ReadUInt32()
        $size = $reader.ReadUInt32()
        $u1 = $reader.ReadUInt32()
        $headerSize = $reader.ReadUInt32()
        $baseOffset = [int64]8 + [int64]$size
        if ($magic -ne 4 -or $headerSize -le 0 -or $baseOffset -gt $fs.Length -or (16 + [int64]$headerSize) -gt $baseOffset) {
            throw "ASAR 文件头格式异常 (magic=$magic, headerSize=$headerSize, size=$size)"
        }
        $headerBytes = $reader.ReadBytes([int]$headerSize)
        if ($headerBytes.Length -ne [int]$headerSize) {
            throw "ASAR 文件头读取不完整"
        }
        $headerJson = [System.Text.Encoding]::UTF8.GetString($headerBytes)
        $header = $headerJson | ConvertFrom-Json
        if ($null -ne $header.files) {
            $copyBuffer = [byte[]]::new(262144)
            Expand-AsarNode -Stream $fs -BaseOffset $baseOffset -Node $header.files -DestRoot $fullDest -ArchivePath $ArchivePath -RelativePrefix "" -Buffer $copyBuffer
        }
    } finally {
        $reader.Dispose()
        $fs.Dispose()
    }
}

function Add-IdempotentInjection {
    param(
        [string]$FilePath,
        [string]$PayloadContent,
        [string]$Marker,
        [string]$Label
    )
    if (-not (Test-Path -LiteralPath $FilePath)) {
        Write-Host "[警告] 未找到文件 $(Split-Path -Leaf $FilePath)，已跳过注入 $Label。"
        return
    }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $existing = [System.IO.File]::ReadAllText($FilePath, $utf8NoBom)
    $idx = $existing.IndexOf("// " + $Marker, [System.StringComparison]::Ordinal)
    if ($idx -lt 0) {
        $idx = $existing.IndexOf($Marker, [System.StringComparison]::Ordinal)
    }
    if ($idx -ge 0) {
        Write-Host "[状态] 发现已存在的 $Label，正在热更新词典..."
        $prefix = $existing.Substring(0, $idx).TrimEnd()
        $updated = $prefix + "`n" + $PayloadContent.Trim() + "`n"
        [System.IO.File]::WriteAllText($FilePath, $updated, $utf8NoBom)
        Write-Host "[成功] 词典热更新完成：$Label ($(Split-Path -Leaf $FilePath))"
        return
    }
    $appended = $existing.TrimEnd() + "`n`n" + $PayloadContent.Trim() + "`n"
    [System.IO.File]::WriteAllText($FilePath, $appended, $utf8NoBom)
    Write-Host "[成功] 注入完成：$Label ($(Split-Path -Leaf $FilePath))"
}

function Update-TextExact {
    param(
        [string]$FilePath,
        [string]$Target,
        [string]$Replacement
    )
    if (-not (Test-Path -LiteralPath $FilePath)) {
        return
    }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $content = [System.IO.File]::ReadAllText($FilePath, $utf8NoBom)
    if ($content.Contains($Replacement)) {
        Write-Host "[跳过] 目标已替换 ($(Split-Path -Leaf $FilePath))"
        return
    }
    if ($content.Contains($Target)) {
        $updated = $content.Replace($Target, $Replacement)
        [System.IO.File]::WriteAllText($FilePath, $updated, $utf8NoBom)
        Write-Host "[成功] 执行目标替换 ($(Split-Path -Leaf $FilePath))"
    }
}

function Start-AntigravityIfAllowed {
    if ($SkipLaunch) {
        Write-Host "[跳过] 已指定 -SkipLaunch，不自动启动 Antigravity。"
        return
    }
    if ($ExePath -and (Test-Path -LiteralPath $ExePath)) {
        Write-Host "[执行] 正在启动 Antigravity..."
        Start-Process -FilePath $ExePath | Out-Null
    }
}

function Update-LanguageServerChineseTitles {
    if (-not $LanguageServerPath -or -not (Test-Path -LiteralPath $LanguageServerPath)) {
        return
    }

    if (-not ("AntigravityZh.BinaryPromptPatcher" -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Text;

namespace AntigravityZh {
    public static class BinaryPromptPatcher {
        private static int FindBytes(byte[] haystack, byte[] needle, int start) {
            if (needle == null || needle.Length == 0 || haystack == null || start + needle.Length > haystack.Length) {
                return -1;
            }
            byte first = needle[0];
            int limit = haystack.Length - needle.Length;
            for (int i = start; i <= limit; ) {
                int pos = Array.IndexOf(haystack, first, i, limit - i + 1);
                if (pos < 0) return -1;
                bool match = true;
                for (int j = 1; j < needle.Length; j++) {
                    if (haystack[pos + j] != needle[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) return pos;
                i = pos + 1;
            }
            return -1;
        }

        public static string PatchInPlace(string targetPath, string origBackupPath, string[] oldPrompts, string[] newPrompts) {
            if (oldPrompts.Length != newPrompts.Length) {
                throw new ArgumentException("Prompt array length mismatch");
            }
            byte[] data = File.ReadAllBytes(targetPath);
            int patched = 0;
            int already = 0;

            for (int k = 0; k < oldPrompts.Length; k++) {
                byte[] oldBytes = Encoding.UTF8.GetBytes(oldPrompts[k]);
                byte[] newBytes = Encoding.UTF8.GetBytes(newPrompts[k]);
                if (oldBytes.Length != newBytes.Length) {
                    throw new InvalidOperationException("Replacement prompt byte length must exactly match original.");
                }
                int idx = FindBytes(data, oldBytes, 0);
                if (idx >= 0) {
                    Buffer.BlockCopy(newBytes, 0, data, idx, newBytes.Length);
                    patched++;
                } else if (FindBytes(data, newBytes, 0) >= 0) {
                    already++;
                }
            }

            if (patched == 0) {
                return already > 0 ? ("ALREADY:" + already) : "NOT_FOUND:0";
            }

            // 发现新的原始英文提示词时刷新原厂备份（防止官方升级后旧备份覆盖新版）
            File.Copy(targetPath, origBackupPath, true);
            string tmpPath = targetPath + ".zh-tmp-" + Guid.NewGuid().ToString("N");
            try {
                File.WriteAllBytes(tmpPath, data);
                File.Copy(tmpPath, targetPath, true);
            } finally {
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch {}
            }
            return "PATCHED:" + patched;
        }
    }
}
"@ -ErrorAction Stop
    }

    $oldPrompts = @(
        "Respond with ONLY a short conversation title (3-5 words, title-cased, no prefix) describing the USER's intent.",
        "Reply with only a plain 3 to 6 word title in sentence case, with no quotes or trailing period, naming what the USER worked on; use the replies only as context. For example: Fixing the login redirect bug, or Planning the websocket rollout."
    )
    $newPrompts = @(
        "Respond ONLY with a concise Simplified Chinese title (4-14 chars, no prefix) describing the USER's intent.    ",
        "Reply with only a plain 4 to 14 char Simplified Chinese title, no quotes or trailing period, naming what the USER worked on; use the replies only as context. For example: 修复登录跳转缺陷，或规划长连接升级。             "
    )

    try {
        $res = [AntigravityZh.BinaryPromptPatcher]::PatchInPlace($LanguageServerPath, $LanguageServerOrigPath, $oldPrompts, $newPrompts)
        if ($res.StartsWith("PATCHED:")) {
            $cnt = $res.Substring(8)
            Write-Host "[成功] 已完成语言服务器对话标题中文化原位修补（$cnt 处提示词，原厂备份已保留为 language_server.exe.orig）。"
        } elseif ($res.StartsWith("ALREADY:")) {
            Write-Host "[跳过] 语言服务器对话标题提示词已是简体中文版本。"
        } else {
            Write-Host "[提示] 当前版本 language_server.exe 未匹配到已知英文标题提示词，已自动跳过。"
        }
    } catch [System.IO.IOException] {
        Write-Host "[提示] language_server.exe 当前被运行中进程占用，已跳过对话标题修补（完全关闭 Antigravity 后重跑即可生效）：$($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function Invoke-AntigravityInstall {
    if (-not (Test-Path -LiteralPath $DomTranslatorPath) -or -not (Test-Path -LiteralPath $MenuTranslatorPath) -or -not (Test-Path -LiteralPath $SwarmTranslatorPath) -or -not (Test-Path -LiteralPath $SwarmHookPath)) {
        throw "缺少 Antigravity 汉化资源文件：$AntigravityResDir"
    }
    if (-not $ResourcesDir -or -not (Test-Path -LiteralPath $ResourcesDir)) {
        throw "未检测到 Antigravity 安装目录：$AppDir"
    }

    Invoke-WithTargetMutex {
        Stop-AntigravityProcesses

        $isFreshInstall = (Test-Path -LiteralPath $AsarPath) -and (-not (Test-Path -LiteralPath $DisabledAsarPath))
        if ($isFreshInstall -and (Test-Path -LiteralPath $UnpackedAppDir)) {
            Write-Host "[状态] 检测到客户端可能已更新，正在清理旧的解包缓存..."
            Remove-DirectorySafe -DirPath $UnpackedAppDir
        }

        if (-not (Test-Path -LiteralPath $UnpackedAppDir)) {
            $sourceAsar = if (Test-Path -LiteralPath $AsarPath) { $AsarPath } elseif (Test-Path -LiteralPath $DisabledAsarPath) { $DisabledAsarPath } else { "" }
            if (-not $sourceAsar) {
                throw "未找到 app.asar：$AsarPath"
            }
            Write-Host "[执行] 正在解包 app.asar 核心文件（纯 PowerShell 流式安全解析器）..."
            $tempUnpacked = "$UnpackedAppDir._" + [guid]::NewGuid().ToString("N").Substring(0, 8)
            try {
                Expand-AsarArchive -ArchivePath $sourceAsar -DestDir $tempUnpacked
                [System.IO.Directory]::Move((ConvertTo-LongPath $tempUnpacked), (ConvertTo-LongPath $UnpackedAppDir))
            } finally {
                if ([System.IO.Directory]::Exists((ConvertTo-LongPath $tempUnpacked))) {
                    try { Remove-DirectorySafe -DirPath $tempUnpacked } catch {}
                }
            }
            Write-Host "[完成] app.asar 解包完成。"
        } else {
            Write-Host "[状态] 发现已解包工作目录：$UnpackedAppDir"
        }

        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        $domJs = [System.IO.File]::ReadAllText($DomTranslatorPath, $utf8NoBom)
        $menuJs = [System.IO.File]::ReadAllText($MenuTranslatorPath, $utf8NoBom)
        $swarmJs = [System.IO.File]::ReadAllText($SwarmTranslatorPath, $utf8NoBom)
        $swarmHookJs = [System.IO.File]::ReadAllText($SwarmHookPath, $utf8NoBom)

        $preloadPath = Join-Path $UnpackedAppDir "dist\preload.js"
        $menuPath = Join-Path $UnpackedAppDir "dist\menu.js"
        $redirectsPath = Join-Path $UnpackedAppDir "dist\redirects.js"
        $swarmTargetPath = Join-Path $UnpackedAppDir "dist\swarm-translator.js"
        $trayPath = Join-Path $UnpackedAppDir "dist\tray.js"
        $loadingPath = Join-Path $UnpackedAppDir "dist\loadingOverlay.js"
        $windowControlsPath = Join-Path $UnpackedAppDir "dist\customWindowControls.js"

        Add-IdempotentInjection -FilePath $preloadPath -PayloadContent $domJs -Marker "Antigravity Chinese Localization Engine" -Label "Web UI Injection"
        Add-IdempotentInjection -FilePath $menuPath -PayloadContent $menuJs -Marker "Antigravity Chinese Localization Engine - Menu" -Label "Menu Translator Injection"
        if (Test-Path -LiteralPath $redirectsPath) {
            [System.IO.File]::WriteAllText($swarmTargetPath, $swarmJs, $utf8NoBom)
            Add-IdempotentInjection -FilePath $redirectsPath -PayloadContent $swarmHookJs -Marker "Antigravity Chinese Localization Engine - Swarm" -Label "Swarm Sidecar Injection"
        } else {
            Write-Host "[提示] 当前版本未包含 dist\redirects.js，已跳过蜂群边车注入。"
        }

        Update-TextExact -FilePath $trayPath -Target "'Show Antigravity'" -Replacement "'显示 Antigravity'"
        Update-TextExact -FilePath $trayPath -Target "'Quit'" -Replacement "'退出'"
        Update-TextExact -FilePath $loadingPath -Target ">Loading Antigravity<" -Replacement ">正在加载 Antigravity<"
        Update-TextExact -FilePath $loadingPath -Target "minimize: 'Minimize'" -Replacement "minimize: '最小化'"
        Update-TextExact -FilePath $loadingPath -Target "maximize: 'Maximize'" -Replacement "maximize: '最大化'"
        Update-TextExact -FilePath $loadingPath -Target "close: 'Close'" -Replacement "close: '关闭'"
        # v2.41+ 窗口控制按钮已抽离至独立模块 dist\customWindowControls.js（同步兼容新旧版本）
        Update-TextExact -FilePath $windowControlsPath -Target "minimize: 'Minimize'" -Replacement "minimize: '最小化'"
        Update-TextExact -FilePath $windowControlsPath -Target "maximize: 'Maximize'" -Replacement "maximize: '最大化'"
        Update-TextExact -FilePath $windowControlsPath -Target "close: 'Close'" -Replacement "close: '关闭'"
        Update-LanguageServerChineseTitles

        if (Test-Path -LiteralPath $AsarPath) {
            Write-Host "[执行] 正在禁用官方 app.asar，以强制读取汉化目录..."
            if (Test-Path -LiteralPath $DisabledAsarPath) {
                Remove-Item -LiteralPath $DisabledAsarPath -Force
            }
            Move-Item -LiteralPath $AsarPath -Destination $DisabledAsarPath -Force
            Write-Host "[成功] app.asar -> app.asar.disabled"
        }

        Write-Host "[完成] Antigravity 简体中文补丁注入成功！"
        Start-AntigravityIfAllowed
    }
}

function Invoke-AntigravityUninstall {
    if (-not $ResourcesDir -or -not (Test-Path -LiteralPath $ResourcesDir)) {
        throw "未检测到 Antigravity 安装目录：$AppDir"
    }

    Invoke-WithTargetMutex {
        $hasDisabled = Test-Path -LiteralPath $DisabledAsarPath
        $hasUnpacked = Test-Path -LiteralPath $UnpackedAppDir
        $hasLsBackup = $LanguageServerOrigPath -and (Test-Path -LiteralPath $LanguageServerOrigPath)
        if (-not $hasDisabled -and -not $hasUnpacked -and -not $hasLsBackup) {
            Write-Host "[状态] 未发现已禁用的 app.asar.disabled、解包残留或语言服务器备份，Antigravity 已是官方原版状态，无需恢复。"
            return
        }

        Stop-AntigravityProcesses

        if ($hasLsBackup) {
            Write-Host "[执行] 正在无损恢复原厂签名 language_server.exe..."
            if (Test-Path -LiteralPath $LanguageServerPath) {
                Remove-Item -LiteralPath $LanguageServerPath -Force
            }
            Move-Item -LiteralPath $LanguageServerOrigPath -Destination $LanguageServerPath -Force
            Write-Host "[成功] 已恢复原厂 language_server.exe。"
        }

        if ($hasDisabled) {
            Write-Host "[执行] 正在恢复官方 app.asar..."
            if (Test-Path -LiteralPath $AsarPath) {
                Remove-Item -LiteralPath $AsarPath -Force
            }
            Move-Item -LiteralPath $DisabledAsarPath -Destination $AsarPath -Force
            if (Test-Path -LiteralPath $UnpackedAppDir) {
                Remove-DirectorySafe -DirPath $UnpackedAppDir
            }
            Write-Host "[完成] 已无损恢复 Antigravity 官方原版文件。"
            Start-AntigravityIfAllowed
            return
        }

        if ($hasUnpacked) {
            Write-Host "[执行] 正在清理残留解包目录：$UnpackedAppDir"
            Remove-DirectorySafe -DirPath $UnpackedAppDir
            Write-Host "[完成] 已清理汉化残留，当前为原版状态。"
        } elseif ($hasLsBackup) {
            Write-Host "[完成] 已恢复官方语言服务器原版文件。"
        }
    }
}

try {
    switch ($Action) {
        "install" { Invoke-AntigravityInstall }
        "uninstall" { Invoke-AntigravityUninstall }
    }
    exit 0
} catch {
    Write-Host "[错误] $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}

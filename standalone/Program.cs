using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace ClaudeZhStandalone;

public sealed record InstallResult(int ExitCode, string Output, string LogPath, bool Elevated);

public static class Installer
{
    private static readonly object PayloadSync = new();
    private static string? cachedPayloadRoot;

    internal static bool UseEmbeddedOnlyForSelfTest { get; set; }

    public static string PayloadRoot => EnsurePayload();

    public static void ResetPayloadCache()
    {
        lock (PayloadSync)
        {
            cachedPayloadRoot = null;
        }
    }

    /// <summary>
    /// 解析当前生效载荷目录：普通模式优先启用已通过 SHA-256 校验且版本高于内嵌版的热更新目录，
    /// 否则回退释放内嵌语言包并采用临时目录原子切换避免并发半残状态。
    /// </summary>
    private static string EnsurePayload()
    {
        lock (PayloadSync)
        {
            if (cachedPayloadRoot is not null && File.Exists(Path.Combine(cachedPayloadRoot, ".complete")))
            {
                return cachedPayloadRoot;
            }

            if (!UseEmbeddedOnlyForSelfTest && Updater.TryResolveActiveHotPayload(out var hotRoot, out _))
            {
                cachedPayloadRoot = hotRoot;
                return hotRoot;
            }

            using var resource = typeof(Installer).Assembly.GetManifestResourceStream("ClaudeZhStandalone.payload.zip")
                ?? throw new FileNotFoundException("EXE 内嵌语言包缺失");

            using var buffer = new MemoryStream();
            resource.CopyTo(buffer);
            var bytes = buffer.ToArray();
            var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant()[..16];

            var baseDir = Path.Combine(Path.GetTempPath(), "ClaudeDesktop-ZH-CN");
            Directory.CreateDirectory(baseDir);
            var root = Path.Combine(baseDir, "payload-" + hash);
            var marker = Path.Combine(root, ".complete");

            if (!File.Exists(marker))
            {
                var staging = Path.Combine(baseDir, $"payload-{hash}.tmp-{Guid.NewGuid():N}");
                try
                {
                    Directory.CreateDirectory(staging);
                    using (var archive = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read))
                    {
                        archive.ExtractToDirectory(staging, true);
                    }
                    File.WriteAllText(Path.Combine(staging, ".complete"), hash);

                    if (Directory.Exists(root) && !File.Exists(marker))
                    {
                        try { Directory.Delete(root, true); } catch { }
                    }
                    if (!Directory.Exists(root))
                    {
                        Directory.Move(staging, root);
                    }
                }
                finally
                {
                    try { if (Directory.Exists(staging)) Directory.Delete(staging, true); } catch { }
                }
            }

            // 清理过期版本的 payload-* 目录，避免长期升级堆积磁盘空间
            try
            {
                foreach (var dir in Directory.EnumerateDirectories(baseDir, "payload-*"))
                {
                    if (!string.Equals(Path.GetFullPath(dir), Path.GetFullPath(root), StringComparison.OrdinalIgnoreCase) &&
                        !dir.Contains(".tmp-", StringComparison.OrdinalIgnoreCase))
                    {
                        try { Directory.Delete(dir, true); } catch { }
                    }
                }
            }
            catch { }

            cachedPayloadRoot = root;
            return root;
        }
    }

    public static string DetectVersion()
    {
        try
        {
            using var localUninst = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Uninstall\AnthropicClaude");
            var ver = localUninst?.GetValue("DisplayVersion")?.ToString();
            if (!string.IsNullOrWhiteSpace(ver)) return ver;

            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Claude");
            return key?.GetValue("DisplayVersion")?.ToString() ?? "已安装（版本由安装器检测）";
        }
        catch { return "已安装（版本由安装器检测）"; }
    }

    public static string CurrentUserSid()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value ?? "";
        }
        catch { return ""; }
    }

    /// <summary>
    /// 检测正在运行的 Claude Desktop 进程（不含 Claude Code 的 CLI 进程）。
    /// 确保释放 GetProcessesByName 返回的全部进程内核句柄。
    /// </summary>
    public static bool IsClaudeRunning()
    {
        try
        {
            var found = false;
            foreach (var process in Process.GetProcessesByName("claude"))
            {
                try
                {
                    if (found) continue;
                    var path = process.MainModule?.FileName;
                    if (string.IsNullOrEmpty(path)) continue;
                    if (!path.EndsWith("Claude.exe", StringComparison.OrdinalIgnoreCase)) continue;
                    if (path.Contains("WindowsApps", StringComparison.OrdinalIgnoreCase) ||
                        path.Contains("AnthropicClaude", StringComparison.OrdinalIgnoreCase))
                    {
                        found = true;
                    }
                }
                catch
                {
                    // 无权读取 MainModule 时跳过
                }
                finally
                {
                    process.Dispose();
                }
            }
            return found;
        }
        catch { return false; }
    }

    public static bool IsAntigravityRunning()
    {
        try
        {
            var processes = Process.GetProcessesByName("Antigravity");
            try
            {
                return processes.Length > 0;
            }
            finally
            {
                foreach (var p in processes) p.Dispose();
            }
        }
        catch { return false; }
    }

    public static (bool Installed, bool Patched, string Version) DetectAntigravity()
    {
        try
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var appDir = Path.Combine(localApp, "Programs", "antigravity");
            var exePath = Path.Combine(appDir, "Antigravity.exe");
            var resDir = Path.Combine(appDir, "resources");
            var asarPath = Path.Combine(resDir, "app.asar");
            var disabledPath = asarPath + ".disabled";
            var unpackedDir = Path.Combine(resDir, "app");

            var installed = File.Exists(exePath) || File.Exists(asarPath) || File.Exists(disabledPath);
            var patched = File.Exists(disabledPath) && Directory.Exists(unpackedDir);
            var version = "";
            if (File.Exists(exePath))
            {
                var info = FileVersionInfo.GetVersionInfo(exePath);
                version = info.ProductVersion ?? info.FileVersion ?? "";
            }
            return (installed, patched, version);
        }
        catch { return (false, false, ""); }
    }

    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceStopped = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusNative
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr scmHandle, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatus(IntPtr serviceHandle, out ServiceStatusNative status);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    /// <summary>
    /// 零外部依赖只读探测 CoworkVMService（SYSTEM 打包后台服务）是否处于非停止状态。
    /// 普通用户默认具备 SERVICE_QUERY_STATUS 权限，不会像读 SYSTEM 进程路径那样受限失明。
    /// </summary>
    public static bool IsCoworkServiceRunning()
    {
        try
        {
            var scm = OpenSCManagerW(null, null, ScManagerConnect);
            if (scm != IntPtr.Zero)
            {
                try
                {
                    var svc = OpenServiceW(scm, "CoworkVMService", ServiceQueryStatus);
                    if (svc != IntPtr.Zero)
                    {
                        try
                        {
                            if (QueryServiceStatus(svc, out var status))
                            {
                                return status.dwCurrentState != ServiceStopped;
                            }
                        }
                        finally
                        {
                            CloseServiceHandle(svc);
                        }
                    }
                }
                finally
                {
                    CloseServiceHandle(scm);
                }
            }
        }
        catch { }

        try
        {
            var procs = Process.GetProcessesByName("cowork-svc");
            try { return procs.Length > 0; }
            finally { foreach (var p in procs) p.Dispose(); }
        }
        catch { return false; }
    }

    internal static bool IsArchiveTruncatedOrEmpty(string filePath)
    {
        try
        {
            if (!File.Exists(filePath)) return false;
            return new FileInfo(filePath).Length <= 16;
        }
        catch { return false; }
    }

    private static bool TryParseMsixPackageName(string subName, out string pkgName, out Version? version, out string publisherId)
    {
        pkgName = "";
        version = null;
        publisherId = "";
        if (string.IsNullOrWhiteSpace(subName)) return false;
        var sep = subName.LastIndexOf("__", StringComparison.Ordinal);
        if (sep <= 0 || sep + 2 >= subName.Length) return false;
        publisherId = subName[(sep + 2)..];
        var left = subName[..sep];
        var parts = left.Split('_');
        if (parts.Length < 2) return false;
        pkgName = parts[0];
        if (!pkgName.Equals("Claude", StringComparison.OrdinalIgnoreCase) &&
            !pkgName.Equals("AnthropicPBC.Claude", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        return Version.TryParse(parts[1], out version);
    }

    public static (bool AutoUpdateBlocked, bool HklmBlocksHkcu, string PendingUpdateVersion, bool ActiveArchiveBroken, bool CoworkServiceRunning) DetectClaudeStability()
    {
        var autoUpdateBlocked = false;
        var hklmBlocksHkcu = false;
        var pendingVersion = "";
        var activeArchiveBroken = false;
        var coworkRunning = IsCoworkServiceRunning();
        try
        {
            var hklmHasAny = false;
            var hklmDisabled = false;
            using (var hklm = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Claude"))
            {
                if (hklm is not null)
                {
                    var names = hklm.GetValueNames();
                    hklmHasAny = names.Length > 0;
                    var v = hklm.GetValue("disableAutoUpdates");
                    hklmDisabled = v is int i ? i == 1 : string.Equals(v?.ToString(), "1", StringComparison.OrdinalIgnoreCase) || string.Equals(v?.ToString(), "true", StringComparison.OrdinalIgnoreCase);
                }
            }
            var hkcuDisabled = false;
            using (var hkcu = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Policies\Claude"))
            {
                if (hkcu is not null)
                {
                    var v = hkcu.GetValue("disableAutoUpdates");
                    hkcuDisabled = v is int i ? i == 1 : string.Equals(v?.ToString(), "1", StringComparison.OrdinalIgnoreCase) || string.Equals(v?.ToString(), "true", StringComparison.OrdinalIgnoreCase);
                }
            }
            autoUpdateBlocked = hklmHasAny ? hklmDisabled : hkcuDisabled;
            hklmBlocksHkcu = hklmHasAny && !hklmDisabled;
        }
        catch { }

        try
        {
            // 1. 先从当前用户活动包仓库（HKCU）获取正在生效的商店版包信息，并核查其核心归档是否被清零损坏
            Version? activeVersion = null;
            string activePkgName = "";
            string activePublisher = "";
            string activeRoot = "";

            using (var userPackagesKey = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"))
            {
                if (userPackagesKey is not null)
                {
                    foreach (var subName in userPackagesKey.GetSubKeyNames())
                    {
                        if (!TryParseMsixPackageName(subName, out var pkgName, out var ver, out var pub) || ver is null) continue;
                        if (activeVersion is null || ver > activeVersion)
                        {
                            using var sub = userPackagesKey.OpenSubKey(subName);
                            activeVersion = ver;
                            activePkgName = pkgName;
                            activePublisher = pub;
                            activeRoot = sub?.GetValue("PackageRootFolder") as string ?? "";
                        }
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(activeRoot))
            {
                var resDir = Path.Combine(activeRoot, "app", "resources");
                if (!Directory.Exists(resDir)) resDir = Path.Combine(activeRoot, "resources");
                if (Directory.Exists(resDir))
                {
                    if (!HasValidFrontendBundle(resDir) || IsArchiveTruncatedOrEmpty(Path.Combine(resDir, "app.asar")))
                    {
                        activeArchiveBroken = true;
                    }
                }
            }

            // 2. 从全机延迟注册仓库（HKLM PackageRepository\Packages）查找版本严格高于当前活动包且磁盘清单完好的新包。
            //    注意：Windows 延迟挂起更新的新包只会登记在 HKLM PackageRepository 中，HKCU 中仍仅显示旧包。
            var windowsAppsRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps");
            Version? bestPending = activeVersion;
            using (var machineRepoKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages"))
            {
                if (machineRepoKey is not null && activeVersion is not null)
                {
                    foreach (var subName in machineRepoKey.GetSubKeyNames())
                    {
                        if (!TryParseMsixPackageName(subName, out var pkgName, out var candVer, out var pub) || candVer is null) continue;
                        if (!string.IsNullOrEmpty(activePkgName) && !pkgName.Equals(activePkgName, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!string.IsNullOrEmpty(activePublisher) && !pub.Equals(activePublisher, StringComparison.OrdinalIgnoreCase)) continue;
                        if (candVer <= bestPending) continue;

                        var candManifest = Path.Combine(windowsAppsRoot, subName, "AppxManifest.xml");
                        if (File.Exists(candManifest))
                        {
                            bestPending = candVer;
                        }
                    }
                }
            }

            if (activeVersion is not null && bestPending is not null && bestPending > activeVersion)
            {
                pendingVersion = bestPending.ToString();
            }
        }
        catch { }

        return (autoUpdateBlocked, hklmBlocksHkcu, pendingVersion, activeArchiveBroken, coworkRunning);
    }

    public static string DetectInstalledMsixClaudeVersion()
    {
        try
        {
            Version? best = null;
            using var userPackagesKey = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
            if (userPackagesKey is not null)
            {
                foreach (var subName in userPackagesKey.GetSubKeyNames())
                {
                    if (!TryParseMsixPackageName(subName, out _, out var ver, out _) || ver is null) continue;
                    if (best is null || ver > best) best = ver;
                }
            }
            return best?.ToString() ?? "";
        }
        catch { return ""; }
    }

    public static async Task<InstallResult> RunAsync(
        string action,
        string language,
        bool allowTakeOwnership,
        string workRoot,
        string scriptsPath,
        string resourcesPath,
        Action<string> log,
        CancellationToken cancellationToken = default,
        string target = "claude",
        bool keepAutoUpdates = false)
    {
        if (target is not ("claude" or "antigravity")) throw new ArgumentException("不支持的目标应用", nameof(target));
        if (action is not ("install" or "uninstall" or "upgrade-claude")) throw new ArgumentException("不支持的操作", nameof(action));
        if (language is not ("zh-CN" or "zh-TW" or "zh-HK")) throw new ArgumentException("不支持的语言", nameof(language));
        if (target == "antigravity" && language != "zh-CN") throw new ArgumentException("Antigravity 当前仅支持简体中文（zh-CN）", nameof(language));
        if (target == "antigravity" && action == "upgrade-claude") throw new ArgumentException("Antigravity 不支持 Claude 官方版安全升级操作", nameof(action));
        if (action == "uninstall" && allowTakeOwnership) throw new ArgumentException("恢复不接管目录所有权");
        if (target == "antigravity" && allowTakeOwnership) throw new ArgumentException("Antigravity 不需要接管目录所有权");

        var taskDir = Path.Combine(workRoot, Guid.NewGuid().ToString("N"));
        var payloadDir = Path.Combine(taskDir, "payload");
        Directory.CreateDirectory(payloadDir);
        try
        {
            if (target == "antigravity")
            {
                var dstScripts = Path.Combine(payloadDir, "scripts");
                Directory.CreateDirectory(dstScripts);
                File.Copy(
                    Path.Combine(scriptsPath, "install_antigravity_windows.ps1"),
                    Path.Combine(dstScripts, "install_antigravity_windows.ps1"),
                    true);
                CopyDirectory(
                    Path.Combine(resourcesPath, "antigravity"),
                    Path.Combine(payloadDir, "resources", "antigravity"));

                var agLogPath = Path.Combine(taskDir, "install.log");
                var agInstaller = Path.Combine(dstScripts, "install_antigravity_windows.ps1");
                return await RunAntigravityDirectAsync(agInstaller, action, language, agLogPath, log, cancellationToken);
            }

            CopyDirectory(scriptsPath, Path.Combine(payloadDir, "scripts"));
            CopyDirectory(resourcesPath, Path.Combine(payloadDir, "resources"));

            var logPath = Path.Combine(taskDir, "install.log");
            var installer = Path.Combine(payloadDir, "scripts", "install_windows.ps1");
            var effectiveKeepAutoUpdates = (action == "install" || action == "upgrade-claude") && keepAutoUpdates;
            var scriptParams = BuildScriptParams(installer, action, language, allowTakeOwnership, logPath, keepAutoUpdates: effectiveKeepAutoUpdates);

            // 勾选接管所有权时直接提权；未勾选时先做毫秒级目录写权限预检，
            // 明确检测到受保护/无写权限目录（且卸载场景下存在补丁可卸）时直接提权，避免白跑 20s+ 普通权限试错。
            if (allowTakeOwnership)
            {
                return await RunElevatedAsync(scriptParams, logPath, log, cancellationToken);
            }

            if (ShouldElevateUpfront(action, out var elevateReason))
            {
                if (!string.IsNullOrEmpty(elevateReason)) log(elevateReason);
                return await RunElevatedAsync(scriptParams, logPath, log, cancellationToken);
            }

            var result = await RunDirectAsync(scriptParams, logPath, log, cancellationToken);
            if (result.ExitCode != 0 && NeedsElevation(result.Output))
            {
                log("普通权限无法完成目录写入或停止后台系统服务，正在请求 Windows 管理员权限重试…");
                var elevatedLogPath = Path.Combine(taskDir, "install-elevated.log");
                var elevatedParams = BuildScriptParams(installer, action, language, allowTakeOwnership, elevatedLogPath, keepAutoUpdates: effectiveKeepAutoUpdates);
                result = await RunElevatedAsync(elevatedParams, elevatedLogPath, log, cancellationToken);
            }
            return result;
        }
        finally
        {
            // 任务完成后清理 12MB+ 临时载荷副本，仅保留同级日志文件供查看
            try { if (Directory.Exists(payloadDir)) Directory.Delete(payloadDir, true); } catch { }
        }
    }

    private static Dictionary<string, object> BuildScriptParams(
        string installer, string action, string language, bool allowTakeOwnership, string logPath, bool selfTest = false, bool keepAutoUpdates = false)
    {
        var parameters = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase)
        {
            ["Script"] = installer,
            ["Action"] = action,
            ["Language"] = language,
            ["OriginalUserSid"] = CurrentUserSid(),
            ["OriginalUserProfile"] = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            ["OriginalAppData"] = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            ["OriginalLocalAppData"] = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            ["StageLogPath"] = logPath,
            ["SkipUpdateCheck"] = true,
        };
        if (allowTakeOwnership) parameters["AllowTakeOwnership"] = true;
        if (keepAutoUpdates) parameters["KeepAutoUpdates"] = true;
        if (selfTest) parameters["SelfTest"] = true;
        return parameters;
    }

    internal static bool NeedsElevation(string output) =>
        output.Contains("拒绝访问", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("无法写入", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("写入权限", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("Access is denied", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("UnauthorizedAccessException", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("接管所有权", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("takeown", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("0x80073D02", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("0x80070005", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("CoworkVMService", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("挂起更新", StringComparison.OrdinalIgnoreCase) ||
        output.Contains("管理员权限", StringComparison.OrdinalIgnoreCase);

    private static bool IsCurrentProcessElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    internal static bool HasValidFrontendBundle(string resourcesDir)
    {
        if (!Directory.Exists(resourcesDir)) return false;
        var asarPath = Path.Combine(resourcesDir, "ion-dist.asar");
        if (File.Exists(asarPath))
        {
            try
            {
                // 过滤被 Windows 挂起更新截断为 0 字节的损坏归档（ASAR 头最少需 16 字节）
                if (new FileInfo(asarPath).Length > 16) return true;
            }
            catch { }
        }
        var dirPath = Path.Combine(resourcesDir, "ion-dist");
        if (Directory.Exists(dirPath))
        {
            return File.Exists(Path.Combine(dirPath, "index.html")) ||
                   Directory.Exists(Path.Combine(dirPath, "assets"));
        }
        return false;
    }

    private static bool HasInstalledPatchArtifacts(string resourcesDir)
    {
        if (Directory.Exists(Path.Combine(resourcesDir, ".zh-cn-backups"))) return true;
        string[] candidates =
        [
            Path.Combine(resourcesDir, "zh-CN.json"),
            Path.Combine(resourcesDir, "zh-TW.json"),
            Path.Combine(resourcesDir, "zh-HK.json"),
            Path.Combine(resourcesDir, "ion-dist", "i18n", "zh-CN.json"),
            Path.Combine(resourcesDir, "ion-dist", "i18n", "zh-TW.json"),
            Path.Combine(resourcesDir, "ion-dist", "i18n", "zh-HK.json"),
        ];
        foreach (var path in candidates)
        {
            if (File.Exists(path)) return true;
        }
        return false;
    }

    private static bool TryParseAppVersion(string dirName, out Version? version)
    {
        version = null;
        if (!dirName.StartsWith("app-", StringComparison.OrdinalIgnoreCase)) return false;
        return Version.TryParse(dirName[4..], out version);
    }

    private static bool TryFindClaudeResourcesForPrecheck(out string? resourcesDir, out bool isWindowsApps)
    {
        resourcesDir = null;
        isWindowsApps = false;

        try
        {
            // 1. 优先探测官网非商店安装包：%LocalAppData%\AnthropicClaude\app-*
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var unpackagedBase = Path.Combine(localApp, "AnthropicClaude");
            if (Directory.Exists(unpackagedBase))
            {
                var candidates = new List<(Version Version, DateTime LastWrite, string Resources)>();
                foreach (var dir in Directory.EnumerateDirectories(unpackagedBase, "app-*"))
                {
                    var name = Path.GetFileName(dir);
                    if (!TryParseAppVersion(name, out var ver) || ver is null) continue;
                    if (!File.Exists(Path.Combine(dir, "Claude.exe")) && !File.Exists(Path.Combine(dir, "claude.exe"))) continue;
                    var res = Path.Combine(dir, "resources");
                    if (!HasValidFrontendBundle(res)) continue;
                    candidates.Add((ver, Directory.GetLastWriteTimeUtc(dir), res));
                }
                if (candidates.Count > 0)
                {
                    candidates.Sort((a, b) =>
                    {
                        var cmp = b.Version.CompareTo(a.Version);
                        return cmp != 0 ? cmp : b.LastWrite.CompareTo(a.LastWrite);
                    });
                    resourcesDir = candidates[0].Resources;
                    isWindowsApps = false;
                    return true;
                }
            }
        }
        catch { }

        // 2. 探测商店版（MSIX/AppX）安装位置：读取当前用户可读的 AppModel 包注册表（< 1ms）
        try
        {
            using var packagesKey = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages");
            if (packagesKey is not null)
            {
                foreach (var subName in packagesKey.GetSubKeyNames())
                {
                    if (!subName.Contains("Claude", StringComparison.OrdinalIgnoreCase)) continue;
                    using var sub = packagesKey.OpenSubKey(subName);
                    var rootFolder = sub?.GetValue("PackageRootFolder") as string;
                    if (string.IsNullOrWhiteSpace(rootFolder)) continue;
                    var appRes = Path.Combine(rootFolder, "app", "resources");
                    if (HasValidFrontendBundle(appRes))
                    {
                        resourcesDir = appRes;
                        isWindowsApps = true;
                        return true;
                    }
                    var directRes = Path.Combine(rootFolder, "resources");
                    if (HasValidFrontendBundle(directRes))
                    {
                        resourcesDir = directRes;
                        isWindowsApps = true;
                        return true;
                    }
                }
            }
        }
        catch { }

        return false;
    }

    private static bool IsDirectoryAccessDenied(string dirPath)
    {
        if (!Directory.Exists(dirPath)) return false;
        var probe = Path.Combine(dirPath, ".zh-cn-write-probe-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(probe);
            try { Directory.Delete(probe); } catch { }
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
        catch (IOException ex)
        {
            var win32 = ex.HResult & 0xFFFF;
            // 5 = ERROR_ACCESS_DENIED；32/33 为进程文件占用，非权限问题
            return win32 == 5;
        }
        catch
        {
            return false;
        }
    }

    internal static bool ShouldElevateUpfront(string action, out string? reason)
    {
        reason = null;
        if (IsCurrentProcessElevated()) return false;

        // 0. 一键安全升级 Claude 官方版必须停用系统服务 CoworkVMService、安全装包并重写受保护目录，直接前置提权
        if (action == "upgrade-claude")
        {
            reason = "一键安全升级 Claude 官方版并自动重新汉化需要 Windows 管理员权限（停用后台服务、校验安装新包并写回中文），正在请求授权…";
            return true;
        }

        // 1. 优先检查挂起延迟更新与活动包 0 字节损坏：完成切换必须以管理员权限停止 CoworkVMService
        var stab = DetectClaudeStability();
        if (!string.IsNullOrEmpty(stab.PendingUpdateVersion))
        {
            reason = $"检测到 Claude 存在挂起延迟更新（{stab.PendingUpdateVersion}），需要管理员权限停止 CoworkVMService 并自动完成切换修复…";
            return true;
        }
        if (stab.ActiveArchiveBroken)
        {
            reason = "检测到当前商店版 Claude 核心归档受损（可能为后台更新中断所致），直接请求管理员权限进行修复…";
            return true;
        }

        if (!TryFindClaudeResourcesForPrecheck(out var resourcesDir, out var isWindowsApps) || string.IsNullOrEmpty(resourcesDir))
            return false;

        // 无补丁可卸且无挂起更新时不提权不关进程，交由直连路径秒退。
        if (action == "uninstall" && !HasInstalledPatchArtifacts(resourcesDir))
            return false;

        if (IsDirectoryAccessDenied(resourcesDir))
        {
            reason = isWindowsApps
                ? "检测到商店版（WindowsApps）目录当前无写入权限，直接请求 Windows 管理员权限以跳过普通权限试错…"
                : "检测到 Claude 安装目录当前无写入权限，直接请求 Windows 管理员权限…";
            return true;
        }

        // 商店版且 CoworkVMService 正在运行：即便目录恰好已有用户写权限，停启系统服务与归还 TrustedInstaller 所有权仍需管理员权限。
        if (isWindowsApps && stab.CoworkServiceRunning)
        {
            reason = "检测到商店版后台服务 CoworkVMService 正在运行，直接请求 Windows 管理员权限以安全停服、写入并归还目录所有权…";
            return true;
        }

        return false;
    }

    /// <summary>
    /// 统一的隐藏窗口 PowerShell 执行器：线程安全聚合 stdout/stderr，
    /// 并在进程退出后完整排空异步输出管道，杜绝末尾日志丢失与并发写竞争。
    /// </summary>
    private static async Task<(int ExitCode, string Output)> ExecuteHiddenPowerShellAsync(
        IEnumerable<string> scriptArgs,
        IReadOnlyDictionary<string, string>? environment,
        string startFailureMessage,
        Action<string> log,
        CancellationToken cancellationToken)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-File");
        foreach (var arg in scriptArgs) psi.ArgumentList.Add(arg);

        if (environment is not null)
        {
            foreach (var kv in environment)
            {
                psi.Environment[kv.Key] = kv.Value;
            }
        }

        var output = new StringBuilder();
        var sync = new object();
        void OnLine(string? line)
        {
            if (line is null) return;
            lock (sync)
            {
                output.AppendLine(line);
            }
            log(line);
        }

        using var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        process.OutputDataReceived += (_, e) => OnLine(e.Data);
        process.ErrorDataReceived += (_, e) => OnLine(e.Data);
        if (!process.Start()) throw new InvalidOperationException(startFailureMessage);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using var killReg = cancellationToken.Register(() =>
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
        });

        await process.WaitForExitAsync(cancellationToken);
        // 无参同步 WaitForExit 用于等待异步 OutputDataReceived / ErrorDataReceived 管道回调全部排空
        process.WaitForExit();

        string finalOutput;
        lock (sync)
        {
            finalOutput = output.ToString();
        }
        return (process.ExitCode, finalOutput);
    }

    private static async Task<InstallResult> RunDirectAsync(
        Dictionary<string, object> parameters, string logPath, Action<string> log, CancellationToken cancellationToken)
    {
        var env = new Dictionary<string, string>
        {
            ["CLAUDE_ZH_STAGE_LOG"] = logPath,
            ["CLAUDE_ZH_SKIP_UPDATE_CHECK"] = "1",
            ["PYTHONUTF8"] = "1",
            ["PYTHONIOENCODING"] = "utf-8",
            ["CLAUDE_ZH_ORIGINAL_USER_SID"] = CurrentUserSid(),
        };

        try
        {
            var (exitCode, text) = await ExecuteHiddenPowerShellAsync(
                BuildCliArguments(parameters),
                env,
                "无法启动 PowerShell 安装器",
                log,
                cancellationToken);

            var fileLog = await ReadSharedTextAsync(logPath, cancellationToken);
            if (!string.IsNullOrWhiteSpace(fileLog) && !text.Contains(fileLog.Trim(), StringComparison.Ordinal))
            {
                text += fileLog;
                log(fileLog);
            }
            return new InstallResult(exitCode, text, logPath, false);
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new InstallResult(1223, "已取消 Windows 管理员授权，未继续提权安装。", logPath, false);
        }
    }

    /// <summary>
    /// 提权执行。
    /// UseShellExecute=true（runas 必需）时 .NET 不允许设置 Environment，
    /// 所以环境变量全部写进生成的包装脚本里；退出码由包装脚本原样传出。
    /// </summary>
    private static async Task<InstallResult> RunElevatedAsync(
        Dictionary<string, object> parameters, string logPath, Action<string> log, CancellationToken cancellationToken)
    {
        var wrapperPath = Path.Combine(Path.GetDirectoryName(logPath)!, "elevated-wrapper.ps1");
        File.WriteAllText(wrapperPath, BuildWrapperScript(parameters, logPath), new UTF8Encoding(true));

        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Normal,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-File");
        psi.ArgumentList.Add(wrapperPath);

        var output = new StringBuilder();
        try
        {
            using var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
            if (!process.Start()) throw new InvalidOperationException("无法启动提权安装器");

            // 提权进程在独立窗口运行，输出回不来，靠共享 transcript 实时回传界面。
            await PumpLogAsync(logPath, log, () => process.HasExited, cancellationToken);
            await process.WaitForExitAsync(cancellationToken);

            var fileLog = await ReadSharedTextAsync(logPath, cancellationToken);
            if (!string.IsNullOrWhiteSpace(fileLog)) output.Append(fileLog);
            return new InstallResult(process.ExitCode, output.ToString(), logPath, true);
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new InstallResult(1223, "已取消 Windows 管理员授权，未继续提权安装。", logPath, true);
        }
    }

    public static async Task<InstallResult> RunDirectSelfTest(string installer, string workDir, Action<string> log)
    {
        Directory.CreateDirectory(workDir);
        var logPath = Path.Combine(workDir, "direct.log");
        var parameters = BuildScriptParams(installer, "uninstall", "zh-CN", false, logPath, selfTest: true);
        var env = new Dictionary<string, string>
        {
            ["CLAUDE_ZH_STAGE_LOG"] = logPath,
            ["CLAUDE_ZH_SKIP_UPDATE_CHECK"] = "1",
        };
        var (exitCode, text) = await ExecuteHiddenPowerShellAsync(
            BuildCliArguments(parameters),
            env,
            "无法启动直连自检",
            log,
            CancellationToken.None);
        return new InstallResult(exitCode, text, logPath, false);
    }

    public static async Task<InstallResult> RunWrapperSelfTest(string installer, string workDir, Action<string> log)
    {
        Directory.CreateDirectory(workDir);
        var logPath = Path.Combine(workDir, "wrapper.log");
        var parameters = BuildScriptParams(installer, "uninstall", "zh-CN", false, logPath, selfTest: true);
        var wrapperPath = Path.Combine(workDir, "elevated-wrapper.ps1");
        File.WriteAllText(wrapperPath, BuildWrapperScript(parameters, logPath), new UTF8Encoding(true));

        var (exitCode, text) = await ExecuteHiddenPowerShellAsync(
            [wrapperPath],
            null,
            "无法启动包装脚本自检",
            log,
            CancellationToken.None);
        return new InstallResult(exitCode, text, logPath, true);
    }

    private static string BuildWrapperScript(Dictionary<string, object> parameters, string logPath)
    {
        var assignments = parameters
            .Where(p => p.Key != "Script")
            .Select(p => p.Value is bool flag
                ? $"    {p.Key} = {(flag ? "$true" : "$false")}"
                : $"    {p.Key} = {PsLiteral(p.Value as string ?? "")}");

        var scriptPath = parameters.TryGetValue("Script", out var value) ? value as string ?? "" : "";
        var sb = new StringBuilder();
        sb.AppendLine("$ErrorActionPreference = 'Stop'");
        sb.AppendLine("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()");
        sb.AppendLine($"$env:CLAUDE_ZH_STAGE_LOG = {PsLiteral(logPath)}");
        sb.AppendLine("$env:CLAUDE_ZH_SKIP_UPDATE_CHECK = '1'");
        sb.AppendLine("$env:PYTHONUTF8 = '1'");
        sb.AppendLine("$env:PYTHONIOENCODING = 'utf-8'");
        sb.AppendLine($"$env:CLAUDE_ZH_ORIGINAL_USER_SID = {PsLiteral(CurrentUserSid())}");
        sb.AppendLine("$scriptParams = @{");
        foreach (var assignment in assignments) sb.AppendLine(assignment);
        sb.AppendLine("}");
        sb.AppendLine($"& {PsLiteral(scriptPath)} @scriptParams");
        sb.AppendLine("exit $LASTEXITCODE");
        return sb.ToString();
    }

    private static List<string> BuildCliArguments(Dictionary<string, object> parameters)
    {
        var arguments = new List<string>
        {
            parameters["Script"] as string ?? "",
            parameters["Action"] as string ?? "install",
            parameters["Language"] as string ?? "zh-CN",
            "-OriginalUserSid", parameters["OriginalUserSid"] as string ?? "",
            "-OriginalUserProfile", parameters["OriginalUserProfile"] as string ?? "",
            "-OriginalAppData", parameters["OriginalAppData"] as string ?? "",
            "-OriginalLocalAppData", parameters["OriginalLocalAppData"] as string ?? "",
            "-StageLogPath", parameters["StageLogPath"] as string ?? "",
            "-SkipUpdateCheck",
        };
        if (parameters.ContainsKey("AllowTakeOwnership")) arguments.Add("-AllowTakeOwnership");
        if (parameters.ContainsKey("KeepAutoUpdates")) arguments.Add("-KeepAutoUpdates");
        if (parameters.ContainsKey("SelfTest")) arguments.Add("-SelfTest");
        return arguments;
    }

    private static string PsLiteral(string value) => "'" + value.Replace("'", "''") + "'";

    private static async Task PumpLogAsync(string logPath, Action<string> log, Func<bool> finished, CancellationToken cancellationToken)
    {
        var emitted = 0;
        while (!finished())
        {
            await Task.Delay(400, cancellationToken);
            var text = await ReadSharedTextAsync(logPath, cancellationToken);
            if (text.Length < emitted) emitted = 0;
            if (text.Length <= emitted) continue;
            var chunk = text[emitted..];
            emitted = text.Length;
            log(chunk.TrimEnd('\r', '\n'));
        }
    }

    private static async Task<string> ReadSharedTextAsync(string path, CancellationToken cancellationToken)
    {
        if (!File.Exists(path)) return "";
        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var buffer = new MemoryStream();
                await stream.CopyToAsync(buffer, cancellationToken);
                return DecodeText(buffer.ToArray());
            }
            catch (FileNotFoundException) { return ""; }
            catch (DirectoryNotFoundException) { return ""; }
            catch (IOException) { await Task.Delay(120, cancellationToken); }
            catch (UnauthorizedAccessException) { await Task.Delay(120, cancellationToken); }
        }
        return "";
    }

    private static string DecodeText(byte[] bytes)
    {
        if (bytes.Length >= 2)
        {
            if (bytes[0] == 0xFF && bytes[1] == 0xFE) return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
            if (bytes[0] == 0xFE && bytes[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        }
        var nulCount = 0;
        for (var i = 0; i + 1 < Math.Min(bytes.Length, 400); i += 2) if (bytes[i] == 0) nulCount++;
        var text = nulCount > 20 ? Encoding.Unicode.GetString(bytes) : new UTF8Encoding(false).GetString(bytes);
        return text.TrimStart('\uFEFF');
    }

    private static async Task<InstallResult> RunAntigravityDirectAsync(
        string installer,
        string action,
        string language,
        string logPath,
        Action<string> log,
        CancellationToken cancellationToken,
        bool selfTest = false)
    {
        var args = new List<string>
        {
            installer,
            action,
            language,
            "-OriginalLocalAppData",
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "-StageLogPath",
            logPath,
        };
        if (selfTest) args.Add("-SelfTest");

        var env = new Dictionary<string, string>
        {
            ["CLAUDE_ZH_STAGE_LOG"] = logPath,
        };

        var (exitCode, text) = await ExecuteHiddenPowerShellAsync(
            args,
            env,
            "无法启动 Antigravity PowerShell 安装器",
            log,
            cancellationToken);

        var fileLog = await ReadSharedTextAsync(logPath, cancellationToken);
        if (!string.IsNullOrWhiteSpace(fileLog) && !text.Contains(fileLog.Trim(), StringComparison.Ordinal))
        {
            text += fileLog;
            log(fileLog);
        }
        return new InstallResult(exitCode, text, logPath, false);
    }

    public static async Task<InstallResult> RunAntigravitySelfTest(string installer, string workDir, Action<string> log)
    {
        Directory.CreateDirectory(workDir);
        var logPath = Path.Combine(workDir, "antigravity-selftest.log");
        return await RunAntigravityDirectAsync(installer, "uninstall", "zh-CN", logPath, log, CancellationToken.None, selfTest: true);
    }

    private static void CopyDirectory(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            var relative = Path.GetRelativePath(source, file);
            var target = Path.Combine(destination, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target, true);
        }
    }
}

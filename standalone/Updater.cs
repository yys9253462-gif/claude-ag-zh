using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace ClaudeZhStandalone;

public sealed record UpdateAssetInfo(
    [property: JsonPropertyName("filename")] string Filename,
    [property: JsonPropertyName("url")] string Url,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("size")] long Size
);

public sealed record UpdateManifest(
    [property: JsonPropertyName("schema_version")] int SchemaVersion,
    [property: JsonPropertyName("repo")] string Repo,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("tag")] string Tag,
    [property: JsonPropertyName("published_at")] string? PublishedAt,
    [property: JsonPropertyName("min_shell_version")] string? MinShellVersion,
    [property: JsonPropertyName("release_url")] string? ReleaseUrl,
    [property: JsonPropertyName("notes")] string[]? Notes,
    [property: JsonPropertyName("payload")] UpdateAssetInfo? Payload,
    [property: JsonPropertyName("windows_exe")] UpdateAssetInfo? WindowsExe
);

public sealed record ActiveHotUpdateRecord(
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("shell_version")] string ShellVersion,
    [property: JsonPropertyName("updated_at")] string UpdatedAt
);

public sealed record UpdateCheckResult(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("shell_version")] string ShellVersion,
    [property: JsonPropertyName("effective_version")] string EffectiveVersion,
    [property: JsonPropertyName("hot_updated")] bool HotUpdated,
    [property: JsonPropertyName("latest_version")] string? LatestVersion,
    [property: JsonPropertyName("min_shell_version")] string? MinShellVersion,
    [property: JsonPropertyName("release_url")] string? ReleaseUrl,
    [property: JsonPropertyName("payload_size")] long PayloadSize,
    [property: JsonPropertyName("notes")] string[] Notes,
    [property: JsonPropertyName("message")] string Message,
    [property: JsonIgnore] UpdateManifest? Manifest = null
);

public sealed record UpdateApplyResult(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("payload_root")] string PayloadRoot,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("message")] string Message
);

public static class Updater
{
    public const string DefaultRepo = "yys9253462-gif/claude-ag-zh";
    public const string DefaultManifestUrl = "https://github.com/yys9253462-gif/claude-ag-zh/releases/latest/download/update-manifest.json";
    private const long MaxManifestBytes = 256 * 1024;
    private const long MaxPayloadBytes = 64L * 1024 * 1024;

    private static readonly Regex Sha256Regex = new("^[0-9a-f]{64}$", RegexOptions.Compiled);
    private static readonly Regex SemVerRegex = new(@"^[vV]?(\d+)\.(\d+)\.(\d+)", RegexOptions.Compiled);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
    };

    private static readonly string[] RequiredPayloadFiles =
    {
        Path.Combine("scripts", "install_windows.ps1"),
        Path.Combine("scripts", "install_antigravity_windows.ps1"),
        Path.Combine("resources", "frontend-zh-CN.json"),
        Path.Combine("resources", "desktop-zh-CN.json"),
        Path.Combine("resources", "frontend-hardcoded-zh-CN.json"),
        Path.Combine("resources", "antigravity", "dom-translator.js"),
        Path.Combine("resources", "antigravity", "menu-translator.js"),
        Path.Combine("resources", "antigravity", "swarm-translator.js"),
        Path.Combine("resources", "antigravity", "swarm-redirects-hook.js"),
    };

    public static string ShellVersion
    {
        get
        {
            var envOverride = Environment.GetEnvironmentVariable("CLAUDE_ZH_SHELL_VERSION_OVERRIDE");
            if (!string.IsNullOrWhiteSpace(envOverride) && TryParseVersion(envOverride, out var parsedOverride))
            {
                return $"{parsedOverride.Major}.{parsedOverride.Minor}.{parsedOverride.Build}";
            }
            var infoAttr = typeof(Updater).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            if (!string.IsNullOrWhiteSpace(infoAttr) && TryParseVersion(infoAttr, out var parsedInfo))
            {
                return $"{parsedInfo.Major}.{parsedInfo.Minor}.{parsedInfo.Build}";
            }
            var asmVer = typeof(Updater).Assembly.GetName().Version;
            return asmVer is not null ? $"{asmVer.Major}.{asmVer.Minor}.{Math.Max(0, asmVer.Build)}" : "0.9.0";
        }
    }

    public static string UpdatesRoot
    {
        get
        {
            var custom = Environment.GetEnvironmentVariable("CLAUDE_ZH_UPDATE_DIR");
            if (!string.IsNullOrWhiteSpace(custom)) return Path.GetFullPath(custom.Trim());
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData)) localAppData = Path.GetTempPath();
            return Path.Combine(localAppData, "ClaudeDesktop-ZH-CN", "updates");
        }
    }

    public static (string Url, bool IsCustomOverride) ResolveManifestUrl()
    {
        var envUrl = Environment.GetEnvironmentVariable("CLAUDE_ZH_UPDATE_MANIFEST_URL");
        if (!string.IsNullOrWhiteSpace(envUrl))
        {
            return (envUrl.Trim(), true);
        }
        return (DefaultManifestUrl, false);
    }

    public static bool TryParseVersion(string? raw, out Version version)
    {
        version = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var m = SemVerRegex.Match(raw.Trim());
        if (!m.Success) return false;
        if (!int.TryParse(m.Groups[1].Value, out var major) ||
            !int.TryParse(m.Groups[2].Value, out var minor) ||
            !int.TryParse(m.Groups[3].Value, out var patch))
        {
            return false;
        }
        version = new Version(major, minor, patch);
        return true;
    }

    public static int CompareVersion(string? a, string? b)
    {
        if (!TryParseVersion(a, out var va)) va = new Version(0, 0, 0);
        if (!TryParseVersion(b, out var vb)) vb = new Version(0, 0, 0);
        return va.CompareTo(vb);
    }

    private static bool IsTrustedGitHubHost(string host)
    {
        var h = host.ToLowerInvariant();
        return h == "github.com" ||
               h == "raw.githubusercontent.com" ||
               h == "objects.githubusercontent.com" ||
               h == "release-assets.githubusercontent.com" ||
               h.EndsWith(".githubusercontent.com", StringComparison.Ordinal);
    }

    private static bool IsLoopbackHost(string host)
    {
        var h = host.ToLowerInvariant();
        return h == "127.0.0.1" || h == "localhost" || h == "::1";
    }

    public static Uri ValidateManifestUri(string rawUrl, bool isCustomOverride)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
        {
            throw new InvalidOperationException("更新清单地址格式无效。");
        }
        if (isCustomOverride)
        {
            if (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)) return uri;
            if (uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) && IsLoopbackHost(uri.Host)) return uri;
            throw new InvalidOperationException("自定义更新源仅允许 HTTPS 地址或本机回环测试地址。");
        }
        if (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) || !IsTrustedGitHubHost(uri.Host))
        {
            throw new InvalidOperationException("默认更新源仅允许受信任的 HTTPS 地址。");
        }
        return uri;
    }

    public static Uri ValidateDownloadUri(string rawUrl, Uri manifestUri, bool isCustomOverride)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
        {
            throw new InvalidOperationException("下载地址格式无效。");
        }
        if (uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            if (IsTrustedGitHubHost(uri.Host)) return uri;
            if (isCustomOverride && string.Equals(uri.Host, manifestUri.Host, StringComparison.OrdinalIgnoreCase)) return uri;
            throw new InvalidOperationException($"拒绝从不受信任的域名下载：{uri.Host}");
        }
        if (isCustomOverride && uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
            IsLoopbackHost(uri.Host) && string.Equals(uri.Host, manifestUri.Host, StringComparison.OrdinalIgnoreCase))
        {
            return uri;
        }
        throw new InvalidOperationException("载荷包下载地址必须使用受信任的 HTTPS 协议。");
    }

    public static bool HasCompletePayload(string dir)
    {
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return false;
        if (!File.Exists(Path.Combine(dir, ".complete"))) return false;
        foreach (var rel in RequiredPayloadFiles)
        {
            if (!File.Exists(Path.Combine(dir, rel))) return false;
        }
        return true;
    }

    public static bool TryResolveActiveHotPayload(out string payloadRoot, out string activeVersion)
    {
        payloadRoot = "";
        activeVersion = ShellVersion;
        try
        {
            var root = UpdatesRoot;
            var activeFile = Path.Combine(root, "active.json");
            if (!File.Exists(activeFile)) return false;
            var rec = JsonSerializer.Deserialize<ActiveHotUpdateRecord>(File.ReadAllText(activeFile, Encoding.UTF8), JsonOptions);
            if (rec is null || !TryParseVersion(rec.Version, out var parsedVer)) return false;
            var normVer = $"{parsedVer.Major}.{parsedVer.Minor}.{parsedVer.Build}";
            // 仅当热更版本严格高于当前外壳内嵌版本时才启用，防止旧缓存覆盖新下载的程序本体
            if (CompareVersion(normVer, ShellVersion) <= 0) return false;

            var candidateDir = Path.GetFullPath(Path.Combine(root, normVer));
            var rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (!candidateDir.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase)) return false;
            if (!HasCompletePayload(candidateDir)) return false;

            payloadRoot = candidateDir;
            activeVersion = normVer;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static (string EffectiveVersion, bool HotUpdated) GetCurrentVersionState()
    {
        return TryResolveActiveHotPayload(out _, out var hotVer)
            ? (hotVer, true)
            : (ShellVersion, false);
    }

    private static HttpClient CreateHttpClient(TimeSpan timeout, bool bypassProxy = false)
    {
        var handler = new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            AllowAutoRedirect = false,
            UseProxy = !bypassProxy,
        };
        var client = new HttpClient(handler) { Timeout = timeout };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"ClaudeDesktop-ZH-CN/{ShellVersion}");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json, application/octet-stream");
        return client;
    }

    private static async Task<HttpResponseMessage> SendWithValidatedRedirectsAsync(
        HttpClient client, Uri initialUri, Uri manifestUri, bool isCustomOverride, CancellationToken ct)
    {
        var current = initialUri;
        for (var hop = 0; hop < 8; hop++)
        {
            var req = new HttpRequestMessage(HttpMethod.Get, current);
            var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            var code = (int)resp.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308)
            {
                var loc = resp.Headers.Location;
                resp.Dispose();
                if (loc is null) throw new InvalidOperationException("更新服务返回了空重定向地址。");
                var next = loc.IsAbsoluteUri ? loc : new Uri(current, loc);
                current = ValidateDownloadUri(next.AbsoluteUri, manifestUri, isCustomOverride);
                continue;
            }
            return resp;
        }
        throw new InvalidOperationException("更新下载重定向次数过多。");
    }

    public static async Task<UpdateCheckResult> CheckAsync(CancellationToken ct = default)
    {
        var (effectiveVer, hotUpdated) = GetCurrentVersionState();
        var (rawUrl, isCustom) = ResolveManifestUrl();
        try
        {
            var manifestUri = ValidateManifestUri(rawUrl, isCustom);
            using var client = CreateHttpClient(TimeSpan.FromSeconds(8), bypassProxy: IsLoopbackHost(manifestUri.Host));
            using var resp = await SendWithValidatedRedirectsAsync(client, manifestUri, manifestUri, isCustom, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return new UpdateCheckResult(
                    "error", ShellVersion, effectiveVer, hotUpdated, null, null, null, 0,
                    Array.Empty<string>(), $"更新源返回状态码 {(int)resp.StatusCode}，可继续离线使用。");
            }

            if (resp.Content.Headers.ContentLength is > MaxManifestBytes)
            {
                throw new InvalidOperationException("更新清单体积超出安全上限。");
            }

            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            using var ms = new MemoryStream();
            var buf = new byte[8192];
            int read;
            while ((read = await stream.ReadAsync(buf, ct)) > 0)
            {
                if (ms.Length + read > MaxManifestBytes) throw new InvalidOperationException("更新清单体积超出安全上限。");
                ms.Write(buf, 0, read);
            }

            var manifest = JsonSerializer.Deserialize<UpdateManifest>(Encoding.UTF8.GetString(ms.ToArray()), JsonOptions)
                ?? throw new InvalidOperationException("更新清单内容为空。");
            if (manifest.SchemaVersion != 1)
            {
                throw new InvalidOperationException($"不支持的更新清单格式版本：{manifest.SchemaVersion}");
            }
            if (!TryParseVersion(manifest.Version, out var latestParsed))
            {
                throw new InvalidOperationException("更新清单中的版本号无效。");
            }
            var latestVer = $"{latestParsed.Major}.{latestParsed.Minor}.{latestParsed.Build}";
            var minShell = !string.IsNullOrWhiteSpace(manifest.MinShellVersion) && TryParseVersion(manifest.MinShellVersion, out var msVer)
                ? $"{msVer.Major}.{msVer.Minor}.{msVer.Build}"
                : latestVer;
            var notes = manifest.Notes ?? Array.Empty<string>();
            var payloadSize = manifest.Payload?.Size ?? 0;

            if (CompareVersion(latestVer, effectiveVer) <= 0)
            {
                return new UpdateCheckResult(
                    "up_to_date", ShellVersion, effectiveVer, hotUpdated, latestVer, minShell,
                    manifest.ReleaseUrl, payloadSize, notes, $"当前已是最新版本（v{effectiveVer}）。", manifest);
            }

            if (CompareVersion(minShell, ShellVersion) > 0 || manifest.Payload is null || string.IsNullOrWhiteSpace(manifest.Payload.Url))
            {
                return new UpdateCheckResult(
                    "shell_update_required", ShellVersion, effectiveVer, hotUpdated, latestVer, minShell,
                    manifest.ReleaseUrl, payloadSize, notes,
                    $"发现新版主程序 v{latestVer}（外壳升级，需前往下载新版程序）。", manifest);
            }

            var sizeMb = payloadSize > 0 ? $"{payloadSize / 1024.0 / 1024.0:F1} MB" : "约 8 MB";
            return new UpdateCheckResult(
                "hot_update_available", ShellVersion, effectiveVer, hotUpdated, latestVer, minShell,
                manifest.ReleaseUrl, payloadSize, notes,
                $"发现新版本 v{latestVer}（载荷包 {sizeMb}，支持一键免重启热更新）。", manifest);
        }
        catch (OperationCanceledException)
        {
            return new UpdateCheckResult(
                "error", ShellVersion, effectiveVer, hotUpdated, null, null, null, 0,
                Array.Empty<string>(), "检查更新已超时或取消，可继续离线使用。");
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult(
                "error", ShellVersion, effectiveVer, hotUpdated, null, null, null, 0,
                Array.Empty<string>(), $"未能连接更新源：{ex.Message}");
        }
    }

    public static async Task<UpdateApplyResult> ApplyHotUpdateAsync(
        UpdateManifest manifest,
        IProgress<(int Percent, string Message)>? progress = null,
        CancellationToken ct = default)
    {
        if (!TryParseVersion(manifest.Version, out var parsedVer))
        {
            throw new InvalidOperationException("更新清单版本号无效。");
        }
        var targetVer = $"{parsedVer.Major}.{parsedVer.Minor}.{parsedVer.Build}";
        var minShell = !string.IsNullOrWhiteSpace(manifest.MinShellVersion) ? manifest.MinShellVersion : targetVer;
        if (CompareVersion(minShell, ShellVersion) > 0)
        {
            throw new InvalidOperationException($"新版本 v{targetVer} 需要主程序外壳 >= v{minShell}，请前往下载新版主程序。");
        }
        var payload = manifest.Payload ?? throw new InvalidOperationException("更新清单缺少 payload 载荷配置。");
        var expectedSha = (payload.Sha256 ?? "").Trim().ToLowerInvariant();
        if (!Sha256Regex.IsMatch(expectedSha))
        {
            throw new InvalidOperationException("更新清单中的 SHA-256 校验和格式非法。");
        }

        var (rawManifestUrl, isCustom) = ResolveManifestUrl();
        var manifestUri = ValidateManifestUri(rawManifestUrl, isCustom);
        var downloadUri = ValidateDownloadUri(payload.Url, manifestUri, isCustom);

        var updatesRoot = UpdatesRoot;
        Directory.CreateDirectory(updatesRoot);
        var partPath = Path.Combine(updatesRoot, $"payload-{targetVer}-{Guid.NewGuid():N}.part");
        var stagingDir = Path.Combine(updatesRoot, $"{targetVer}.tmp-{Guid.NewGuid():N}");
        var finalDir = Path.Combine(updatesRoot, targetVer);

        try
        {
            progress?.Report((5, $"正在下载 v{targetVer} 汉化资源包…"));
            using var client = CreateHttpClient(TimeSpan.FromMinutes(3), bypassProxy: IsLoopbackHost(downloadUri.Host));
            using var resp = await SendWithValidatedRedirectsAsync(client, downloadUri, manifestUri, isCustom, ct);
            if (!resp.IsSuccessStatusCode)
            {
                throw new InvalidOperationException($"下载失败，远端返回状态码 {(int)resp.StatusCode}。");
            }
            var totalBytes = resp.Content.Headers.ContentLength ?? payload.Size;
            if (totalBytes > MaxPayloadBytes)
            {
                throw new InvalidOperationException("下载载荷包体积超出 64 MB 安全上限。");
            }

            long downloaded = 0;
            using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            await using (var remoteStream = await resp.Content.ReadAsStreamAsync(ct))
            await using (var fileStream = new FileStream(partPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                var buffer = new byte[81920];
                int lastPct = -1;
                int n;
                while ((n = await remoteStream.ReadAsync(buffer, ct)) > 0)
                {
                    downloaded += n;
                    if (downloaded > MaxPayloadBytes)
                    {
                        throw new InvalidOperationException("下载载荷包体积超出 64 MB 安全上限。");
                    }
                    sha256.AppendData(buffer, 0, n);
                    await fileStream.WriteAsync(buffer.AsMemory(0, n), ct);
                    if (totalBytes > 0)
                    {
                        var pct = (int)Math.Clamp(5 + downloaded * 75 / totalBytes, 5, 80);
                        if (pct != lastPct)
                        {
                            lastPct = pct;
                            progress?.Report((pct, $"正在下载 v{targetVer}（{downloaded / 1024.0 / 1024.0:F1} / {totalBytes / 1024.0 / 1024.0:F1} MB）…"));
                        }
                    }
                }
            }

            if (payload.Size > 0 && downloaded != payload.Size)
            {
                throw new InvalidOperationException($"文件字节数不匹配：期望 {payload.Size} 字节，实际 {downloaded} 字节。");
            }

            progress?.Report((84, "正在执行 SHA-256 逐字节完整性校验…"));
            var actualSha = Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant();
            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(actualSha), Encoding.ASCII.GetBytes(expectedSha)))
            {
                throw new InvalidOperationException($"SHA-256 校验失败（远端包可能已损坏或被篡改）。期望 {expectedSha[..16]}…，实际 {actualSha[..16]}…。");
            }

            progress?.Report((90, "校验通过，正在安全解压并核验词库文件…"));
            ExtractZipSafely(partPath, stagingDir);
            File.WriteAllText(Path.Combine(stagingDir, ".complete"), actualSha, new UTF8Encoding(false));
            if (!HasCompletePayload(stagingDir))
            {
                throw new InvalidOperationException("热更新包缺少必备核心脚本或中文词库文件，已取消应用。");
            }

            if (Directory.Exists(finalDir))
            {
                var backupOld = Path.Combine(updatesRoot, $"{targetVer}.old-{Guid.NewGuid():N}");
                Directory.Move(finalDir, backupOld);
                try { Directory.Delete(backupOld, true); } catch { }
            }
            Directory.Move(stagingDir, finalDir);

            var activeRec = new ActiveHotUpdateRecord(targetVer, actualSha, ShellVersion, DateTimeOffset.UtcNow.ToString("O"));
            var activeTmp = Path.Combine(updatesRoot, $"active.json.tmp-{Guid.NewGuid():N}");
            var activePath = Path.Combine(updatesRoot, "active.json");
            File.WriteAllText(activeTmp, JsonSerializer.Serialize(activeRec, JsonOptions) + "\n", new UTF8Encoding(false));
            File.Move(activeTmp, activePath, overwrite: true);

            PruneOldHotUpdates(updatesRoot, finalDir);
            Installer.ResetPayloadCache();

            progress?.Report((100, $"已热更新至 v{targetVer} 并即时生效。"));
            return new UpdateApplyResult(true, targetVer, finalDir, actualSha, $"已成功热更新至 v{targetVer}，可直接点击「开始汉化」。");
        }
        finally
        {
            try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }
            try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, true); } catch { }
        }
    }

    public static void ExtractZipSafely(string zipPath, string destinationDir)
    {
        Directory.CreateDirectory(destinationDir);
        var destFull = Path.GetFullPath(destinationDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            var rawName = entry.FullName.Replace('/', Path.DirectorySeparatorChar);
            if (string.IsNullOrWhiteSpace(rawName)) continue;
            if (Path.IsPathRooted(rawName) || rawName.Contains(':'))
            {
                throw new InvalidOperationException($"检测到不安全的压缩包路径：{entry.FullName}");
            }
            var targetPath = Path.GetFullPath(Path.Combine(destinationDir, rawName));
            if (!targetPath.StartsWith(destFull, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"检测到压缩包路径穿越攻击：{entry.FullName}");
            }
            if (entry.FullName.EndsWith("/") || entry.FullName.EndsWith("\\"))
            {
                Directory.CreateDirectory(targetPath);
                continue;
            }
            var parent = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            entry.ExtractToFile(targetPath, overwrite: true);
        }
    }

    private static void PruneOldHotUpdates(string updatesRoot, string keepDir)
    {
        try
        {
            var keepFull = Path.GetFullPath(keepDir);
            foreach (var dir in Directory.EnumerateDirectories(updatesRoot))
            {
                var full = Path.GetFullPath(dir);
                if (!string.Equals(full, keepFull, StringComparison.OrdinalIgnoreCase) &&
                    !Path.GetFileName(dir).Contains(".tmp-", StringComparison.OrdinalIgnoreCase))
                {
                    try { Directory.Delete(dir, true); } catch { }
                }
            }
        }
        catch { }
    }

    public static void OpenReleasePage(string? url)
    {
        var fallback = $"https://github.com/{DefaultRepo}/releases/latest";
        var target = string.IsNullOrWhiteSpace(url) ? fallback : url.Trim();
        var (rawManifestUrl, isCustom) = ResolveManifestUrl();
        var manifestUri = ValidateManifestUri(rawManifestUrl, isCustom);
        var safeUri = ValidateDownloadUri(target, manifestUri, isCustom);
        Process.Start(new ProcessStartInfo(safeUri.AbsoluteUri) { UseShellExecute = true });
    }
}

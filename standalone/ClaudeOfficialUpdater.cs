using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ClaudeZhStandalone;

public sealed record ClaudeOfficialUpdateCheckResult(
    string Status,
    string CurrentVersion,
    string LatestVersion,
    string PendingVersion,
    string DownloadUrl,
    string Sha256,
    long Size,
    string Message
);

/// <summary>
/// Claude Desktop 官方 MSIX 版本只读检查器：
/// 仅允许访问官方受信任 HTTPS 域名（api.anthropic.com / downloads.claude.ai），
/// 每次查询使用全新匿名随机标识，绝不读取用户 API 密钥或设备硬件码。
/// </summary>
public static class ClaudeOfficialUpdater
{
    private const long MaxResponseBytes = 512 * 1024;
    private static readonly Regex VersionRegex = new(@"^[vV]?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", RegexOptions.Compiled);

    internal static Version? ParseNormalizedVersion(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var m = VersionRegex.Match(raw.Trim());
        if (!m.Success) return null;
        var major = int.Parse(m.Groups[1].Value);
        var minor = int.Parse(m.Groups[2].Value);
        var build = int.Parse(m.Groups[3].Value);
        var rev = m.Groups[4].Success && !string.IsNullOrEmpty(m.Groups[4].Value) ? int.Parse(m.Groups[4].Value) : 0;
        return new Version(major, minor, build, rev);
    }

    internal static Uri ValidateOfficialUrl(string url, string kind, bool allowLoopback)
    {
        if (string.IsNullOrWhiteSpace(url))
            throw new InvalidOperationException("官方更新地址为空。");
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
            throw new InvalidOperationException($"官方更新地址格式非法：{url}");
        if (!string.IsNullOrEmpty(uri.UserInfo))
            throw new InvalidOperationException($"拒绝包含内嵌凭据的不安全地址：{uri.Host}");

        var isLoopback = uri.IsLoopback ||
                         uri.Host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                         uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
        if (isLoopback && allowLoopback)
        {
            if (uri.Scheme is not ("http" or "https"))
                throw new InvalidOperationException($"本地测试地址仅支持 HTTP/HTTPS：{url}");
            return uri;
        }

        if (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"官方更新地址必须使用加密 HTTPS 协议：{url}");

        if (kind == "api")
        {
            if (!uri.Host.Equals("api.anthropic.com", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"官方更新接口域名不在白名单：{uri.Host}");
        }
        else
        {
            if (!uri.Host.Equals("downloads.claude.ai", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"官方安装包下载域名不在白名单：{uri.Host}");
            if (!uri.AbsolutePath.StartsWith("/releases/", StringComparison.OrdinalIgnoreCase) ||
                !uri.AbsolutePath.EndsWith(".msix", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"官方安装包路径不符合 MSIX 规范：{uri.AbsolutePath}");
        }

        return uri;
    }

    public static async Task<ClaudeOfficialUpdateCheckResult> CheckAsync(CancellationToken cancellationToken = default)
    {
        var currentVerStr = Installer.DetectInstalledMsixClaudeVersion();
        var stability = Installer.DetectClaudeStability();
        var pendingVerStr = stability.PendingUpdateVersion ?? "";

        var curVer = ParseNormalizedVersion(currentVerStr);
        var pendingVer = ParseNormalizedVersion(pendingVerStr);

        var envOverride = Environment.GetEnvironmentVariable("CLAUDE_ZH_OFFICIAL_UPDATE_API_URL");
        var allowLoopback = !string.IsNullOrWhiteSpace(envOverride);
        var arch = RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64";
        var queryVer = curVer?.ToString() ?? "0.0.0.0";
        var osVer = Environment.OSVersion.Version.ToString();
        var anonId = Guid.NewGuid().ToString();

        var apiUrl = allowLoopback
            ? envOverride!.Trim()
            : $"https://api.anthropic.com/api/desktop/win32/{arch}/msix/update?device_id={Uri.EscapeDataString(anonId)}&version={Uri.EscapeDataString(queryVer)}&os_version={Uri.EscapeDataString(osVer)}";

        try
        {
            var body = await FetchOfficialJsonAsync(apiUrl, allowLoopback, cancellationToken);
            if (string.IsNullOrWhiteSpace(body))
            {
                if (!string.IsNullOrEmpty(pendingVerStr))
                {
                    return new ClaudeOfficialUpdateCheckResult(
                        "pending_ready", currentVerStr, pendingVerStr, pendingVerStr, "", "", 0,
                        $"本机已就绪挂起官方新版（{pendingVerStr}），点击「升级官方版」即可安全切齐并自动重汉化。");
                }
                return new ClaudeOfficialUpdateCheckResult(
                    "up_to_date", currentVerStr, currentVerStr, pendingVerStr, "", "", 0,
                    string.IsNullOrEmpty(currentVerStr) ? "未检测到商店版 Claude。" : $"当前 Claude（{currentVerStr}）已是官方最新。");
            }

            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            var latestRaw = root.TryGetProperty("currentRelease", out var cr) && cr.ValueKind == JsonValueKind.String
                ? cr.GetString() ?? ""
                : (root.TryGetProperty("version", out var vv) && vv.ValueKind == JsonValueKind.String ? vv.GetString() ?? "" : "");

            var latestVer = ParseNormalizedVersion(latestRaw);
            if (latestVer is null)
            {
                throw new InvalidOperationException($"官方接口未返回有效版本号：{latestRaw}");
            }

            var dlUrl = "";
            var sha256 = "";
            long size = 0;

            if (root.TryGetProperty("releases", out var rels) && rels.ValueKind == JsonValueKind.Array)
            {
                JsonElement? picked = null;
                foreach (var item in rels.EnumerateArray())
                {
                    if (item.TryGetProperty("version", out var iv) && string.Equals(iv.GetString(), latestRaw, StringComparison.Ordinal))
                    {
                        picked = item;
                        break;
                    }
                    picked ??= item;
                }
                if (picked is { ValueKind: JsonValueKind.Object } obj &&
                    obj.TryGetProperty("updateTo", out var ut) &&
                    ut.ValueKind == JsonValueKind.Object)
                {
                    if (ut.TryGetProperty("url", out var u) && u.ValueKind == JsonValueKind.String) dlUrl = u.GetString() ?? "";
                    if (ut.TryGetProperty("sha256", out var s) && s.ValueKind == JsonValueKind.String) sha256 = (s.GetString() ?? "").Trim().ToLowerInvariant();
                    if (ut.TryGetProperty("size", out var sz) && sz.TryGetInt64(out var parsedSz)) size = parsedSz;
                }
            }

            if (!string.IsNullOrEmpty(dlUrl))
            {
                ValidateOfficialUrl(dlUrl, "download", allowLoopback);
            }

            var latestNorm = latestVer.ToString();

            if (pendingVer is not null && pendingVer >= latestVer)
            {
                return new ClaudeOfficialUpdateCheckResult(
                    "pending_ready", currentVerStr, latestNorm, pendingVerStr, dlUrl, sha256, size,
                    $"本机已就绪官方新版 {pendingVerStr}（待切换），点击「升级官方版」免重下安全切换并自动重汉化。");
            }

            if (curVer is null || latestVer > curVer)
            {
                var sizeText = size > 0 ? $"，约 {size / 1024.0 / 1024.0:F0} MB" : "";
                return new ClaudeOfficialUpdateCheckResult(
                    "update_available", currentVerStr, latestNorm, pendingVerStr, dlUrl, sha256, size,
                    $"发现 Claude 官方新版 {latestNorm}（当前 {(string.IsNullOrEmpty(currentVerStr) ? "未知" : currentVerStr)}{sizeText}），点击「升级官方版」一键安全升级并自动汉化。");
            }

            return new ClaudeOfficialUpdateCheckResult(
                "up_to_date", currentVerStr, latestNorm, pendingVerStr, dlUrl, sha256, size,
                $"当前 Claude Desktop（{currentVerStr}）已是官方最新正式版。");
        }
        catch (Exception ex)
        {
            if (!string.IsNullOrEmpty(pendingVerStr))
            {
                return new ClaudeOfficialUpdateCheckResult(
                    "pending_ready", currentVerStr, pendingVerStr, pendingVerStr, "", "", 0,
                    $"本机已就绪挂起官方新版 {pendingVerStr}，点击「升级官方版」即可安全切齐并自动重汉化。");
            }
            return new ClaudeOfficialUpdateCheckResult(
                "error", currentVerStr, "", pendingVerStr, "", "", 0,
                $"检查 Claude 官方版本未成功：{ex.Message}");
        }
    }

    private static async Task<string> FetchOfficialJsonAsync(string url, bool allowLoopback, CancellationToken ct)
    {
        var current = url;
        for (var hop = 0; hop <= 3; hop++)
        {
            var uri = ValidateOfficialUrl(current, "api", allowLoopback);
            using var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                UseProxy = !uri.IsLoopback,
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(18) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("ClaudeDesktop-ZH-CN-SafeUpgrader/1.0");

            using var resp = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
            var code = (int)resp.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308)
            {
                var loc = resp.Headers.Location;
                if (loc is null) throw new InvalidOperationException($"官方更新接口收到空重定向（HTTP {code}）。");
                current = new Uri(uri, loc).AbsoluteUri;
                continue;
            }
            if (resp.StatusCode == HttpStatusCode.NoContent) return "";
            resp.EnsureSuccessStatusCode();

            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            using var ms = new MemoryStream();
            var buf = new byte[16384];
            long total = 0;
            int n;
            while ((n = await stream.ReadAsync(buf, ct)) > 0)
            {
                total += n;
                if (total > MaxResponseBytes) throw new InvalidOperationException("官方更新接口响应体积超过安全上限。");
                ms.Write(buf, 0, n);
            }
            return System.Text.Encoding.UTF8.GetString(ms.ToArray());
        }
        throw new InvalidOperationException("官方更新接口重定向次数过多。");
    }
}

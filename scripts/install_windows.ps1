# 本汉化包只处理第三方 API 模式。Claude 官方已原生支持简体/繁体中文界面，
# 在线账号模式的中文化交给官方实现。Claude 4.29+ 将前端放进 ion-dist.asar，
# 4.29+ 的主进程壳层菜单只读取 app.asar 内的 resources/i18n 词库；安装器会重建
# ion-dist.asar、就地改写 app.asar，并同步 Claude.exe 内嵌的 ASAR 头哈希，因此
# 这类布局下 Claude.exe 的 Authenticode 签名会失效。
param(
    [switch]$Interactive,

    [Parameter(Position = 0)]
    [ValidateSet("install", "uninstall", "upgrade-claude", "disable-updates", "enable-updates", "sync-skills", "unsync-skills")]
    [string]$Action = "install",

    [Parameter(Position = 1)]
    [ValidateSet("zh-CN", "zh-TW", "zh-HK")]
    [string]$Language = "zh-CN",

    [string]$OriginalUserSid = "",
    [string]$OriginalUserProfile = "",
    [string]$OriginalAppData = "",
    [string]$OriginalLocalAppData = "",

    # 提权场景下环境变量不保证继承到管理员进程，调用方用这个参数显式指定日志位置，
    # 让普通权限的界面能实时读到提权子进程的进度。
    [string]$StageLogPath = "",

    # 自动化调用（Magpie 插件、独立 EXE）不需要联网检查上游新版本。
    [switch]$SkipUpdateCheck,

    # 自检模式：只走参数解析、权限探测与备份检测，绝不关闭 Claude、
    # 绝不改写 asar / Claude.exe。用来自检调用链，不触碰真实安装。
    [switch]$SelfTest,

    # 非交互安装（脚本调用、自动化）默认不允许接管 WindowsApps 的所有权。
    # 需要显式授权，避免在没人确认的情况下静默改动系统保护目录的 ACL。
    [switch]$AllowTakeOwnership,

    # 汉化商店版（MSIX）时默认通过官方策略暂停后台静默自动更新，防止静默更新将旧包置入
    # 延迟挂起态（0x200000）导致打不开或洗白汉化；传入此开关则保留官方自动更新。
    [switch]$KeepAutoUpdates
)

$ErrorActionPreference = "Stop"

# 防止从 PowerShell 7（pwsh）拉起 Windows PowerShell 5.1 时继承 PS7 模块路径，
# 导致 Microsoft.PowerShell.Security / Appx 等系统内置模块被不兼容清单遮蔽。
if ($PSVersionTable.PSVersion.Major -le 5) {
    $ps51Modules = Join-Path $PSHOME "Modules"
    if (Test-Path -LiteralPath $ps51Modules -PathType Container) {
        $cleanModulePaths = @(
            $env:PSModulePath -split ";" | Where-Object {
                $_ -and ($_ -notmatch '(?i)\\PowerShell\\7(\\|$)') -and ($_.TrimEnd('\') -ne $ps51Modules.TrimEnd('\'))
            }
        )
        $env:PSModulePath = (@($ps51Modules) + $cleanModulePaths) -join ";"
    }
}

# 统一单次编译 C# 高性能引擎（兼容 Windows PowerShell 5.1 / .NET Framework 4.x / C# 5.0）：
# 汇总控制台模式、BMH 可执行文件完整性扫描、轻量零依赖 JSON 读写器、词库高速合并、
# Aho-Corasick 顺序零漂移硬编码替换、零落盘流式差量 ASAR 修补与快速 ASAR 打包。
$script:ClaudeZhFastEngineSource = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace ClaudeZh
{
    public static class ConsoleModeHelper
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

        public static void DisableQuickEdit()
        {
            IntPtr handle = GetStdHandle(-10);
            if (handle == IntPtr.Zero || handle == new IntPtr(-1)) return;
            uint mode;
            if (!GetConsoleMode(handle, out mode)) return;
            mode &= ~0x0040u; // 禁用快速编辑模式
            mode |= 0x0080u;  // 启用扩展标志
            SetConsoleMode(handle, mode);
        }
    }

    public static class PrivilegeHelper
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr TokenHandle,
            bool DisableAllPrivileges,
            ref TOKEN_PRIVILEGES NewState,
            uint BufferLength,
            IntPtr PreviousState,
            IntPtr ReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const int ERROR_NOT_ALL_ASSIGNED = 1300;

        public static bool EnablePrivilege(string privilegeName)
        {
            if (string.IsNullOrEmpty(privilegeName)) return false;
            IntPtr token = IntPtr.Zero;
            try
            {
                IntPtr currentProc = System.Diagnostics.Process.GetCurrentProcess().Handle;
                if (!OpenProcessToken(currentProc, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
                {
                    return false;
                }
                LUID luid;
                if (!LookupPrivilegeValue(null, privilegeName, out luid))
                {
                    return false;
                }
                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Luid = luid;
                tp.Attributes = SE_PRIVILEGE_ENABLED;
                if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                {
                    return false;
                }
                return Marshal.GetLastWin32Error() != ERROR_NOT_ALL_ASSIGNED;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (token != IntPtr.Zero) CloseHandle(token);
            }
        }
    }

    public static class ExeIntegrityScanner
    {
        private static readonly byte[] CommonTail = Encoding.ASCII.GetBytes("\",\"alg\":\"SHA256\",\"value\":\"");
        private static readonly int[] TailSkip = BuildBmhSkip(CommonTail);

        private static int[] BuildBmhSkip(byte[] pattern)
        {
            int[] skip = new int[256];
            int len = pattern.Length;
            for (int i = 0; i < 256; i++) skip[i] = len;
            for (int i = 0; i < len - 1; i++) skip[pattern[i]] = len - 1 - i;
            return skip;
        }

        private static byte[][] BuildCandidatePrefixes(string asarName)
        {
            string bs = "\\";
            string fw = "/";
            return new byte[][]
            {
                Encoding.ASCII.GetBytes("{\"file\":\"resources" + bs + bs + asarName),
                Encoding.ASCII.GetBytes("resources" + bs + bs + asarName),
                Encoding.ASCII.GetBytes("{\"file\":\"resources" + fw + asarName),
                Encoding.ASCII.GetBytes("resources" + fw + asarName),
                Encoding.ASCII.GetBytes("resources" + bs + asarName)
            };
        }

        private static bool IsHex64(byte[] buf, int offset)
        {
            for (int i = 0; i < 64; i++)
            {
                byte b = buf[offset + i];
                bool ok = (b >= (byte)'0' && b <= (byte)'9') ||
                          (b >= (byte)'a' && b <= (byte)'f') ||
                          (b >= (byte)'A' && b <= (byte)'F');
                if (!ok) return false;
            }
            return true;
        }

        private static bool MatchBackward(byte[] buf, int endPos, byte[] prefix)
        {
            int start = endPos - prefix.Length;
            if (start < 0) return false;
            for (int i = 0; i < prefix.Length; i++)
            {
                if (buf[start + i] != prefix[i]) return false;
            }
            return true;
        }

        public static long[] FindHashOffsets(string exePath, string[] asarNames)
        {
            int targetCount = asarNames.Length;
            byte[][][] prefixes = new byte[targetCount][][];
            int maxPrefixLen = 0;
            for (int t = 0; t < targetCount; t++)
            {
                prefixes[t] = BuildCandidatePrefixes(asarNames[t]);
                for (int c = 0; c < prefixes[t].Length; c++)
                {
                    if (prefixes[t][c].Length > maxPrefixLen) maxPrefixLen = prefixes[t][c].Length;
                }
            }

            int tailLen = CommonTail.Length;
            int tailLast = tailLen - 1;
            int maxPatLen = maxPrefixLen + tailLen;
            int[,] hitCounts = new int[targetCount, 5];
            long[,] firstOffsets = new long[targetCount, 5];
            for (int t = 0; t < targetCount; t++)
            {
                for (int c = 0; c < 5; c++) firstOffsets[t, c] = -1L;
            }

            const int chunkSize = 4 * 1024 * 1024;
            int overlap = maxPatLen - 1;
            byte[] buffer = new byte[chunkSize + overlap];

            using (FileStream fs = File.Open(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                int carry = 0;
                long basePos = 0L;
                while (true)
                {
                    int read = fs.Read(buffer, carry, chunkSize);
                    if (read <= 0) break;
                    int total = carry + read;
                    long blockFileOffset = basePos - carry;

                    int pos = 0;
                    int limit = total - tailLen;
                    while (pos <= limit)
                    {
                        int k = tailLast;
                        while (k >= 0 && buffer[pos + k] == CommonTail[k]) k--;
                        if (k < 0)
                        {
                            for (int t = 0; t < targetCount; t++)
                            {
                                byte[][] cands = prefixes[t];
                                for (int c = 0; c < cands.Length; c++)
                                {
                                    if (hitCounts[t, c] >= 2) continue;
                                    byte[] pref = cands[c];
                                    if (MatchBackward(buffer, pos, pref))
                                    {
                                        long absStart = blockFileOffset + (pos - pref.Length);
                                        if (hitCounts[t, c] == 0 || absStart != firstOffsets[t, c])
                                        {
                                            if (hitCounts[t, c] == 0) firstOffsets[t, c] = absStart;
                                            hitCounts[t, c]++;
                                        }
                                    }
                                }
                            }
                            pos += 1;
                        }
                        else
                        {
                            pos += TailSkip[buffer[pos + tailLast]];
                        }
                    }

                    if (total > overlap)
                    {
                        Buffer.BlockCopy(buffer, total - overlap, buffer, 0, overlap);
                        carry = overlap;
                    }
                    else
                    {
                        carry = total;
                    }
                    basePos += read;
                }
            }

            long[] results = new long[targetCount];
            for (int t = 0; t < targetCount; t++)
            {
                long found = -1L;
                for (int c = 0; c < 5; c++)
                {
                    if (hitCounts[t, c] == 0) continue;
                    if (hitCounts[t, c] > 1)
                    {
                        throw new InvalidOperationException(
                            "Could not find a unique Claude.exe " + asarNames[t] + " integrity marker. Claude bundle format may have changed.");
                    }
                    found = firstOffsets[t, c] + prefixes[t][c].Length + tailLen;
                    break;
                }
                if (found < 0)
                {
                    throw new InvalidOperationException(
                        "Could not find Claude.exe " + asarNames[t] + " integrity marker. Claude bundle format may have changed.");
                }
                results[t] = found;
            }
            return results;
        }

        public static long FindHashOffset(string exePath, string asarName)
        {
            return FindHashOffsets(exePath, new string[] { asarName })[0];
        }

        public static bool VerifyCachedOffset(string exePath, long hashOffset, string asarName)
        {
            if (hashOffset < CommonTail.Length) return false;
            byte[][] prefixes = BuildCandidatePrefixes(asarName);
            int maxPrefix = 0;
            for (int i = 0; i < prefixes.Length; i++)
            {
                if (prefixes[i].Length > maxPrefix) maxPrefix = prefixes[i].Length;
            }
            int lookback = maxPrefix + CommonTail.Length;
            long start = hashOffset - lookback;
            if (start < 0)
            {
                lookback = (int)hashOffset;
                start = 0;
            }

            using (FileStream fs = File.Open(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                if (hashOffset + 64 > fs.Length) return false;
                byte[] buf = new byte[lookback + 64];
                fs.Seek(start, SeekOrigin.Begin);
                int read = 0;
                while (read < buf.Length)
                {
                    int n = fs.Read(buf, read, buf.Length - read);
                    if (n <= 0) return false;
                    read += n;
                }
                if (!IsHex64(buf, lookback)) return false;
                int tailStart = lookback - CommonTail.Length;
                if (tailStart < 0) return false;
                for (int i = 0; i < CommonTail.Length; i++)
                {
                    if (buf[tailStart + i] != CommonTail[i]) return false;
                }
                for (int c = 0; c < prefixes.Length; c++)
                {
                    if (MatchBackward(buf, tailStart, prefixes[c])) return true;
                }
                return false;
            }
        }
    }

    public sealed class JsonObject
    {
        public readonly List<string> Keys;
        public readonly List<object> Values;
        private readonly Dictionary<string, int> _index;

        public JsonObject(int capacity)
        {
            Keys = new List<string>(capacity);
            Values = new List<object>(capacity);
            _index = new Dictionary<string, int>(capacity, StringComparer.Ordinal);
        }

        public JsonObject() : this(4) { }

        public int Count { get { return Keys.Count; } }

        public bool ContainsKey(string key) { return _index.ContainsKey(key); }

        public bool TryGet(string key, out object value)
        {
            int idx;
            if (_index.TryGetValue(key, out idx))
            {
                value = Values[idx];
                return true;
            }
            value = null;
            return false;
        }

        public object GetOrNull(string key)
        {
            int idx;
            return _index.TryGetValue(key, out idx) ? Values[idx] : null;
        }

        public void Set(string key, object value)
        {
            int idx;
            if (_index.TryGetValue(key, out idx))
            {
                Values[idx] = value;
            }
            else
            {
                _index[key] = Keys.Count;
                Keys.Add(key);
                Values.Add(value);
            }
        }

        public bool Remove(string key)
        {
            int idx;
            if (!_index.TryGetValue(key, out idx)) return false;
            Keys.RemoveAt(idx);
            Values.RemoveAt(idx);
            _index.Remove(key);
            for (int i = idx; i < Keys.Count; i++)
            {
                _index[Keys[i]] = i;
            }
            return true;
        }
    }

    public static class FastJson
    {
        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);

        private sealed class Parser
        {
            private readonly string _s;
            private readonly int _len;
            private int _pos;

            public Parser(string s)
            {
                _s = s;
                _len = s.Length;
                _pos = 0;
                if (_len > 0 && _s[0] == '\uFEFF') _pos = 1;
            }

            public object ParseRoot()
            {
                SkipWs();
                object val = ParseValue();
                SkipWs();
                if (_pos != _len) throw new FormatException("JSON 末尾存在多余字符，位置 " + _pos);
                return val;
            }

            private void SkipWs()
            {
                while (_pos < _len)
                {
                    char c = _s[_pos];
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') _pos++;
                    else break;
                }
            }

            private object ParseValue()
            {
                if (_pos >= _len) throw new FormatException("JSON 意外结束");
                char c = _s[_pos];
                if (c == '{') return ParseObject();
                if (c == '[') return ParseArray();
                if (c == '"') return ParseString();
                if (c == 't')
                {
                    ExpectLiteral("true");
                    return true;
                }
                if (c == 'f')
                {
                    ExpectLiteral("false");
                    return false;
                }
                if (c == 'n')
                {
                    ExpectLiteral("null");
                    return null;
                }
                if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber();
                throw new FormatException("JSON 非法字符 '" + c + "'，位置 " + _pos);
            }

            private void ExpectLiteral(string lit)
            {
                if (_pos + lit.Length > _len) throw new FormatException("JSON 字面量截断，位置 " + _pos);
                for (int i = 0; i < lit.Length; i++)
                {
                    if (_s[_pos + i] != lit[i]) throw new FormatException("JSON 非法字面量，位置 " + _pos);
                }
                _pos += lit.Length;
            }

            private JsonObject ParseObject()
            {
                _pos++; // 跳过 '{'
                SkipWs();
                JsonObject obj = new JsonObject();
                if (_pos < _len && _s[_pos] == '}')
                {
                    _pos++;
                    return obj;
                }
                while (true)
                {
                    SkipWs();
                    if (_pos >= _len || _s[_pos] != '"') throw new FormatException("JSON 对象键缺少双引号，位置 " + _pos);
                    string key = ParseString();
                    SkipWs();
                    if (_pos >= _len || _s[_pos] != ':') throw new FormatException("JSON 对象缺少冒号，位置 " + _pos);
                    _pos++;
                    SkipWs();
                    object val = ParseValue();
                    obj.Set(key, val);
                    SkipWs();
                    if (_pos >= _len) throw new FormatException("JSON 对象未闭合");
                    char ch = _s[_pos++];
                    if (ch == '}') return obj;
                    if (ch != ',') throw new FormatException("JSON 对象缺少逗号或闭合括号，位置 " + (_pos - 1));
                }
            }

            private List<object> ParseArray()
            {
                _pos++; // 跳过 '['
                SkipWs();
                List<object> list = new List<object>();
                if (_pos < _len && _s[_pos] == ']')
                {
                    _pos++;
                    return list;
                }
                while (true)
                {
                    SkipWs();
                    list.Add(ParseValue());
                    SkipWs();
                    if (_pos >= _len) throw new FormatException("JSON 数组未闭合");
                    char ch = _s[_pos++];
                    if (ch == ']') return list;
                    if (ch != ',') throw new FormatException("JSON 数组缺少逗号或闭合括号，位置 " + (_pos - 1));
                }
            }

            private string ParseString()
            {
                _pos++; // 跳过起始 '"'
                int start = _pos;
                while (_pos < _len)
                {
                    char c = _s[_pos];
                    if (c == '"')
                    {
                        string fast = _s.Substring(start, _pos - start);
                        _pos++;
                        return fast;
                    }
                    if (c == '\\') break;
                    if (c < 0x20) throw new FormatException("JSON 字符串包含未转义控制字符，位置 " + _pos);
                    _pos++;
                }
                if (_pos >= _len) throw new FormatException("JSON 字符串未闭合");

                StringBuilder sb = new StringBuilder(_pos - start + 32);
                if (_pos > start) sb.Append(_s, start, _pos - start);
                while (_pos < _len)
                {
                    char c = _s[_pos++];
                    if (c == '"') return sb.ToString();
                    if (c == '\\')
                    {
                        if (_pos >= _len) throw new FormatException("JSON 转义序列截断");
                        char esc = _s[_pos++];
                        switch (esc)
                        {
                            case '"': sb.Append('"'); break;
                            case '\\': sb.Append('\\'); break;
                            case '/': sb.Append('/'); break;
                            case 'b': sb.Append('\b'); break;
                            case 'f': sb.Append('\f'); break;
                            case 'n': sb.Append('\n'); break;
                            case 'r': sb.Append('\r'); break;
                            case 't': sb.Append('\t'); break;
                            case 'u':
                                if (_pos + 4 > _len) throw new FormatException("JSON Unicode 转义截断");
                                int code = ParseHex4(_s, _pos);
                                _pos += 4;
                                sb.Append((char)code);
                                break;
                            default:
                                throw new FormatException("JSON 非法转义符 \\" + esc);
                        }
                    }
                    else
                    {
                        if (c < 0x20) throw new FormatException("JSON 字符串包含未转义控制字符，位置 " + (_pos - 1));
                        sb.Append(c);
                    }
                }
                throw new FormatException("JSON 字符串未闭合");
            }

            private static int ParseHex4(string s, int offset)
            {
                int v = 0;
                for (int i = 0; i < 4; i++)
                {
                    char c = s[offset + i];
                    int d;
                    if (c >= '0' && c <= '9') d = c - '0';
                    else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
                    else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
                    else throw new FormatException("JSON 非法十六进制转义字符 '" + c + "'");
                    v = (v << 4) | d;
                }
                return v;
            }

            private object ParseNumber()
            {
                int start = _pos;
                bool isFloat = false;
                if (_s[_pos] == '-') _pos++;
                if (_pos >= _len || _s[_pos] < '0' || _s[_pos] > '9')
                    throw new FormatException("JSON 非法数字，位置 " + start);
                if (_s[_pos] == '0') _pos++;
                else
                {
                    while (_pos < _len && _s[_pos] >= '0' && _s[_pos] <= '9') _pos++;
                }
                if (_pos < _len && _s[_pos] == '.')
                {
                    isFloat = true;
                    _pos++;
                    if (_pos >= _len || _s[_pos] < '0' || _s[_pos] > '9')
                        throw new FormatException("JSON 小数部分缺失，位置 " + _pos);
                    while (_pos < _len && _s[_pos] >= '0' && _s[_pos] <= '9') _pos++;
                }
                if (_pos < _len && (_s[_pos] == 'e' || _s[_pos] == 'E'))
                {
                    isFloat = true;
                    _pos++;
                    if (_pos < _len && (_s[_pos] == '+' || _s[_pos] == '-')) _pos++;
                    if (_pos >= _len || _s[_pos] < '0' || _s[_pos] > '9')
                        throw new FormatException("JSON 指数部分缺失，位置 " + _pos);
                    while (_pos < _len && _s[_pos] >= '0' && _s[_pos] <= '9') _pos++;
                }
                string numStr = _s.Substring(start, _pos - start);
                if (!isFloat)
                {
                    long iv;
                    if (long.TryParse(numStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out iv)) return iv;
                }
                return double.Parse(numStr, NumberStyles.Float, CultureInfo.InvariantCulture);
            }
        }

        public static object Parse(string json)
        {
            if (json == null) throw new FormatException("JSON 内容为空");
            return new Parser(json).ParseRoot();
        }

        public static string Serialize(object value, int initialCapacity)
        {
            StringBuilder sb = new StringBuilder(initialCapacity);
            WriteValue(sb, value);
            return sb.ToString();
        }

        public static string Serialize(object value)
        {
            return Serialize(value, 256);
        }

        public static byte[] SerializeToUtf8Bytes(object value, int initialCapacity)
        {
            return Utf8NoBom.GetBytes(Serialize(value, initialCapacity));
        }

        public static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
            int start = 0;
            int len = s.Length;
            for (int i = 0; i < len; i++)
            {
                char c = s[i];
                if (c == '"' || c == '\\' || c < 0x20)
                {
                    if (i > start) sb.Append(s, start, i - start);
                    switch (c)
                    {
                        case '"': sb.Append("\\\""); break;
                        case '\\': sb.Append("\\\\"); break;
                        case '\b': sb.Append("\\b"); break;
                        case '\f': sb.Append("\\f"); break;
                        case '\n': sb.Append("\\n"); break;
                        case '\r': sb.Append("\\r"); break;
                        case '\t': sb.Append("\\t"); break;
                        default:
                            sb.Append("\\u");
                            sb.Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                            break;
                    }
                    start = i + 1;
                }
            }
            if (len > start) sb.Append(s, start, len - start);
            sb.Append('"');
        }

        public static void WriteValue(StringBuilder sb, object value)
        {
            if (value == null)
            {
                sb.Append("null");
                return;
            }
            string s = value as string;
            if (s != null)
            {
                WriteString(sb, s);
                return;
            }
            JsonObject obj = value as JsonObject;
            if (obj != null)
            {
                sb.Append('{');
                int count = obj.Keys.Count;
                for (int i = 0; i < count; i++)
                {
                    if (i > 0) sb.Append(',');
                    WriteString(sb, obj.Keys[i]);
                    sb.Append(':');
                    WriteValue(sb, obj.Values[i]);
                }
                sb.Append('}');
                return;
            }
            List<object> list = value as List<object>;
            if (list != null)
            {
                sb.Append('[');
                for (int i = 0; i < list.Count; i++)
                {
                    if (i > 0) sb.Append(',');
                    WriteValue(sb, list[i]);
                }
                sb.Append(']');
                return;
            }
            if (value is bool)
            {
                sb.Append(((bool)value) ? "true" : "false");
                return;
            }
            if (value is long)
            {
                sb.Append(((long)value).ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is int)
            {
                sb.Append(((int)value).ToString(CultureInfo.InvariantCulture));
                return;
            }
            if (value is double)
            {
                sb.Append(((double)value).ToString("R", CultureInfo.InvariantCulture));
                return;
            }
            WriteString(sb, Convert.ToString(value, CultureInfo.InvariantCulture));
        }
    }

    public sealed class LocaleMergeResult
    {
        public int Changed;
        public string Json;
    }

    public static class LocaleMerger
    {
        public static LocaleMergeResult Merge(string targetJson, string overrideJson)
        {
            JsonObject target = FastJson.Parse(targetJson) as JsonObject;
            if (target == null) throw new FormatException("目标词库不是 JSON 对象");
            JsonObject over = FastJson.Parse(overrideJson) as JsonObject;
            if (over == null) throw new FormatException("覆盖词库不是 JSON 对象");

            int changed = 0;
            int overCount = over.Keys.Count;
            for (int i = 0; i < overCount; i++)
            {
                string valStr = over.Values[i] as string;
                if (valStr == null) continue;
                string key = over.Keys[i];
                object existing;
                if (target.TryGet(key, out existing))
                {
                    string existingStr = existing == null
                        ? ""
                        : ((existing as string) ?? Convert.ToString(existing, CultureInfo.InvariantCulture));
                    if (!string.Equals(existingStr, valStr, StringComparison.OrdinalIgnoreCase))
                    {
                        target.Set(key, valStr);
                        changed++;
                    }
                }
                else
                {
                    target.Set(key, valStr);
                    changed++;
                }
            }

            return new LocaleMergeResult
            {
                Changed = changed,
                Json = FastJson.Serialize(target, Math.Max(256, targetJson.Length + 4096))
            };
        }
    }

    public static class AhoCorasickPatcher
    {
        private static readonly HashSet<string> StructuralLiterals = new HashSet<string>(
            new string[]
            {
                "\"Search\"", "Search",
                "\"Add\"", "Add",
                "\"Copy\"", "Copy",
                "\"Check\"", "Check",
                "\"Tasks\"", "Tasks",
                "\"Settings\"", "Settings",
                "\"Command\"", "Command",
                "\"Cancel\"", "Cancel",
                "\"Sort\"", "Sort",
                "\"Voice\"", "Voice",
                "\"Default\"", "Default",
                "\"Arguments\"", "Arguments",
                "\"Normal\"", "Normal",
                "\"All\"", "All",
                "\"Application\"", "Application",
                "\"Medium\"", "Medium",
                "\"Motion\"", "Motion",
                "\"Thinking\"", "Thinking",
                "\"Verbose\"", "Verbose"
            },
            StringComparer.OrdinalIgnoreCase);

        private static readonly Regex StructuralContextRe = new Regex(
            "(?<![A-Za-z0-9_$-])(?:as|component|displayName|glyph|[\\w$-]*[Ii]con(?:Name)?|name|role|type)\\s*[:=]\\s*(?:(?:(?:(?:[^?:\\\"'`,;{}]|\\\"[^\\\"]{0,60}\\\"|'[^']{0,60}'|`[^`]{0,60}`){1,120}?)\\?\\??\\s*(?:\\\"[^\\\"]{0,80}\\\"|'[^']{0,80}'|`[^`]{0,80}`)\\s*:\\s*)*)(?:(?:(?:[^?:\\\"'`,;{}]|\\\"[^\\\"]{0,60}\\\"|'[^']{0,60}'|`[^`]{0,60}`){1,120}?)(?:\\?\\??)?\\s*)?(?:=\\s*)?$",
            RegexOptions.Compiled);

        private static readonly Regex StructuralAliasContextRe = new Regex(
            "(?<![A-Za-z0-9_$-])[\\w$-]*[Ii]con(?:Name)?\\s*:\\s*(?<alias>[A-Za-z0-9_$]+)\\b.*?(?:=\\s*\\k<alias>\\s*===\\s*void 0\\s*\\?\\s*|=\\s*\\k<alias>\\s*!==\\s*void 0\\s*\\?\\s*\\k<alias>\\s*:\\s*|(?<![A-Za-z0-9_$-])\\k<alias>\\s*\\?\\?\\s*)$",
            RegexOptions.Compiled);

        public static bool IsLowerIdentifier(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            char c0 = s[0];
            if (c0 < 'a' || c0 > 'z') return false;
            for (int i = 1; i < s.Length; i++)
            {
                char c = s[i];
                bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
                if (!ok) return false;
            }
            return true;
        }

        public static bool IsStructuralJsReplacement(string source)
        {
            return IsLowerIdentifier(source) || StructuralLiterals.Contains(source);
        }

        public static bool IsPlainUiTextReplacement(string source)
        {
            if (source.IndexOf('\n') >= 0) return false;
            if (source.IndexOf('"') >= 0) return false;
            if (source.IndexOf('\\') >= 0) return false;
            if (source.IndexOf('=') >= 0) return false;
            if (source.IndexOf(';') >= 0) return false;
            if (source.IndexOf("=>", StringComparison.Ordinal) >= 0) return false;
            return true;
        }

        public static bool IsStructuralJsLiteralContext(string text, int literalStart)
        {
            int prefixStart = literalStart > 160 ? (literalStart - 160) : 0;
            string prefix = text.Substring(prefixStart, literalStart - prefixStart);
            if (StructuralAliasContextRe.IsMatch(prefix))
            {
                return true;
            }
            string shortPrefix = prefix.Length > 96 ? prefix.Substring(prefix.Length - 96) : prefix;
            return StructuralContextRe.IsMatch(shortPrefix);
        }

        private sealed class BuildNode
        {
            public Dictionary<char, int> Children;
            public List<int> Outputs;
        }

        internal struct EditSpan
        {
            public int Start;
            public int End;
            public EditSpan(int s, int e) { Start = s; End = e; }
        }

        internal sealed class MinHeap
        {
            private int[] _data = new int[64];
            public int Count;

            public void Clear() { Count = 0; }

            public void Push(int val)
            {
                if (Count == _data.Length)
                {
                    int[] next = new int[_data.Length * 2];
                    Buffer.BlockCopy(_data, 0, next, 0, _data.Length * 4);
                    _data = next;
                }
                int i = Count++;
                while (i > 0)
                {
                    int parent = (i - 1) >> 1;
                    if (_data[parent] <= val) break;
                    _data[i] = _data[parent];
                    i = parent;
                }
                _data[i] = val;
            }

            public int Pop()
            {
                int top = _data[0];
                int last = _data[--Count];
                if (Count > 0)
                {
                    int i = 0;
                    int half = Count >> 1;
                    while (i < half)
                    {
                        int left = (i << 1) + 1;
                        int right = left + 1;
                        int smallest = (right < Count && _data[right] < _data[left]) ? right : left;
                        if (last <= _data[smallest]) break;
                        _data[i] = _data[smallest];
                        i = smallest;
                    }
                    _data[i] = last;
                }
                return top;
            }
        }

        public sealed class ThreadWorkspace
        {
            internal readonly int[] SeenEpoch;
            internal int Epoch;
            internal readonly MinHeap Heap = new MinHeap();
            internal readonly List<EditSpan> Edits = new List<EditSpan>(32);

            internal ThreadWorkspace(int ruleCount)
            {
                SeenEpoch = new int[ruleCount];
                Epoch = 0;
            }
        }

        public sealed class RuleSet
        {
            public readonly string[] Sources;
            public readonly string[] Targets;
            public readonly bool[] IsPlain;
            public readonly int MaxSourceLen;
            public readonly int RuleCount;

            private readonly int _stateCount;
            private readonly int _denseLimit;
            private readonly int[] _denseNext;
            private readonly int[] _fail;
            private readonly int[] _dictSuffix;
            private readonly int[] _outEntry;
            private readonly int[] _directOutStart;
            private readonly int[] _directOutCount;
            private readonly int[] _directOutRules;
            private readonly int[] _edgeStart;
            private readonly int[] _edgeEnd;
            private readonly char[] _edgeChars;
            private readonly int[] _edgeTargets;
            private readonly Dictionary<char, int> _rootNonAscii;

            internal RuleSet(string[] sources, string[] targets, bool[] isPlain)
            {
                Sources = sources;
                Targets = targets;
                IsPlain = isPlain;
                RuleCount = sources.Length;

                int maxLen = 0;
                List<BuildNode> trie = new List<BuildNode>(65536);
                trie.Add(new BuildNode());

                for (int r = 0; r < sources.Length; r++)
                {
                    string pat = sources[r];
                    if (string.IsNullOrEmpty(pat)) continue;
                    if (pat.Length > maxLen) maxLen = pat.Length;
                    int cur = 0;
                    for (int k = 0; k < pat.Length; k++)
                    {
                        char ch = pat[k];
                        BuildNode node = trie[cur];
                        if (node.Children == null) node.Children = new Dictionary<char, int>(2);
                        int next;
                        if (!node.Children.TryGetValue(ch, out next))
                        {
                            next = trie.Count;
                            trie.Add(new BuildNode());
                            node.Children[ch] = next;
                        }
                        cur = next;
                    }
                    BuildNode endNode = trie[cur];
                    if (endNode.Outputs == null) endNode.Outputs = new List<int>(1);
                    endNode.Outputs.Add(r);
                }
                MaxSourceLen = maxLen;

                // BFS 顺序重排节点编号：保证浅层高频状态集中在前段，且对所有 s > 0 必有 fail[s] < s。
                int n = trie.Count;
                _stateCount = n;
                int[] oldToNew = new int[n];
                int[] newToOld = new int[n];
                for (int i = 0; i < n; i++) oldToNew[i] = -1;
                oldToNew[0] = 0;
                newToOld[0] = 0;
                int qHead = 0;
                int qTail = 1;
                int totalEdges = 0;
                int totalOutputs = 0;

                while (qHead < qTail)
                {
                    int oldId = newToOld[qHead++];
                    BuildNode bn = trie[oldId];
                    if (bn.Outputs != null) totalOutputs += bn.Outputs.Count;
                    if (bn.Children != null)
                    {
                        totalEdges += bn.Children.Count;
                        foreach (KeyValuePair<char, int> kv in bn.Children)
                        {
                            int childOld = kv.Value;
                            if (oldToNew[childOld] < 0)
                            {
                                oldToNew[childOld] = qTail;
                                newToOld[qTail] = childOld;
                                qTail++;
                            }
                        }
                    }
                }

                _edgeStart = new int[n];
                _edgeEnd = new int[n];
                _edgeChars = new char[totalEdges];
                _edgeTargets = new int[totalEdges];
                _directOutStart = new int[n];
                _directOutCount = new int[n];
                _directOutRules = new int[totalOutputs];
                _rootNonAscii = new Dictionary<char, int>();

                int ePos = 0;
                int oPos = 0;
                for (int s = 0; s < n; s++)
                {
                    BuildNode bn = trie[newToOld[s]];
                    _edgeStart[s] = ePos;
                    if (bn.Children != null && bn.Children.Count > 0)
                    {
                        int cCount = bn.Children.Count;
                        int start = ePos;
                        foreach (KeyValuePair<char, int> kv in bn.Children)
                        {
                            _edgeChars[ePos] = kv.Key;
                            _edgeTargets[ePos] = oldToNew[kv.Value];
                            if (s == 0 && kv.Key >= 128) _rootNonAscii[kv.Key] = oldToNew[kv.Value];
                            ePos++;
                        }
                        if (cCount > 1)
                        {
                            Array.Sort(_edgeChars, _edgeTargets, start, cCount);
                        }
                    }
                    _edgeEnd[s] = ePos;

                    _directOutStart[s] = oPos;
                    if (bn.Outputs != null && bn.Outputs.Count > 0)
                    {
                        _directOutCount[s] = bn.Outputs.Count;
                        for (int k = 0; k < bn.Outputs.Count; k++)
                        {
                            _directOutRules[oPos++] = bn.Outputs[k];
                        }
                    }
                }

                // 释放临时构建 Trie 供 GC 回收
                trie = null;
                oldToNew = null;
                newToOld = null;

                _denseLimit = n < 2048 ? n : 2048;
                _denseNext = new int[_denseLimit * 128];
                _fail = new int[n];
                _dictSuffix = new int[n];
                _outEntry = new int[n];
                for (int i = 0; i < n; i++)
                {
                    _dictSuffix[i] = -1;
                    _outEntry[i] = -1;
                }

                // 根节点直接 ASCII 边
                for (int e = _edgeStart[0]; e < _edgeEnd[0]; e++)
                {
                    char ch = _edgeChars[e];
                    if (ch < 128) _denseNext[ch] = _edgeTargets[e];
                }
                if (_directOutCount[0] > 0) _outEntry[0] = 0;

                // 按 BFS 序递推构建 fail / dictSuffix / outEntry 及浅层全量 DFA 转移表
                for (int s = 0; s < n; s++)
                {
                    if (s > 0 && s < _denseLimit)
                    {
                        int f = _fail[s];
                        Buffer.BlockCopy(_denseNext, f * 128 * 4, _denseNext, s * 128 * 4, 128 * 4);
                        int es = _edgeStart[s];
                        int ee = _edgeEnd[s];
                        int rowBase = s << 7;
                        for (int e = es; e < ee; e++)
                        {
                            char ch = _edgeChars[e];
                            if (ch < 128) _denseNext[rowBase | ch] = _edgeTargets[e];
                            else break; // 边已按 char 升序排列
                        }
                    }

                    int start = _edgeStart[s];
                    int end = _edgeEnd[s];
                    for (int e = start; e < end; e++)
                    {
                        char ch = _edgeChars[e];
                        int v = _edgeTargets[e];
                        int fv;
                        if (s == 0)
                        {
                            fv = 0;
                        }
                        else
                        {
                            int f = _fail[s];
                            if (f < _denseLimit && ch < 128)
                            {
                                fv = _denseNext[(f << 7) | ch];
                            }
                            else
                            {
                                fv = StepSlowBuild(f, ch);
                            }
                        }
                        _fail[v] = fv;
                        int ds = _directOutCount[fv] > 0 ? fv : _dictSuffix[fv];
                        _dictSuffix[v] = ds;
                        _outEntry[v] = _directOutCount[v] > 0 ? v : ds;
                    }
                }
            }

            private bool TryGetEdge(int state, char ch, out int target)
            {
                int lo = _edgeStart[state];
                int hi = _edgeEnd[state] - 1;
                if (hi - lo < 8)
                {
                    for (int i = lo; i <= hi; i++)
                    {
                        char ec = _edgeChars[i];
                        if (ec == ch) { target = _edgeTargets[i]; return true; }
                        if (ec > ch) break;
                    }
                    target = 0;
                    return false;
                }
                while (lo <= hi)
                {
                    int mid = (lo + hi) >> 1;
                    char ec = _edgeChars[mid];
                    if (ec == ch) { target = _edgeTargets[mid]; return true; }
                    if (ec < ch) lo = mid + 1;
                    else hi = mid - 1;
                }
                target = 0;
                return false;
            }

            private int StepSlowBuild(int state, char ch)
            {
                while (state != 0)
                {
                    if (state < _denseLimit && ch < 128)
                    {
                        return _denseNext[(state << 7) | ch];
                    }
                    int next;
                    if (TryGetEdge(state, ch, out next)) return next;
                    state = _fail[state];
                }
                if (ch < 128) return _denseNext[ch];
                int rootNext;
                return _rootNonAscii.TryGetValue(ch, out rootNext) ? rootNext : 0;
            }

            private int StepSlow(int state, char ch)
            {
                while (state != 0)
                {
                    if (state < _denseLimit && ch < 128)
                    {
                        return _denseNext[(state << 7) | ch];
                    }
                    int next;
                    if (TryGetEdge(state, ch, out next)) return next;
                    state = _fail[state];
                }
                if (ch < 128) return _denseNext[ch];
                int rootNext;
                return _rootNonAscii.TryGetValue(ch, out rootNext) ? rootNext : 0;
            }

            private void CollectOutputs(int outState, int minRuleExclusive, int[] seenEpoch, int epoch, MinHeap heap)
            {
                int o = outState;
                while (o >= 0)
                {
                    int start = _directOutStart[o];
                    int end = start + _directOutCount[o];
                    for (int k = start; k < end; k++)
                    {
                        int r = _directOutRules[k];
                        if (r > minRuleExclusive && seenEpoch[r] != epoch)
                        {
                            seenEpoch[r] = epoch;
                            heap.Push(r);
                        }
                    }
                    o = _dictSuffix[o];
                }
            }

            internal void ScanRange(string text, int start, int end, int minRuleExclusive, int[] seenEpoch, int epoch, MinHeap heap)
            {
                int state = 0;
                int denseLimit = _denseLimit;
                int[] denseNext = _denseNext;
                int[] outEntry = _outEntry;
                for (int i = start; i < end; i++)
                {
                    char c = text[i];
                    if (state < denseLimit && c < 128)
                    {
                        state = denseNext[(state << 7) | c];
                    }
                    else
                    {
                        state = StepSlow(state, c);
                    }
                    int o = outEntry[state];
                    if (o >= 0)
                    {
                        CollectOutputs(o, minRuleExclusive, seenEpoch, epoch, heap);
                    }
                }
            }

            public ThreadWorkspace CreateWorkspace()
            {
                return new ThreadWorkspace(RuleCount);
            }

            public string PatchText(string text, ThreadWorkspace ws, out int totalCount)
            {
                totalCount = 0;
                if (string.IsNullOrEmpty(text) || RuleCount == 0) return text;

                int epoch = ++ws.Epoch;
                if (epoch == int.MaxValue)
                {
                    Array.Clear(ws.SeenEpoch, 0, ws.SeenEpoch.Length);
                    ws.Epoch = 1;
                    epoch = 1;
                }
                MinHeap heap = ws.Heap;
                heap.Clear();
                int[] seenEpoch = ws.SeenEpoch;

                ScanRange(text, 0, text.Length, -1, seenEpoch, epoch, heap);
                if (heap.Count == 0) return text;

                string patched = text;
                int count = 0;
                List<EditSpan> edits = ws.Edits;
                int maxSourceLen = MaxSourceLen;

                while (heap.Count > 0)
                {
                    int r = heap.Pop();
                    string source = Sources[r];
                    string target = Targets[r];
                    edits.Clear();

                    if (IsPlain[r])
                    {
                        string current = patched;
                        int srcLen = source.Length;
                        int curLen = current.Length;
                        int searchFrom = 0;
                        int lastCopy = 0;
                        StringBuilder sb = null;
                        int localCount = 0;

                        while (searchFrom <= curLen - srcLen)
                        {
                            int idx = current.IndexOf(source, searchFrom, StringComparison.Ordinal);
                            if (idx < 0) break;
                            if (idx > 0 && idx + srcLen < curLen)
                            {
                                char leftQ = current[idx - 1];
                                if ((leftQ == '"' || leftQ == '\'' || leftQ == '`') && current[idx + srcLen] == leftQ)
                                {
                                    if (!IsStructuralJsLiteralContext(current, idx - 1))
                                    {
                                        if (sb == null) sb = new StringBuilder(curLen + 64);
                                        sb.Append(current, lastCopy, (idx - 1) - lastCopy);
                                        int newStart = sb.Length;
                                        sb.Append(leftQ).Append(target).Append(leftQ);
                                        int newEnd = sb.Length;
                                        edits.Add(new EditSpan(newStart, newEnd));
                                        lastCopy = idx + srcLen + 1;
                                        localCount++;
                                    }
                                    // 无论是否被结构上下文跳过，配对引号字面量已被整段消费，游标推进至右引号之后。
                                    searchFrom = idx + srcLen + 2;
                                    continue;
                                }
                            }
                            searchFrom = idx + 1;
                        }

                        if (localCount > 0)
                        {
                            sb.Append(current, lastCopy, curLen - lastCopy);
                            patched = sb.ToString();
                            count += localCount;
                        }
                    }
                    else
                    {
                        int srcLen = source.Length;
                        int idx = patched.IndexOf(source, 0, StringComparison.Ordinal);
                        if (idx >= 0)
                        {
                            StringBuilder sb = new StringBuilder(patched.Length + 64);
                            int lastCopy = 0;
                            int localCount = 0;
                            while (idx >= 0)
                            {
                                sb.Append(patched, lastCopy, idx - lastCopy);
                                int newStart = sb.Length;
                                sb.Append(target);
                                int newEnd = sb.Length;
                                edits.Add(new EditSpan(newStart, newEnd));
                                localCount++;
                                lastCopy = idx + srcLen;
                                idx = patched.IndexOf(source, lastCopy, StringComparison.Ordinal);
                            }
                            sb.Append(patched, lastCopy, patched.Length - lastCopy);
                            patched = sb.ToString();
                            count += localCount;
                        }
                    }

                    // 局部修改窗口增量重扫闭包：保证未来任意前向级联规则 j > r 均被捕获，数学 100% 零漂移。
                    if (edits.Count > 0 && maxSourceLen > 0)
                    {
                        int pad = maxSourceLen - 1;
                        int pLen = patched.Length;
                        int winStart = Math.Max(0, edits[0].Start - pad);
                        int winEnd = Math.Min(pLen, edits[0].End + pad);
                        for (int e = 1; e < edits.Count; e++)
                        {
                            int ns = Math.Max(0, edits[e].Start - pad);
                            int ne = Math.Min(pLen, edits[e].End + pad);
                            if (ns <= winEnd)
                            {
                                if (ne > winEnd) winEnd = ne;
                            }
                            else
                            {
                                ScanRange(patched, winStart, winEnd, r, seenEpoch, epoch, heap);
                                winStart = ns;
                                winEnd = ne;
                            }
                        }
                        ScanRange(patched, winStart, winEnd, r, seenEpoch, epoch, heap);
                    }
                }

                if (count > 0 && !string.Equals(patched, text, StringComparison.OrdinalIgnoreCase))
                {
                    totalCount = count;
                    return patched;
                }
                return text;
            }
        }

        private struct IndexedPair
        {
            public string Source;
            public string Target;
            public int Index;
        }

        public static string[][] LoadSortedPairsFromJsonFile(string jsonPath)
        {
            string raw = File.ReadAllText(jsonPath, Encoding.UTF8);
            List<object> items = FastJson.Parse(raw) as List<object>;
            if (items == null) throw new FormatException("无效的前端硬编码替换项: " + jsonPath);

            IndexedPair[] indexed = new IndexedPair[items.Count];
            for (int i = 0; i < items.Count; i++)
            {
                List<object> pair = items[i] as List<object>;
                if (pair == null || pair.Count != 2)
                {
                    throw new FormatException("无效的前端硬编码替换项: " + jsonPath);
                }
                indexed[i] = new IndexedPair
                {
                    Source = pair[0] == null ? "" : Convert.ToString(pair[0], CultureInfo.InvariantCulture),
                    Target = pair[1] == null ? "" : Convert.ToString(pair[1], CultureInfo.InvariantCulture),
                    Index = i
                };
            }

            Array.Sort(indexed, delegate(IndexedPair a, IndexedPair b)
            {
                int cmp = b.Source.Length.CompareTo(a.Source.Length);
                return cmp != 0 ? cmp : a.Index.CompareTo(b.Index);
            });

            string[][] result = new string[indexed.Length][];
            for (int i = 0; i < indexed.Length; i++)
            {
                result[i] = new string[] { indexed[i].Source, indexed[i].Target };
            }
            return result;
        }

        public static RuleSet BuildRuleSetFromPairs(string[][] pairs)
        {
            List<string> sources = new List<string>(pairs.Length);
            List<string> targets = new List<string>(pairs.Length);
            List<bool> isPlain = new List<bool>(pairs.Length);
            for (int i = 0; i < pairs.Length; i++)
            {
                string src = pairs[i][0];
                string dst = pairs[i][1];
                if (IsStructuralJsReplacement(src)) continue;
                sources.Add(src);
                targets.Add(dst);
                isPlain.Add(IsPlainUiTextReplacement(src));
            }
            return new RuleSet(sources.ToArray(), targets.ToArray(), isPlain.ToArray());
        }

        public static RuleSet BuildRuleSetFromJsonFile(string jsonPath)
        {
            return BuildRuleSetFromPairs(LoadSortedPairsFromJsonFile(jsonPath));
        }

        public static int[] PatchFiles(string[] filePaths, RuleSet ruleSet, int maxWorkers, string[] outputContents)
        {
            int total = filePaths.Length;
            int[] counts = new int[total];
            if (total == 0) return counts;

            Parallel.For(
                0,
                total,
                new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, maxWorkers) },
                delegate() { return ruleSet.CreateWorkspace(); },
                delegate(int i, ParallelLoopState loopState, ThreadWorkspace ws)
                {
                    string text = File.ReadAllText(filePaths[i], Encoding.UTF8);
                    int c;
                    string patched = ruleSet.PatchText(text, ws, out c);
                    if (c > 0)
                    {
                        outputContents[i] = patched;
                        counts[i] = c;
                    }
                    return ws;
                },
                delegate(ThreadWorkspace ws) { });

            return counts;
        }
    }

    public sealed class IonDistPatchResult
    {
        public int TotalJsFiles;
        public int RegisterChanged;
        public int RegisterAlready;
        public int IndexHtmlWhitelistChanged;
        public bool IndexHtmlCatalogsPatched;
        public int HardcodedFiles;
        public int HardcodedReplacements;
        public string SlashStatus;
        public string SlashFileName;
        public string SlashWarning;
        public int DisplayNamesPatched;
        public int DisplayNamesAlready;
        public int StaticLocaleTablesPatched;
        public int StaticLocaleTablesAlready;
        public int StandaloneHtmlTitlesPatched;
        public int MergedLocaleEntries;
        public bool SkippedEnUsMerge;
        public bool EnUsAbsentInArchive;
        public string MergeWarning;
        public bool DynamicInstalled;
        public bool FrameShellInstalled;
        public int FrameShellTotalKeys;
        public int FrameShellTranslatedKeys;
        public bool FrameShellHtmlChanged;
        public bool FrameShellFilesManifestUpdated;
        public int FrameShellFilesManifestRehashed;
        public int ModifiedExistingEntries;
        public int UpsertedEntries;
        public int ReusedUnchangedEntries;
        public long ReusedUnchangedBytes;
        public int MergedCopySegments;
        public string NewHeaderHash;
        public string AssetsRelativeDir;
    }

    internal sealed class DesktopExtraUpsert
    {
        public string RelPath;
        public byte[] Bytes;
        public bool IsNewEntry;
    }

    public sealed class DesktopShellPatchPlan
    {
        public string AsarPath;
        public string Lang;
        public bool Skipped;
        public string SkipReason;
        public string SkipError;
        public bool NeedsWrite;
        public int MergedCount;
        public bool SkippedEnUsMerge;
        public bool AddLocaleEntry;
        public bool UpdateLocaleEntry;
        public int MainProcessActivationPatches;
        public int MainProcessStaticPatches;
        public int NativeConsentPatches;
        public bool FrameShellInstalled;
        public int FrameShellTotalKeys;
        public int FrameShellTranslatedKeys;
        public bool FrameShellHtmlChanged;
        public bool FrameShellManifestUpdated;
        public int FrameTypesPatchedCount;
        public int FrameTypesTotalKeys;
        public int FrameTypesTranslatedKeys;
        public int ExpectedEntryCount;
        internal JsonObject Header;
        internal long OldDataStart;
        internal long OldPayloadLength;
        internal byte[] NewEnUsBytes;
        internal byte[] NewLocaleBytes;
        internal List<DesktopExtraUpsert> ExtraUpserts;
    }

    public sealed class DesktopShellPatchResult
    {
        public int MergedCount;
        public bool SkippedEnUsMerge;
        public bool AddedLocale;
        public bool UpdatedLocale;
        public int MainProcessActivationPatches;
        public int MainProcessStaticPatches;
        public int NativeConsentPatches;
        public bool FrameShellInstalled;
        public int FrameShellTotalKeys;
        public int FrameShellTranslatedKeys;
        public bool FrameShellHtmlChanged;
        public bool FrameShellManifestUpdated;
        public int FrameTypesPatchedCount;
        public int FrameTypesTotalKeys;
        public int FrameTypesTranslatedKeys;
        public string NewHeaderHash;
    }

    public static class ZeroDiskAsarEngine
    {
        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);
        private static readonly Regex IndexJsRegex = new Regex("(^|/)assets/(?:[^/]+/)?index-[^/]+\\.js$", RegexOptions.Compiled);
        private static readonly Regex SimpleIndexJsNameRegex = new Regex("^index-[^/]+\\.js$", RegexOptions.Compiled);
        private static readonly Regex FrontendOfficialLocaleJsonRegex = new Regex("^i18n/(?:dynamic/)?(?!zh-)[a-z]{2,3}(?:-[A-Za-z0-9]{2,4})?\\.json$", RegexOptions.Compiled);
        private const string DisplayNamePatchIife = ";(()=>{const e=Intl.DisplayNames&&Intl.DisplayNames.prototype;if(!e||e.__claudeZhLabelPatch)return;const n=e.of;e.of=function(e){const t=String(e);return t===\"zh-CN\"?\"简体中文\":t===\"zh-HK\"?\"繁體中文（香港）\":t===\"zh-TW\"?\"繁體中文（台灣）\":n.call(this,e)},Object.defineProperty(e,\"__claudeZhLabelPatch\",{value:!0})})();";

        private static string ToHex(byte[] hash)
        {
            char[] c = new char[hash.Length * 2];
            const string hex = "0123456789abcdef";
            for (int i = 0; i < hash.Length; i++)
            {
                byte b = hash[i];
                c[i * 2] = hex[b >> 4];
                c[i * 2 + 1] = hex[b & 0x0F];
            }
            return new string(c);
        }

        private static int Align4(int value)
        {
            return (value + 3) & ~3;
        }

        private static string Sha256Hex(byte[] bytes)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return ToHex(sha.ComputeHash(bytes));
            }
        }

        public static JsonObject ComputeIntegrity(byte[] data, int blockSize)
        {
            List<object> blocks = new List<object>();
            string wholeHex;
            using (SHA256 wholeSha = SHA256.Create())
            using (SHA256 blockSha = SHA256.Create())
            {
                int offset = 0;
                while (offset < data.Length)
                {
                    int len = Math.Min(blockSize, data.Length - offset);
                    wholeSha.TransformBlock(data, offset, len, null, 0);
                    blockSha.Initialize();
                    blocks.Add(ToHex(blockSha.ComputeHash(data, offset, len)));
                    offset += len;
                }
                wholeSha.TransformFinalBlock(new byte[0], 0, 0);
                wholeHex = ToHex(wholeSha.Hash);
            }
            // 空文件红线：Electron 要求 blocks 至少包含 1 个空串 SHA-256，绝不能为空数组。
            if (blocks.Count == 0) blocks.Add(wholeHex);

            JsonObject integrity = new JsonObject(4);
            integrity.Set("algorithm", "SHA256");
            integrity.Set("hash", wholeHex);
            integrity.Set("blockSize", (long)blockSize);
            integrity.Set("blocks", blocks);
            return integrity;
        }

        private static void ReadRawHeader(string asarPath, out byte[] headerJsonBytes, out long dataStart, out long fileLength)
        {
            using (FileStream fs = File.Open(asarPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                fileLength = fs.Length;
                if (fileLength < 16) throw new InvalidOperationException("Unsupported app.asar header in " + asarPath);
                byte[] prefix = new byte[8];
                if (fs.Read(prefix, 0, 8) != 8) throw new InvalidOperationException("Unsupported app.asar header in " + asarPath);
                uint sizePicklePayload = BitConverter.ToUInt32(prefix, 0);
                uint headerSize = BitConverter.ToUInt32(prefix, 4);
                if (sizePicklePayload != 4 || headerSize == 0 || fileLength < 8L + headerSize)
                    throw new InvalidOperationException("Unsupported app.asar size pickle in " + asarPath);

                byte[] headerPickle = new byte[headerSize];
                int read = 0;
                while (read < headerPickle.Length)
                {
                    int n = fs.Read(headerPickle, read, headerPickle.Length - read);
                    if (n <= 0) throw new InvalidOperationException("Unsupported app.asar header pickle in " + asarPath);
                    read += n;
                }
                uint headerPayloadSize = BitConverter.ToUInt32(headerPickle, 0);
                int headerStringSize = BitConverter.ToInt32(headerPickle, 4);
                if (headerStringSize < 0) throw new InvalidOperationException("Unsupported app.asar header pickle in " + asarPath);
                uint expectedPayloadSize = (uint)Align4(4 + headerStringSize);
                if (headerPayloadSize != expectedPayloadSize || headerSize != 4 + headerPayloadSize)
                    throw new InvalidOperationException("Unsupported app.asar header pickle in " + asarPath);

                headerJsonBytes = new byte[headerStringSize];
                Buffer.BlockCopy(headerPickle, 8, headerJsonBytes, 0, headerStringSize);
                dataStart = 8L + headerSize;
            }
        }

        public static string GetAsarHeaderHash(string asarPath)
        {
            byte[] headerBytes;
            long dataStart;
            long fileLength;
            ReadRawHeader(asarPath, out headerBytes, out dataStart, out fileLength);
            return Sha256Hex(headerBytes);
        }

        private static void ValidateAndWalkPaths(JsonObject node, string prefix, List<string> outFilePaths)
        {
            JsonObject files = node.GetOrNull("files") as JsonObject;
            if (files == null) return;
            for (int i = 0; i < files.Keys.Count; i++)
            {
                string name = files.Keys[i];
                if (string.IsNullOrEmpty(name) || name == "." || name == ".." || name.IndexOf('/') >= 0 || name.IndexOf('\\') >= 0)
                {
                    throw new InvalidOperationException("ASAR 包含不安全路径: " + name);
                }
                string rel = string.IsNullOrEmpty(prefix) ? name : (prefix + "/" + name);
                JsonObject child = files.Values[i] as JsonObject;
                if (child == null) continue;
                if (child.ContainsKey("files"))
                {
                    ValidateAndWalkPaths(child, rel, outFilePaths);
                }
                else if (outFilePaths != null)
                {
                    outFilePaths.Add(rel);
                }
            }
        }

        internal static bool IsFrontendI18nMarkerPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            return string.Equals(path, "i18n/en-US.json", StringComparison.Ordinal) ||
                   string.Equals(path, "i18n/dynamic/en-US.json", StringComparison.Ordinal) ||
                   FrontendOfficialLocaleJsonRegex.IsMatch(path);
        }

        public static bool DiagnoseAsarFrontendArchive(string asarPath, out string failureReason)
        {
            failureReason = "";
            if (!File.Exists(asarPath))
            {
                failureReason = "归档文件不存在: " + asarPath;
                return false;
            }
            try
            {
                long rawLen = new FileInfo(asarPath).Length;
                if (rawLen <= 16)
                {
                    failureReason = "ion-dist.asar 文件过小或已被截断（实测 " + rawLen + " 字节）";
                    return false;
                }
                byte[] headerBytes;
                long dataStart;
                long fileLength;
                ReadRawHeader(asarPath, out headerBytes, out dataStart, out fileLength);
                JsonObject root = FastJson.Parse(Encoding.UTF8.GetString(headerBytes)) as JsonObject;
                if (root == null)
                {
                    failureReason = "ion-dist.asar 头部 JSON 根节点无效";
                    return false;
                }
                List<string> paths = new List<string>(8192);
                ValidateAndWalkPaths(root, "", paths);
                bool hasI18n = false;
                bool hasBundle = false;
                List<string> i18nSamples = new List<string>(6);
                for (int i = 0; i < paths.Count; i++)
                {
                    string p = paths[i];
                    if (i18nSamples.Count < 6 && p.StartsWith("i18n/", StringComparison.Ordinal))
                    {
                        i18nSamples.Add(p);
                    }
                    if (!hasI18n && IsFrontendI18nMarkerPath(p)) hasI18n = true;
                    if (!hasBundle && IndexJsRegex.IsMatch(p)) hasBundle = true;
                    if (hasI18n && hasBundle) return true;
                }
                List<string> missing = new List<string>(2);
                if (!hasI18n) missing.Add("缺少前端 i18n 词库条目（需含 i18n/en-US.json、i18n/dynamic/en-US.json 或官方语言包）");
                if (!hasBundle) missing.Add("缺少前端主脚本（assets/.../index-*.js）");
                string sampleText = i18nSamples.Count > 0 ? string.Join(", ", i18nSamples.ToArray()) : "无";
                failureReason = string.Join("；", missing.ToArray()) + "（共扫描 " + paths.Count + " 个条目，i18n 样本: " + sampleText + "）";
                return false;
            }
            catch (Exception ex)
            {
                failureReason = "ASAR 头部解析或路径校验失败: " + ex.Message;
                return false;
            }
        }

        public static bool TestAsarFrontendArchive(string asarPath)
        {
            string ignored;
            return DiagnoseAsarFrontendArchive(asarPath, out ignored);
        }

        private static JsonObject FindNode(JsonObject root, string entryPath)
        {
            string[] parts = entryPath.Split('/');
            JsonObject cur = root;
            for (int i = 0; i < parts.Length; i++)
            {
                JsonObject files = cur.GetOrNull("files") as JsonObject;
                if (files == null) return null;
                cur = files.GetOrNull(parts[i]) as JsonObject;
                if (cur == null) return null;
            }
            return cur;
        }

        private static JsonObject EnsureDirectoryNode(JsonObject root, string dirPath)
        {
            if (string.IsNullOrEmpty(dirPath)) return root;
            string[] parts = dirPath.Split('/');
            JsonObject cur = root;
            for (int i = 0; i < parts.Length; i++)
            {
                JsonObject files = cur.GetOrNull("files") as JsonObject;
                if (files == null)
                {
                    files = new JsonObject();
                    cur.Set("files", files);
                }
                JsonObject next = files.GetOrNull(parts[i]) as JsonObject;
                if (next == null)
                {
                    next = new JsonObject(1);
                    next.Set("files", new JsonObject());
                    files.Set(parts[i], next);
                }
                cur = next;
            }
            return cur;
        }

        private static long ParseOffset(object raw)
        {
            if (raw == null) return -1L;
            if (raw is long) return (long)raw;
            if (raw is int) return (long)(int)raw;
            long v;
            if (long.TryParse(Convert.ToString(raw, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture, out v))
                return v;
            throw new FormatException("ASAR offset 无效: " + raw);
        }

        private static long ParseSize(object raw)
        {
            if (raw == null) return 0L;
            if (raw is long) return (long)raw;
            if (raw is int) return (long)(int)raw;
            return long.Parse(Convert.ToString(raw, CultureInfo.InvariantCulture), NumberStyles.Integer, CultureInfo.InvariantCulture);
        }

        private static bool IsUnpacked(JsonObject node)
        {
            object v = node.GetOrNull("unpacked");
            return (v is bool) && (bool)v;
        }

        private static byte[] ReadEntryFromStream(FileStream fs, long dataStart, long fileLength, JsonObject node, string entryPath)
        {
            if (node.ContainsKey("files")) throw new InvalidOperationException("ASAR 条目是目录: " + entryPath);
            if (node.ContainsKey("link")) throw new InvalidOperationException("ASAR 条目是软链接: " + entryPath);
            if (IsUnpacked(node)) throw new InvalidOperationException("ASAR 条目是 unpacked: " + entryPath);

            long size = ParseSize(node.GetOrNull("size"));
            if (size <= 0) return new byte[0];
            long offset = ParseOffset(node.GetOrNull("offset"));
            if (offset < 0 || dataStart + offset + size > fileLength)
                throw new InvalidOperationException("ASAR 文件边界无效: " + entryPath);

            byte[] buf = new byte[size];
            fs.Seek(dataStart + offset, SeekOrigin.Begin);
            int read = 0;
            while (read < buf.Length)
            {
                int n = fs.Read(buf, read, buf.Length - read);
                if (n <= 0) throw new InvalidOperationException("ASAR 文件内容不完整: " + entryPath);
                read += n;
            }
            return buf;
        }

        private sealed class JsItem
        {
            public string RelPath;
            public string FileName;
            public long OrigOffset;
            public long OrigSize;
            public JsonObject Node;
        }

        private static void CollectDirsWithJs(JsonObject dirNode, string prefix, int depth, List<KeyValuePair<string, JsonObject>> candidates)
        {
            if (depth > 4) return;
            JsonObject files = dirNode.GetOrNull("files") as JsonObject;
            if (files == null) return;
            bool hasJs = false;
            for (int i = 0; i < files.Keys.Count; i++)
            {
                string name = files.Keys[i];
                JsonObject child = files.Values[i] as JsonObject;
                if (child == null) continue;
                if (child.ContainsKey("files"))
                {
                    string sub = string.IsNullOrEmpty(prefix) ? name : (prefix + "/" + name);
                    CollectDirsWithJs(child, sub, depth + 1, candidates);
                }
                else if (name.EndsWith(".js", StringComparison.OrdinalIgnoreCase) && !child.ContainsKey("link") && !IsUnpacked(child))
                {
                    hasJs = true;
                }
            }
            if (hasJs && !string.IsNullOrEmpty(prefix))
            {
                candidates.Add(new KeyValuePair<string, JsonObject>(prefix, dirNode));
            }
        }

        private static bool DirHasIndexJs(JsonObject dirNode)
        {
            JsonObject files = dirNode.GetOrNull("files") as JsonObject;
            if (files == null) return false;
            for (int i = 0; i < files.Keys.Count; i++)
            {
                if (SimpleIndexJsNameRegex.IsMatch(files.Keys[i])) return true;
            }
            return false;
        }

        private static string ResolveAssetsDirInHeader(JsonObject root, FileStream fs, long dataStart, long fileLength, out JsonObject assetsDirNode)
        {
            JsonObject known = FindNode(root, "assets/v1");
            if (known != null)
            {
                JsonObject kf = known.GetOrNull("files") as JsonObject;
                if (kf != null)
                {
                    for (int i = 0; i < kf.Keys.Count; i++)
                    {
                        JsonObject ch = kf.Values[i] as JsonObject;
                        if (ch != null && !ch.ContainsKey("files") && kf.Keys[i].EndsWith(".js", StringComparison.OrdinalIgnoreCase))
                        {
                            assetsDirNode = known;
                            return "assets/v1";
                        }
                    }
                }
            }

            List<KeyValuePair<string, JsonObject>> candidates = new List<KeyValuePair<string, JsonObject>>();
            CollectDirsWithJs(root, "", 0, candidates);
            candidates.Sort(delegate(KeyValuePair<string, JsonObject> a, KeyValuePair<string, JsonObject> b)
            {
                bool ai = DirHasIndexJs(a.Value);
                bool bi = DirHasIndexJs(b.Value);
                return bi.CompareTo(ai);
            });

            string probeNeedle = "\"en-US\",\"de-DE\",\"fr-FR\",\"ko-KR\",\"ja-JP\"";
            for (int d = 0; d < candidates.Count; d++)
            {
                JsonObject files = candidates[d].Value.GetOrNull("files") as JsonObject;
                if (files == null) continue;
                for (int i = 0; i < files.Keys.Count; i++)
                {
                    if (!files.Keys[i].EndsWith(".js", StringComparison.OrdinalIgnoreCase)) continue;
                    JsonObject child = files.Values[i] as JsonObject;
                    if (child == null || child.ContainsKey("files") || child.ContainsKey("link") || IsUnpacked(child)) continue;
                    byte[] raw = ReadEntryFromStream(fs, dataStart, fileLength, child, candidates[d].Key + "/" + files.Keys[i]);
                    string txt = Encoding.UTF8.GetString(raw);
                    if (txt.IndexOf(probeNeedle, StringComparison.Ordinal) >= 0)
                    {
                        assetsDirNode = candidates[d].Value;
                        return candidates[d].Key;
                    }
                }
            }

            for (int d = 0; d < candidates.Count; d++)
            {
                if (DirHasIndexJs(candidates[d].Value))
                {
                    assetsDirNode = candidates[d].Value;
                    return candidates[d].Key;
                }
            }

            assetsDirNode = null;
            return null;
        }

        private sealed class SlashAnchorSpec
        {
            public string AnchorPattern;
            public string AlreadyPatchedPattern;
            public string Replacement;
        }

        private static string ReplaceFirst(string text, string search, string replace)
        {
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(search)) return text;
            int idx = text.IndexOf(search, StringComparison.Ordinal);
            if (idx < 0) return text;
            return text.Substring(0, idx) + replace + text.Substring(idx + search.Length);
        }

        private static List<SlashAnchorSpec> ParseSlashAnchorSpecs(
            string primaryAnchorPattern,
            string primaryAlreadyPatchedPattern,
            string primaryReplacement,
            string fallbackAnchorsJson)
        {
            List<SlashAnchorSpec> specs = new List<SlashAnchorSpec>();
            if (!string.IsNullOrEmpty(primaryAnchorPattern))
            {
                specs.Add(new SlashAnchorSpec
                {
                    AnchorPattern = primaryAnchorPattern,
                    AlreadyPatchedPattern = !string.IsNullOrEmpty(primaryAlreadyPatchedPattern)
                        ? primaryAlreadyPatchedPattern
                        : ReplaceFirst(primaryAnchorPattern, "children:", "children:\\["),
                    Replacement = primaryReplacement
                });
            }
            if (!string.IsNullOrEmpty(fallbackAnchorsJson))
            {
                object parsed = FastJson.Parse(fallbackAnchorsJson);
                List<object> list = parsed as List<object>;
                if (list != null)
                {
                    for (int i = 0; i < list.Count; i++)
                    {
                        JsonObject item = list[i] as JsonObject;
                        if (item == null) continue;
                        string ap = item.GetOrNull("anchor_pattern") as string;
                        if (string.IsNullOrEmpty(ap)) continue;
                        string app = item.GetOrNull("already_patched_pattern") as string;
                        string rep = item.GetOrNull("replacement") as string;
                        specs.Add(new SlashAnchorSpec
                        {
                            AnchorPattern = ap,
                            AlreadyPatchedPattern = !string.IsNullOrEmpty(app)
                                ? app
                                : ReplaceFirst(ap, "children:", "children:\\["),
                            Replacement = !string.IsNullOrEmpty(rep) ? rep : primaryReplacement
                        });
                    }
                }
            }
            return specs;
        }

        private static string BuildSlashGlossReplacement(Match match, string replacementTemplate, bool patched)
        {
            string val = match.Value;
            string original = val.Substring(val.IndexOf(':') + 1).TrimStart();
            if (patched && original.Length > 0) original = original.Substring(1).TrimStart();
            string item = match.Groups[3].Value;
            string jsx = match.Groups[1].Value;
            return Regex.Replace(replacementTemplate, "__ORIGINAL__|__ITEM__|__JSX__", delegate(Match tok)
            {
                if (tok.Value == "__ORIGINAL__") return original;
                if (tok.Value == "__ITEM__") return item;
                return jsx;
            });
        }

        private static string ApplySlashCommandMenuText(
            string text,
            Regex moduleRe,
            string marker,
            List<SlashAnchorSpec> anchorSpecs,
            string suffixTemplate,
            string encodedLabels,
            JsonObject expectedLabels,
            out string status)
        {
            if (!moduleRe.IsMatch(text)) throw new InvalidOperationException("SlashCommandMenuPopupBody export not found");
            if (anchorSpecs == null || anchorSpecs.Count == 0)
                throw new InvalidOperationException("Expected exactly one slash menu label anchor");

            string suffix = "\n" + marker + suffixTemplate.Replace("__LABELS__", encodedLabels);
            if (text.Contains(marker))
            {
                string separator = "\n" + marker;
                int markerCount = Regex.Matches(text, Regex.Escape(marker)).Count;
                if (markerCount != 1 || !text.Contains(separator))
                    throw new InvalidOperationException("Ambiguous slash command gloss marker");

                int index = text.IndexOf(separator, StringComparison.Ordinal);
                string body = text.Substring(0, index);
                string tail = text.Substring(index + separator.Length);
                int splitIdx = suffixTemplate.IndexOf("__LABELS__", StringComparison.Ordinal);
                if (splitIdx < 0) throw new InvalidOperationException("Unrecognized existing slash command helper");
                string left = suffixTemplate.Substring(0, splitIdx);
                string right = suffixTemplate.Substring(splitIdx + "__LABELS__".Length);
                if (!tail.StartsWith(left, StringComparison.Ordinal) || !tail.EndsWith(right, StringComparison.Ordinal))
                    throw new InvalidOperationException("Unrecognized existing slash command helper");

                string prevJson = tail.Substring(left.Length, tail.Length - left.Length - right.Length);
                JsonObject previous = FastJson.Parse(prevJson) as JsonObject;
                if (previous == null) throw new InvalidOperationException("Unrecognized existing slash command helper");

                bool rowMatched = false;
                bool hadAnchorMismatch = false;
                for (int s = 0; s < anchorSpecs.Count; s++)
                {
                    SlashAnchorSpec spec = anchorSpecs[s];
                    MatchCollection anchors = Regex.Matches(body, spec.AlreadyPatchedPattern);
                    if (anchors.Count == 0) continue;
                    if (anchors.Count > 1)
                        throw new InvalidOperationException("Existing slash menu row is missing or ambiguous");
                    string repl = BuildSlashGlossReplacement(anchors[0], spec.Replacement, true);
                    int start = anchors[0].Index;
                    if (body.Length >= start + repl.Length &&
                        string.Equals(body.Substring(start, repl.Length), repl, StringComparison.Ordinal))
                    {
                        rowMatched = true;
                        break;
                    }
                    hadAnchorMismatch = true;
                }
                if (!rowMatched)
                {
                    if (hadAnchorMismatch)
                        throw new InvalidOperationException("Existing slash menu row does not match the patch");
                    throw new InvalidOperationException("Existing slash menu row is missing or ambiguous");
                }

                bool same = previous.Count == expectedLabels.Count;
                if (same)
                {
                    for (int i = 0; i < expectedLabels.Keys.Count; i++)
                    {
                        string k = expectedLabels.Keys[i];
                        object pv;
                        if (!previous.TryGet(k, out pv) || !string.Equals(pv as string, expectedLabels.Values[i] as string, StringComparison.Ordinal))
                        {
                            same = false;
                            break;
                        }
                    }
                }
                if (same)
                {
                    status = "already";
                    return text;
                }
                status = "updated";
                return body + suffix;
            }

            if (text.Contains("__claudeZhSlashGloss") || text.Contains("__claudeZhSlashLabels"))
                throw new InvalidOperationException("Slash command helper name already exists");

            Match matchedAnchor = null;
            SlashAnchorSpec matchedSpec = null;
            for (int s = 0; s < anchorSpecs.Count; s++)
            {
                SlashAnchorSpec spec = anchorSpecs[s];
                MatchCollection newAnchors = Regex.Matches(text, spec.AnchorPattern);
                if (newAnchors.Count == 0) continue;
                if (newAnchors.Count > 1)
                    throw new InvalidOperationException("Expected exactly one slash menu label anchor");
                matchedAnchor = newAnchors[0];
                matchedSpec = spec;
                break;
            }
            if (matchedAnchor == null || matchedSpec == null)
                throw new InvalidOperationException("Expected exactly one slash menu label anchor");

            if (!Regex.IsMatch(text, Regex.Escape(matchedAnchor.Groups[3].Value) + "\\.type\\s*===\\s*\"skill\""))
                throw new InvalidOperationException("Slash menu skill row not found");

            string newRepl = BuildSlashGlossReplacement(matchedAnchor, matchedSpec.Replacement, false);
            string updated = text.Substring(0, matchedAnchor.Index) + newRepl + text.Substring(matchedAnchor.Index + matchedAnchor.Length);
            status = "updated";
            return updated + suffix;
        }

        private static readonly Regex FrameShellMetaRegex = new Regex(
            "<meta\\b[^>]*\\bname\\s*=\\s*([\"'])frame-shell-i18n\\1[^>]*>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex FrameShellShippedAttrRegex = new Regex(
            "(\\bdata-shipped\\s*=\\s*)([\"'])([^\"']*)\\2",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex FrameShellCatalogsAttrRegex = new Regex(
            "(\\bdata-catalogs\\s*=\\s*)([\"'])([^\"']*)\\2",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex IndexHtmlI18nCatalogsMetaRegex = new Regex(
            "<meta\\b[^>]*\\bname\\s*=\\s*([\"'])i18n-catalogs\\1[^>]*>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex IndexHtmlI18nCatalogsAttrRegex = new Regex(
            "(\\bdata-i18n-catalogs\\s*=\\s*)([\"'])([^\"']*)\\2",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        // 19.x 静态语言显示名表（cv 11 语核心表与 Yr 45 语扩展表）
        private static readonly Regex StaticLocaleCoreTableRegex = new Regex(
            "(\"id-ID\":\\{name:\"Indonesian \\(Indonesia\\)\",localName:\"Indonesia \\(Indonesia\\)\"\\})(?:,\"zh-(?:CN|TW|HK)\":\\{name:\"[^\"]*\",localName:\"[^\"]*\"\\})*(\\})",
            RegexOptions.Compiled);
        private static readonly Regex StaticLocaleExtendedTableRegex = new Regex(
            "(\"zh-Hant\":\\{name:\"Chinese \\(Traditional\\)\",localName:\"(?:\\\\u4E2D\\\\u6587\\\\uFF08\\\\u7E41\\\\u9AD4\\\\uFF09|中文（繁體）)\"\\})(?:,\"zh-(?:CN|TW|HK)\":\\{name:\"[^\"]*\",localName:\"[^\"]*\"\\})*(\\})",
            RegexOptions.Compiled);
        private const string StaticLocaleZhEntries = ",\"zh-CN\":{name:\"Chinese (Simplified)\",localName:\"简体中文\"},\"zh-TW\":{name:\"Chinese (Traditional, Taiwan)\",localName:\"繁體中文（台灣）\"},\"zh-HK\":{name:\"Chinese (Traditional, Hong Kong)\",localName:\"繁體中文（香港）\"}";

        // 19.x app.asar 主进程三处语言激活锚点（全部基于语言字面量与稳定结构，不硬编码构建哈希文件名）
        private static readonly Regex AppGatedMessagesRegex = new Regex(
            "(\"en-US\\.de-DE\\.fr-FR\\.ko-KR\\.ja-JP\\.es-419\\.es-ES\\.it-IT\\.hi-IN\\.pt-BR\\.id-ID\\.[^\"]*?\\.zh-Hans\\.zh-Hant)((?:\\.zh-(?:CN|TW|HK))*)(\"\\.split\\(\"\\.\"\\))",
            RegexOptions.Compiled);
        private static readonly Regex AppBootstrapLocaleFallbackRegex = new Regex(
            "(featureFlagsOrgUuid:[A-Za-z0-9_$]+\\.orgUuid,locale:([A-Za-z0-9_$]+)\\?\\.locale\\?\\?)(?:null|\"(?:zh-(?:CN|TW|HK))\")(,growthbook:\\{features:)",
            RegexOptions.Compiled);
        private static readonly Regex AppSystemLocaleMapRegex = new Regex(
            "(\\{en:\"en-US\",de:\"de-DE\",fr:\"fr-FR\",ko:\"ko-KR\",ja:\"ja-JP\",\"es-419\":\"es-419\",es:\"es-ES\",it:\"it-IT\",hi:\"hi-IN\",pt:\"pt-BR\",id:\"id-ID\")(?:,zh:\"zh-(?:CN|TW|HK)\")?(\\})",
            RegexOptions.Compiled);

        // 19.x Design / Slides 制品编辑器切片加载锚点
        private static readonly Regex AppifactCataloguesTemplateRegex = new Regex(
            "(<template\\b[^>]*\\bid\\s*=\\s*([\"'])appifact-catalogues\\2[^>]*>)([\\s\\S]*?)(</template>)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex AppifactCataloguesZhScriptRegex = new Regex(
            "<script\\b[^>]*\\bsrc\\s*=\\s*[\"']artifact-type/i18n/zh-(?:CN|TW|HK)\\.js[\"'][^>]*>\\s*</script>",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex AppifactLangArrayRegex = new Regex(
            "\\[\"de-DE\",\"es-419\",\"es-ES\",\"fr-FR\",\"hi-IN\",\"id-ID\",\"it-IT\",\"ja-JP\",\"ko-KR\",\"pt-BR\"(?:,\"zh-(?:CN|TW|HK)\")*\\]",
            RegexOptions.Compiled);

        private static Dictionary<string, string> GetFrameShellFallbackMap(string lang)
        {
            Dictionary<string, string> map = new Dictionary<string, string>(24, StringComparer.Ordinal);
            if (string.Equals(lang, "zh-TW", StringComparison.Ordinal))
            {
                map["+AjSatu6Iu"] = "{count, plural, one {允許 # 項權限} other {允許 # 項權限}}";
                map["5oH9ivHQMl"] = "可讀取與修改";
                map["LS8BpPL34g"] = "詳細資料";
                map["ZtLZM0wAa4"] = "找不到相符的連接器";
                map["phwbaFrIn9"] = "僅供讀取";
                map["piImN8Yj4m"] = "此用量將計入你的使用量上限。";
                map["ESGGdCzpFr"] = "包含之後受邀的訪客。";
                map["JALmXV2vGl"] = "永不";
                map["bZKPsC9hoa"] = "{days, plural, other {# 天後}}";
                map["pP3ugdc+X2"] = "公開連結與訪客存取截止時間";
                map["+hOLZCqT55"] = "分享鏈接後，{org} 中的任何人均可查看。";
                map["1xXIL6XxmF"] = "要將此內容傳送給某人嗎？";
                map["26QxW0kwPn"] = "你已無法存取此 Artifact";
                map["6IWAN1NiDl"] = "公開鏈接僅限查看。如需指定誰可以查看或編輯，請邀請成員。";
                map["8VDvfhe4uS"] = "公開鏈接僅可查看。邀請他人即可讓他們評論和編輯。";
                map["L5wDQQpNfI"] = "它位於你已不再屬於的賬戶中。如果你遷移了該賬戶的資料，請在你的 Artifacts 中查詢副本。";
                map["Zpn8L4Eljb"] = "與檔案不同，鏈接始終顯示最新版本。";
                map["fPFHtQlLed"] = "{value}，{label}";
                map["gWxw4ecF4q"] = "共享鏈接將允許 {org} 中的任何人查看和評論。";
                map["jaOytQhtBm"] = "未列出";
                map["pmWhLc4F+o"] = "涵蓋它之後傳送的任何資料，即使此 Artifact 已更新。可在此 Artifact 的“權限”中撤銷。";
            }
            else if (string.Equals(lang, "zh-HK", StringComparison.Ordinal))
            {
                map["+AjSatu6Iu"] = "{count, plural, one {允許 # 項權限} other {允許 # 項權限}}";
                map["5oH9ivHQMl"] = "可讀取及修改";
                map["LS8BpPL34g"] = "詳情";
                map["ZtLZM0wAa4"] = "找不到相符的連接器";
                map["phwbaFrIn9"] = "只可讀取";
                map["piImN8Yj4m"] = "此用量會計入你的使用量上限。";
                map["ESGGdCzpFr"] = "包含之後受邀的訪客。";
                map["JALmXV2vGl"] = "永不";
                map["bZKPsC9hoa"] = "{days, plural, other {# 天後}}";
                map["pP3ugdc+X2"] = "公開連結與訪客存取截止時間";
                map["+hOLZCqT55"] = "分享鏈接後，{org} 中的任何人均可查看。";
                map["1xXIL6XxmF"] = "要將此內容發送給某人嗎？";
                map["26QxW0kwPn"] = "你已無法存取此 Artifact";
                map["6IWAN1NiDl"] = "公開鏈接僅限查看。如需指定誰可以查看或編輯，請邀請成員。";
                map["8VDvfhe4uS"] = "公開鏈接僅可查看。邀請他人即可讓他們評論和編輯。";
                map["L5wDQQpNfI"] = "它位於你已不再屬於的賬户中。如果你遷移了該賬户的數據，請在你的 Artifacts 中查找副本。";
                map["Zpn8L4Eljb"] = "與檔案不同，鏈接始終顯示最新版本。";
                map["fPFHtQlLed"] = "{value}，{label}";
                map["gWxw4ecF4q"] = "共享鏈接將允許 {org} 中的任何人查看和評論。";
                map["jaOytQhtBm"] = "未列出";
                map["pmWhLc4F+o"] = "涵蓋它之後發送的任何數據，即使此 Artifact 已更新。可在此 Artifact 的“權限”中撤銷。";
            }
            else
            {
                map["+AjSatu6Iu"] = "{count, plural, one {允许 # 项权限} other {允许 # 项权限}}";
                map["5oH9ivHQMl"] = "可以读取和修改";
                map["LS8BpPL34g"] = "详情";
                map["ZtLZM0wAa4"] = "未找到匹配的连接器";
                map["phwbaFrIn9"] = "仅可读取";
                map["piImN8Yj4m"] = "此用量会计入你的使用限额。";
                map["ESGGdCzpFr"] = "包含之后受邀的访客。";
                map["JALmXV2vGl"] = "永不";
                map["bZKPsC9hoa"] = "{days, plural, other {# 天后}}";
                map["pP3ugdc+X2"] = "公开链接与访客访问截止时间";
                map["+hOLZCqT55"] = "分享链接后，{org} 中的任何人均可查看。";
                map["1xXIL6XxmF"] = "要将此内容发送给某人吗？";
                map["26QxW0kwPn"] = "你已无法访问此 Artifact";
                map["6IWAN1NiDl"] = "公开链接仅限查看。如需指定谁可以查看或编辑，请邀请成员。";
                map["8VDvfhe4uS"] = "公开链接仅可查看。邀请他人即可让他们评论和编辑。";
                map["L5wDQQpNfI"] = "它位于你已不再属于的账户中。如果你迁移了该账户的数据，请在你的 Artifacts 中查找副本。";
                map["Zpn8L4Eljb"] = "与文件不同，链接始终显示最新版本。";
                map["fPFHtQlLed"] = "{value}，{label}";
                map["gWxw4ecF4q"] = "共享链接将允许 {org} 中的任何人查看和评论。";
                map["jaOytQhtBm"] = "未列出";
                map["pmWhLc4F+o"] = "涵盖它之后发送的任何数据，即使此 Artifact 已更新。可在此 Artifact 的“权限”中撤销。";
            }
            return map;
        }

        private static bool IsZhLocaleCode(string code)
        {
            return string.Equals(code, "zh-CN", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(code, "zh-TW", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(code, "zh-HK", StringComparison.OrdinalIgnoreCase);
        }

        private static bool BytesEqual(byte[] a, byte[] b)
        {
            if (ReferenceEquals(a, b)) return true;
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
            {
                if (a[i] != b[i]) return false;
            }
            return true;
        }

        private static string PickReferenceFrameShellFileName(JsonObject dirFiles)
        {
            if (dirFiles == null) return null;
            string[] preferred = new string[] { "en-US.json", "de-DE.json", "fr-FR.json", "ja-JP.json" };
            for (int p = 0; p < preferred.Length; p++)
            {
                JsonObject cand = dirFiles.GetOrNull(preferred[p]) as JsonObject;
                if (cand != null && !cand.ContainsKey("files") && !cand.ContainsKey("link") && !IsUnpacked(cand))
                {
                    return preferred[p];
                }
            }
            string firstNonZh = null;
            string firstAny = null;
            for (int i = 0; i < dirFiles.Keys.Count; i++)
            {
                string name = dirFiles.Keys[i];
                if (!name.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) continue;
                JsonObject ch = dirFiles.Values[i] as JsonObject;
                if (ch == null || ch.ContainsKey("files") || ch.ContainsKey("link") || IsUnpacked(ch)) continue;
                if (firstAny == null || string.CompareOrdinal(name, firstAny) < 0) firstAny = name;
                if (!name.StartsWith("zh-", StringComparison.OrdinalIgnoreCase))
                {
                    if (firstNonZh == null || string.CompareOrdinal(name, firstNonZh) < 0) firstNonZh = name;
                }
            }
            return firstNonZh ?? firstAny;
        }

        private static string PickReferenceFrameTypeFileName(JsonObject dirFiles)
        {
            if (dirFiles == null) return null;
            string[] preferred = new string[] { "en-US.js", "de-DE.js", "fr-FR.js", "ja-JP.js" };
            for (int p = 0; p < preferred.Length; p++)
            {
                JsonObject cand = dirFiles.GetOrNull(preferred[p]) as JsonObject;
                if (cand != null && !cand.ContainsKey("files") && !cand.ContainsKey("link") && !IsUnpacked(cand))
                {
                    return preferred[p];
                }
            }
            string firstNonZh = null;
            for (int i = 0; i < dirFiles.Keys.Count; i++)
            {
                string name = dirFiles.Keys[i];
                if (!name.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) continue;
                if (name.StartsWith("zh-", StringComparison.OrdinalIgnoreCase)) continue;
                JsonObject ch = dirFiles.Values[i] as JsonObject;
                if (ch == null || ch.ContainsKey("files") || ch.ContainsKey("link") || IsUnpacked(ch)) continue;
                if (firstNonZh == null || string.CompareOrdinal(name, firstNonZh) < 0) firstNonZh = name;
            }
            return firstNonZh;
        }

        public static string BuildFrameShellCatalogJson(
            string referenceJsonText,
            string frontendPackJsonText,
            string lang,
            string enUsFallbackJsonText,
            out int totalKeys,
            out int translatedKeys)
        {
            return BuildFrameShellCatalogJson(
                referenceJsonText, frontendPackJsonText, lang, enUsFallbackJsonText, false,
                out totalKeys, out translatedKeys);
        }

        public static string BuildFrameShellCatalogJson(
            string referenceJsonText,
            string frontendPackJsonText,
            string lang,
            string enUsFallbackJsonText,
            bool referenceIsEnglish,
            out int totalKeys,
            out int translatedKeys)
        {
            JsonObject refObj = FastJson.Parse(referenceJsonText) as JsonObject;
            JsonObject frontObj = FastJson.Parse(frontendPackJsonText) as JsonObject;
            if (refObj == null || frontObj == null)
                throw new InvalidOperationException("框架壳层或主词库 JSON 结构无效");

            JsonObject enFallbackObj = null;
            if (!string.IsNullOrEmpty(enUsFallbackJsonText))
            {
                try { enFallbackObj = FastJson.Parse(enUsFallbackJsonText) as JsonObject; }
                catch { enFallbackObj = null; }
            }

            Dictionary<string, string> builtinFallback = GetFrameShellFallbackMap(lang);
            JsonObject projected = new JsonObject(refObj.Count);
            int total = 0;
            int translated = 0;

            for (int i = 0; i < refObj.Keys.Count; i++)
            {
                string key = refObj.Keys[i];
                object refVal = refObj.Values[i];
                total++;
                object fv;
                string fStr;
                string bStr;
                object ev;
                if (frontObj.TryGet(key, out fv) && (fStr = fv as string) != null)
                {
                    projected.Set(key, fStr);
                    translated++;
                }
                else if (builtinFallback.TryGetValue(key, out bStr))
                {
                    projected.Set(key, bStr);
                    translated++;
                }
                else if (enFallbackObj != null && enFallbackObj.TryGet(key, out ev) && ev is string)
                {
                    projected.Set(key, ev);
                }
                else if (referenceIsEnglish && refVal is string)
                {
                    projected.Set(key, refVal);
                }
                // 严禁把非英文参考切片（如 de-DE.json 的德语原文）写入中文切片；
                // 未命中键跳过后由前端 FormatJS 自动安全回退至源码内联英文 defaultMessage。
            }

            totalKeys = total;
            translatedKeys = translated;
            return FastJson.Serialize(projected, referenceJsonText.Length + 4096);
        }

        public static string BuildFrameTypeCatalogJson(
            string referenceJsonText,
            string frameTypesPackJsonText,
            out int totalKeys,
            out int translatedKeys)
        {
            JsonObject refObj = FastJson.Parse(referenceJsonText) as JsonObject;
            JsonObject packObj = FastJson.Parse(frameTypesPackJsonText) as JsonObject;
            if (refObj == null || packObj == null)
                throw new InvalidOperationException("制品编辑器参考切片或词库 JSON 结构无效");

            JsonObject projected = new JsonObject(refObj.Count);
            int total = 0;
            int translated = 0;
            for (int i = 0; i < refObj.Keys.Count; i++)
            {
                string key = refObj.Keys[i];
                total++;
                object pv;
                string pStr;
                if (packObj.TryGet(key, out pv) && (pStr = pv as string) != null && pStr.Length > 0)
                {
                    projected.Set(key, pStr);
                    translated++;
                }
            }
            totalKeys = total;
            translatedKeys = translated;
            return FastJson.Serialize(projected, referenceJsonText.Length + 4096);
        }

        public static string PatchAppifactIndexHtml(string htmlText, string artifactType, string lang)
        {
            if (string.IsNullOrEmpty(htmlText) || string.IsNullOrEmpty(lang)) return htmlText;
            string cur = htmlText;

            // 仅当 <template id="appifact-catalogues"> 与 10 语数组同时存在时同步追加，保持索引严格一一对应
            if (AppifactCataloguesTemplateRegex.IsMatch(cur) && AppifactLangArrayRegex.IsMatch(cur))
            {
                string scriptTag = "<script src=\"artifact-type/i18n/" + lang + ".js\" data-frame-by-hash></script>";
                cur = AppifactCataloguesTemplateRegex.Replace(cur, delegate(Match m)
                {
                    string body = AppifactCataloguesZhScriptRegex.Replace(m.Groups[3].Value, "");
                    return m.Groups[1].Value + body + scriptTag + m.Groups[4].Value;
                }, 1);

                string targetArr = "[\"de-DE\",\"es-419\",\"es-ES\",\"fr-FR\",\"hi-IN\",\"id-ID\",\"it-IT\",\"ja-JP\",\"ko-KR\",\"pt-BR\",\"" + lang + "\"]";
                cur = AppifactLangArrayRegex.Replace(cur, targetArr);
            }

            // 顺带幂等汉化静态加载提示与标题（三语可原地互切）
            if (string.Equals(artifactType, "design", StringComparison.OrdinalIgnoreCase))
            {
                string loadingText = string.Equals(lang, "zh-CN", StringComparison.Ordinal) ? "正在加载…" : "正在載入…";
                cur = Regex.Replace(
                    cur,
                    "(style=\"[^\"]*\">)(?:Loading…|正在加载…|正在載入…)(</p>)",
                    "$1" + loadingText + "$2");
            }
            else if (string.Equals(artifactType, "slides", StringComparison.OrdinalIgnoreCase))
            {
                string slidesTitle = string.Equals(lang, "zh-CN", StringComparison.Ordinal) ? "幻灯片" : "簡報";
                cur = Regex.Replace(
                    cur,
                    "<title>(?:Slides|幻灯片|簡報)</title>",
                    "<title>" + slidesTitle + "</title>");
            }
            return cur;
        }

        public static byte[] PatchAppifactThumbnailJson(byte[] thumbBytes, string lang)
        {
            if (thumbBytes == null || thumbBytes.Length == 0 || string.IsNullOrEmpty(lang)) return thumbBytes;
            try
            {
                JsonObject obj = FastJson.Parse(Encoding.UTF8.GetString(thumbBytes)) as JsonObject;
                if (obj == null) return thumbBytes;
                List<object> omits = obj.GetOrNull("captureOmits") as List<object>;
                if (omits == null) return thumbBytes;

                string targetEntry = "artifact-type/i18n/" + lang + ".js";
                List<object> cleaned = new List<object>(omits.Count + 1);
                for (int i = 0; i < omits.Count; i++)
                {
                    string s = omits[i] as string;
                    if (s != null &&
                        (string.Equals(s, "artifact-type/i18n/zh-CN.js", StringComparison.Ordinal) ||
                         string.Equals(s, "artifact-type/i18n/zh-TW.js", StringComparison.Ordinal) ||
                         string.Equals(s, "artifact-type/i18n/zh-HK.js", StringComparison.Ordinal)))
                    {
                        continue;
                    }
                    cleaned.Add(omits[i]);
                }
                cleaned.Add(targetEntry);
                obj.Set("captureOmits", cleaned);
                return FastJson.SerializeToUtf8Bytes(obj, thumbBytes.Length + 64);
            }
            catch
            {
                return thumbBytes;
            }
        }

        public static string PatchIndexHtmlI18n(
            string htmlText,
            string lang,
            string baseLanguageList,
            string languageListPattern,
            string baseHash12,
            string dynamicHash12,
            out int whitelistChanged,
            out bool catalogsChanged)
        {
            whitelistChanged = 0;
            catalogsChanged = false;
            if (string.IsNullOrEmpty(htmlText) || string.IsNullOrEmpty(lang)) return htmlText;

            string cur = htmlText;
            string langAnchorNeedle = "\"en-US\",\"de-DE\",\"fr-FR\",\"ko-KR\",\"ja-JP\"";
            if (cur.IndexOf(langAnchorNeedle, StringComparison.Ordinal) >= 0)
            {
                Regex langRegex = new Regex(languageListPattern);
                string langReplacement = baseLanguageList + ",\"" + lang + "\"]";
                int localChanged = 0;
                cur = langRegex.Replace(cur, delegate(Match m)
                {
                    if (!string.Equals(m.Value, langReplacement, StringComparison.Ordinal)) localChanged++;
                    return langReplacement;
                });
                whitelistChanged = localChanged;
            }

            if (!string.IsNullOrEmpty(baseHash12) && IndexHtmlI18nCatalogsMetaRegex.IsMatch(cur))
            {
                string entryToken = !string.IsNullOrEmpty(dynamicHash12)
                    ? (lang + ":" + baseHash12 + "." + dynamicHash12)
                    : (lang + ":" + baseHash12);
                string beforeMeta = cur;
                cur = IndexHtmlI18nCatalogsMetaRegex.Replace(cur, delegate(Match metaMatch)
                {
                    string tag = metaMatch.Value;
                    tag = IndexHtmlI18nCatalogsAttrRegex.Replace(tag, delegate(Match m)
                    {
                        string[] rawParts = m.Groups[3].Value.Split(',');
                        List<string> items = new List<string>(rawParts.Length + 1);
                        for (int i = 0; i < rawParts.Length; i++)
                        {
                            string p = rawParts[i].Trim();
                            if (string.IsNullOrEmpty(p)) continue;
                            int colon = p.IndexOf(':');
                            string code = colon > 0 ? p.Substring(0, colon) : p;
                            if (IsZhLocaleCode(code)) continue;
                            items.Add(p);
                        }
                        items.Add(entryToken);
                        return m.Groups[1].Value + m.Groups[2].Value + string.Join(",", items.ToArray()) + m.Groups[2].Value;
                    }, 1);
                    return tag;
                }, 1);
                catalogsChanged = !string.Equals(beforeMeta, cur, StringComparison.Ordinal);
            }

            return cur;
        }

        public static string UnpatchIndexHtmlI18n(string htmlText, string baseLanguageList, string languageListPattern)
        {
            if (string.IsNullOrEmpty(htmlText)) return htmlText;
            string cur = htmlText;
            Regex langRegex = new Regex(languageListPattern);
            cur = langRegex.Replace(cur, baseLanguageList + "]");
            if (IndexHtmlI18nCatalogsMetaRegex.IsMatch(cur))
            {
                cur = IndexHtmlI18nCatalogsMetaRegex.Replace(cur, delegate(Match metaMatch)
                {
                    return IndexHtmlI18nCatalogsAttrRegex.Replace(metaMatch.Value, delegate(Match m)
                    {
                        string[] rawParts = m.Groups[3].Value.Split(',');
                        List<string> items = new List<string>(rawParts.Length);
                        for (int i = 0; i < rawParts.Length; i++)
                        {
                            string p = rawParts[i].Trim();
                            if (string.IsNullOrEmpty(p)) continue;
                            int colon = p.IndexOf(':');
                            string code = colon > 0 ? p.Substring(0, colon) : p;
                            if (IsZhLocaleCode(code)) continue;
                            items.Add(p);
                        }
                        return m.Groups[1].Value + m.Groups[2].Value + string.Join(",", items.ToArray()) + m.Groups[2].Value;
                    }, 1);
                }, 1);
            }
            return cur;
        }

        public static string PatchStaticLocaleTables(string text, out bool matched, out bool changed)
        {
            matched = false;
            changed = false;
            if (string.IsNullOrEmpty(text)) return text;

            string cur = text;
            if (cur.IndexOf("Indonesian (Indonesia)", StringComparison.Ordinal) >= 0 && StaticLocaleCoreTableRegex.IsMatch(cur))
            {
                matched = true;
                cur = StaticLocaleCoreTableRegex.Replace(cur, "$1" + StaticLocaleZhEntries + "$2");
            }
            if (cur.IndexOf("Chinese (Traditional)", StringComparison.Ordinal) >= 0 && StaticLocaleExtendedTableRegex.IsMatch(cur))
            {
                matched = true;
                cur = StaticLocaleExtendedTableRegex.Replace(cur, "$1" + StaticLocaleZhEntries + "$2");
            }
            changed = !string.Equals(cur, text, StringComparison.Ordinal);
            return cur;
        }

        public static string PatchIonStandaloneHtmlTitle(string fileName, string htmlText, string lang)
        {
            if (string.IsNullOrEmpty(htmlText) || string.IsNullOrEmpty(fileName)) return htmlText;
            if (string.Equals(fileName, "frame-connect.html", StringComparison.OrdinalIgnoreCase))
            {
                string title = string.Equals(lang, "zh-TW", StringComparison.Ordinal) ? "連線"
                    : (string.Equals(lang, "zh-HK", StringComparison.Ordinal) ? "連接" : "连接");
                return Regex.Replace(htmlText, "<title>(?:Connect|连接|連線|連接)</title>", "<title>" + title + "</title>");
            }
            if (string.Equals(fileName, "frame-manage.html", StringComparison.OrdinalIgnoreCase))
            {
                string title = string.Equals(lang, "zh-TW", StringComparison.Ordinal) ? "共用"
                    : (string.Equals(lang, "zh-HK", StringComparison.Ordinal) ? "分享" : "共享");
                return Regex.Replace(htmlText, "<title>(?:Share|共享|共用|分享)</title>", "<title>" + title + "</title>");
            }
            return htmlText;
        }

        public static byte[] MergeDynamicCatalogBytes(byte[] enUsBytes, byte[] localizedBytes)
        {
            if (enUsBytes == null || enUsBytes.Length == 0) return localizedBytes ?? new byte[0];
            if (localizedBytes == null || localizedBytes.Length == 0) return enUsBytes;
            try
            {
                JsonObject baseObj = FastJson.Parse(Encoding.UTF8.GetString(enUsBytes)) as JsonObject;
                JsonObject locObj = FastJson.Parse(Encoding.UTF8.GetString(localizedBytes)) as JsonObject;
                if (baseObj == null || locObj == null) return localizedBytes;
                for (int i = 0; i < baseObj.Keys.Count; i++)
                {
                    string k = baseObj.Keys[i];
                    object lv;
                    if (locObj.TryGet(k, out lv) && lv is string)
                    {
                        baseObj.Set(k, lv);
                    }
                }
                return FastJson.SerializeToUtf8Bytes(baseObj, localizedBytes.Length + 512);
            }
            catch
            {
                return localizedBytes;
            }
        }

        public static byte[] SyncFrameShellFilesManifestBytes(
            byte[] manifestBytes,
            Dictionary<string, byte[]> updatedFilesMap,
            out int rehashedCount)
        {
            rehashedCount = 0;
            if (manifestBytes == null || manifestBytes.Length == 0 || updatedFilesMap == null || updatedFilesMap.Count == 0)
                return manifestBytes;
            JsonObject obj = FastJson.Parse(Encoding.UTF8.GetString(manifestBytes)) as JsonObject;
            if (obj == null) return manifestBytes;

            for (int i = 0; i < obj.Keys.Count; i++)
            {
                string rawKey = obj.Keys[i];
                string rel = rawKey.StartsWith("/", StringComparison.Ordinal) ? rawKey.Substring(1) : rawKey;
                byte[] newBytes;
                if (!updatedFilesMap.TryGetValue(rel, out newBytes) || newBytes == null) continue;
                string newSha = Sha256Hex(newBytes);
                string oldSha = obj.Values[i] as string;
                if (!string.Equals(oldSha, newSha, StringComparison.OrdinalIgnoreCase))
                {
                    obj.Set(rawKey, newSha);
                    rehashedCount++;
                }
            }
            if (rehashedCount == 0) return manifestBytes;
            return FastJson.SerializeToUtf8Bytes(obj, manifestBytes.Length + 128);
        }

        public static string PatchMainProcessBuildJs(
            string text,
            string lang,
            out bool activationHit,
            out int activationChanges,
            out int staticChanges)
        {
            activationHit = false;
            activationChanges = 0;
            staticChanges = 0;
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(lang)) return text;

            string cur = text;

            // PATCH-APP-1：解除 gatedMessagesFor 43 语白名单跨进程死锁
            if (cur.IndexOf("zh-Hans.zh-Hant", StringComparison.Ordinal) >= 0 && AppGatedMessagesRegex.IsMatch(cur))
            {
                activationHit = true;
                string next = AppGatedMessagesRegex.Replace(cur, "$1.zh-CN.zh-TW.zh-HK$3");
                if (!string.Equals(next, cur, StringComparison.Ordinal)) { cur = next; activationChanges++; }
            }

            // PATCH-APP-2：u5o() 3P 引导默认语言兜底（保留用户切回英文能力，切语重跑原地更新）
            if (cur.IndexOf("featureFlagsOrgUuid:", StringComparison.Ordinal) >= 0 && AppBootstrapLocaleFallbackRegex.IsMatch(cur))
            {
                string next = AppBootstrapLocaleFallbackRegex.Replace(cur, "$1\"" + lang + "\"$3");
                if (!string.Equals(next, cur, StringComparison.Ordinal)) { cur = next; activationChanges++; }
            }

            // PATCH-APP-3：主进程系统语言映射表 qMe 追加中文映射
            if (cur.IndexOf("id:\"id-ID\"", StringComparison.Ordinal) >= 0 && AppSystemLocaleMapRegex.IsMatch(cur))
            {
                activationHit = true;
                string next = AppSystemLocaleMapRegex.Replace(cur, "$1,zh:\"" + lang + "\"$2");
                if (!string.Equals(next, cur, StringComparison.Ordinal)) { cur = next; activationChanges++; }
            }

            // 审慎 tier_1 纯静态唯一锚点（严守红线：零压缩变量耦合、零 ${...} 动态模板）
            bool isCn = string.Equals(lang, "zh-CN", StringComparison.Ordinal);
            bool isTw = string.Equals(lang, "zh-TW", StringComparison.Ordinal);

            if (cur.IndexOf("accelerator:\"CmdOrCtrl+Shift+W\"", StringComparison.Ordinal) >= 0)
            {
                string winLabel = isCn ? "窗口" : "視窗";
                string fsLabel = isCn ? "全屏" : "全螢幕";
                string next = Regex.Replace(
                    cur,
                    "(\\[\\{label:\")(?:Window|窗口|視窗)(\",submenu:\\[\\{role:\"close\"\\},\\{role:\"close\",accelerator:\"CmdOrCtrl\\+Shift\\+W\"\\},\\{label:\")(?:Full Screen|全屏|全螢幕)(\",accelerator:\"F11\")",
                    "$1" + winLabel + "$2" + fsLabel + "$3");
                if (!string.Equals(next, cur, StringComparison.Ordinal)) { cur = next; staticChanges++; }
            }

            if (cur.IndexOf("Folder access request", StringComparison.Ordinal) >= 0 ||
                cur.IndexOf("文件夹访问请求", StringComparison.Ordinal) >= 0 ||
                cur.IndexOf("資料夾存取要求", StringComparison.Ordinal) >= 0)
            {
                string folderTitle = isCn ? "文件夹访问请求" : "資料夾存取要求";
                string folderSingle = isCn ? "允许 Claude 访问此文件夹？" : "允許 Claude 存取此資料夾？";
                string next = Regex.Replace(
                    cur,
                    "(title:\")(?:Folder access request|文件夹访问请求|資料夾存取要求)(\",message:([A-Za-z0-9_$]+\\.length===1\\?\"))(?:Allow Claude to access this folder\\?|允许 Claude 访问此文件夹？|允許 Claude 存取此資料夾？)(\":)",
                    "$1" + folderTitle + "$2" + folderSingle + "$4");
                if (!string.Equals(next, cur, StringComparison.Ordinal)) { cur = next; staticChanges++; }
            }

            if (cur.IndexOf("File Access Request", StringComparison.Ordinal) >= 0 ||
                cur.IndexOf("文件访问请求", StringComparison.Ordinal) >= 0 ||
                cur.IndexOf("檔案存取要求", StringComparison.Ordinal) >= 0)
            {
                string fileTitle = isCn ? "文件访问请求" : "檔案存取要求";
                string next = Regex.Replace(
                    cur,
                    "(title:\")(?:File Access Request|文件访问请求|檔案存取要求)(\",message:`)",
                    "$1" + fileTitle + "$2");
                if (!string.Equals(next, cur, StringComparison.Ordinal)) { cur = next; staticChanges++; }
            }

            if (cur.IndexOf("workspace disk is nearly full", StringComparison.Ordinal) >= 0 ||
                cur.IndexOf("工作区磁盘空间即将耗尽", StringComparison.Ordinal) >= 0 ||
                cur.IndexOf("工作區磁碟空間即將耗盡", StringComparison.Ordinal) >= 0)
            {
                string diskTitle = isCn ? "Claude 工作区磁盘空间即将耗尽" : "Claude 工作區磁碟空間即將耗盡";
                string next = Regex.Replace(
                    cur,
                    "(title:\")(?:Claude\\\\u2019s workspace disk is nearly full|Claude 工作区磁盘空间即将耗尽|Claude 工作區磁碟空間即將耗盡)(\")",
                    "$1" + diskTitle + "$2");
                if (!string.Equals(next, cur, StringComparison.Ordinal)) { cur = next; staticChanges++; }
            }

            if (cur.IndexOf("dialog.showErrorBox(", StringComparison.Ordinal) >= 0)
            {
                string launchFail = isCn ? "Claude Desktop 启动失败" : "Claude Desktop 啟動失敗";
                string jsErr = isCn ? "主进程发生 JavaScript 错误" : (isTw ? "主程序發生 JavaScript 錯誤" : "主進程發生 JavaScript 錯誤");
                string next = Regex.Replace(
                    cur,
                    "(dialog\\.showErrorBox\\(\")(?:Claude Desktop failed to launch|Claude Desktop 启动失败|Claude Desktop 啟動失敗)(\")",
                    "$1" + launchFail + "$2");
                next = Regex.Replace(
                    next,
                    "(dialog\\.showErrorBox\\(\")(?:A JavaScript error occurred in the main process|主进程发生 JavaScript 错误|主程序發生 JavaScript 錯誤|主進程發生 JavaScript 錯誤)(\")",
                    "$1" + jsErr + "$2");
                if (!string.Equals(next, cur, StringComparison.Ordinal)) { cur = next; staticChanges++; }
            }

            return cur;
        }

        private static string ReplaceExactAlternation(string text, string prefix, string suffix, string[] variants, string target)
        {
            StringBuilder pat = new StringBuilder();
            if (!string.IsNullOrEmpty(prefix)) pat.Append(Regex.Escape(prefix));
            pat.Append("(?:");
            for (int i = 0; i < variants.Length; i++)
            {
                if (i > 0) pat.Append('|');
                pat.Append(Regex.Escape(variants[i]));
            }
            pat.Append(")");
            if (!string.IsNullOrEmpty(suffix)) pat.Append(Regex.Escape(suffix));
            return Regex.Replace(text, pat.ToString(), (prefix ?? "") + target + (suffix ?? ""));
        }

        public static string PatchLocalExecConsentHtml(string htmlText, string lang)
        {
            if (string.IsNullOrEmpty(htmlText)) return htmlText;
            bool isCn = string.Equals(lang, "zh-CN", StringComparison.Ordinal);
            bool isTw = string.Equals(lang, "zh-TW", StringComparison.Ordinal);
            string warnZh = isCn
                ? "断开连接会清除此设备上已存储的该连接器凭据。"
                : (isTw ? "中斷連線會清除此裝置上已儲存的該連接器憑證。" : "中斷連接會清除此裝置上已儲存的該連接器憑證。");
            string cur = Regex.Replace(
                htmlText,
                "(>)Disconnecting clears the stored credentials for this connector on\\s+this device\\.(</span>)",
                "$1" + warnZh + "$2");
            cur = ReplaceExactAlternation(
                cur, ">", "</span>",
                new string[] {
                    "断开连接会清除此设备上已存储的该连接器凭据。",
                    "中斷連線會清除此裝置上已儲存的該連接器憑證。",
                    "中斷連接會清除此裝置上已儲存的該連接器憑證。"
                },
                warnZh);
            cur = ReplaceExactAlternation(
                cur, "id=\"cancel\" type=\"button\">", "</button>",
                new string[] { "Cancel", "取消" },
                "取消");
            return cur;
        }

        public static string PatchLocalExecConsentJs(string jsText, string lang)
        {
            if (string.IsNullOrEmpty(jsText)) return jsText;
            bool isCn = string.Equals(lang, "zh-CN", StringComparison.Ordinal);
            bool isTw = string.Equals(lang, "zh-TW", StringComparison.Ordinal);
            string cur = jsText;

            // 仅替换纯静态字面量（绝不触碰任何含 ${...} 的动态模板字符串）
            cur = ReplaceExactAlternation(cur, "desc:\"", "\"", new string[] {
                "Claude will stop using this connector until you connect again.",
                "在重新连接前，Claude 将停止使用此连接器。",
                "在重新連線前，Claude 將停止使用此連接器。",
                "在重新連接前，Claude 將停止使用此連接器。"
            }, isCn ? "在重新连接前，Claude 将停止使用此连接器。" : (isTw ? "在重新連線前，Claude 將停止使用此連接器。" : "在重新連接前，Claude 將停止使用此連接器。"));

            cur = ReplaceExactAlternation(cur, "primaryLabel:\"", "\",secondaryLabel:", new string[] {
                "Disconnect", "断开连接", "中斷連線", "中斷連接"
            }, isCn ? "断开连接" : (isTw ? "中斷連線" : "中斷連接"));

            cur = ReplaceExactAlternation(cur, "desc:\"", "\"", new string[] {
                "Actions your organization allows will run when requested in chat. Actions marked as needing approval will ask in the conversation before running. Cancelling stops further prompts for this connector for a few minutes \u2014 reconnect it in Settings to reset sooner.",
                "Actions your organization allows will run when requested in chat. Actions marked as needing approval will ask in the conversation before running. Cancelling stops further prompts for this connector for a few minutes \\u2014 reconnect it in Settings to reset sooner.",
                "对话中请求时，你所在组织允许的操作将自动运行；标记为需批准的操作会在运行前于对话中询问。取消后数分钟内不会再为此连接器弹出提示——如需立即恢复，请在设置中重新连接。",
                "對話中請求時，你所在組織允許的操作將自動執行；標記為需核准的操作會在執行前於對話中詢問。取消後數分鐘內不會再為此連接器彈出提示——如需立即重設，請在設定中重新連線。",
                "對話中請求時，你所在組織允許的操作將自動執行；標記為需批准的操作會在執行前於對話中詢問。取消後數分鐘內不會再為此連接器彈出提示——如需立即重設，請在設定中重新連接。"
            }, isCn
                ? "对话中请求时，你所在组织允许的操作将自动运行；标记为需批准的操作会在运行前于对话中询问。取消后数分钟内不会再为此连接器弹出提示——如需立即恢复，请在设置中重新连接。"
                : (isTw
                    ? "對話中請求時，你所在組織允許的操作將自動執行；標記為需核准的操作會在執行前於對話中詢問。取消後數分鐘內不會再為此連接器彈出提示——如需立即重設，請在設定中重新連線。"
                    : "對話中請求時，你所在組織允許的操作將自動執行；標記為需批准的操作會在執行前於對話中詢問。取消後數分鐘內不會再為此連接器彈出提示——如需立即重設，請在設定中重新連接。"));

            cur = ReplaceExactAlternation(cur, "desc:\"", "\"", new string[] {
                "Your organization set up this connector. You may be asked to sign in.",
                "你的组织配置了此连接器，你可能需要登录。",
                "你的組織設定了此連接器，你可能需要登入。"
            }, isCn ? "你的组织配置了此连接器，你可能需要登录。" : "你的組織設定了此連接器，你可能需要登入。");

            cur = ReplaceExactAlternation(cur, "primaryLabel:\"", "\",secondaryLabel:", new string[] {
                "Connect", "连接", "連線", "連接"
            }, isCn ? "连接" : (isTw ? "連線" : "連接"));

            cur = ReplaceExactAlternation(cur, "title:\"", "\"", new string[] {
                "Open this site to sign in?",
                "打开此网站以登录？",
                "開啟此網站以登入？"
            }, isCn ? "打开此网站以登录？" : "開啟此網站以登入？");

            cur = ReplaceExactAlternation(cur, "primaryLabel:\"", "\",secondaryLabel:", new string[] {
                "Open", "打开", "開啟"
            }, isCn ? "打开" : "開啟");

            cur = ReplaceExactAlternation(cur, "?\"", "\":`", new string[] {
                "They can use your files. If you didn't upload or change this plugin, don't allow it.",
                "它们可以访问你的文件。如果你没有上传或修改过此插件，请勿允许。",
                "它們可以存取你的檔案。如果你沒有上傳或修改過此外掛程式，請勿允許。",
                "它們可以存取你的檔案。如果你沒有上載或修改過此插件，請勿允許。"
            }, isCn
                ? "它们可以访问你的文件。如果你没有上传或修改过此插件，请勿允许。"
                : (isTw
                    ? "它們可以存取你的檔案。如果你沒有上傳或修改過此外掛程式，請勿允許。"
                    : "它們可以存取你的檔案。如果你沒有上載或修改過此插件，請勿允許。"));

            cur = ReplaceExactAlternation(cur, "title:\"", "\"", new string[] {
                "Apply settings from your organization?",
                "应用来自你所在组织的设置？",
                "套用來自你所在組織的設定？"
            }, isCn ? "应用来自你所在组织的设置？" : "套用來自你所在組織的設定？");

            cur = ReplaceExactAlternation(cur, "primaryLabel:\"", "\",secondaryLabel:", new string[] {
                "Allow", "允许", "允許"
            }, isCn ? "允许" : "允許");

            cur = ReplaceExactAlternation(cur, "secondaryLabel:\"", "\"", new string[] {
                "Cancel", "取消"
            }, "取消");

            cur = ReplaceExactAlternation(cur, "secondaryLabel:\"", "\"", new string[] {
                "Don't allow", "不允许", "不允許"
            }, isCn ? "不允许" : "不允許");

            cur = ReplaceExactAlternation(cur, "secondaryLabel:\"", "\"", new string[] {
                "Quit", "退出", "結束"
            }, isCn ? "退出" : "結束");

            cur = ReplaceExactAlternation(cur, ".textContent=\"", "\"", new string[] {
                "Only allow these if you trust your organization's IT and expect them to be configured. If you quit, none of your organization's settings are applied and Claude asks again the next time it opens.",
                "仅在你信任组织的 IT 部门并预期配置这些项时才允许。如果退出，将不会应用任何组织设置，下次打开 Claude 时会再次询问。",
                "僅在你信任組織的 IT 部門並預期設定這些項目時才允許。如果結束，將不會套用任何組織設定，下次開啟 Claude 時會再次詢問。"
            }, isCn
                ? "仅在你信任组织的 IT 部门并预期配置这些项时才允许。如果退出，将不会应用任何组织设置，下次打开 Claude 时会再次询问。"
                : "僅在你信任組織的 IT 部門並預期設定這些項目時才允許。如果結束，將不會套用任何組織設定，下次開啟 Claude 時會再次詢問。");

            return cur;
        }

        public static string PatchFileViewerHtml(string htmlText, string lang)
        {
            if (string.IsNullOrEmpty(htmlText)) return htmlText;
            string title = string.Equals(lang, "zh-CN", StringComparison.Ordinal) ? "预览" : "預覽";
            return Regex.Replace(htmlText, "<title>(?:Preview|预览|預覽)</title>", "<title>" + title + "</title>");
        }

        public static string PatchFrameShellHtml(string htmlText, string lang, string catalogHash8)
        {
            if (string.IsNullOrEmpty(htmlText) || string.IsNullOrEmpty(lang) || string.IsNullOrEmpty(catalogHash8))
                return htmlText;

            return FrameShellMetaRegex.Replace(htmlText, delegate(Match metaMatch)
            {
                string tag = metaMatch.Value;
                tag = FrameShellShippedAttrRegex.Replace(tag, delegate(Match m)
                {
                    string[] rawParts = m.Groups[3].Value.Split(',');
                    List<string> items = new List<string>(rawParts.Length + 1);
                    for (int i = 0; i < rawParts.Length; i++)
                    {
                        string p = rawParts[i].Trim();
                        if (string.IsNullOrEmpty(p) || IsZhLocaleCode(p)) continue;
                        items.Add(p);
                    }
                    items.Add(lang);
                    return m.Groups[1].Value + m.Groups[2].Value + string.Join(",", items.ToArray()) + m.Groups[2].Value;
                }, 1);

                tag = FrameShellCatalogsAttrRegex.Replace(tag, delegate(Match m)
                {
                    string[] rawParts = m.Groups[3].Value.Split(',');
                    List<string> items = new List<string>(rawParts.Length + 1);
                    for (int i = 0; i < rawParts.Length; i++)
                    {
                        string p = rawParts[i].Trim();
                        if (string.IsNullOrEmpty(p)) continue;
                        int colon = p.IndexOf(':');
                        string code = colon > 0 ? p.Substring(0, colon) : p;
                        if (IsZhLocaleCode(code)) continue;
                        items.Add(p);
                    }
                    items.Add(lang + ":" + catalogHash8);
                    return m.Groups[1].Value + m.Groups[2].Value + string.Join(",", items.ToArray()) + m.Groups[2].Value;
                }, 1);

                return tag;
            }, 1);
        }

        public static byte[] UpdateFrameShellManifest(byte[] manifestBytes, string lang, byte[] htmlBytes, byte[] sliceBytes)
        {
            JsonObject manifestObj = FastJson.Parse(Encoding.UTF8.GetString(manifestBytes)) as JsonObject;
            if (manifestObj == null) throw new InvalidOperationException("shell-manifest.json 结构无效");
            JsonObject filesObj = manifestObj.GetOrNull("files") as JsonObject;
            if (filesObj == null) throw new InvalidOperationException("shell-manifest.json 缺少 files 字段");

            string htmlHash = Sha256Hex(htmlBytes);
            JsonObject htmlMeta = filesObj.GetOrNull("frame-shell.html") as JsonObject;
            if (htmlMeta == null)
            {
                htmlMeta = new JsonObject(3);
                htmlMeta.Set("contentType", "text/html; charset=utf-8");
                filesObj.Set("frame-shell.html", htmlMeta);
            }
            htmlMeta.Set("bytes", (long)htmlBytes.Length);
            htmlMeta.Set("sha256", htmlHash);

            string sliceKey = "i18n/frame-shell/" + lang + ".json";
            JsonObject sliceMeta = filesObj.GetOrNull(sliceKey) as JsonObject;
            if (sliceMeta == null)
            {
                sliceMeta = new JsonObject(3);
                filesObj.Set(sliceKey, sliceMeta);
            }
            sliceMeta.Set("bytes", (long)sliceBytes.Length);
            sliceMeta.Set("contentType", "application/json; charset=utf-8");
            sliceMeta.Set("sha256", Sha256Hex(sliceBytes));

            return FastJson.SerializeToUtf8Bytes(manifestObj, manifestBytes.Length + 512);
        }

        private static string TryReadEntryUtf8FromAsar(string asarPath, string entryPath)
        {
            if (string.IsNullOrEmpty(asarPath) || !File.Exists(asarPath)) return null;
            try
            {
                byte[] hb;
                long ds;
                long fl;
                ReadRawHeader(asarPath, out hb, out ds, out fl);
                JsonObject r = FastJson.Parse(Encoding.UTF8.GetString(hb)) as JsonObject;
                if (r == null) return null;
                JsonObject n = FindNode(r, entryPath);
                if (n == null || n.ContainsKey("files") || n.ContainsKey("link") || IsUnpacked(n)) return null;
                using (FileStream s = File.Open(asarPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    return Encoding.UTF8.GetString(ReadEntryFromStream(s, ds, fl, n, entryPath));
                }
            }
            catch
            {
                return null;
            }
        }

        public static string ComputeShortSha256Hex(byte[] bytes)
        {
            return Sha256Hex(bytes).Substring(0, 8);
        }

        public static string ComputeShortSha256Hex12(byte[] bytes)
        {
            return Sha256Hex(bytes).Substring(0, 12);
        }

        private sealed class UnchangedSpan
        {
            public long OrigOffset;
            public long Size;
            public JsonObject Node;
        }

        private struct CopySegment
        {
            public long SrcOffset;
            public long Length;
            public CopySegment(long s, long l) { SrcOffset = s; Length = l; }
        }

        private sealed class UpsertPayload
        {
            public string RelPath;
            public byte[] Bytes;
            public JsonObject Integrity;
            public JsonObject TargetNode;
        }

        private static void CollectUnchangedNodes(JsonObject node, string prefix, HashSet<string> modifiedPaths, List<UnchangedSpan> list)
        {
            JsonObject files = node.GetOrNull("files") as JsonObject;
            if (files == null) return;
            for (int i = 0; i < files.Keys.Count; i++)
            {
                string name = files.Keys[i];
                string rel = string.IsNullOrEmpty(prefix) ? name : (prefix + "/" + name);
                JsonObject child = files.Values[i] as JsonObject;
                if (child == null) continue;
                if (child.ContainsKey("files"))
                {
                    CollectUnchangedNodes(child, rel, modifiedPaths, list);
                    continue;
                }
                if (modifiedPaths.Contains(rel)) continue;
                if (child.ContainsKey("link") || IsUnpacked(child)) continue;

                long offset = ParseOffset(child.GetOrNull("offset"));
                long size = ParseSize(child.GetOrNull("size"));
                list.Add(new UnchangedSpan { OrigOffset = offset, Size = size, Node = child });
            }
        }

        private static void BuildPicklePrefix(byte[] headerBytes, out byte[] prefix, out byte[] headerPickle)
        {
            int rawPayloadSize = 4 + headerBytes.Length;
            int headerPayloadSize = Align4(rawPayloadSize);
            int headerSize = 4 + headerPayloadSize;
            headerPickle = new byte[headerSize];
            Buffer.BlockCopy(BitConverter.GetBytes((uint)headerPayloadSize), 0, headerPickle, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes((int)headerBytes.Length), 0, headerPickle, 4, 4);
            Buffer.BlockCopy(headerBytes, 0, headerPickle, 8, headerBytes.Length);

            prefix = new byte[8];
            Buffer.BlockCopy(BitConverter.GetBytes((uint)4), 0, prefix, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes((uint)headerSize), 0, prefix, 4, 4);
        }

        public static IonDistPatchResult PatchIonDistAsar(
            string asarPath,
            string lang,
            string baseLanguageList,
            string languageListPattern,
            string frontendPackPath,
            string statsigPackPath,
            string localizedDynamicPath,
            string hardcodedJsonPath,
            string slashMarker,
            string slashModulePattern,
            string slashAnchorPattern,
            string slashReplacement,
            string slashSuffix,
            string slashEncodedLabels,
            int blockSize,
            int maxWorkers)
        {
            return PatchIonDistAsar(
                asarPath, lang, baseLanguageList, languageListPattern,
                frontendPackPath, statsigPackPath, localizedDynamicPath, hardcodedJsonPath,
                slashMarker, slashModulePattern, slashAnchorPattern, null, slashReplacement,
                null, slashSuffix, slashEncodedLabels, blockSize, maxWorkers);
        }

        public static IonDistPatchResult PatchIonDistAsar(
            string asarPath,
            string lang,
            string baseLanguageList,
            string languageListPattern,
            string frontendPackPath,
            string statsigPackPath,
            string localizedDynamicPath,
            string hardcodedJsonPath,
            string slashMarker,
            string slashModulePattern,
            string slashAnchorPattern,
            string slashAlreadyPatchedPattern,
            string slashReplacement,
            string slashFallbackAnchorsJson,
            string slashSuffix,
            string slashEncodedLabels,
            int blockSize,
            int maxWorkers)
        {
            IonDistPatchResult result = new IonDistPatchResult();
            byte[] origHeaderBytes;
            long origDataStart;
            long origFileLength;
            ReadRawHeader(asarPath, out origHeaderBytes, out origDataStart, out origFileLength);
            JsonObject root = FastJson.Parse(Encoding.UTF8.GetString(origHeaderBytes)) as JsonObject;
            if (root == null) throw new InvalidOperationException("ion-dist.asar 头部 JSON 无效");
            ValidateAndWalkPaths(root, "", null);

            AhoCorasickPatcher.RuleSet ruleSet = AhoCorasickPatcher.BuildRuleSetFromJsonFile(hardcodedJsonPath);
            Regex langRegex = new Regex(languageListPattern, RegexOptions.Compiled);
            string langReplacement = baseLanguageList + ",\"" + lang + "\"]";
            string langAnchorNeedle = "\"en-US\",\"de-DE\",\"fr-FR\",\"ko-KR\",\"ja-JP\"";
            Regex slashModuleRe = new Regex(slashModulePattern, RegexOptions.Compiled);
            JsonObject slashExpectedLabels = FastJson.Parse(slashEncodedLabels) as JsonObject;
            List<SlashAnchorSpec> slashAnchorSpecs = ParseSlashAnchorSpecs(
                slashAnchorPattern, slashAlreadyPatchedPattern, slashReplacement, slashFallbackAnchorsJson);

            Dictionary<string, byte[]> upsertMap = new Dictionary<string, byte[]>(1024, StringComparer.Ordinal);
            List<string> modifiedExistingSet = new List<string>(1024);

            int regChanged = 0;
            int regAlready = 0;
            int hardcodedFiles = 0;
            int hardcodedReplacements = 0;
            int displayNamesPatched = 0;
            int displayNamesAlready = 0;
            int staticLocalePatched = 0;
            int staticLocaleAlready = 0;
            object slashLock = new object();
            object mapLock = new object();
            List<KeyValuePair<JsItem, string[]>> slashCandidates = new List<KeyValuePair<JsItem, string[]>>();

            using (FileStream srcFs = File.Open(asarPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                JsonObject assetsDirNode;
                string assetsRelDir = ResolveAssetsDirInHeader(root, srcFs, origDataStart, origFileLength, out assetsDirNode);
                if (assetsDirNode == null)
                {
                    throw new InvalidOperationException("未找到前端 JS bundle（在 ion-dist.asar 内未定位到前端主 bundle）。Claude 前端目录结构可能已变化，请带上安装日志反馈。");
                }
                result.AssetsRelativeDir = assetsRelDir;

                JsonObject assetsFiles = assetsDirNode.GetOrNull("files") as JsonObject;
                List<JsItem> jsItems = new List<JsItem>(assetsFiles.Count);
                for (int i = 0; i < assetsFiles.Keys.Count; i++)
                {
                    string name = assetsFiles.Keys[i];
                    if (!name.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) continue;
                    JsonObject ch = assetsFiles.Values[i] as JsonObject;
                    if (ch == null || ch.ContainsKey("files") || ch.ContainsKey("link") || IsUnpacked(ch)) continue;
                    jsItems.Add(new JsItem
                    {
                        RelPath = assetsRelDir + "/" + name,
                        FileName = name,
                        OrigOffset = ParseOffset(ch.GetOrNull("offset")),
                        OrigSize = ParseSize(ch.GetOrNull("size")),
                        Node = ch
                    });
                }
                result.TotalJsFiles = jsItems.Count;

                // 按物理 offset 升序排序后分批顺序读出，最大化磁盘顺序读吞吐并控制内存峰值。
                jsItems.Sort(delegate(JsItem a, JsItem b) { return a.OrigOffset.CompareTo(b.OrigOffset); });

                const long batchByteBudget = 24L * 1024 * 1024;
                int cursor = 0;
                while (cursor < jsItems.Count)
                {
                    int batchStart = cursor;
                    long batchBytes = 0;
                    while (cursor < jsItems.Count)
                    {
                        long sz = jsItems[cursor].OrigSize;
                        if (cursor > batchStart && batchBytes + sz > batchByteBudget) break;
                        batchBytes += sz;
                        cursor++;
                    }
                    int batchCount = cursor - batchStart;
                    byte[][] rawBatch = new byte[batchCount][];
                    for (int b = 0; b < batchCount; b++)
                    {
                        JsItem it = jsItems[batchStart + b];
                        rawBatch[b] = ReadEntryFromStream(srcFs, origDataStart, origFileLength, it.Node, it.RelPath);
                    }

                    Parallel.For(
                        0,
                        batchCount,
                        new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, maxWorkers) },
                        delegate() { return ruleSet.CreateWorkspace(); },
                        delegate(int b, ParallelLoopState st, AhoCorasickPatcher.ThreadWorkspace ws)
                        {
                            JsItem it = jsItems[batchStart + b];
                            string origText = Encoding.UTF8.GetString(rawBatch[b]);
                            rawBatch[b] = null; // 尽早释放原始字节引用
                            string cur = origText;

                            // 步骤 1：Register-Language（语言白名单注册）
                            if (cur.IndexOf(langAnchorNeedle, StringComparison.Ordinal) >= 0 && langRegex.IsMatch(cur))
                            {
                                string afterReg = langRegex.Replace(cur, langReplacement);
                                if (string.Equals(afterReg, cur, StringComparison.Ordinal))
                                {
                                    Interlocked.Increment(ref regAlready);
                                }
                                else
                                {
                                    cur = afterReg;
                                    Interlocked.Increment(ref regChanged);
                                }
                            }

                            // 步骤 2：Patch-HardcodedFrontendStrings（Aho-Corasick 零漂移硬编码替换）
                            int hcCount;
                            string afterHc = ruleSet.PatchText(cur, ws, out hcCount);
                            if (hcCount > 0)
                            {
                                cur = afterHc;
                                Interlocked.Increment(ref hardcodedFiles);
                                Interlocked.Add(ref hardcodedReplacements, hcCount);
                            }

                            // 步骤 3 预筛：若命中 SlashCommandMenuPopupBody 导出锚点，暂存待全局判定候选唯一性后再走步骤 4。
                            if (cur.IndexOf("SlashCommandMenuPopupBody", StringComparison.Ordinal) >= 0 && slashModuleRe.IsMatch(cur))
                            {
                                lock (slashLock)
                                {
                                    slashCandidates.Add(new KeyValuePair<JsItem, string[]>(it, new string[] { origText, cur }));
                                }
                                return ws;
                            }

                            // 步骤 4：Patch-LanguageDisplayNames（Intl.DisplayNames 拦截 + 19.x 静态语言名表 cv/Yr 注入）
                            if (cur.IndexOf("Intl.DisplayNames", StringComparison.Ordinal) >= 0 ||
                                cur.IndexOf("__claudeZhLabelPatch", StringComparison.Ordinal) >= 0)
                            {
                                if (cur.IndexOf("__claudeZhLabelPatch", StringComparison.Ordinal) >= 0)
                                {
                                    Interlocked.Increment(ref displayNamesAlready);
                                }
                                else
                                {
                                    cur = cur + DisplayNamePatchIife;
                                    Interlocked.Increment(ref displayNamesPatched);
                                }
                            }
                            if (cur.IndexOf("Indonesian (Indonesia)", StringComparison.Ordinal) >= 0 ||
                                cur.IndexOf("Chinese (Traditional)", StringComparison.Ordinal) >= 0)
                            {
                                bool stMatched;
                                bool stChanged;
                                string afterStatic = PatchStaticLocaleTables(cur, out stMatched, out stChanged);
                                if (stMatched)
                                {
                                    if (stChanged)
                                    {
                                        cur = afterStatic;
                                        Interlocked.Increment(ref staticLocalePatched);
                                    }
                                    else
                                    {
                                        Interlocked.Increment(ref staticLocaleAlready);
                                    }
                                }
                            }

                            if (!string.Equals(cur, origText, StringComparison.Ordinal))
                            {
                                byte[] encoded = Utf8NoBom.GetBytes(cur);
                                lock (mapLock)
                                {
                                    upsertMap[it.RelPath] = encoded;
                                    modifiedExistingSet.Add(it.RelPath);
                                }
                            }
                            return ws;
                        },
                        delegate(AhoCorasickPatcher.ThreadWorkspace ws) { });
                }

                if (regChanged + regAlready == 0)
                {
                    throw new InvalidOperationException("未能注册中文语言，Claude 前端 bundle 格式可能已经变化。");
                }

                // 完成步骤 3（斜杠命令双语菜单）与被延后的步骤 4
                if (slashCandidates.Count != 1)
                {
                    result.SlashStatus = "skipped";
                    result.SlashWarning = "expected one menu component";
                    for (int s = 0; s < slashCandidates.Count; s++)
                    {
                        JsItem it = slashCandidates[s].Key;
                        string origText = slashCandidates[s].Value[0];
                        string cur = slashCandidates[s].Value[1];
                        if (cur.IndexOf("Intl.DisplayNames", StringComparison.Ordinal) >= 0 ||
                            cur.IndexOf("__claudeZhLabelPatch", StringComparison.Ordinal) >= 0)
                        {
                            if (cur.IndexOf("__claudeZhLabelPatch", StringComparison.Ordinal) >= 0) displayNamesAlready++;
                            else { cur = cur + DisplayNamePatchIife; displayNamesPatched++; }
                        }
                        if (!string.Equals(cur, origText, StringComparison.Ordinal))
                        {
                            upsertMap[it.RelPath] = Utf8NoBom.GetBytes(cur);
                            modifiedExistingSet.Add(it.RelPath);
                        }
                    }
                }
                else
                {
                    JsItem it = slashCandidates[0].Key;
                    string origText = slashCandidates[0].Value[0];
                    string cur = slashCandidates[0].Value[1];
                    result.SlashFileName = it.FileName;
                    try
                    {
                        string st;
                        cur = ApplySlashCommandMenuText(
                            cur, slashModuleRe, slashMarker, slashAnchorSpecs,
                            slashSuffix, slashEncodedLabels, slashExpectedLabels, out st);
                        result.SlashStatus = st;
                    }
                    catch (Exception ex)
                    {
                        result.SlashStatus = "skipped";
                        result.SlashWarning = ex.Message;
                    }
                    if (cur.IndexOf("Intl.DisplayNames", StringComparison.Ordinal) >= 0 ||
                        cur.IndexOf("__claudeZhLabelPatch", StringComparison.Ordinal) >= 0)
                    {
                        if (cur.IndexOf("__claudeZhLabelPatch", StringComparison.Ordinal) >= 0) displayNamesAlready++;
                        else { cur = cur + DisplayNamePatchIife; displayNamesPatched++; }
                    }
                    if (!string.Equals(cur, origText, StringComparison.Ordinal))
                    {
                        upsertMap[it.RelPath] = Utf8NoBom.GetBytes(cur);
                        modifiedExistingSet.Add(it.RelPath);
                    }
                }

                // 写入 3 类中文词库（dynamic 按原版 en-US 底表合并防缺键）
                byte[] frontendPackBytes = File.ReadAllBytes(frontendPackPath);
                byte[] statsigPackBytes = File.ReadAllBytes(statsigPackPath);
                upsertMap["i18n/" + lang + ".json"] = frontendPackBytes;
                upsertMap["i18n/statsig/" + lang + ".json"] = statsigPackBytes;

                byte[] dynamicBytes = null;
                JsonObject dynamicEnNode = FindNode(root, "i18n/dynamic/en-US.json");
                if (dynamicEnNode != null && !dynamicEnNode.ContainsKey("files") && !dynamicEnNode.ContainsKey("link") && !IsUnpacked(dynamicEnNode))
                {
                    byte[] dynamicEnBytes = ReadEntryFromStream(srcFs, origDataStart, origFileLength, dynamicEnNode, "i18n/dynamic/en-US.json");
                    if (!string.IsNullOrEmpty(localizedDynamicPath) && File.Exists(localizedDynamicPath))
                    {
                        byte[] localizedDynamicBytes = File.ReadAllBytes(localizedDynamicPath);
                        dynamicBytes = MergeDynamicCatalogBytes(dynamicEnBytes, localizedDynamicBytes);
                    }
                    else
                    {
                        dynamicBytes = dynamicEnBytes;
                    }
                    upsertMap["i18n/dynamic/" + lang + ".json"] = dynamicBytes;
                    result.DynamicInstalled = true;
                }

                // 修补入口页 index.html（2 处白名单数组 + <meta name="i18n-catalogs"> 12+12 位短哈希索引）
                bool isV19Native = false;
                JsonObject indexHtmlNode = FindNode(root, "index.html");
                if (indexHtmlNode != null && !indexHtmlNode.ContainsKey("files") && !indexHtmlNode.ContainsKey("link") && !IsUnpacked(indexHtmlNode))
                {
                    byte[] origIndexHtmlBytes = ReadEntryFromStream(srcFs, origDataStart, origFileLength, indexHtmlNode, "index.html");
                    string origIndexHtml = Encoding.UTF8.GetString(origIndexHtmlBytes);
                    isV19Native = origIndexHtml.IndexOf("i18n-catalogs", StringComparison.OrdinalIgnoreCase) >= 0;
                    string baseHash12 = ComputeShortSha256Hex12(frontendPackBytes);
                    string dynHash12 = dynamicBytes != null ? ComputeShortSha256Hex12(dynamicBytes) : null;
                    int idxWlChanged;
                    bool idxCatChanged;
                    string patchedIndexHtml = PatchIndexHtmlI18n(
                        origIndexHtml, lang, baseLanguageList, languageListPattern,
                        baseHash12, dynHash12, out idxWlChanged, out idxCatChanged);
                    result.IndexHtmlWhitelistChanged = idxWlChanged;
                    result.IndexHtmlCatalogsPatched = idxCatChanged;
                    byte[] patchedIndexHtmlBytes = Utf8NoBom.GetBytes(patchedIndexHtml);
                    if (!BytesEqual(origIndexHtmlBytes, patchedIndexHtmlBytes))
                    {
                        upsertMap["index.html"] = patchedIndexHtmlBytes;
                        modifiedExistingSet.Add("index.html");
                    }
                }

                // 修补独立 HTML 壳层纯静态页面标题（frame-connect.html / frame-manage.html）
                string[] standaloneHtmlNames = new string[] { "frame-connect.html", "frame-manage.html" };
                for (int sh = 0; sh < standaloneHtmlNames.Length; sh++)
                {
                    string shName = standaloneHtmlNames[sh];
                    JsonObject shNode = FindNode(root, shName);
                    if (shNode == null || shNode.ContainsKey("files") || shNode.ContainsKey("link") || IsUnpacked(shNode)) continue;
                    byte[] origShBytes = ReadEntryFromStream(srcFs, origDataStart, origFileLength, shNode, shName);
                    string patchedSh = PatchIonStandaloneHtmlTitle(shName, Encoding.UTF8.GetString(origShBytes), lang);
                    byte[] patchedShBytes = Utf8NoBom.GetBytes(patchedSh);
                    if (!BytesEqual(origShBytes, patchedShBytes))
                    {
                        upsertMap[shName] = patchedShBytes;
                        modifiedExistingSet.Add(shName);
                        result.StandaloneHtmlTitlesPatched++;
                    }
                }

                JsonObject enUsNode = FindNode(root, "i18n/en-US.json");
                string origEnUsText = null;
                string overrideText = Encoding.UTF8.GetString(frontendPackBytes);
                if (enUsNode != null && !enUsNode.ContainsKey("files") && !enUsNode.ContainsKey("link") && !IsUnpacked(enUsNode))
                {
                    try
                    {
                        byte[] enUsBytes = ReadEntryFromStream(srcFs, origDataStart, origFileLength, enUsNode, "i18n/en-US.json");
                        origEnUsText = Encoding.UTF8.GetString(enUsBytes);
                        if (isV19Native)
                        {
                            // 19.x 已通过主进程激活与 index.html 索引原生直启 <Lang>，保持 en-US.json 干净
                            // 允许用户在设置中随时切回纯英文并避免 ~5.8MB 归档膨胀。
                            result.SkippedEnUsMerge = true;
                        }
                        else
                        {
                            LocaleMergeResult merged = LocaleMerger.Merge(origEnUsText, overrideText);
                            result.MergedLocaleEntries = merged.Changed;
                            if (merged.Changed > 0)
                            {
                                upsertMap["i18n/en-US.json"] = Utf8NoBom.GetBytes(merged.Json);
                                modifiedExistingSet.Add("i18n/en-US.json");
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        result.MergeWarning = ex.Message;
                    }
                }
                else if (isV19Native)
                {
                    // Claude 19.56+ 已移除根级 i18n/en-US.json（英文改由前端源码内联 defaultMessage 兜底），
                    // 原生直启模式下无需覆写 en-US.json。
                    result.EnUsAbsentInArchive = true;
                    result.SkippedEnUsMerge = true;
                }

                // 框架壳层（Frame Shell）独立国际化切片：仅当包内存在 frame-shell.html 与 i18n/frame-shell 时触发
                JsonObject fsHtmlNode = FindNode(root, "frame-shell.html");
                JsonObject fsDirNode = FindNode(root, "i18n/frame-shell");
                if (fsHtmlNode != null && !fsHtmlNode.ContainsKey("files") && !fsHtmlNode.ContainsKey("link") && !IsUnpacked(fsHtmlNode) &&
                    fsDirNode != null && fsDirNode.ContainsKey("files"))
                {
                    JsonObject fsDirFiles = fsDirNode.GetOrNull("files") as JsonObject;
                    string refName = PickReferenceFrameShellFileName(fsDirFiles);
                    if (!string.IsNullOrEmpty(refName))
                    {
                        JsonObject refNode = fsDirFiles.GetOrNull(refName) as JsonObject;
                        byte[] refBytes = ReadEntryFromStream(srcFs, origDataStart, origFileLength, refNode, "i18n/frame-shell/" + refName);
                        bool refIsEnglish = string.Equals(refName, "en-US.json", StringComparison.OrdinalIgnoreCase);
                        int fsTotal;
                        int fsTranslated;
                        string sliceJson = BuildFrameShellCatalogJson(
                            Encoding.UTF8.GetString(refBytes),
                            overrideText,
                            lang,
                            origEnUsText,
                            refIsEnglish,
                            out fsTotal,
                            out fsTranslated);
                        byte[] sliceBytes = Utf8NoBom.GetBytes(sliceJson);
                        string hash8 = Sha256Hex(sliceBytes).Substring(0, 8);
                        string sliceRelPath = "i18n/frame-shell/" + lang + ".json";

                        JsonObject existingSliceNode = fsDirFiles.GetOrNull(lang + ".json") as JsonObject;
                        bool sliceChanged = true;
                        if (existingSliceNode != null && !existingSliceNode.ContainsKey("files") && !existingSliceNode.ContainsKey("link") && !IsUnpacked(existingSliceNode))
                        {
                            byte[] existingSliceBytes = ReadEntryFromStream(srcFs, origDataStart, origFileLength, existingSliceNode, sliceRelPath);
                            sliceChanged = !BytesEqual(existingSliceBytes, sliceBytes);
                        }
                        if (sliceChanged)
                        {
                            upsertMap[sliceRelPath] = sliceBytes;
                            if (existingSliceNode != null) modifiedExistingSet.Add(sliceRelPath);
                        }

                        byte[] origHtmlBytes = ReadEntryFromStream(srcFs, origDataStart, origFileLength, fsHtmlNode, "frame-shell.html");
                        string patchedHtml = PatchFrameShellHtml(Encoding.UTF8.GetString(origHtmlBytes), lang, hash8);
                        byte[] patchedHtmlBytes = Utf8NoBom.GetBytes(patchedHtml);
                        if (!BytesEqual(origHtmlBytes, patchedHtmlBytes))
                        {
                            upsertMap["frame-shell.html"] = patchedHtmlBytes;
                            modifiedExistingSet.Add("frame-shell.html");
                            result.FrameShellHtmlChanged = true;
                        }

                        result.FrameShellInstalled = true;
                        result.FrameShellTotalKeys = fsTotal;
                        result.FrameShellTranslatedKeys = fsTranslated;
                    }
                }

                // 同步更新根目录 frame-shell.files.json 中被硬编码替换改写脚本的 SHA-256 哈希
                JsonObject fsFilesManifestNode = FindNode(root, "frame-shell.files.json");
                if (fsFilesManifestNode != null && !fsFilesManifestNode.ContainsKey("files") && !fsFilesManifestNode.ContainsKey("link") && !IsUnpacked(fsFilesManifestNode))
                {
                    byte[] origFsManifestBytes = ReadEntryFromStream(srcFs, origDataStart, origFileLength, fsFilesManifestNode, "frame-shell.files.json");
                    int rehashedCount;
                    byte[] updatedFsManifestBytes = SyncFrameShellFilesManifestBytes(origFsManifestBytes, upsertMap, out rehashedCount);
                    if (rehashedCount > 0 && !BytesEqual(origFsManifestBytes, updatedFsManifestBytes))
                    {
                        upsertMap["frame-shell.files.json"] = updatedFsManifestBytes;
                        modifiedExistingSet.Add("frame-shell.files.json");
                        result.FrameShellFilesManifestUpdated = true;
                        result.FrameShellFilesManifestRehashed = rehashedCount;
                    }
                }
            }

            result.RegisterChanged = regChanged;
            result.RegisterAlready = regAlready;
            result.HardcodedFiles = hardcodedFiles;
            result.HardcodedReplacements = hardcodedReplacements;
            result.DisplayNamesPatched = displayNamesPatched;
            result.DisplayNamesAlready = displayNamesAlready;
            result.StaticLocaleTablesPatched = staticLocalePatched;
            result.StaticLocaleTablesAlready = staticLocaleAlready;
            result.ModifiedExistingEntries = modifiedExistingSet.Count;
            result.UpsertedEntries = upsertMap.Count;

            // 并行仅对实际改动与新增的条目计算 4MB 分块 SHA-256（跳过 93%+ 未改动条目！）
            List<UpsertPayload> upserts = new List<UpsertPayload>(upsertMap.Count);
            foreach (KeyValuePair<string, byte[]> kv in upsertMap)
            {
                upserts.Add(new UpsertPayload { RelPath = kv.Key, Bytes = kv.Value });
            }
            upserts.Sort(delegate(UpsertPayload a, UpsertPayload b) { return string.CompareOrdinal(a.RelPath, b.RelPath); });

            Parallel.For(
                0,
                upserts.Count,
                new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, maxWorkers) },
                delegate(int idx)
                {
                    upserts[idx].Integrity = ComputeIntegrity(upserts[idx].Bytes, blockSize);
                });

            // 收集所有未改动打包条目，按原物理 offset 排序并合并相邻连续拷贝段（同时支持共享 offset 去重）
            HashSet<string> upsertKeySet = new HashSet<string>(upsertMap.Keys, StringComparer.Ordinal);
            List<UnchangedSpan> unchanged = new List<UnchangedSpan>(8192);
            CollectUnchangedNodes(root, "", upsertKeySet, unchanged);
            unchanged.Sort(delegate(UnchangedSpan a, UnchangedSpan b)
            {
                int cmp = a.OrigOffset.CompareTo(b.OrigOffset);
                return cmp != 0 ? cmp : b.Size.CompareTo(a.Size);
            });

            List<CopySegment> copySegments = new List<CopySegment>(1024);
            long newOffset = 0L;
            long prevOrigOffset = -1L;
            long prevSize = -1L;
            long prevAssignedNewOffset = -1L;
            long unchangedTotalBytes = 0L;

            for (int i = 0; i < unchanged.Count; i++)
            {
                UnchangedSpan u = unchanged[i];
                if (u.Size == 0)
                {
                    u.Node.Set("offset", newOffset.ToString(CultureInfo.InvariantCulture));
                    continue;
                }
                if (u.OrigOffset == prevOrigOffset && u.Size == prevSize)
                {
                    // 保留原包中的共享 offset 去重语义
                    u.Node.Set("offset", prevAssignedNewOffset.ToString(CultureInfo.InvariantCulture));
                    continue;
                }
                u.Node.Set("offset", newOffset.ToString(CultureInfo.InvariantCulture));
                prevOrigOffset = u.OrigOffset;
                prevSize = u.Size;
                prevAssignedNewOffset = newOffset;

                unchangedTotalBytes += u.Size;
                if (copySegments.Count > 0)
                {
                    CopySegment last = copySegments[copySegments.Count - 1];
                    if (last.SrcOffset + last.Length == u.OrigOffset)
                    {
                        copySegments[copySegments.Count - 1] = new CopySegment(last.SrcOffset, last.Length + u.Size);
                    }
                    else
                    {
                        copySegments.Add(new CopySegment(u.OrigOffset, u.Size));
                    }
                }
                else
                {
                    copySegments.Add(new CopySegment(u.OrigOffset, u.Size));
                }
                newOffset += u.Size;
            }

            // 将所有改动与新增条目接入头树并顺序排布在 payload 尾部
            for (int i = 0; i < upserts.Count; i++)
            {
                UpsertPayload up = upserts[i];
                int slash = up.RelPath.LastIndexOf('/');
                string dirPath = slash > 0 ? up.RelPath.Substring(0, slash) : "";
                string fileName = slash >= 0 ? up.RelPath.Substring(slash + 1) : up.RelPath;
                JsonObject dirNode = EnsureDirectoryNode(root, dirPath);
                JsonObject dirFiles = dirNode.GetOrNull("files") as JsonObject;
                JsonObject node = dirFiles.GetOrNull(fileName) as JsonObject;
                if (node == null)
                {
                    node = new JsonObject(3);
                    dirFiles.Set(fileName, node);
                }
                node.Set("size", (long)up.Bytes.Length);
                node.Set("offset", newOffset.ToString(CultureInfo.InvariantCulture));
                node.Set("integrity", up.Integrity);
                up.TargetNode = node;
                newOffset += up.Bytes.Length;
            }

            result.ReusedUnchangedEntries = unchanged.Count;
            result.ReusedUnchangedBytes = unchangedTotalBytes;
            result.MergedCopySegments = copySegments.Count;

            byte[] newHeaderBytes = FastJson.SerializeToUtf8Bytes(root, origHeaderBytes.Length + 4096);
            result.NewHeaderHash = Sha256Hex(newHeaderBytes);

            byte[] prefix;
            byte[] headerPickle;
            BuildPicklePrefix(newHeaderBytes, out prefix, out headerPickle);

            string tempPath = asarPath + ".zh-cn-new";
            if (File.Exists(tempPath)) File.Delete(tempPath);

            try
            {
                byte[] ioBuffer = new byte[4 * 1024 * 1024];
                using (FileStream srcFs = File.Open(asarPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (FileStream dstFs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024))
                {
                    dstFs.Write(prefix, 0, prefix.Length);
                    dstFs.Write(headerPickle, 0, headerPickle.Length);

                    for (int s = 0; s < copySegments.Count; s++)
                    {
                        CopySegment seg = copySegments[s];
                        srcFs.Seek(origDataStart + seg.SrcOffset, SeekOrigin.Begin);
                        long remaining = seg.Length;
                        while (remaining > 0)
                        {
                            int want = remaining > ioBuffer.Length ? ioBuffer.Length : (int)remaining;
                            int r = srcFs.Read(ioBuffer, 0, want);
                            if (r <= 0) throw new InvalidOperationException("ion-dist.asar 源数据区读取不完整");
                            dstFs.Write(ioBuffer, 0, r);
                            remaining -= r;
                        }
                    }

                    for (int i = 0; i < upserts.Count; i++)
                    {
                        byte[] b = upserts[i].Bytes;
                        if (b.Length > 0) dstFs.Write(b, 0, b.Length);
                    }
                }

                string repackReason;
                if (!DiagnoseAsarFrontendArchive(tempPath, out repackReason))
                {
                    throw new InvalidOperationException("重新打包后的 ion-dist.asar 未通过结构校验: " + repackReason);
                }
                if (File.Exists(asarPath)) File.Delete(asarPath);
                File.Move(tempPath, asarPath);
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            }

            return result;
        }

        public static DesktopShellPatchPlan PrepareDesktopShellPatch(string asarPath, string desktopPackPath, string lang)
        {
            return PrepareDesktopShellPatch(asarPath, desktopPackPath, lang, null, null, null);
        }

        public static DesktopShellPatchPlan PrepareDesktopShellPatch(
            string asarPath,
            string desktopPackPath,
            string lang,
            string frontendPackPath,
            string enUsFallbackJson)
        {
            return PrepareDesktopShellPatch(asarPath, desktopPackPath, lang, frontendPackPath, enUsFallbackJson, null);
        }

        public static DesktopShellPatchPlan PrepareDesktopShellPatch(
            string asarPath,
            string desktopPackPath,
            string lang,
            string frontendPackPath,
            string enUsFallbackJson,
            string frameTypesPackPath)
        {
            DesktopShellPatchPlan plan = new DesktopShellPatchPlan
            {
                AsarPath = asarPath,
                Lang = lang,
                ExtraUpserts = new List<DesktopExtraUpsert>()
            };

            byte[] headerBytes;
            long dataStart;
            long fileLength;
            ReadRawHeader(asarPath, out headerBytes, out dataStart, out fileLength);
            JsonObject root = FastJson.Parse(Encoding.UTF8.GetString(headerBytes)) as JsonObject;
            if (root == null) throw new InvalidOperationException("app.asar 头部 JSON 无效");

            List<string> paths = new List<string>(4096);
            ValidateAndWalkPaths(root, "", paths);

            string basePath = "resources/i18n/en-US.json";
            JsonObject baseNode = FindNode(root, basePath);
            if (baseNode == null)
            {
                plan.Skipped = true;
                plan.SkipReason = "missing_base";
                return plan;
            }

            byte[] desktopBytes = File.ReadAllBytes(desktopPackPath);
            int addedExtraEntries = 0;
            bool anyMainActivationHit = false;
            using (FileStream fs = File.Open(asarPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                // 1. 动态扫描 .vite/build/*.js 应用 19.x 主进程三处语言激活补丁 + 安全静态 tier_1 锚点
                JsonObject buildDirNode = FindNode(root, ".vite/build");
                if (buildDirNode != null && buildDirNode.ContainsKey("files"))
                {
                    JsonObject buildFiles = buildDirNode.GetOrNull("files") as JsonObject;
                    for (int i = 0; i < buildFiles.Keys.Count; i++)
                    {
                        string name = buildFiles.Keys[i];
                        if (!name.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) continue;
                        JsonObject child = buildFiles.Values[i] as JsonObject;
                        if (child == null || child.ContainsKey("files") || child.ContainsKey("link") || IsUnpacked(child)) continue;
                        string rel = ".vite/build/" + name;
                        byte[] origJsBytes = ReadEntryFromStream(fs, dataStart, fileLength, child, rel);
                        string origJs = Encoding.UTF8.GetString(origJsBytes);
                        bool actHit;
                        int actChg;
                        int stChg;
                        string patchedJs = PatchMainProcessBuildJs(origJs, lang, out actHit, out actChg, out stChg);
                        if (actHit) anyMainActivationHit = true;
                        plan.MainProcessActivationPatches += actChg;
                        plan.MainProcessStaticPatches += stChg;
                        if (!string.Equals(origJs, patchedJs, StringComparison.Ordinal))
                        {
                            plan.ExtraUpserts.Add(new DesktopExtraUpsert
                            {
                                RelPath = rel,
                                Bytes = Utf8NoBom.GetBytes(patchedJs),
                                IsNewEntry = false
                            });
                        }
                    }
                }

                // 2. 独立原生授权弹窗（local_exec_consent）与预览窗口（file_viewer）纯静态三语汉化
                JsonObject consentHtmlNode = FindNode(root, ".vite/renderer/local_exec_consent/localExecConsent.html");
                if (consentHtmlNode != null && !consentHtmlNode.ContainsKey("files") && !consentHtmlNode.ContainsKey("link") && !IsUnpacked(consentHtmlNode))
                {
                    string rel = ".vite/renderer/local_exec_consent/localExecConsent.html";
                    byte[] origBytes = ReadEntryFromStream(fs, dataStart, fileLength, consentHtmlNode, rel);
                    string patched = PatchLocalExecConsentHtml(Encoding.UTF8.GetString(origBytes), lang);
                    byte[] patchedBytes = Utf8NoBom.GetBytes(patched);
                    if (!BytesEqual(origBytes, patchedBytes))
                    {
                        plan.ExtraUpserts.Add(new DesktopExtraUpsert { RelPath = rel, Bytes = patchedBytes, IsNewEntry = false });
                        plan.NativeConsentPatches++;
                    }
                }
                JsonObject consentAssetsNode = FindNode(root, ".vite/renderer/local_exec_consent/assets");
                if (consentAssetsNode != null && consentAssetsNode.ContainsKey("files"))
                {
                    JsonObject caFiles = consentAssetsNode.GetOrNull("files") as JsonObject;
                    for (int i = 0; i < caFiles.Keys.Count; i++)
                    {
                        string name = caFiles.Keys[i];
                        if (!name.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) continue;
                        JsonObject child = caFiles.Values[i] as JsonObject;
                        if (child == null || child.ContainsKey("files") || child.ContainsKey("link") || IsUnpacked(child)) continue;
                        string rel = ".vite/renderer/local_exec_consent/assets/" + name;
                        byte[] origBytes = ReadEntryFromStream(fs, dataStart, fileLength, child, rel);
                        string patched = PatchLocalExecConsentJs(Encoding.UTF8.GetString(origBytes), lang);
                        byte[] patchedBytes = Utf8NoBom.GetBytes(patched);
                        if (!BytesEqual(origBytes, patchedBytes))
                        {
                            plan.ExtraUpserts.Add(new DesktopExtraUpsert { RelPath = rel, Bytes = patchedBytes, IsNewEntry = false });
                            plan.NativeConsentPatches++;
                        }
                    }
                }
                JsonObject viewerHtmlNode = FindNode(root, ".vite/renderer/file_viewer/fileViewer.html");
                if (viewerHtmlNode != null && !viewerHtmlNode.ContainsKey("files") && !viewerHtmlNode.ContainsKey("link") && !IsUnpacked(viewerHtmlNode))
                {
                    string rel = ".vite/renderer/file_viewer/fileViewer.html";
                    byte[] origBytes = ReadEntryFromStream(fs, dataStart, fileLength, viewerHtmlNode, rel);
                    string patched = PatchFileViewerHtml(Encoding.UTF8.GetString(origBytes), lang);
                    byte[] patchedBytes = Utf8NoBom.GetBytes(patched);
                    if (!BytesEqual(origBytes, patchedBytes))
                    {
                        plan.ExtraUpserts.Add(new DesktopExtraUpsert { RelPath = rel, Bytes = patchedBytes, IsNewEntry = false });
                        plan.NativeConsentPatches++;
                    }
                }

                // 3. resources/i18n/en-US.json 覆盖分流：19.x 已原生直启中文则保持 en-US 干净；旧版保留兼容覆写
                try
                {
                    byte[] enUsBytes = ReadEntryFromStream(fs, dataStart, fileLength, baseNode, basePath);
                    if (anyMainActivationHit)
                    {
                        // 先校验 JSON 合法性，然后保持原版英文不污染以支持设置页切回英文
                        if (!(FastJson.Parse(Encoding.UTF8.GetString(enUsBytes)) is JsonObject) ||
                            !(FastJson.Parse(Encoding.UTF8.GetString(desktopBytes)) is JsonObject))
                        {
                            throw new InvalidOperationException("桌面词库 JSON 根节点不是对象");
                        }
                        plan.SkippedEnUsMerge = true;
                    }
                    else
                    {
                        LocaleMergeResult merged = LocaleMerger.Merge(
                            Encoding.UTF8.GetString(enUsBytes),
                            Encoding.UTF8.GetString(desktopBytes));
                        plan.MergedCount = merged.Changed;
                        if (merged.Changed > 0)
                        {
                            plan.NewEnUsBytes = Utf8NoBom.GetBytes(merged.Json);
                        }
                    }
                }
                catch (Exception ex)
                {
                    plan.Skipped = true;
                    plan.SkipReason = "invalid_json";
                    plan.SkipError = ex.Message;
                    return plan;
                }

                // 4. resources/i18n/<Lang>.json：缺失时新增，已存在但内容变化时热更新
                string localePath = "resources/i18n/" + lang + ".json";
                JsonObject i18nParent = FindNode(root, "resources/i18n");
                JsonObject existingLocaleNode = FindNode(root, localePath);
                if (existingLocaleNode == null && i18nParent != null && i18nParent.ContainsKey("files"))
                {
                    plan.AddLocaleEntry = true;
                    plan.NewLocaleBytes = desktopBytes;
                }
                else if (existingLocaleNode != null && !existingLocaleNode.ContainsKey("files") && !existingLocaleNode.ContainsKey("link") && !IsUnpacked(existingLocaleNode))
                {
                    byte[] existingLocaleBytes = ReadEntryFromStream(fs, dataStart, fileLength, existingLocaleNode, localePath);
                    if (!BytesEqual(existingLocaleBytes, desktopBytes))
                    {
                        plan.UpdateLocaleEntry = true;
                        plan.NewLocaleBytes = desktopBytes;
                    }
                }

                // 5. 若 app.asar 含本地框架壳层目录（resources/frame/shell/），按键投影补全切片、注入元标签并同步清单哈希
                if (!string.IsNullOrEmpty(frontendPackPath) && File.Exists(frontendPackPath))
                {
                    string fsHtmlRel = "resources/frame/shell/frame-shell.html";
                    string fsDirRel = "resources/frame/shell/i18n/frame-shell";
                    string fsManifestRel = "resources/frame/shell/shell-manifest.json";
                    JsonObject fsHtmlNode = FindNode(root, fsHtmlRel);
                    JsonObject fsDirNode = FindNode(root, fsDirRel);
                    if (fsHtmlNode != null && !fsHtmlNode.ContainsKey("files") && !fsHtmlNode.ContainsKey("link") && !IsUnpacked(fsHtmlNode) &&
                        fsDirNode != null && fsDirNode.ContainsKey("files"))
                    {
                        JsonObject fsDirFiles = fsDirNode.GetOrNull("files") as JsonObject;
                        string refName = PickReferenceFrameShellFileName(fsDirFiles);
                        if (!string.IsNullOrEmpty(refName))
                        {
                            JsonObject refNode = fsDirFiles.GetOrNull(refName) as JsonObject;
                            byte[] refBytes = ReadEntryFromStream(fs, dataStart, fileLength, refNode, fsDirRel + "/" + refName);
                            string frontendText = File.ReadAllText(frontendPackPath, Encoding.UTF8);

                            string effectiveEnFallback = enUsFallbackJson;
                            if (string.IsNullOrEmpty(effectiveEnFallback))
                            {
                                string siblingIon = Path.Combine(Path.GetDirectoryName(asarPath) ?? "", "ion-dist.asar");
                                effectiveEnFallback = TryReadEntryUtf8FromAsar(siblingIon, "i18n/en-US.json");
                            }

                            bool refIsEnglish = string.Equals(refName, "en-US.json", StringComparison.OrdinalIgnoreCase);
                            int fsTotal;
                            int fsTranslated;
                            string sliceJson = BuildFrameShellCatalogJson(
                                Encoding.UTF8.GetString(refBytes),
                                frontendText,
                                lang,
                                effectiveEnFallback,
                                refIsEnglish,
                                out fsTotal,
                                out fsTranslated);
                            byte[] sliceBytes = Utf8NoBom.GetBytes(sliceJson);
                            string hash8 = Sha256Hex(sliceBytes).Substring(0, 8);
                            string sliceRel = fsDirRel + "/" + lang + ".json";

                            JsonObject existingSliceNode = fsDirFiles.GetOrNull(lang + ".json") as JsonObject;
                            bool isNewSlice = (existingSliceNode == null);
                            bool sliceChanged = true;
                            if (!isNewSlice && !existingSliceNode.ContainsKey("files") && !existingSliceNode.ContainsKey("link") && !IsUnpacked(existingSliceNode))
                            {
                                byte[] existingSliceBytes = ReadEntryFromStream(fs, dataStart, fileLength, existingSliceNode, sliceRel);
                                sliceChanged = !BytesEqual(existingSliceBytes, sliceBytes);
                            }
                            if (sliceChanged)
                            {
                                plan.ExtraUpserts.Add(new DesktopExtraUpsert
                                {
                                    RelPath = sliceRel,
                                    Bytes = sliceBytes,
                                    IsNewEntry = isNewSlice
                                });
                                if (isNewSlice) addedExtraEntries++;
                            }

                            byte[] origHtmlBytes = ReadEntryFromStream(fs, dataStart, fileLength, fsHtmlNode, fsHtmlRel);
                            string patchedHtml = PatchFrameShellHtml(Encoding.UTF8.GetString(origHtmlBytes), lang, hash8);
                            byte[] patchedHtmlBytes = Utf8NoBom.GetBytes(patchedHtml);
                            if (!BytesEqual(origHtmlBytes, patchedHtmlBytes))
                            {
                                plan.ExtraUpserts.Add(new DesktopExtraUpsert
                                {
                                    RelPath = fsHtmlRel,
                                    Bytes = patchedHtmlBytes,
                                    IsNewEntry = false
                                });
                                plan.FrameShellHtmlChanged = true;
                            }

                            JsonObject fsManifestNode = FindNode(root, fsManifestRel);
                            if (fsManifestNode != null && !fsManifestNode.ContainsKey("files") && !fsManifestNode.ContainsKey("link") && !IsUnpacked(fsManifestNode))
                            {
                                byte[] origManifestBytes = ReadEntryFromStream(fs, dataStart, fileLength, fsManifestNode, fsManifestRel);
                                byte[] updatedManifestBytes = UpdateFrameShellManifest(origManifestBytes, lang, patchedHtmlBytes, sliceBytes);
                                if (!BytesEqual(origManifestBytes, updatedManifestBytes))
                                {
                                    plan.ExtraUpserts.Add(new DesktopExtraUpsert
                                    {
                                        RelPath = fsManifestRel,
                                        Bytes = updatedManifestBytes,
                                        IsNewEntry = false
                                    });
                                    plan.FrameShellManifestUpdated = true;
                                }
                            }

                            plan.FrameShellInstalled = true;
                            plan.FrameShellTotalKeys = fsTotal;
                            plan.FrameShellTranslatedKeys = fsTranslated;
                        }
                    }
                }

                // 6. 19.x 制品编辑器独立切片（Design 画布 + Slides 幻灯片）：存在目录与对应词库时注入，否则静默跳过
                if (!string.IsNullOrEmpty(frameTypesPackPath) && File.Exists(frameTypesPackPath))
                {
                    string frameTypesText = File.ReadAllText(frameTypesPackPath, Encoding.UTF8);
                    string[] editorTypes = new string[] { "design", "slides" };
                    for (int t = 0; t < editorTypes.Length; t++)
                    {
                        string edType = editorTypes[t];
                        string baseDir = "resources/frame/types/" + edType;
                        string i18nDirRel = baseDir + "/artifact-type/i18n";
                        string htmlRel = baseDir + "/index.html";
                        JsonObject i18nDirNode = FindNode(root, i18nDirRel);
                        JsonObject htmlNode = FindNode(root, htmlRel);
                        if (i18nDirNode == null || !i18nDirNode.ContainsKey("files") ||
                            htmlNode == null || htmlNode.ContainsKey("files") || htmlNode.ContainsKey("link") || IsUnpacked(htmlNode))
                        {
                            continue;
                        }
                        JsonObject i18nFiles = i18nDirNode.GetOrNull("files") as JsonObject;
                        string refFileName = PickReferenceFrameTypeFileName(i18nFiles);
                        if (string.IsNullOrEmpty(refFileName)) continue;
                        JsonObject refNode = i18nFiles.GetOrNull(refFileName) as JsonObject;
                        byte[] refBytes = ReadEntryFromStream(fs, dataStart, fileLength, refNode, i18nDirRel + "/" + refFileName);
                        int ftTotal;
                        int ftTranslated;
                        string sliceJson = BuildFrameTypeCatalogJson(Encoding.UTF8.GetString(refBytes), frameTypesText, out ftTotal, out ftTranslated);
                        byte[] sliceBytes = Utf8NoBom.GetBytes(sliceJson);
                        string sliceRel = i18nDirRel + "/" + lang + ".js";

                        JsonObject existingSliceNode = i18nFiles.GetOrNull(lang + ".js") as JsonObject;
                        bool isNewSlice = (existingSliceNode == null);
                        bool sliceChanged = true;
                        if (!isNewSlice && !existingSliceNode.ContainsKey("files") && !existingSliceNode.ContainsKey("link") && !IsUnpacked(existingSliceNode))
                        {
                            byte[] existingSliceBytes = ReadEntryFromStream(fs, dataStart, fileLength, existingSliceNode, sliceRel);
                            sliceChanged = !BytesEqual(existingSliceBytes, sliceBytes);
                        }
                        if (sliceChanged)
                        {
                            plan.ExtraUpserts.Add(new DesktopExtraUpsert
                            {
                                RelPath = sliceRel,
                                Bytes = sliceBytes,
                                IsNewEntry = isNewSlice
                            });
                            if (isNewSlice) addedExtraEntries++;
                        }

                        byte[] origHtmlBytes = ReadEntryFromStream(fs, dataStart, fileLength, htmlNode, htmlRel);
                        string patchedHtml = PatchAppifactIndexHtml(Encoding.UTF8.GetString(origHtmlBytes), edType, lang);
                        byte[] patchedHtmlBytes = Utf8NoBom.GetBytes(patchedHtml);
                        if (!BytesEqual(origHtmlBytes, patchedHtmlBytes))
                        {
                            plan.ExtraUpserts.Add(new DesktopExtraUpsert
                            {
                                RelPath = htmlRel,
                                Bytes = patchedHtmlBytes,
                                IsNewEntry = false
                            });
                        }

                        string thumbRel = baseDir + "/artifact-type/thumbnail/thumbnail.json";
                        JsonObject thumbNode = FindNode(root, thumbRel);
                        if (thumbNode != null && !thumbNode.ContainsKey("files") && !thumbNode.ContainsKey("link") && !IsUnpacked(thumbNode))
                        {
                            byte[] origThumbBytes = ReadEntryFromStream(fs, dataStart, fileLength, thumbNode, thumbRel);
                            byte[] patchedThumbBytes = PatchAppifactThumbnailJson(origThumbBytes, lang);
                            if (!BytesEqual(origThumbBytes, patchedThumbBytes))
                            {
                                plan.ExtraUpserts.Add(new DesktopExtraUpsert
                                {
                                    RelPath = thumbRel,
                                    Bytes = patchedThumbBytes,
                                    IsNewEntry = false
                                });
                            }
                        }

                        plan.FrameTypesPatchedCount++;
                        plan.FrameTypesTotalKeys += ftTotal;
                        plan.FrameTypesTranslatedKeys += ftTranslated;
                    }
                }
            }

            plan.Header = root;
            plan.OldDataStart = dataStart;
            plan.OldPayloadLength = fileLength - dataStart;
            plan.ExpectedEntryCount = paths.Count + (plan.AddLocaleEntry ? 1 : 0) + addedExtraEntries;
            plan.NeedsWrite = (plan.MergedCount > 0) || plan.AddLocaleEntry || plan.UpdateLocaleEntry || (plan.ExtraUpserts.Count > 0);
            return plan;
        }

        public static DesktopShellPatchResult CommitDesktopShellPatch(DesktopShellPatchPlan plan, int blockSize)
        {
            DesktopShellPatchResult res = new DesktopShellPatchResult
            {
                MergedCount = plan.MergedCount,
                SkippedEnUsMerge = plan.SkippedEnUsMerge,
                AddedLocale = plan.AddLocaleEntry,
                UpdatedLocale = plan.UpdateLocaleEntry,
                MainProcessActivationPatches = plan.MainProcessActivationPatches,
                MainProcessStaticPatches = plan.MainProcessStaticPatches,
                NativeConsentPatches = plan.NativeConsentPatches,
                FrameShellInstalled = plan.FrameShellInstalled,
                FrameShellTotalKeys = plan.FrameShellTotalKeys,
                FrameShellTranslatedKeys = plan.FrameShellTranslatedKeys,
                FrameShellHtmlChanged = plan.FrameShellHtmlChanged,
                FrameShellManifestUpdated = plan.FrameShellManifestUpdated,
                FrameTypesPatchedCount = plan.FrameTypesPatchedCount,
                FrameTypesTotalKeys = plan.FrameTypesTotalKeys,
                FrameTypesTranslatedKeys = plan.FrameTypesTranslatedKeys
            };
            if (!plan.NeedsWrite) return res;
            if (plan.OldPayloadLength < 0) throw new InvalidOperationException("app.asar 长度异常: " + plan.AsarPath);

            long appendOffset = plan.OldPayloadLength;
            if (plan.MergedCount > 0 && plan.NewEnUsBytes != null)
            {
                JsonObject baseNode = FindNode(plan.Header, "resources/i18n/en-US.json");
                baseNode.Set("offset", appendOffset.ToString(CultureInfo.InvariantCulture));
                baseNode.Set("size", (long)plan.NewEnUsBytes.Length);
                if (baseNode.ContainsKey("integrity"))
                {
                    baseNode.Set("integrity", ComputeIntegrity(plan.NewEnUsBytes, blockSize));
                }
                appendOffset += plan.NewEnUsBytes.Length;
            }

            if ((plan.AddLocaleEntry || plan.UpdateLocaleEntry) && plan.NewLocaleBytes != null)
            {
                JsonObject parentFiles = (FindNode(plan.Header, "resources/i18n").GetOrNull("files")) as JsonObject;
                JsonObject locNode = parentFiles.GetOrNull(plan.Lang + ".json") as JsonObject;
                if (locNode == null)
                {
                    locNode = new JsonObject(3);
                    parentFiles.Set(plan.Lang + ".json", locNode);
                }
                locNode.Set("size", (long)plan.NewLocaleBytes.Length);
                locNode.Set("offset", appendOffset.ToString(CultureInfo.InvariantCulture));
                locNode.Set("integrity", ComputeIntegrity(plan.NewLocaleBytes, blockSize));
                appendOffset += plan.NewLocaleBytes.Length;
            }

            if (plan.ExtraUpserts != null && plan.ExtraUpserts.Count > 0)
            {
                for (int i = 0; i < plan.ExtraUpserts.Count; i++)
                {
                    DesktopExtraUpsert up = plan.ExtraUpserts[i];
                    int slash = up.RelPath.LastIndexOf('/');
                    string dirPath = slash > 0 ? up.RelPath.Substring(0, slash) : "";
                    string fileName = slash >= 0 ? up.RelPath.Substring(slash + 1) : up.RelPath;
                    JsonObject dirNode = EnsureDirectoryNode(plan.Header, dirPath);
                    JsonObject dirFiles = dirNode.GetOrNull("files") as JsonObject;
                    JsonObject node = dirFiles.GetOrNull(fileName) as JsonObject;
                    if (node == null)
                    {
                        node = new JsonObject(3);
                        dirFiles.Set(fileName, node);
                    }
                    node.Set("size", (long)up.Bytes.Length);
                    node.Set("offset", appendOffset.ToString(CultureInfo.InvariantCulture));
                    node.Set("integrity", ComputeIntegrity(up.Bytes, blockSize));
                    appendOffset += up.Bytes.Length;
                }
            }

            byte[] newHeaderBytes = FastJson.SerializeToUtf8Bytes(plan.Header, 655360);
            res.NewHeaderHash = Sha256Hex(newHeaderBytes);
            byte[] prefix;
            byte[] headerPickle;
            BuildPicklePrefix(newHeaderBytes, out prefix, out headerPickle);

            string tempPath = plan.AsarPath + ".zh-cn-new";
            if (File.Exists(tempPath)) File.Delete(tempPath);

            try
            {
                byte[] ioBuffer = new byte[4 * 1024 * 1024];
                using (FileStream srcFs = File.Open(plan.AsarPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (FileStream dstFs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024))
                {
                    dstFs.Write(prefix, 0, prefix.Length);
                    dstFs.Write(headerPickle, 0, headerPickle.Length);
                    srcFs.Seek(plan.OldDataStart, SeekOrigin.Begin);
                    int r;
                    while ((r = srcFs.Read(ioBuffer, 0, ioBuffer.Length)) > 0)
                    {
                        dstFs.Write(ioBuffer, 0, r);
                    }
                    if (plan.MergedCount > 0 && plan.NewEnUsBytes != null && plan.NewEnUsBytes.Length > 0)
                    {
                        dstFs.Write(plan.NewEnUsBytes, 0, plan.NewEnUsBytes.Length);
                    }
                    if ((plan.AddLocaleEntry || plan.UpdateLocaleEntry) && plan.NewLocaleBytes != null && plan.NewLocaleBytes.Length > 0)
                    {
                        dstFs.Write(plan.NewLocaleBytes, 0, plan.NewLocaleBytes.Length);
                    }
                    if (plan.ExtraUpserts != null && plan.ExtraUpserts.Count > 0)
                    {
                        for (int i = 0; i < plan.ExtraUpserts.Count; i++)
                        {
                            byte[] b = plan.ExtraUpserts[i].Bytes;
                            if (b != null && b.Length > 0) dstFs.Write(b, 0, b.Length);
                        }
                    }
                }

                // 校验新写入的 app.asar 头部合法且条目总数精确匹配
                byte[] verifyHeaderBytes;
                long verifyDataStart;
                long verifyFileLen;
                ReadRawHeader(tempPath, out verifyHeaderBytes, out verifyDataStart, out verifyFileLen);
                JsonObject verifyRoot = FastJson.Parse(Encoding.UTF8.GetString(verifyHeaderBytes)) as JsonObject;
                List<string> verifyPaths = new List<string>(plan.ExpectedEntryCount + 16);
                ValidateAndWalkPaths(verifyRoot, "", verifyPaths);
                if (verifyPaths.Count != plan.ExpectedEntryCount)
                {
                    throw new InvalidOperationException("app.asar 头部改写后条目数不一致: " + plan.ExpectedEntryCount + " -> " + verifyPaths.Count);
                }

                if (File.Exists(plan.AsarPath)) File.Delete(plan.AsarPath);
                File.Move(tempPath, plan.AsarPath);
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            }

            return res;
        }
    }

    public static class FastAsarPacker
    {
        private sealed class PayloadEntry
        {
            public string FullPath;
            public long Size;
        }

        private static string ToHex(byte[] hash)
        {
            char[] c = new char[hash.Length * 2];
            const string hex = "0123456789abcdef";
            for (int i = 0; i < hash.Length; i++)
            {
                byte b = hash[i];
                c[i * 2] = hex[b >> 4];
                c[i * 2 + 1] = hex[b & 0x0F];
            }
            return new string(c);
        }

        private static void AppendNode(
            DirectoryInfo dir,
            StringBuilder headerJson,
            List<PayloadEntry> entries,
            ref long offset,
            int blockSize,
            byte[] buffer,
            SHA256 wholeSha,
            SHA256 blockSha)
        {
            FileSystemInfo[] items = dir.GetFileSystemInfos();
            Array.Sort(items, delegate(FileSystemInfo a, FileSystemInfo b)
            {
                return string.Compare(a.Name, b.Name, StringComparison.CurrentCultureIgnoreCase);
            });

            bool first = true;
            for (int idx = 0; idx < items.Length; idx++)
            {
                FileSystemInfo item = items[idx];
                if (!first) headerJson.Append(',');
                first = false;

                FastJson.WriteString(headerJson, item.Name);

                DirectoryInfo subDir = item as DirectoryInfo;
                if (subDir != null)
                {
                    headerJson.Append(":{\"files\":{");
                    AppendNode(subDir, headerJson, entries, ref offset, blockSize, buffer, wholeSha, blockSha);
                    headerJson.Append("}}");
                    continue;
                }

                if ((item.Attributes & FileAttributes.ReparsePoint) == FileAttributes.ReparsePoint)
                {
                    throw new InvalidOperationException("ASAR 源目录包含不支持的软链接: " + item.FullName);
                }

                FileInfo fi = (FileInfo)item;
                long size = fi.Length;

                wholeSha.Initialize();
                List<string> blocks = new List<string>();
                using (FileStream fs = File.OpenRead(fi.FullName))
                {
                    while (true)
                    {
                        int filled = 0;
                        while (filled < blockSize)
                        {
                            int read = fs.Read(buffer, filled, blockSize - filled);
                            if (read <= 0) break;
                            filled += read;
                        }
                        if (filled <= 0) break;
                        wholeSha.TransformBlock(buffer, 0, filled, null, 0);
                        blockSha.Initialize();
                        blocks.Add(ToHex(blockSha.ComputeHash(buffer, 0, filled)));
                        if (filled < blockSize) break;
                    }
                }
                wholeSha.TransformFinalBlock(new byte[0], 0, 0);
                string wholeHex = ToHex(wholeSha.Hash);
                if (blocks.Count == 0) blocks.Add(wholeHex);

                headerJson.Append(":{\"size\":").Append(size)
                    .Append(",\"offset\":\"").Append(offset)
                    .Append("\",\"integrity\":{\"algorithm\":\"SHA256\",\"hash\":\"").Append(wholeHex)
                    .Append("\",\"blockSize\":").Append(blockSize)
                    .Append(",\"blocks\":[");
                for (int b = 0; b < blocks.Count; b++)
                {
                    if (b > 0) headerJson.Append(',');
                    headerJson.Append('"').Append(blocks[b]).Append('"');
                }
                headerJson.Append("]}}");

                entries.Add(new PayloadEntry { FullPath = fi.FullName, Size = size });
                offset += size;
            }
        }

        public static void Pack(string sourceDirectory, string destinationPath, int blockSize)
        {
            string fullSrc = Path.GetFullPath(sourceDirectory);
            string fullDst = Path.GetFullPath(destinationPath);
            string parent = Path.GetDirectoryName(fullDst);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);

            StringBuilder headerJson = new StringBuilder(65536);
            headerJson.Append("{\"files\":{");
            List<PayloadEntry> entries = new List<PayloadEntry>(5120);
            long offset = 0;
            byte[] hashBuffer = new byte[blockSize];

            using (SHA256 wholeSha = SHA256.Create())
            using (SHA256 blockSha = SHA256.Create())
            {
                AppendNode(new DirectoryInfo(fullSrc), headerJson, entries, ref offset, blockSize, hashBuffer, wholeSha, blockSha);
            }
            headerJson.Append("}}");

            byte[] headerBytes = Encoding.UTF8.GetBytes(headerJson.ToString());
            int rawPayloadSize = 4 + headerBytes.Length;
            int headerPayloadSize = (rawPayloadSize + 3) & ~3;
            int headerSize = 4 + headerPayloadSize;
            byte[] headerPickle = new byte[headerSize];
            Buffer.BlockCopy(BitConverter.GetBytes((uint)headerPayloadSize), 0, headerPickle, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes((int)headerBytes.Length), 0, headerPickle, 4, 4);
            Buffer.BlockCopy(headerBytes, 0, headerPickle, 8, headerBytes.Length);

            byte[] prefix = new byte[8];
            Buffer.BlockCopy(BitConverter.GetBytes((uint)4), 0, prefix, 0, 4);
            Buffer.BlockCopy(BitConverter.GetBytes((uint)headerSize), 0, prefix, 4, 4);

            string tempPath = fullDst + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                byte[] copyBuffer = new byte[131072];
                using (FileStream outFs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 131072))
                {
                    outFs.Write(prefix, 0, prefix.Length);
                    outFs.Write(headerPickle, 0, headerPickle.Length);
                    for (int i = 0; i < entries.Count; i++)
                    {
                        using (FileStream inFs = new FileStream(entries[i].FullPath, FileMode.Open, FileAccess.Read, FileShare.Read, 131072))
                        {
                            int r;
                            while ((r = inFs.Read(copyBuffer, 0, copyBuffer.Length)) > 0)
                            {
                                outFs.Write(copyBuffer, 0, r);
                            }
                        }
                    }
                }
                if (File.Exists(fullDst)) File.Delete(fullDst);
                File.Move(tempPath, fullDst);
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
            }
        }
    }
}
'@

function Initialize-ClaudeZhFastEngine {
    if ("ClaudeZh.ZeroDiskAsarEngine" -as [type]) {
        return $true
    }
    Add-Type -TypeDefinition $script:ClaudeZhFastEngineSource -ErrorAction Stop | Out-Null
    return $true
}

function Disable-ConsoleQuickEdit {
    try {
        if ([Console]::IsInputRedirected) { return }
        [void](Initialize-ClaudeZhFastEngine)
        [ClaudeZh.ConsoleModeHelper]::DisableQuickEdit()
    } catch {}
}
Disable-ConsoleQuickEdit

[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

# Write-Host 在控制台管道断掉时会抛终止错误（GetConsoleScreenBufferInfo 0xE9
# "No process is on the other end of the pipe"）。窗口被关、输出被重定向、
# 或者调用方提前断开管道时都会发生，而这会让整个安装流程中断 —— 连错误
# 提示都打不出来。
#
# 这里包一层 try/catch，但仍然调用真正的 Write-Host cmdlet：
# Start-Transcript 录的是 host 输出流，换成 [Console]::Out.Write 就不再进
# transcript，提权子进程的进度就回传不到界面了。
function Write-Host {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, ValueFromPipeline = $true, ValueFromRemainingArguments = $true)]
        [object]$Object,
        [switch]$NoNewline,
        [object]$Separator,
        [string]$ForegroundColor,
        [string]$BackgroundColor
    )
    try {
        Microsoft.PowerShell.Utility\Write-Host @PSBoundParameters
    }
    catch {
        # 输出通道彻底不可用时静默忽略，不能让它打断安装流程。
    }
}
$BaseLanguageList = '["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"'
$LanguageListPattern = [System.Text.RegularExpressions.Regex]::Escape($BaseLanguageList) + '(?:(?:,"zh-CN")|(?:,"zh-TW")|(?:,"zh-HK"))*\]'
$AsarIntegrityBlockSize = 4 * 1024 * 1024
$script:CurrentBackupSetPath = $null
$script:DetectedUnpackagedClaudePaths = @()
$script:DetectedMultipleClaudeInstalls = $false
$script:InstallLogPath = $null
$script:InstallTranscriptStarted = $false
$script:PreInstallCleanupDone = $false
$script:SkipFrontendFileBackups = $false
$script:ClaudeExeIntegrityCache = $null
$script:LastDesktopShellChanged = 0

if ($OriginalUserSid) { $env:CLAUDE_ZH_ORIGINAL_USER_SID = $OriginalUserSid }
if ($OriginalUserProfile) { $env:CLAUDE_ZH_ORIGINAL_USER_PROFILE = $OriginalUserProfile }
if ($OriginalAppData) { $env:CLAUDE_ZH_ORIGINAL_APPDATA = $OriginalAppData }
if ($OriginalLocalAppData) { $env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA = $OriginalLocalAppData }
if ($StageLogPath) { $env:CLAUDE_ZH_STAGE_LOG = $StageLogPath }
if ($SkipUpdateCheck) { $env:CLAUDE_ZH_SKIP_UPDATE_CHECK = "1" }

function Start-InstallLog {
    try {
        $root = if ($PSScriptRoot) { Split-Path -Parent $PSScriptRoot } else { (Get-Location).Path }
        # Magpie 适配：提权任务把 transcript 写到普通用户可回读的独立任务目录。
        $script:InstallLogPath = if ($env:CLAUDE_ZH_STAGE_LOG) { [string]$env:CLAUDE_ZH_STAGE_LOG } else { Join-Path $root "install-windows.log" }
        $logParent = Split-Path -Parent $script:InstallLogPath
        if ($logParent) { New-Item -ItemType Directory -Path $logParent -Force | Out-Null }
        Start-Transcript -Path $script:InstallLogPath -Force | Out-Null
        $script:InstallTranscriptStarted = $true
    }
    catch {
        $script:InstallTranscriptStarted = $false
    }
}

function Stop-InstallLog {
    if (-not $script:InstallTranscriptStarted) {
        return
    }
    try {
        Stop-Transcript | Out-Null
    }
    catch {
    }
    $script:InstallTranscriptStarted = $false
}

Start-InstallLog

function Compare-ReleaseVersion {
    param(
        [string]$Left,
        [string]$Right
    )

    $leftParts = @([regex]::Matches($Left, '\d+') | ForEach-Object { [int]$_.Value })
    $rightParts = @([regex]::Matches($Right, '\d+') | ForEach-Object { [int]$_.Value })
    $count = [Math]::Max($leftParts.Count, $rightParts.Count)
    for ($i = 0; $i -lt $count; $i++) {
        $leftPart = if ($i -lt $leftParts.Count) { $leftParts[$i] } else { 0 }
        $rightPart = if ($i -lt $rightParts.Count) { $rightParts[$i] } else { 0 }
        if ($leftPart -gt $rightPart) { return 1 }
        if ($leftPart -lt $rightPart) { return -1 }
    }
    return 0
}

function Test-SkipReleaseUpdateCheck {
    $value = $env:CLAUDE_ZH_SKIP_UPDATE_CHECK
    return $value -match '^(1|true|TRUE|yes|YES|y|Y)$'
}

function Test-GitHubReleaseUpdate {
    if (Test-SkipReleaseUpdateCheck) {
        return
    }

    try {
        $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
        $projectDir = Split-Path -Parent $scriptDir
        $metadataPath = Join-Path $projectDir "resources\release.json"
        $metadata = Get-Content $metadataPath -Raw -ErrorAction Stop | ConvertFrom-Json
        $repo = [string]$metadata.repo
        $current = [string]$metadata.release
        if (-not $repo -or -not $current) {
            return
        }

        $latestRelease = Invoke-RestMethod `
            -Uri "https://api.github.com/repos/$repo/releases/latest" `
            -Headers @{ Accept = "application/vnd.github+json"; "User-Agent" = "claude-desktop-zh-cn-update-check" } `
            -TimeoutSec 3 `
            -ErrorAction Stop
        $latest = [string]$latestRelease.tag_name
        if ($latest -and ((Compare-ReleaseVersion $latest $current) -gt 0)) {
            Write-Host "检测到 GitHub Releases 已发布新版 $latest，当前脚本包为 $current。建议及时更新。本次操作会继续执行。" -ForegroundColor Yellow
            Write-Host ""
        }
    }
    catch {
        return
    }
}

Test-GitHubReleaseUpdate

function Read-InteractiveSelection {
    Write-Host "=== Claude Desktop Windows 中文补丁 ==="
    Write-Host ""
    Write-Host "[1] 安装中文补丁（第三方 API 模式，例如 DeepSeek；会重建 ion-dist.asar、就地改写 app.asar 并更新 Claude.exe 完整性哈希）"
    Write-Host "    官方账号登录界面已由 Claude 原生提供中文，无需本补丁。"
    Write-Host "[2] 恢复原样 / 卸载补丁"
    Write-Host "[3] 自动更新设置（y=禁止自动更新，n=允许自动更新）"
    Write-Host "[4] 同步 CC Switch skills（y=开启同步，n=删除同步）"
    Write-Host "[Q] 退出"
    Write-Host ""

    $actionSelected = $false
    $selectedAction = "install"
    while (-not $actionSelected) {
        $actionSelection = (Read-Host "请选择操作 [1/2/3/4/Q]").Trim()
        switch -Regex ($actionSelection) {
            '^[1]$' { $selectedAction = "install"; $actionSelected = $true }
            '^[2]$' { return @{ Action = "uninstall"; Language = "zh-CN" } }
            '^[3]$' {
                $updateChoice = (Read-Host "是否禁止自动更新？[y=禁止 / n=允许]").Trim()
                switch -Regex ($updateChoice) {
                    '^[Yy]$' { return @{ Action = "disable-updates"; Language = "zh-CN" } }
                    '^[Nn]$' { return @{ Action = "enable-updates"; Language = "zh-CN" } }
                    default {
                        Write-Host "无效输入，请输入 y 禁止自动更新，或输入 n 允许自动更新。" -ForegroundColor Yellow
                        continue
                    }
                }
            }
            '^[4]$' {
                $skillsChoice = (Read-Host "是否同步 CC Switch skills？[y=开启同步 / n=删除同步]").Trim()
                switch -Regex ($skillsChoice) {
                    '^[Yy]$' { return @{ Action = "sync-skills"; Language = "zh-CN" } }
                    '^[Nn]$' { return @{ Action = "unsync-skills"; Language = "zh-CN" } }
                    default {
                        Write-Host "无效输入，请输入 y 开启同步，或输入 n 删除同步。" -ForegroundColor Yellow
                        continue
                    }
                }
            }
            '^[Qq]$' { exit 0 }
            default { Write-Host "请输入 1、2、3、4 或 Q。" -ForegroundColor Yellow }
        }
    }

    Write-Host ""
    if ($selectedAction -eq "install") {
        # 预清理只用于“先恢复旧补丁再安装”。它需要定位已安装的 Claude，
        # 定位失败时不能让整个安装器退出（issue #199：闪退），只提示后继续，
        # 由后面的安装步骤给出更准确的错误。
        try {
            Invoke-PreInstallCleanup
        }
        catch {
            Write-Host ""
            Write-Host "[警告] 安装前清理旧补丁未完成：$($_.Exception.Message)" -ForegroundColor Yellow
            Write-Host "        将继续安装流程。" -ForegroundColor Yellow
        }
        Write-Host ""
    }

    Write-Host "请选择要安装的语言："
    Write-Host "[1] 简体中文"
    Write-Host "[2] 繁體中文（台灣）"
    Write-Host "[3] 繁體中文（香港）"
    Write-Host "[Q] 退出"
    Write-Host ""

    while ($true) {
        $languageSelection = (Read-Host "请选择语言 [1/2/3/Q]").Trim()
        switch -Regex ($languageSelection) {
            '^[1]$' { return @{ Action = $selectedAction; Language = "zh-CN" } }
            '^[2]$' { return @{ Action = $selectedAction; Language = "zh-TW" } }
            '^[3]$' { return @{ Action = $selectedAction; Language = "zh-HK" } }
            '^[Qq]$' { exit 0 }
            default { Write-Host "请输入 1、2、3 或 Q。" -ForegroundColor Yellow }
        }
    }
}





function Get-LanguageLabel {
    param([string]$Code)
    switch ($Code) {
        "zh-CN" { return "简体中文" }
        "zh-TW" { return "繁體中文（台灣）" }
        "zh-HK" { return "繁體中文（香港）" }
        default { return $Code }
    }
}

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host $Message -ForegroundColor Yellow
    Write-InstallElapsed $Message
}

function Write-InstallElapsed {
    param([string]$Stage)
    $now = [DateTimeOffset]::UtcNow
    if ($null -eq $script:InstallStartedAt) { $script:InstallStartedAt = $now }
    $previous = if ($script:InstallPreviousStageAt) { $script:InstallPreviousStageAt } else { $script:InstallStartedAt }
    $script:InstallPreviousStageAt = $now
    Write-Host ("  [计时] {0}: +{1:N1}s / 总计 {2:N1}s" -f $Stage, ($now - $previous).TotalSeconds, ($now - $script:InstallStartedAt).TotalSeconds) -ForegroundColor DarkGray
}

function Format-ByteSize {
    param([int64]$Bytes)

    if ($Bytes -ge 1GB) {
        return "$([Math]::Round($Bytes / 1GB, 2)) GB"
    }
    if ($Bytes -ge 1MB) {
        return "$([Math]::Round($Bytes / 1MB, 1)) MB"
    }
    if ($Bytes -ge 1KB) {
        return "$([Math]::Round($Bytes / 1KB, 1)) KB"
    }
    return "$Bytes bytes"
}

function Get-UnpackagedClaudeVersion {
    param([System.IO.DirectoryInfo]$Directory)

    if ($Directory.Name -notmatch '^app-(\d+(?:\.\d+){1,3})$') {
        return $null
    }

    try {
        return [version]$matches[1]
    }
    catch {
        return $null
    }
}

function Test-UnpackagedClaudeAppDirectory {
    param([System.IO.DirectoryInfo]$Directory)

    $version = Get-UnpackagedClaudeVersion $Directory
    return ($null -ne $version) -and
        (Test-Path -LiteralPath (Join-Path $Directory.FullName "Claude.exe")) -and
        (Test-Path -LiteralPath (Join-Path $Directory.FullName "resources"))
}

function Get-UnpackagedClaudePaths {
    $localAppData = [Environment]::GetFolderPath('LocalApplicationData')
    if (-not $localAppData) {
        return @()
    }

    $unpackagedBase = Join-Path $localAppData "AnthropicClaude"
    if (-not (Test-Path $unpackagedBase)) {
        return @()
    }

    return @(Get-ChildItem $unpackagedBase -Directory -Filter "app-*" -ErrorAction SilentlyContinue |
        Where-Object { Test-UnpackagedClaudeAppDirectory $_ } |
        Sort-Object `
            @{ Expression = { Get-UnpackagedClaudeVersion $_ }; Descending = $true },
            @{ Expression = { $_.LastWriteTime }; Descending = $true } |
        ForEach-Object { $_.FullName })
}

function Write-MultipleClaudeFailureHint {
    Write-Host ""
    Write-Host "[提示] 检测到多个 %LocalAppData%\AnthropicClaude\app-* 版本，本脚本已选择最新版本。" -ForegroundColor Yellow
    Write-Host "[提示] 如果失败，请卸载旧版本或手动清理旧 app-* 目录后重试。" -ForegroundColor Yellow
}


function Get-ClaudeAppxPackages {
    # 商店版包名可能调整（issue #194：2.19675.0 起由 Claude 改名为 AnthropicPBC.Claude），
    # 按名称/发布者模糊匹配，误报由调用方对 resources 目录的校验兜底。
    return @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -like "*Claude*") -or ($_.Publisher -like "*Anthropic*")
        })
}

function Find-ClaudePath {
    $packages = @(Get-ClaudeAppxPackages)
    foreach ($package in $packages) {
        if ($package.InstallLocation -and (Test-Path $package.InstallLocation)) {
            return $package.InstallLocation
        }
    }

    $fallback = Get-ChildItem "C:\Program Files\WindowsApps" -Directory -Filter "*Claude*" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($fallback) {
        return $fallback.FullName
    }

    return $null
}

function Get-ClaudeExeProductVersion {
    param([string]$ClaudePath)

    if (-not $ClaudePath) {
        return "未知"
    }

    # 商店版（AppX）的包根目录下没有 exe，实际在 app\ 子目录里；
    # 非商店版则是包根本身就是 exe 所在目录。所以两种都要试。
    $candidates = @(
        (Join-Path $ClaudePath "Claude.exe"),
        (Join-Path $ClaudePath "claude.exe"),
        (Join-Path $ClaudePath "app\Claude.exe"),
        (Join-Path $ClaudePath "app\claude.exe")
    )
    foreach ($exePath in $candidates) {
        if (Test-Path -LiteralPath $exePath) {
            try {
                $version = [string](Get-Item -LiteralPath $exePath).VersionInfo.ProductVersion
                if ($version) {
                    return $version
                }
            }
            catch {
                # 读不到版本信息就继续试下一个候选
            }
        }
    }
    return "未知"
}

function Get-ClaudeExePath {
    param([string]$ClaudePath)

    $exeCandidates = @(
        (Join-Path $ClaudePath "Claude.exe"),
        (Join-Path $ClaudePath "claude.exe"),
        (Join-Path $ClaudePath "app\Claude.exe"),
        (Join-Path $ClaudePath "app\claude.exe")
    )
    foreach ($exe in $exeCandidates) {
        if (Test-Path $exe) {
            return $exe
        }
    }
    return $null
}

function Remove-LegacyAppxForkArtifacts {
    $shortcutTargets = @()
    foreach ($folderName in @("Desktop", "CommonDesktopDirectory", "Programs", "CommonPrograms")) {
        $folder = [Environment]::GetFolderPath($folderName)
        if ($folder) {
            $shortcutTargets += Join-Path $folder "Claude Desktop 中文补丁.lnk"
        }
    }

    foreach ($shortcutPath in @($shortcutTargets | Select-Object -Unique)) {
        Remove-Item $shortcutPath -Force -ErrorAction SilentlyContinue
    }

    if ($env:LOCALAPPDATA) {
        $forkBase = Join-Path $env:LOCALAPPDATA "ClaudeDesktopZhCn\appx-fork"
        Remove-Item $forkBase -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Get-ClaudePendingMsixUpdate {
    param(
        [string]$ActiveVersion = "",
        [string]$ActiveLocation = "",
        [string]$PackageFamilyName = "",
        [string[]]$RepositorySubkeys = $null,
        [string]$WindowsAppsRoot = "C:\Program Files\WindowsApps"
    )

    $result = [ordered]@{
        HasPendingUpdate = $false
        ActiveVersion = $ActiveVersion
        ActiveLocation = $ActiveLocation
        ActiveStatus = "Ok"
        ActiveBroken = $false
        PendingVersion = ""
        PendingPackageFullName = ""
        PendingLocation = ""
        PendingManifestPath = ""
    }

    if (-not $ActiveVersion -or -not $ActiveLocation) {
        $pkg = Get-ClaudeAppxPackages | Select-Object -First 1
        if (-not $pkg) {
            return $result
        }
        $ActiveVersion = [string]$pkg.Version
        $ActiveLocation = [string]$pkg.InstallLocation
        $PackageFamilyName = [string]$pkg.PackageFamilyName
        $result.ActiveVersion = $ActiveVersion
        $result.ActiveLocation = $ActiveLocation
        if ($pkg.PSObject.Properties["Status"] -and $pkg.Status) {
            $result.ActiveStatus = [string]$pkg.Status
        }
    }

    if ($ActiveLocation) {
        $resDir = Join-Path $ActiveLocation "app\resources"
        if (-not (Test-Path -LiteralPath $resDir)) {
            $resDir = Join-Path $ActiveLocation "resources"
        }
        $appAsarPath = Join-Path $resDir "app.asar"
        $appAsarBroken = (Test-Path -LiteralPath $appAsarPath -PathType Leaf) -and ((Get-Item -LiteralPath $appAsarPath -ErrorAction SilentlyContinue).Length -le 16)
        if (-not (Test-Path -LiteralPath $resDir) -or -not (Test-FrontendBundleAvailable $resDir) -or $appAsarBroken) {
            $result.ActiveBroken = $true
        }
    }

    $activeVerObj = $null
    if (-not [Version]::TryParse($ActiveVersion, [ref]$activeVerObj)) {
        return $result
    }

    $familyPrefix = ""
    $publisherSuffix = ""
    if ($PackageFamilyName -and $PackageFamilyName.Contains("_")) {
        $idx = $PackageFamilyName.LastIndexOf("_")
        $familyPrefix = $PackageFamilyName.Substring(0, $idx)
        $publisherSuffix = $PackageFamilyName.Substring($idx + 1)
    }

    if ($null -eq $RepositorySubkeys) {
        $repoKeyPath = "HKLM:\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages"
        if (Test-Path -LiteralPath $repoKeyPath) {
            try {
                $RepositorySubkeys = @(Get-ChildItem -LiteralPath $repoKeyPath -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
            }
            catch {
                $RepositorySubkeys = @()
            }
        }
        else {
            $RepositorySubkeys = @()
        }
    }

    $bestVer = $activeVerObj
    $bestFullName = ""
    foreach ($subName in $RepositorySubkeys) {
        if ([string]::IsNullOrWhiteSpace($subName)) { continue }
        # 匹配形如 Claude_19.39161.0.0_x64__pzs8sxrjxfjjc 或 AnthropicPBC.Claude_...
        $m = [regex]::Match($subName, '^([^_]+)_(\d+\.\d+\.\d+\.\d+)_[^_]+__([A-Za-z0-9]+)$')
        if (-not $m.Success) { continue }
        $pkgName = $m.Groups[1].Value
        $verStr = $m.Groups[2].Value
        $pubId = $m.Groups[3].Value

        if ($familyPrefix -and -not [string]::Equals($pkgName, $familyPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        if ($publisherSuffix -and -not [string]::Equals($pubId, $publisherSuffix, [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        if (-not $familyPrefix -and $pkgName -notlike "*Claude*") {
            continue
        }

        $candVer = $null
        if (-not [Version]::TryParse($verStr, [ref]$candVer)) { continue }
        if ($candVer -le $bestVer) { continue }

        $candLoc = Join-Path $WindowsAppsRoot $subName
        $candManifest = Join-Path $candLoc "AppxManifest.xml"
        if ($WindowsAppsRoot -and (Test-Path -LiteralPath $candManifest -PathType Leaf)) {
            $bestVer = $candVer
            $bestFullName = $subName
            $result.PendingLocation = $candLoc
            $result.PendingManifestPath = $candManifest
        }
    }

    if ($bestFullName) {
        $result.HasPendingUpdate = $true
        $result.PendingVersion = $bestVer.ToString()
        $result.PendingPackageFullName = $bestFullName
    }

    return $result
}

function Resolve-ClaudePendingMsixUpdate {
    $pending = Get-ClaudePendingMsixUpdate
    if (-not $pending.HasPendingUpdate) {
        return $false
    }

    Write-Host ""
    Write-Host "  [自愈] 检测到 Windows 存在挂起的 Claude 延迟更新（$($pending.ActiveVersion) -> $($pending.PendingVersion)）。" -ForegroundColor Yellow
    Write-Host "         该挂起态（0x200000）会导致旧版核心归档被清零而打不开，正在自动停止后台服务并完成注册切换..." -ForegroundColor Yellow

    Stop-ClaudeProcesses

    # 挂起切换的核心前提是彻底停掉挂在旧包容器里的 CoworkVMService（SYSTEM 权限服务）。
    # 普通权限无法停止系统服务，若直接硬跑 Add-AppxPackage 必然撞 0x80073D02；这里提前给出
    # 明确提权信号异常，交由独立单文件端或网页控制台自动触发 UAC 提权重试。
    $svcState = Get-CoworkVMServiceStatus
    $stillCowork = @(Get-ClaudeCoworkProcesses)
    if (($svcState.Running -or $stillCowork.Count -gt 0) -and -not (Test-IsAdministrator)) {
        throw "检测到挂起更新（$($pending.ActiveVersion) -> $($pending.PendingVersion)），但当前无管理员权限停止后台系统服务 CoworkVMService（将触发 0x80073D02）。请使用管理员权限重试以自动完成切换修复。"
    }

    $maxAttempts = 2
    $lastError = $null
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        try {
            Add-AppxPackage -Register -DisableDevelopmentMode -ForceApplicationShutdown -Path $pending.PendingManifestPath -ErrorAction Stop
            Start-Sleep -Seconds 1
            $after = Get-ClaudeAppxPackages | Select-Object -First 1
            if ($after -and ([string]$after.Version -eq $pending.PendingVersion)) {
                Write-Host "  [自愈] 已完成挂起更新切换至最新版本 $($pending.PendingVersion)，将继续后续操作。" -ForegroundColor Green
                return $true
            }
            Write-Host "  [提示] 已触发挂起包注册，继续检测最新安装路径。" -ForegroundColor DarkYellow
            return $true
        }
        catch {
            $lastError = $_
            $errMsg = [string]$_.Exception.Message
            $isInUse = ($errMsg -match '0x80073D02|正在使用中|resources it modifies are currently in use')
            if ($isInUse -and $attempt -lt $maxAttempts) {
                Write-Host "  [自愈] 首次注册遇到包容器占用（0x80073D02），正在再次强制停止 CoworkVMService 与包内残余进程后重试..." -ForegroundColor DarkYellow
                Stop-ClaudeProcesses
                Start-Sleep -Milliseconds 1500
                continue
            }
            break
        }
    }

    $finalMsg = if ($lastError) { [string]$lastError.Exception.Message } else { "未知注册错误" }
    Write-Host "  [警告] 自动完成挂起更新注册失败: $finalMsg" -ForegroundColor Red
    if (($finalMsg -match '0x80073D02|0x80070005|拒绝访问|Access is denied') -and -not (Test-IsAdministrator)) {
        throw "挂起更新自动切换失败（$($pending.ActiveVersion) -> $($pending.PendingVersion)），需要管理员权限停止 CoworkVMService 并解除包占用（0x80073D02）。详细错误: $finalMsg"
    }
    if ($pending.ActiveBroken) {
        throw "挂起更新自动切换失败（$($pending.ActiveVersion) -> $($pending.PendingVersion)），且旧版核心归档已损坏无法继续。请以管理员权限关闭所有 Claude / CoworkVMService 进程或重启电脑后重试。详细错误: $finalMsg"
    }
    Write-Host "         请先在任务管理器彻底结束所有 Claude / cowork-svc 进程（或重启电脑）后再重新点击汉化。" -ForegroundColor DarkYellow
    return $false
}

function ConvertTo-NormalizedClaudeVersion {
    param([string]$RawVersion)

    if ([string]::IsNullOrWhiteSpace($RawVersion)) {
        return $null
    }
    $clean = $RawVersion.Trim() -replace '^[vV]', ''
    $m = [regex]::Match($clean, '^(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?')
    if (-not $m.Success) {
        return $null
    }
    $rev = if ($m.Groups[4].Success -and $m.Groups[4].Value) { [int]$m.Groups[4].Value } else { 0 }
    return [Version]::new([int]$m.Groups[1].Value, [int]$m.Groups[2].Value, [int]$m.Groups[3].Value, $rev)
}

function Test-ClaudeOfficialUpdateUrl {
    param(
        [string]$Url,
        [ValidateSet("api", "download")]
        [string]$Kind = "api",
        [switch]$AllowLoopbackForTest
    )

    if ([string]::IsNullOrWhiteSpace($Url)) {
        throw "官方更新地址为空，已拒绝访问。"
    }

    $uri = $null
    if (-not [Uri]::TryCreate($Url.Trim(), [UriKind]::Absolute, [ref]$uri)) {
        throw "官方更新地址格式不合法: $Url"
    }

    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        throw "拒绝包含内嵌凭据的不安全地址: $($uri.Host)"
    }

    $isLoopback = $uri.IsLoopback -or ($uri.Host -ieq "127.0.0.1") -or ($uri.Host -ieq "localhost")
    $loopbackAllowed = $AllowLoopbackForTest.IsPresent -or (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_OFFICIAL_UPDATE_API_URL))
    if ($isLoopback -and $loopbackAllowed) {
        if ($uri.Scheme -ne "http" -and $uri.Scheme -ne "https") {
            throw "本地测试地址仅允许 HTTP/HTTPS 协议: $Url"
        }
        return $uri
    }

    if ($uri.Scheme -ne "https") {
        throw "官方更新地址必须使用加密 HTTPS 协议，已拦截: $Url"
    }

    if ($Kind -eq "api") {
        if ($uri.Host -ine "api.anthropic.com") {
            throw "官方更新查询接口主机不在受信任白名单（仅允许 api.anthropic.com），已拦截: $($uri.Host)"
        }
    }
    else {
        if ($uri.Host -ine "downloads.claude.ai") {
            throw "官方安装包下载主机不在受信任白名单（仅允许 downloads.claude.ai），已拦截: $($uri.Host)"
        }
        if (-not $uri.AbsolutePath.StartsWith("/releases/", [StringComparison]::OrdinalIgnoreCase) -or
            -not $uri.AbsolutePath.EndsWith(".msix", [StringComparison]::OrdinalIgnoreCase)) {
            throw "官方安装包路径不符合 MSIX 发布规范，已拦截: $($uri.AbsolutePath)"
        }
    }

    return $uri
}

function Invoke-ClaudeSafeHttpRequest {
    param(
        [string]$Url,
        [ValidateSet("api", "download")]
        [string]$Kind = "api",
        [int]$TimeoutMs = 30000,
        [int]$MaxRedirects = 3,
        [string]$DestinationPath = "",
        [long]$ExpectedSize = 0,
        [switch]$AllowLoopbackForTest
    )

    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }
    catch {}

    $currentUrl = $Url
    $maxBytes = if ($Kind -eq "api") { 524288 } else { 1610612736 } # 查询上限 512KB，安装包上限 1.5GB

    for ($hop = 0; $hop -le $MaxRedirects; $hop++) {
        $validUri = Test-ClaudeOfficialUpdateUrl -Url $currentUrl -Kind $Kind -AllowLoopbackForTest:$AllowLoopbackForTest
        $req = [System.Net.HttpWebRequest]::Create($validUri)
        $req.Method = "GET"
        $req.AllowAutoRedirect = $false
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = if ($Kind -eq "download") { 120000 } else { $TimeoutMs }
        $req.UserAgent = "ClaudeDesktop-ZH-CN-SafeUpgrader/1.0"
        if ($validUri.IsLoopback) {
            # 本地回环测试不走系统代理，防止代理服务器拦截 127.0.0.1
            $req.Proxy = [System.Net.GlobalProxySelection]::GetEmptyWebProxy()
        }

        $resp = $null
        try {
            $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            $code = [int]$resp.StatusCode
            if ($code -in @(301, 302, 303, 307, 308)) {
                $loc = $resp.Headers["Location"]
                $resp.Close()
                $resp = $null
                if ([string]::IsNullOrWhiteSpace($loc)) {
                    throw "官方更新请求收到空重定向目标（HTTP $code）。"
                }
                $nextUri = [Uri]::new($validUri, $loc)
                $currentUrl = $nextUri.AbsoluteUri
                continue
            }

            if ($code -eq 204) {
                return [ordered]@{ StatusCode = 204; Content = ""; FilePath = ""; BytesWritten = 0L }
            }
            if ($code -lt 200 -or $code -ge 300) {
                throw "官方更新接口返回异常状态码: HTTP $code"
            }

            if ($Kind -eq "api") {
                $stream = $resp.GetResponseStream()
                $ms = New-Object System.IO.MemoryStream
                try {
                    $buf = New-Object byte[] 16384
                    $total = 0L
                    while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
                        $total += $n
                        if ($total -gt $maxBytes) {
                            throw "官方更新响应体积异常超过限制（> $maxBytes 字节）。"
                        }
                        $ms.Write($buf, 0, $n)
                    }
                    $text = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
                    return [ordered]@{ StatusCode = $code; Content = $text; FilePath = ""; BytesWritten = $total }
                }
                finally {
                    $ms.Dispose()
                    if ($stream) { $stream.Dispose() }
                }
            }
            else {
                if ([string]::IsNullOrWhiteSpace($DestinationPath)) {
                    throw "下载模式必须指定目标落盘路径。"
                }
                $totalExpected = if ($ExpectedSize -gt 0) { $ExpectedSize } elseif ($resp.ContentLength -gt 0) { [long]$resp.ContentLength } else { 0L }
                $partPath = "$DestinationPath.part-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
                $dir = Split-Path -Parent $DestinationPath
                if ($dir -and -not (Test-Path -LiteralPath $dir)) {
                    New-Item -ItemType Directory -Path $dir -Force | Out-Null
                }
                $stream = $resp.GetResponseStream()
                $fs = $null
                $written = 0L
                $lastPct = -10
                try {
                    $fs = [System.IO.File]::Open($partPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                    $buf = New-Object byte[] 131072
                    while (($n = $stream.Read($buf, 0, $buf.Length)) -gt 0) {
                        $written += $n
                        if ($written -gt $maxBytes) {
                            throw "下载安装包体积超过安全上限（1.5 GB），已中断。"
                        }
                        $fs.Write($buf, 0, $n)
                        if ($totalExpected -gt 0) {
                            $pct = [int][Math]::Floor(($written * 100.0) / $totalExpected)
                            if ($pct -ge ($lastPct + 10) -or $pct -eq 100) {
                                $lastPct = $pct
                                $mbDone = [Math]::Round($written / 1MB, 1)
                                $mbAll = [Math]::Round($totalExpected / 1MB, 1)
                                Write-Host ("  [升级] 正在下载官方 MSIX 安装包: {0}% ({1} / {2} MB)..." -f $pct, $mbDone, $mbAll) -ForegroundColor DarkGray
                            }
                        }
                    }
                    $fs.Flush()
                    $fs.Dispose()
                    $fs = $null
                    Move-Item -LiteralPath $partPath -Destination $DestinationPath -Force
                    return [ordered]@{ StatusCode = $code; Content = ""; FilePath = $DestinationPath; BytesWritten = $written }
                }
                catch {
                    if ($fs) { try { $fs.Dispose() } catch {} }
                    if (Test-Path -LiteralPath $partPath) { Remove-Item -LiteralPath $partPath -Force -ErrorAction SilentlyContinue }
                    throw
                }
                finally {
                    if ($stream) { $stream.Dispose() }
                }
            }
        }
        finally {
            if ($resp) { $resp.Close() }
        }
    }

    throw "官方更新请求重定向次数超过上限（$MaxRedirects 次），已中止。"
}

function Get-ClaudeOfficialUpdateInfo {
    param(
        [string]$CurrentVersion = "",
        [string]$Architecture = "",
        [string]$ApiUrlOverride = ""
    )

    if ([string]::IsNullOrWhiteSpace($Architecture)) {
        $procArch = [string]$env:PROCESSOR_ARCHITECTURE
        $Architecture = if ($procArch -match 'ARM64') { "arm64" } else { "x64" }
    }

    if ([string]::IsNullOrWhiteSpace($CurrentVersion)) {
        $pkg = Get-ClaudeAppxPackages | Select-Object -First 1
        if ($pkg) {
            $CurrentVersion = [string]$pkg.Version
        }
    }

    $curVerObj = ConvertTo-NormalizedClaudeVersion $CurrentVersion
    $queryVer = if ($curVerObj) { $curVerObj.ToString() } else { "0.0.0.0" }
    $osVer = try { [System.Environment]::OSVersion.Version.ToString() } catch { "10.0.26100" }
    # 每次查询均生成全新匿名随机标识，不读取不上传用户真实设备码或接口密钥
    $anonDeviceId = [guid]::NewGuid().ToString()

    $apiUrl = if (-not [string]::IsNullOrWhiteSpace($ApiUrlOverride)) {
        $ApiUrlOverride.Trim()
    }
    elseif (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_OFFICIAL_UPDATE_API_URL)) {
        $env:CLAUDE_ZH_OFFICIAL_UPDATE_API_URL.Trim()
    }
    else {
        "https://api.anthropic.com/api/desktop/win32/$Architecture/msix/update?device_id=$([Uri]::EscapeDataString($anonDeviceId))&version=$([Uri]::EscapeDataString($queryVer))&os_version=$([Uri]::EscapeDataString($osVer))"
    }

    $allowLoopback = (-not [string]::IsNullOrWhiteSpace($ApiUrlOverride)) -or (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_OFFICIAL_UPDATE_API_URL))
    $httpRes = Invoke-ClaudeSafeHttpRequest -Url $apiUrl -Kind "api" -TimeoutMs 25000 -AllowLoopbackForTest:$allowLoopback

    $result = [ordered]@{
        Status = "up_to_date"
        CurrentVersion = if ($curVerObj) { $curVerObj.ToString() } else { $CurrentVersion }
        LatestVersion = ""
        HasUpdate = $false
        DownloadUrl = ""
        Sha256 = ""
        Size = 0L
        PublishedAt = ""
        Architecture = $Architecture
    }

    if ($httpRes.StatusCode -eq 204 -or [string]::IsNullOrWhiteSpace($httpRes.Content)) {
        $result.Status = "no_update"
        return $result
    }

    $json = $httpRes.Content | ConvertFrom-Json
    $latestRaw = ""
    if ($json.PSObject.Properties["currentRelease"] -and $json.currentRelease) {
        $latestRaw = [string]$json.currentRelease
    }
    elseif ($json.PSObject.Properties["version"] -and $json.version) {
        $latestRaw = [string]$json.version
    }

    $latestVerObj = ConvertTo-NormalizedClaudeVersion $latestRaw
    if (-not $latestVerObj) {
        throw "官方更新接口未返回有效版本号: $latestRaw"
    }

    $updateTo = $null
    if ($json.PSObject.Properties["releases"] -and $json.releases) {
        foreach ($rel in @($json.releases)) {
            if ($rel -and $rel.PSObject.Properties["version"] -and [string]$rel.version -eq $latestRaw) {
                $updateTo = $rel.updateTo
                break
            }
        }
        if (-not $updateTo -and @($json.releases).Count -gt 0) {
            $updateTo = @($json.releases)[0].updateTo
        }
    }

    $dlUrl = if ($updateTo -and $updateTo.PSObject.Properties["url"]) { [string]$updateTo.url } else { "" }
    $sha = if ($updateTo -and $updateTo.PSObject.Properties["sha256"]) { ([string]$updateTo.sha256).Trim().ToLowerInvariant() } else { "" }
    $size = if ($updateTo -and $updateTo.PSObject.Properties["size"]) { [long]$updateTo.size } else { 0L }
    $pubAt = if ($updateTo -and $updateTo.PSObject.Properties["pub_date"]) { [string]$updateTo.pub_date } else { "" }

    if ($dlUrl) {
        [void](Test-ClaudeOfficialUpdateUrl -Url $dlUrl -Kind "download" -AllowLoopbackForTest:$allowLoopback)
    }

    $result.LatestVersion = $latestVerObj.ToString()
    $result.DownloadUrl = $dlUrl
    $result.Sha256 = $sha
    $result.Size = $size
    $result.PublishedAt = $pubAt
    $result.HasUpdate = ($null -eq $curVerObj) -or ($latestVerObj -gt $curVerObj)
    $result.Status = if ($result.HasUpdate) { "update_available" } else { "up_to_date" }
    return $result
}

function Assert-ClaudeMsixPackageAuthentic {
    param(
        [string]$MsixPath,
        [string]$ExpectedSha256 = "",
        [long]$ExpectedSize = 0L,
        [switch]$SkipAuthenticodeForTest
    )

    if (-not (Test-Path -LiteralPath $MsixPath -PathType Leaf)) {
        throw "待验证的官方安装包不存在: $MsixPath"
    }

    $item = Get-Item -LiteralPath $MsixPath -ErrorAction Stop
    if ($item.Length -lt 4) {
        throw "官方安装包文件异常过小（$($item.Length) 字节），已拒绝安装。"
    }
    if ($ExpectedSize -gt 0 -and $item.Length -ne $ExpectedSize) {
        throw "官方安装包体积校验不匹配（预期 $ExpectedSize 字节，实测 $($item.Length) 字节），已拒绝安装。"
    }

    # 校验 MSIX/ZIP 魔数头 PK\x03\x04
    $magic = New-Object byte[] 4
    $fs = [System.IO.File]::OpenRead($MsixPath)
    try {
        $read = $fs.Read($magic, 0, 4)
        if ($read -ne 4 -or $magic[0] -ne 0x50 -or $magic[1] -ne 0x4B -or $magic[2] -ne 0x03 -or $magic[3] -ne 0x04) {
            throw "下载文件不是合法的 MSIX/ZIP 安装包格式（魔数头校验失败），已拒绝安装。"
        }
    }
    finally {
        $fs.Dispose()
    }

    # 校验官方提供的 64 位 SHA-256 摘要（使用零模块依赖的纯 .NET 流式哈希，避免混合模块路径下外部哈希命令缺失）
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        $expectClean = $ExpectedSha256.Trim().ToLowerInvariant()
        if ($expectClean -notmatch '^[0-9a-f]{64}$') {
            throw "官方校验和格式异常: $ExpectedSha256"
        }
        $shaAlg = [System.Security.Cryptography.SHA256]::Create()
        $hashStream = [System.IO.File]::OpenRead($MsixPath)
        try {
            $hashBytes = $shaAlg.ComputeHash($hashStream)
        }
        finally {
            $hashStream.Dispose()
            $shaAlg.Dispose()
        }
        $actualSha = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
        if ($actualSha -ne $expectClean) {
            throw "官方安装包 SHA-256 完整性校验失败（预期 $expectClean，实测 $actualSha），可能被篡改或下载残缺，已拒绝安装。"
        }
        Write-Host "  [校验] 官方安装包 SHA-256 逐字节校验通过 ($($actualSha.Substring(0,16))...)" -ForegroundColor Green
    }

    # 校验 Windows Authenticode 数字签名：必须有效且签名主体归属 Anthropic, PBC
    if (-not $SkipAuthenticodeForTest.IsPresent) {
        if (-not (Get-Module -Name "Microsoft.PowerShell.Security" -ErrorAction SilentlyContinue)) {
            $secManifest = Join-Path $PSHOME "Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1"
            if (Test-Path -LiteralPath $secManifest -PathType Leaf) {
                Import-Module -Name $secManifest -Global -ErrorAction Stop
            }
        }
        $sig = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $MsixPath
        if ($null -eq $sig -or $sig.Status -ne "Valid") {
            $stText = if ($sig) { "$($sig.Status) ($($sig.StatusMessage))" } else { "无签名信息" }
            throw "官方安装包数字签名校验未通过（状态: $stText），已拒绝安装。"
        }
        $subject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { "" }
        if ($subject -notmatch 'Anthropic,\s*PBC') {
            throw "安装包签名发布者不是 Anthropic, PBC（实测: $subject），已拒绝安装。"
        }
        Write-Host "  [校验] 官方 Authenticode 数字签名有效（发布者: Anthropic, PBC）" -ForegroundColor Green
    }

    return $true
}

function Invoke-ClaudeSafeUpgrade {
    Write-Host "=== Claude Desktop 官方版一键安全升级（升级后将自动重新汉化） ===" -ForegroundColor Cyan

    $activePkg = Get-ClaudeAppxPackages | Select-Object -First 1
    if (-not $activePkg) {
        throw "当前未检测到微软商店版（MSIX）Claude Desktop。官网传统解包版请直接运行官方安装程序后再点击汉化。"
    }

    $activeVerStr = [string]$activePkg.Version
    $activeVerObj = ConvertTo-NormalizedClaudeVersion $activeVerStr
    Write-Host "  当前已安装版本: $activeVerStr" -ForegroundColor DarkGray

    $pending = Get-ClaudePendingMsixUpdate
    $pendingVerObj = if ($pending.HasPendingUpdate) { ConvertTo-NormalizedClaudeVersion $pending.PendingVersion } else { $null }
    if ($pending.HasPendingUpdate) {
        Write-Host "  检测到本机已有挂起待切换版本: $($pending.PendingVersion)" -ForegroundColor Yellow
    }

    $official = $null
    $officialErr = ""
    try {
        Write-Host "  正在查询 Claude 官方最新正式版本（匿名只读查询，不读取 API 密钥）..." -ForegroundColor DarkGray
        $official = Get-ClaudeOfficialUpdateInfo -CurrentVersion $activeVerStr
        if ($official.LatestVersion) {
            Write-Host "  官方最新正式版本: $($official.LatestVersion)" -ForegroundColor DarkGray
        }
    }
    catch {
        $officialErr = [string]$_.Exception.Message
        Write-Host "  [提示] 查询官方更新接口未成功: $officialErr" -ForegroundColor DarkYellow
    }

    $latestVerObj = if ($official -and $official.LatestVersion) { ConvertTo-NormalizedClaudeVersion $official.LatestVersion } else { $null }

    # 分支 A：本机已有挂起新版，且版本 >= 官方最新版（或离线查不到官方时直接先完成本地挂起切换）
    if ($pending.HasPendingUpdate -and $pendingVerObj -and ($null -eq $latestVerObj -or $pendingVerObj -ge $latestVerObj)) {
        Write-Host "  [升级] 本机已就绪挂起官方新版（$($pending.PendingVersion)），无需重复下载，正在安全停服并切换..." -ForegroundColor Green
        [void](Resolve-ClaudePendingMsixUpdate)
        $afterPending = Get-ClaudeAppxPackages | Select-Object -First 1
        if ($afterPending) {
            Write-Host "  [升级] 已切换至官方版本 $($afterPending.Version)，接下来自动重新安装中文补丁并加固防偷更保护。" -ForegroundColor Green
        }
        return [ordered]@{ Action = "resolved_pending"; TargetVersion = if ($afterPending) { [string]$afterPending.Version } else { $pending.PendingVersion } }
    }

    if ($null -eq $official) {
        throw "无法连接 Claude 官方更新服务，且本机无已就绪的挂起新版：$officialErr"
    }

    # 分支 B：当前已是官方最新版
    if (-not $official.HasUpdate -or ($activeVerObj -and $latestVerObj -and $latestVerObj -le $activeVerObj)) {
        Write-Host "  [升级] 当前版本 $activeVerStr 已是官方最新版本，将直接校对中文补丁并确保开启防半夜偷更保护。" -ForegroundColor Green
        return [ordered]@{ Action = "already_latest"; TargetVersion = $activeVerStr }
    }

    if ([string]::IsNullOrWhiteSpace($official.DownloadUrl)) {
        throw "官方更新接口未返回有效的 MSIX 下载地址（目标版本: $($official.LatestVersion)）。"
    }

    # 门禁：升级 MSIX 与停用 CoworkVMService 必须具备管理员权限，避免下载完 330MB 才撞 0x80073D02
    $svcState = Get-CoworkVMServiceStatus
    if (($svcState.Running -or $svcState.Found) -and -not (Test-IsAdministrator)) {
        throw "安全升级官方版（$activeVerStr -> $($official.LatestVersion)）需要先以管理员权限停止后台系统服务 CoworkVMService（防止 0x80073D02）。请使用管理员权限重试。"
    }

    $stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ClaudeZh-OfficialUpgrade-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    $msixPath = Join-Path $stageDir ("Claude-" + $official.LatestVersion + ".msix")
    $allowLoopback = -not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_OFFICIAL_UPDATE_API_URL)
    $skipSig = ($env:CLAUDE_ZH_TEST_SKIP_MSIX_SIG -eq "1")

    try {
        New-Item -ItemType Directory -Path $stageDir -Force | Out-Null
        Write-Host ""
        Write-Host "  [升级 1/3] 正在从官方源下载 Claude $($official.LatestVersion) 安装包..." -ForegroundColor Cyan
        [void](Invoke-ClaudeSafeHttpRequest -Url $official.DownloadUrl -Kind "download" -DestinationPath $msixPath -ExpectedSize $official.Size -TimeoutMs 60000 -AllowLoopbackForTest:$allowLoopback)

        Write-Host "  [升级 2/3] 正在校验安装包完整性与 Anthropic 官方数字签名..." -ForegroundColor Cyan
        [void](Assert-ClaudeMsixPackageAuthentic -MsixPath $msixPath -ExpectedSha256 $official.Sha256 -ExpectedSize $official.Size -SkipAuthenticodeForTest:$skipSig)

        Write-Host "  [升级 3/3] 正在安全停服并安装官方新版（无占用直接切齐，绝不触发旧包清零挂起）..." -ForegroundColor Cyan
        Stop-ClaudeProcesses
        $svcAfterStop = Get-CoworkVMServiceStatus
        if ($svcAfterStop.Running -and -not (Test-IsAdministrator)) {
            throw "当前无管理员权限停止 CoworkVMService（0x80073D02），无法完成官方版安全升级。请使用管理员权限重试。"
        }

        $maxAttempts = 2
        $installed = $false
        $lastInstallErr = $null
        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            try {
                Add-AppxPackage -Path $msixPath -ForceApplicationShutdown -ErrorAction Stop
                $installed = $true
                break
            }
            catch {
                $lastInstallErr = $_
                $msg = [string]$_.Exception.Message
                $inUse = ($msg -match '0x80073D02|正在使用中|resources it modifies are currently in use')
                if ($inUse -and $attempt -lt $maxAttempts) {
                    Write-Host "  [升级] 遇到包占用（0x80073D02），正在再次强停 CoworkVMService 与辅助进程后重试..." -ForegroundColor DarkYellow
                    Stop-ClaudeProcesses
                    Start-Sleep -Milliseconds 1500
                    continue
                }
                break
            }
        }

        if (-not $installed) {
            $errText = if ($lastInstallErr) { [string]$lastInstallErr.Exception.Message } else { "未知安装失败" }
            throw "官方 MSIX 新包安装失败（$activeVerStr -> $($official.LatestVersion)）: $errText"
        }

        Start-Sleep -Seconds 1
        $afterPkg = Get-ClaudeAppxPackages | Select-Object -First 1
        $afterVerStr = if ($afterPkg) { [string]$afterPkg.Version } else { "" }
        $afterVerObj = ConvertTo-NormalizedClaudeVersion $afterVerStr
        if ($afterVerObj -and $latestVerObj -and $afterVerObj -lt $latestVerObj) {
            # 若仍残留延迟注册，立刻再补一次自愈切齐
            [void](Resolve-ClaudePendingMsixUpdate)
            $afterPkg = Get-ClaudeAppxPackages | Select-Object -First 1
            $afterVerStr = if ($afterPkg) { [string]$afterPkg.Version } else { $afterVerStr }
        }

        Write-Host "  [升级] Claude Desktop 已安全升级至官方版 $afterVerStr！即将自动重新安装中文补丁并保持防偷更保护..." -ForegroundColor Green
        return [ordered]@{ Action = "upgraded"; FromVersion = $activeVerStr; TargetVersion = $afterVerStr }
    }
    finally {
        if (Test-Path -LiteralPath $stageDir) {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-ClaudeResourcesPath {
    $script:DetectedUnpackagedClaudePaths = @(Get-UnpackagedClaudePaths)
    $script:DetectedMultipleClaudeInstalls = $false

    # 化石目录防线（issue #196）：升级/换渠道安装后，%LocalAppData%\AnthropicClaude
    # 可能残留旧渠道的 app-* 目录（例如 fast-ring 时代的 app-1.0.x）。它们能通过
    # Claude.exe + resources 的基础检测，但里面没有前端 bundle；旧逻辑选中这类目录
    # 后，前几步往空目录里"成功"写入资源，最后在注册语言时才报
    # "未找到前端 JS bundle"。这里要求候选目录真的能定位到前端 JS，否则跳过并
    # 尝试下一个候选；全部无效时回退商店版（AppX）检测。
    $rejectedHints = @()
    foreach ($candidatePath in $script:DetectedUnpackagedClaudePaths) {
        $candidateResources = Join-Path $candidatePath "resources"
        if (-not (Test-Path $candidateResources)) {
            $rejectedHints += "  跳过 ${candidatePath}（缺少 resources 目录）"
            continue
        }
        if (-not (Test-FrontendBundleAvailable $candidateResources)) {
            $probeDetail = if ($script:LastFrontendProbeReason) { "：$($script:LastFrontendProbeReason)" } else { "" }
            $rejectedHints += "  跳过 ${candidatePath}（前端资源不可用${probeDetail}，版本 $(Get-ClaudeExeProductVersion $candidatePath)，疑似残留旧版本目录）"
            continue
        }

        $claudePath = $candidatePath
        $resourcesPath = $candidateResources
        if ($script:DetectedUnpackagedClaudePaths.Count -gt 1) {
            $script:DetectedMultipleClaudeInstalls = $true
            Write-Host "  [提示] 检测到多个 %LocalAppData%\AnthropicClaude\app-*，已选用可补丁的最新版本: $claudePath" -ForegroundColor Yellow
        }
        Write-Host "  Claude 版本: $(Get-ClaudeExeProductVersion $claudePath)" -ForegroundColor DarkGray
        return @{
            App = $claudePath
            Resources = $resourcesPath
            InstallKind = "Unpackaged"
        }
    }

    if ($script:DetectedUnpackagedClaudePaths.Count -gt 0) {
        Write-Host "  [警告] 以下本地 app-* 目录无法作为补丁目标：" -ForegroundColor Yellow
        foreach ($hint in $rejectedHints) {
            Write-Host $hint -ForegroundColor Yellow
        }
        Write-Host "  [提示] 继续尝试商店版（AppX）安装检测。" -ForegroundColor Yellow
    }

    $claudePath = Find-ClaudePath
    if (-not $claudePath) {
        if ($script:DetectedUnpackagedClaudePaths.Count -gt 0) {
            throw "未找到可补丁的 Claude Desktop 安装：本地 app-* 目录均缺前端 bundle，商店版也未检测到。请确认 Claude Desktop 已完整安装（安装后至少启动过一次），或清理旧 app-* 目录后重试。"
        }
        throw "未找到 Claude Desktop 安装。"
    }

    $resourcesPath = Join-Path $claudePath "app\resources"
    if (-not (Test-Path $resourcesPath)) {
        $resourcesPath = Join-Path $claudePath "resources"
    }
    if (-not (Test-Path $resourcesPath)) {
        throw "未找到 Claude resources 目录: $(Join-Path $claudePath 'app\resources')"
    }
    if (-not (Test-FrontendBundleAvailable $resourcesPath)) {
        $probeDetail = if ($script:LastFrontendProbeReason) { " 详细诊断：$($script:LastFrontendProbeReason)。" } else { "" }
        $pendingCheck = Get-ClaudePendingMsixUpdate
        if ($pendingCheck.HasPendingUpdate) {
            throw "未找到可用的前端资源: $resourcesPath\ion-dist.asar。原因：系统正卡在挂起更新态（$($pendingCheck.ActiveVersion) -> $($pendingCheck.PendingVersion)），请先彻底关闭 Claude 及后台服务或重启电脑让新版完成切换后再汉化。$probeDetail"
        }
        throw "未找到可用的前端资源: $resourcesPath\ion-dist 或 $resourcesPath\ion-dist.asar。$probeDetail Claude 前端目录结构可能已变化，请带上安装日志反馈。"
    }

    Write-Host "  Claude 版本: $(Get-ClaudeExeProductVersion $claudePath)" -ForegroundColor DarkGray
    return @{
        App = $claudePath
        Resources = $resourcesPath
        InstallKind = "AppX"
    }
}

function Test-ClaudeUserDataMigratedAway {
    param([string]$UserDataDir)

    if (-not $UserDataDir -or -not (Test-Path -LiteralPath $UserDataDir -PathType Container)) {
        return $false
    }
    $tombstones = @(Get-ChildItem -LiteralPath $UserDataDir -Filter ".user-data-left.*" -File -Force -ErrorAction SilentlyContinue)
    return ($tombstones.Count -gt 0)
}

function Get-ClaudeUserDataRoots {
    $localAppDataRoots = New-Object System.Collections.Generic.List[string]
    $appDataRoots = New-Object System.Collections.Generic.List[string]

    $addUniqueDir = {
        param($list, [string]$candidate)
        if ([string]::IsNullOrWhiteSpace($candidate)) { return }
        $norm = $candidate.Trim().TrimEnd('\', '/')
        if ([string]::IsNullOrWhiteSpace($norm)) { return }
        foreach ($existing in $list) {
            if ([string]::Equals($existing, $norm, [System.StringComparison]::OrdinalIgnoreCase)) { return }
        }
        $list.Add($norm)
    }

    # 提权 UAC 场景下优先纳入原普通用户的 AppData / LocalAppData 目录
    & $addUniqueDir $localAppDataRoots $env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA
    if ($env:CLAUDE_ZH_ORIGINAL_USER_PROFILE) {
        & $addUniqueDir $localAppDataRoots (Join-Path $env:CLAUDE_ZH_ORIGINAL_USER_PROFILE "AppData\Local")
    }
    & $addUniqueDir $localAppDataRoots $env:LOCALAPPDATA

    & $addUniqueDir $appDataRoots $env:CLAUDE_ZH_ORIGINAL_APPDATA
    if ($env:CLAUDE_ZH_ORIGINAL_USER_PROFILE) {
        & $addUniqueDir $appDataRoots (Join-Path $env:CLAUDE_ZH_ORIGINAL_USER_PROFILE "AppData\Roaming")
    }
    & $addUniqueDir $appDataRoots $env:APPDATA

    if ($localAppDataRoots.Count -eq 0 -and $appDataRoots.Count -eq 0) {
        return @()
    }

    $activeRoots = New-Object System.Collections.Generic.List[string]
    $addActiveRoot = {
        param([string]$dirPath)
        if ([string]::IsNullOrWhiteSpace($dirPath)) { return }
        if (-not (Test-Path -LiteralPath $dirPath -PathType Container)) { return }
        if (Test-ClaudeUserDataMigratedAway $dirPath) { return }
        $norm = $dirPath.TrimEnd('\', '/')
        foreach ($existing in $activeRoots) {
            if ([string]::Equals($existing, $norm, [System.StringComparison]::OrdinalIgnoreCase)) { return }
        }
        $activeRoots.Add($norm)
    }

    $packageNames = @()
    try {
        $packages = @(Get-ClaudeAppxPackages)
        foreach ($package in $packages) {
            if ($package.PackageFamilyName) {
                $packageNames += $package.PackageFamilyName
            }
        }
    } catch { }

    foreach ($localRoot in $localAppDataRoots) {
        # 1. 最高优先级：19.x 3P 模式真实活跃 userData 目录 (%LOCALAPPDATA%\Claude-3p)
        & $addActiveRoot (Join-Path $localRoot "Claude-3p")

        # 2. 19.x MSIX 1P 迁出后的真实活跃 userData 目录 (%LOCALAPPDATA%\Claude-Data\claude_*)
        $claudeDataRoot = Join-Path $localRoot "Claude-Data"
        if (Test-Path -LiteralPath $claudeDataRoot -PathType Container) {
            $migratedDirs = @(Get-ChildItem -LiteralPath $claudeDataRoot -Filter "claude_*" -Directory -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending)
            foreach ($md in $migratedDirs) {
                & $addActiveRoot $md.FullName
            }
        }

        # 3. 传统 MSIX Packages 虚拟化目录（已迁出留有 .user-data-left.* 墓碑者自动跳过）
        $pkgCandidates = New-Object System.Collections.Generic.List[string]
        foreach ($pn in $packageNames) {
            if (-not $pkgCandidates.Contains($pn)) { $pkgCandidates.Add($pn) }
        }
        $packageRoot = Join-Path $localRoot "Packages"
        if (Test-Path -LiteralPath $packageRoot -PathType Container) {
            $packageDirs = @(Get-ChildItem (Join-Path $packageRoot "*Claude_*") -Directory -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending)
            foreach ($packageDir in $packageDirs) {
                if (-not $pkgCandidates.Contains($packageDir.Name)) { $pkgCandidates.Add($packageDir.Name) }
            }
        }
        foreach ($packageName in $pkgCandidates) {
            $packagePath = Join-Path $packageRoot $packageName
            & $addActiveRoot (Join-Path $packagePath "LocalCache\Roaming\Claude")
            & $addActiveRoot (Join-Path $packagePath "LocalCache\Roaming\Claude-3p")
        }
    }

    foreach ($roamingRoot in $appDataRoots) {
        # 4. 传统桌面版目录（仅目录已存在且未迁出时纳入）
        & $addActiveRoot (Join-Path $roamingRoot "Claude")
        & $addActiveRoot (Join-Path $roamingRoot "Claude-3p")
    }

    # 全机尚未存在任何目录（首次安装前）时保底返回标准默认目录
    if ($activeRoots.Count -eq 0) {
        if ($localAppDataRoots.Count -gt 0) {
            $activeRoots.Add((Join-Path $localAppDataRoots[0] "Claude-3p"))
        }
        if ($appDataRoots.Count -gt 0) {
            $activeRoots.Add((Join-Path $appDataRoots[0] "Claude"))
        }
    }

    return @($activeRoots)
}

function Get-ClaudeConfigPaths {
    $roots = @(Get-ClaudeUserDataRoots)
    $configPaths = @()
    foreach ($root in $roots) {
        $configPaths += Join-Path $root "config.json"
    }
    return @($configPaths | Select-Object -Unique)
}

function Get-WriteAccessFailure {
    # 返回写入失败的原因："missing" / "locked" / "denied" / $null（可写）。
    #
    # 区分 locked 和 denied 很关键：ERROR_SHARING_VIOLATION（32）说明文件被
    # 进程占着，ACL 其实是好的；ERROR_ACCESS_DENIED（5）才是权限不足。
    # 之前一律返回 false，上层把「文件被占用」报成「无法获得写权限」，
    # 用户看到的是完全误导的提示。
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return "missing"
    }

    try {
        if (Test-Path -LiteralPath $Path -PathType Container) {
            $probe = Join-Path $Path (".zh-cn-write-test-" + [guid]::NewGuid().ToString("N"))
            [IO.Directory]::CreateDirectory($probe) | Out-Null
            [IO.Directory]::Delete($probe)
        }
        else {
            $stream = [IO.File]::Open($Path, "Open", "ReadWrite", "Read")
            $stream.Dispose()
        }
        return $null
    }
    catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $win32 = $ex.HResult -band 0xFFFF
        # 32 = ERROR_SHARING_VIOLATION（被占用）
        # 33 = ERROR_LOCK_VIOLATION
        if ($win32 -eq 32 -or $win32 -eq 33) {
            return "locked"
        }
        return "denied"
    }
}

function Test-WriteAccess {
    param([string]$Path)

    return ((Get-WriteAccessFailure $Path) -eq $null)
}

function Wait-WriteAccess {
    # 等待文件真正可写。
    #
    # 强杀 Claude 后，238MB 的 Claude.exe 的句柄不会立刻释放（页回收要时间），
    # 之前只 Sleep 1 秒就去测写权限，测到 ERROR_SHARING_VIOLATION 就直接
    # 报「权限不足」并中止。这里改成轮询等待，超时才算真失败。
    param(
        [string]$Path,
        [int]$TimeoutSeconds = 20
    )

    $watch = [Diagnostics.Stopwatch]::StartNew()
    $last = "missing"
    while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $last = Get-WriteAccessFailure $Path
        if ($null -eq $last) {
            return $true
        }
        if ($last -eq "missing") {
            return $true
        }
        Start-Sleep -Milliseconds 250
    }
    return ($null -eq (Get-WriteAccessFailure $Path))
}

function Confirm-TakeOwnership {
    param([string]$Path)

    # 用户已经拒绝过，之后每个路径都不再重复问。
    if ($script:TakeOwnershipDeclined) {
        return $false
    }

    # 只在第一次真正要接管所有权时提示并确认，避免十几个路径刷屏。
    if ($script:TakeOwnershipAcknowledged) {
        return $true
    }

    Write-Host ""
    Write-Host "  [权限] 需要接管以下位置的系统所有权才能继续：" -ForegroundColor Yellow
    Write-Host "         $Path" -ForegroundColor DarkYellow
    Write-Host "         原因：该目录默认属于 TrustedInstaller，提权后的 Administrators" -ForegroundColor DarkGray
    Write-Host "         只有读和执行权限，无法改写 asar 与 Claude.exe。" -ForegroundColor DarkGray
    Write-Host "         副作用：" -ForegroundColor DarkGray
    Write-Host "           · 目录所有者会从 TrustedInstaller 改为 Administrators" -ForegroundColor DarkGray
    Write-Host "           · 会授予 Administrators 完全控制，卸载后不会自动恢复" -ForegroundColor DarkGray
    Write-Host "           · 仅在重装或升级 Claude 后由系统重置" -ForegroundColor DarkGray
    Write-Host "           · 部分安全软件或企业策略可能拦截并告警" -ForegroundColor DarkGray
    Write-Host ""

    if (-not $Interactive -or [Console]::IsInputRedirected) {
        # 非交互场景没有人可以确认，必须显式授权才继续，否则视为拒绝。
        $allowed = $AllowTakeOwnership -or ($env:CLAUDE_ZH_ALLOW_TAKE_OWNERSHIP -match '^(1|true|TRUE|yes|YES|y|Y)$')
        if ($allowed) {
            Write-Host "  [权限] 已通过 -AllowTakeOwnership / CLAUDE_ZH_ALLOW_TAKE_OWNERSHIP 授权，继续接管。" -ForegroundColor DarkYellow
            $script:TakeOwnershipAcknowledged = $true
            return $true
        }
        Write-Host "  [权限] 非交互模式未授权接管所有权，已跳过。" -ForegroundColor DarkYellow
        Write-Host "         如需继续，请加 -AllowTakeOwnership，或设置环境变量" -ForegroundColor DarkYellow
        Write-Host "         CLAUDE_ZH_ALLOW_TAKE_OWNERSHIP=1 后重试。" -ForegroundColor DarkYellow
        $script:TakeOwnershipDeclined = $true
        return $false
    }

    $answer = Read-Host "  继续接管所有权？输入 y 继续，其他任意键跳过（跳过会导致补丁安装失败） [y/N]"
    if ($answer -and $answer.Trim() -match '^(y|yes|Y|YES)$') {
        $script:TakeOwnershipAcknowledged = $true
        return $true
    }

    Write-Host "  [权限] 已跳过接管所有权。" -ForegroundColor DarkYellow
    $script:TakeOwnershipDeclined = $true
    return $false
}

$script:TakenOwnershipPaths = New-Object System.Collections.Generic.List[string]

function Register-TakenOwnershipPath {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    foreach ($existing in $script:TakenOwnershipPaths) {
        if ([string]::Equals($existing, $Path, [StringComparison]::OrdinalIgnoreCase)) { return }
    }
    $script:TakenOwnershipPaths.Add($Path)
}

function Take-OwnershipAndGrant {
    param([string]$Path)

    # 官网/商店 MSIX 包的默认 ACL：owner = NT AUTHORITY\SYSTEM，当前用户有显式
    # FullControl，但 BUILTIN\Administrators 只继承到 ReadAndExecute。UAC 提权后
    # 进程以 Administrators 身份运行，反而写不进去；Set-Acl 也会因不是 owner 失败。
    # 这里用 takeown + icacls 兜底，执行前先提示副作用并确认，并在任务结束时自动归还所有权。
    if (-not (Confirm-TakeOwnership $Path)) {
        return $false
    }

    try {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            & takeown.exe /f $Path /a 2>&1 | Out-Null
            & icacls.exe $Path /grant "*S-1-5-32-544:F" /C 2>&1 | Out-Null
        }
        finally {
            $ErrorActionPreference = $prevEap
        }
        if (Test-WriteAccess $Path) {
            Register-TakenOwnershipPath $Path
            return $true
        }
        return $false
    }
    catch {
        return $false
    }
}

function Restore-WindowsAppsOwnership {
    param(
        [string]$ResourcesPath = "",
        [string]$InstallKind = "AppX",
        [string]$TargetOwner = "NT SERVICE\TrustedInstaller",
        [string[]]$ExtraPaths = @(),
        [switch]$ForcePaths
    )

    if (-not $ForcePaths -and $InstallKind -ne "AppX") {
        return [ordered]@{ Restored = 0; Failed = 0; Skipped = $true; Reason = "not_appx" }
    }

    $candidates = New-Object System.Collections.Generic.List[string]
    $addCandidate = {
        param([string]$p)
        if ([string]::IsNullOrWhiteSpace($p)) { return }
        if (-not (Test-Path -LiteralPath $p)) { return }
        foreach ($e in $candidates) {
            if ([string]::Equals($e, $p, [StringComparison]::OrdinalIgnoreCase)) { return }
        }
        $candidates.Add($p)
    }

    foreach ($p in $script:TakenOwnershipPaths) { & $addCandidate $p }
    foreach ($p in $ExtraPaths) { & $addCandidate $p }
    if ($ResourcesPath) {
        $appPath = Get-ClaudeAppPathFromResources $ResourcesPath
        if ($appPath) {
            & $addCandidate $appPath
            & $addCandidate (Join-Path $appPath "Claude.exe")
        }
        & $addCandidate $ResourcesPath
        & $addCandidate (Join-Path $ResourcesPath "app.asar")
        & $addCandidate (Join-Path $ResourcesPath "ion-dist.asar")
        & $addCandidate (Join-Path $ResourcesPath "cowork-svc.exe")
        & $addCandidate (Get-BackupRoot $ResourcesPath)
    }

    if ($candidates.Count -eq 0) {
        return [ordered]@{ Restored = 0; Failed = 0; Skipped = $true; Reason = "no_paths" }
    }

    # 按需开启 SeRestorePrivilege / SeTakeOwnershipPrivilege，让本进程可把所有权设回 TrustedInstaller
    try {
        [void](Initialize-ClaudeZhFastEngine)
        [void][ClaudeZh.PrivilegeHelper]::EnablePrivilege("SeRestorePrivilege")
        [void][ClaudeZh.PrivilegeHelper]::EnablePrivilege("SeTakeOwnershipPrivilege")
    }
    catch {
    }

    $targetAccount = [System.Security.Principal.NTAccount]::new($TargetOwner)
    $restoredCount = 0
    $failedCount = 0
    $isTrustedInstaller = [string]::Equals($TargetOwner, "NT SERVICE\TrustedInstaller", [StringComparison]::OrdinalIgnoreCase)

    foreach ($path in $candidates) {
        try {
            $isDir = Test-Path -LiteralPath $path -PathType Container
            $currentAcl = Get-Acl -LiteralPath $path -ErrorAction Stop
            $currentOwner = [string]$currentAcl.Owner

            if ($isTrustedInstaller) {
                # 兜底确保 TrustedInstaller 与 SYSTEM 均具备完全控制权，防止后续 AppX 维护报 0x5/0x80070005
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    & icacls.exe $path /grant "*S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464:F" "*S-1-5-18:F" /C 2>&1 | Out-Null
                }
                finally {
                    $ErrorActionPreference = $prevEap
                }
            }

            if ([string]::Equals($currentOwner, $TargetOwner, [StringComparison]::OrdinalIgnoreCase)) {
                continue
            }

            $ownerSet = $false
            try {
                if ($isDir) {
                    $sec = [System.IO.Directory]::GetAccessControl($path, [System.Security.AccessControl.AccessControlSections]::Owner)
                    $sec.SetOwner($targetAccount)
                    [System.IO.Directory]::SetAccessControl($path, $sec)
                }
                else {
                    $sec = [System.IO.File]::GetAccessControl($path, [System.Security.AccessControl.AccessControlSections]::Owner)
                    $sec.SetOwner($targetAccount)
                    [System.IO.File]::SetAccessControl($path, $sec)
                }
                $ownerSet = $true
            }
            catch {
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    & icacls.exe $path /setowner $TargetOwner /C 2>&1 | Out-Null
                    if ($LASTEXITCODE -eq 0) {
                        $ownerSet = $true
                    }
                }
                finally {
                    $ErrorActionPreference = $prevEap
                }
            }

            if ($ownerSet) {
                $restoredCount++
            }
            else {
                $failedCount++
            }
        }
        catch {
            $failedCount++
        }
    }

    $script:TakenOwnershipPaths.Clear()
    if ($restoredCount -gt 0) {
        Write-Host "  已归还 $restoredCount 处受保护路径所有权给 $TargetOwner（防止后续系统维护报 0x5/0x80070005）" -ForegroundColor Green
    }
    elseif ($failedCount -gt 0) {
        Write-Host "  [提示] 有 $failedCount 处路径未能自动归还所有权（非管理员权限或系统策略限制，不影响当前使用）。" -ForegroundColor DarkGray
    }

    return [ordered]@{ Restored = $restoredCount; Failed = $failedCount; Skipped = $false; Reason = "done" }
}

function Grant-WriteAccess {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return $true
    }

    if (Test-WriteAccess $Path) {
        return $true
    }

    $isContainer = Test-Path -LiteralPath $Path -PathType Container
    $identities = @(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
        "BUILTIN\Administrators"
    )

    foreach ($identity in $identities) {
        try {
            $acl = Get-Acl -LiteralPath $Path
            $inheritance = if ($isContainer) { "ContainerInherit,ObjectInherit" } else { "None" }
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                $identity,
                "FullControl",
                $inheritance,
                "None",
                "Allow"
            )
            $acl.SetAccessRule($rule)
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        }
        catch {
        }
    }

    if (Test-WriteAccess $Path) {
        return $true
    }

    # Allow 已经加过却还是写不进去，说明存在显式 Deny —— 在 Windows 的 ACL 里
    # Deny 优先于 Allow，不清掉就永远覆盖不了。只针对本脚本要写的那两个主体。
    try {
        $acl = Get-Acl -LiteralPath $Path
        $removed = 0
        foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.NTAccount]))) {
            if ($rule.AccessControlType -ne "Deny") { continue }
            if ($identities -notcontains $rule.IdentityReference.Value) { continue }
            if ($acl.RemoveAccessRule($rule)) { $removed++ }
        }
        if ($removed -gt 0) {
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
            Write-Host "  [权限] 已移除 $removed 条阻止写入的拒绝规则: $Path" -ForegroundColor DarkGray
        }
    }
    catch {
    }

    if (Test-WriteAccess $Path) {
        return $true
    }

    # 文件被进程占着时，ACL 再怎么改也没用 —— 先等占用方放手。
    # 之前这里直接去接管所有权，然后测一次写权限就报「无法写入」，
    # 实际原因是 ERROR_SHARING_VIOLATION，提示完全是误导的。
    if ((Get-WriteAccessFailure $Path) -eq "locked") {
        Write-Host "  [等待] 文件仍被进程占用，等待释放: $Path" -ForegroundColor DarkGray
        if (Wait-WriteAccess $Path 20) {
            Write-Host "  [等待] 文件已释放，可以写入: $Path" -ForegroundColor DarkGray
            return $true
        }
        Write-Host "  [警告] 等待超时，文件仍被占用: $Path" -ForegroundColor DarkYellow
        Write-Host "         请完全退出 Claude Desktop（含托盘图标）后重试。" -ForegroundColor DarkYellow
        return $false
    }

    if (Take-OwnershipAndGrant $Path) {
        Write-Host "  [权限] 已接管所有权并授予写权限: $Path" -ForegroundColor DarkGray
        return $true
    }

    return $false
}

function Require-File {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        throw "缺少必要文件: $Path"
    }
}

function Get-BackupRoot {
    param([string]$ResourcesPath)
    return Join-Path $ResourcesPath ".zh-cn-backups"
}

function Get-ClaudeAppPathFromResources {
    param([string]$ResourcesPath)
    return Split-Path -Parent $ResourcesPath
}

function New-BackupSet {
    param([string]$ResourcesPath)

    if ($script:CurrentBackupSetPath -and (Test-Path $script:CurrentBackupSetPath)) {
        return $script:CurrentBackupSetPath
    }

    $root = Get-BackupRoot $ResourcesPath
    $existing = Get-ChildItem $root -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name |
        Select-Object -First 1
    if ($existing) {
        $script:CurrentBackupSetPath = $existing.FullName
        Write-Host "  backup set already exists, reusing oldest: $($existing.FullName)" -ForegroundColor DarkGray
        return $script:CurrentBackupSetPath
    }

    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $path = Join-Path $root $stamp
    $suffix = 0
    while (Test-Path $path) {
        $suffix += 1
        $path = Join-Path $root "$stamp-$suffix"
    }

    New-Item -ItemType Directory -Path $path -Force | Out-Null
    $script:CurrentBackupSetPath = $path
    Write-Host "  backup set: $path" -ForegroundColor DarkGray
    return $path
}

function Get-RelativeResourcePath {
    param(
        [string]$ResourcesPath,
        [string]$FilePath
    )

    $root = [System.IO.Path]::GetFullPath($ResourcesPath).TrimEnd('\', '/')
    $full = [System.IO.Path]::GetFullPath($FilePath)
    $rootWithSep = $root + [System.IO.Path]::DirectorySeparatorChar
    if (-not ($full.Equals($root, [System.StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($rootWithSep, [System.StringComparison]::OrdinalIgnoreCase))) {
        throw "备份目标不在 Claude resources 目录内: $FilePath"
    }

    return $full.Substring($root.Length).TrimStart('\', '/')
}

function Backup-ModifiedFile {
    param(
        [string]$ResourcesPath,
        [string]$FilePath
    )

    if (-not (Test-Path $FilePath)) {
        return
    }

    $backupSet = New-BackupSet $ResourcesPath
    $relative = Get-RelativeResourcePath $ResourcesPath $FilePath
    if ($script:SkipFrontendFileBackups -and ($relative -eq "ion-dist" -or $relative.StartsWith("ion-dist\", [System.StringComparison]::OrdinalIgnoreCase))) {
        return
    }
    $target = Join-Path $backupSet $relative
    if (Test-Path $target) {
        return
    }

    $parent = Split-Path -Parent $target
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    Copy-Item $FilePath $target -Force
    Write-Host "  backed up: $relative" -ForegroundColor DarkGray
}

function Backup-AppFile {
    param(
        [string]$ResourcesPath,
        [string]$FilePath
    )

    if (-not (Test-Path $FilePath)) {
        return
    }

    $appPath = Get-ClaudeAppPathFromResources $ResourcesPath
    $appRoot = [System.IO.Path]::GetFullPath($appPath).TrimEnd('\', '/')
    $full = [System.IO.Path]::GetFullPath($FilePath)
    $appRootWithSep = $appRoot + [System.IO.Path]::DirectorySeparatorChar
    if (-not ($full.Equals($appRoot, [System.StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($appRootWithSep, [System.StringComparison]::OrdinalIgnoreCase))) {
        throw "备份目标不在 Claude app 目录内: $FilePath"
    }

    $backupSet = New-BackupSet $ResourcesPath
    $relative = $full.Substring($appRoot.Length).TrimStart('\', '/')
    $target = Join-Path $backupSet (Join-Path "_app" $relative)
    if (Test-Path $target) {
        return
    }

    $parent = Split-Path -Parent $target
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    Copy-Item $FilePath $target -Force
    Write-Host "  backed up: app\$relative" -ForegroundColor DarkGray
}

function Restore-LatestBackup {
    param([string]$ResourcesPath)

    $root = Get-BackupRoot $ResourcesPath
    if (-not (Test-Path $root)) {
        Write-Host "  no zh-CN backup found; skipping bundle restore" -ForegroundColor DarkYellow
        return
    }

    $backup = Get-ChildItem $root -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name |
        Select-Object -First 1
    if (-not $backup) {
        Write-Host "  no zh-CN backup found; skipping bundle restore" -ForegroundColor DarkYellow
        return
    }

    Write-Host "  restoring oldest backup set: $($backup.FullName)" -ForegroundColor DarkGray
    $backupRoot = $backup.FullName.TrimEnd('\', '/')
    $files = @(Get-ChildItem $backup.FullName -File -Recurse -ErrorAction SilentlyContinue)
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($backupRoot.Length).TrimStart('\', '/')
        if ($relative.StartsWith("_app\", [System.StringComparison]::OrdinalIgnoreCase)) {
            $appPath = Get-ClaudeAppPathFromResources $ResourcesPath
            $target = Join-Path $appPath $relative.Substring(5)
        }
        else {
            $target = Join-Path $ResourcesPath $relative
        }
        $parent = Split-Path -Parent $target
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
        Copy-Item $file.FullName $target -Force
        Write-Host "  restored: $relative" -ForegroundColor Green
    }
}

function Get-LanguageResources {
    param([string]$Lang)

    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $projectDir = Split-Path -Parent $scriptDir
    $resourcesDir = Join-Path $projectDir "resources"
    $resources = @{
        Frontend = Join-Path $resourcesDir "frontend-$Lang.json"
        FrontendHardcoded = Join-Path $resourcesDir "frontend-hardcoded-$Lang.json"
        Desktop = Join-Path $resourcesDir "desktop-$Lang.json"
        Statsig = Join-Path $resourcesDir "statsig-$Lang.json"
    }

    foreach ($path in $resources.Values) {
        Require-File $path
    }

    # 19.x Design / Slides 制品编辑器词库为可选资源：存在即自动启用，不存在时静默跳过
    $frameTypesPath = Join-Path $resourcesDir "frame-types-$Lang.json"
    if (Test-Path -LiteralPath $frameTypesPath -PathType Leaf) {
        $resources["FrameTypes"] = $frameTypesPath
    }

    return $resources
}

function Enable-WriteAccess {
    param([string]$ResourcesPath)

    $appPath = Get-ClaudeAppPathFromResources $ResourcesPath
    $paths = @(
        $appPath,
        $ResourcesPath,
        (Join-Path $ResourcesPath "app.asar"),
        (Join-Path $ResourcesPath "ion-dist.asar"),
        (Join-Path $ResourcesPath "ion-dist"),
        (Join-Path $ResourcesPath "ion-dist\i18n"),
        (Join-Path $ResourcesPath "ion-dist\i18n\statsig"),
        (Join-Path $ResourcesPath "ion-dist\i18n\dynamic"),
        (Join-Path $ResourcesPath "ion-dist\assets"),
        (Join-Path $ResourcesPath "ion-dist\assets\v1")
    )
    if ($appPath) {
        $paths += (Join-Path $appPath "Claude.exe")
    }
    $coworkSvc = Join-Path $ResourcesPath "cowork-svc.exe"
    if (Test-Path -LiteralPath $coworkSvc) {
        $paths += $coworkSvc
    }

    $failed = @()
    $locked = @()
    foreach ($path in $paths) {
        if (Grant-WriteAccess $path) {
            continue
        }
        $reason = Get-WriteAccessFailure $path
        if ($reason -eq "locked") {
            $locked += $path
        }
        else {
            $failed += $path
        }
    }

    if ($failed.Count -eq 0 -and $locked.Count -eq 0) {
        return $true
    }

    if ($locked.Count -gt 0) {
        Write-Host "  [警告] 以下文件仍被进程占用，无法写入：" -ForegroundColor Yellow
        foreach ($path in $locked) {
            Write-Host "         $path" -ForegroundColor DarkYellow
        }
        Write-Host "         这不是权限问题。请完全退出 Claude Desktop（含系统托盘图标）" -ForegroundColor DarkYellow
        Write-Host "         和 cowork-svc.exe，然后重新运行安装。" -ForegroundColor DarkYellow
    }

    if ($failed.Count -gt 0) {
        Write-Host "  [警告] 以下位置仍无法写入：" -ForegroundColor Yellow
        foreach ($path in $failed) {
            Write-Host "         $path" -ForegroundColor DarkYellow
        }
        if ($ResourcesPath -match '(?i)\\WindowsApps\\AnthropicPBC\.Claude_') {
            Write-Host "         当前是 Microsoft Store 版（MSIX/AppX）：系统会阻止修改程序文件，" -ForegroundColor DarkYellow
            Write-Host "         接管所有权与开发者模式都绕不过；请改用官网安装包后重试。" -ForegroundColor DarkYellow
        }
        else {
            Write-Host "         请确认安装脚本以管理员身份运行，并检查安全软件是否拦截了权限修改。" -ForegroundColor DarkYellow
        }
    }
    return $false
}

function Assert-WriteAccess {
    param(
        [string]$ResourcesPath,
        [string]$Stage = "安装"
    )

    if (Enable-WriteAccess $ResourcesPath) {
        return
    }

    # 权限拿不到时直接中止：继续往下写 asar 只会在更靠后的位置抛一个
    # 更难懂的错误，还可能留下「asar 已改、exe 哈希没写回」的半坏状态。
    throw "无法获得 Claude 程序目录的写权限，已中止$Stage。请以管理员身份重试；若装的是 Microsoft Store 版，请改用官网安装包。"
}

function Install-LanguageFiles {
    param(
        [string]$ResourcesPath,
        [hashtable]$Pack,
        [string]$Lang
    )

    $i18nDir = Join-Path $ResourcesPath "ion-dist\i18n"
    $statsigDir = Join-Path $i18nDir "statsig"
    New-Item -ItemType Directory -Path $i18nDir -Force | Out-Null
    New-Item -ItemType Directory -Path $statsigDir -Force | Out-Null

    Copy-Item $Pack["Frontend"] (Join-Path $i18nDir "$Lang.json") -Force
    Write-Host "  installed ion-dist/i18n/$Lang.json" -ForegroundColor Green

    Copy-Item $Pack["Desktop"] (Join-Path $ResourcesPath "$Lang.json") -Force
    Write-Host "  installed resources/$Lang.json" -ForegroundColor Green

    Copy-Item $Pack["Statsig"] (Join-Path $statsigDir "$Lang.json") -Force
    Write-Host "  installed ion-dist/i18n/statsig/$Lang.json" -ForegroundColor Green

    # Claude 2.9939.2 起前端强制加载 dynamic catalog，缺失会让整个语言包加载失败并
    # 回退英文。以官方 en-US.json 为底表合并中文 dynamic 词表，确保新增键永不缺失。
    $dynamicDir = Join-Path $i18nDir "dynamic"
    $dynamicEn = Join-Path $dynamicDir "en-US.json"
    if (Test-Path $dynamicEn) {
        $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
        $localizedDynamic = Join-Path (Split-Path -Parent $scriptDir) "resources\dynamic-$Lang.json"
        New-Item -ItemType Directory -Path $dynamicDir -Force | Out-Null
        if (Test-Path -LiteralPath $localizedDynamic -PathType Leaf) {
            [void](Initialize-ClaudeZhFastEngine)
            $mergedDyn = [ClaudeZh.ZeroDiskAsarEngine]::MergeDynamicCatalogBytes(
                [IO.File]::ReadAllBytes($dynamicEn),
                [IO.File]::ReadAllBytes($localizedDynamic))
            [IO.File]::WriteAllBytes((Join-Path $dynamicDir "$Lang.json"), $mergedDyn)
        }
        else {
            Copy-Item $dynamicEn (Join-Path $dynamicDir "$Lang.json") -Force
        }
        Write-Host "  installed ion-dist/i18n/dynamic/$Lang.json" -ForegroundColor Green
    }
}

function Align-4 {
    param([int]$Value)
    return $Value + ((4 - ($Value % 4)) % 4)
}

function Get-UInt32LE {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )
    return [System.BitConverter]::ToUInt32($Bytes, $Offset)
}

function Get-Int32LE {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )
    return [System.BitConverter]::ToInt32($Bytes, $Offset)
}

function Read-AsarHeader {
    param(
        [byte[]]$Data,
        [string]$Path
    )

    if ($Data.Length -lt 16) {
        throw "Unsupported app.asar header in $Path"
    }

    $sizePicklePayload = Get-UInt32LE $Data 0
    $headerSize = Get-UInt32LE $Data 4
    if (($sizePicklePayload -ne 4) -or ($headerSize -le 0) -or ($Data.Length -lt (8 + $headerSize))) {
        throw "Unsupported app.asar size pickle in $Path"
    }

    $headerPickle = [byte[]]::new($headerSize)
    [System.Array]::Copy($Data, 8, $headerPickle, 0, $headerSize)
    $headerPayloadSize = Get-UInt32LE $headerPickle 0
    $headerStringSize = Get-Int32LE $headerPickle 4
    $expectedPayloadSize = Align-4 (4 + $headerStringSize)
    if (($headerPayloadSize -ne $expectedPayloadSize) -or ($headerSize -ne (4 + $headerPayloadSize))) {
        throw "Unsupported app.asar header pickle in $Path"
    }

    $headerBytes = [byte[]]::new($headerStringSize)
    [System.Array]::Copy($headerPickle, 8, $headerBytes, 0, $headerStringSize)
    $headerString = [System.Text.Encoding]::UTF8.GetString($headerBytes)
    $header = $headerString | ConvertFrom-Json
    return @{
        HeaderSize = [int]$headerSize
        HeaderString = $headerString
        Header = $header
    }
}

function Read-AsarHeaderFromFile {
    param([string]$Path)

    Require-File $Path
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        if ($stream.Length -lt 16) {
            throw "Unsupported app.asar header in $Path"
        }

        $prefix = [byte[]]::new(8)
        if ($stream.Read($prefix, 0, $prefix.Length) -ne $prefix.Length) {
            throw "Unsupported app.asar header in $Path"
        }
        $sizePicklePayload = Get-UInt32LE $prefix 0
        $headerSize = Get-UInt32LE $prefix 4
        if (($sizePicklePayload -ne 4) -or ($headerSize -le 0) -or ($stream.Length -lt (8 + $headerSize))) {
            throw "Unsupported app.asar size pickle in $Path"
        }

        $data = [byte[]]::new(8 + $headerSize)
        [System.Array]::Copy($prefix, 0, $data, 0, $prefix.Length)
        if ($stream.Read($data, 8, [int]$headerSize) -ne [int]$headerSize) {
            throw "Unsupported app.asar header pickle in $Path"
        }
        return Read-AsarHeader $data $Path
    }
    finally {
        $stream.Dispose()
    }
}











function Get-FrontendBundleMode {
    param([string]$ResourcesPath)

    if (Test-Path -LiteralPath (Join-Path $ResourcesPath "ion-dist.asar") -PathType Leaf) {
        return "Asar"
    }
    if (Test-Path -LiteralPath (Join-Path $ResourcesPath "ion-dist") -PathType Container) {
        return "Directory"
    }
    return "Missing"
}

function Get-AsarEntryPaths {
    param($Header)

    $paths = New-Object System.Collections.Generic.List[string]
    $walk = {
        param($Node, [string]$Prefix)

        if (-not $Node.PSObject.Properties["files"]) {
            return
        }
        foreach ($property in $Node.files.PSObject.Properties) {
            $relative = if ($Prefix) { "$Prefix/$($property.Name)" } else { $property.Name }
            $child = $property.Value
            if ($child.PSObject.Properties["files"]) {
                & $walk $child $relative
            }
            else {
                $paths.Add($relative)
            }
        }
    }
    & $walk $Header ""
    return @($paths)
}


function Test-AsarFrontendArchive {
    param([string]$AsarPath)

    $script:LastFrontendProbeReason = ""
    if (-not (Test-Path -LiteralPath $AsarPath -PathType Leaf)) {
        $script:LastFrontendProbeReason = "归档文件不存在: $AsarPath"
        return $false
    }

    try {
        [void](Initialize-ClaudeZhFastEngine)
        $diagReason = ""
        $ok = [ClaudeZh.ZeroDiskAsarEngine]::DiagnoseAsarFrontendArchive($AsarPath, [ref]$diagReason)
        if (-not $ok) {
            $script:LastFrontendProbeReason = $diagReason
        }
        return $ok
    }
    catch {
        $script:LastFrontendProbeReason = "前端归档校验引擎异常: $($_.Exception.Message)"
        return $false
    }
}

function Test-FrontendBundleAvailable {
    param([string]$ResourcesPath)

    $script:LastFrontendProbeReason = ""
    $mode = Get-FrontendBundleMode $ResourcesPath
    if ($mode -eq "Asar") {
        return Test-AsarFrontendArchive (Join-Path $ResourcesPath "ion-dist.asar")
    }
    if ($mode -eq "Directory") {
        $okDir = ($null -ne (Resolve-FrontendAssetsDir $ResourcesPath))
        if (-not $okDir) {
            $script:LastFrontendProbeReason = "目录模式 ion-dist 下未找到前端脚本目录（assets）"
        }
        return $okDir
    }
    $script:LastFrontendProbeReason = "目录内既无 ion-dist.asar 也无 ion-dist 文件夹"
    return $false
}

function Expand-AsarArchive {
    param(
        [string]$AsarPath,
        [string]$DestinationPath
    )

    Require-File $AsarPath
    if (Test-Path -LiteralPath $DestinationPath) {
        throw "ASAR 解包目标已存在: $DestinationPath"
    }

    $parsed = Read-AsarHeaderFromFile $AsarPath
    $dataStart = 8 + [int]$parsed["HeaderSize"]
    New-Item -ItemType Directory -Path $DestinationPath -Force | Out-Null
    $destinationRoot = [IO.Path]::GetFullPath($DestinationPath).TrimEnd('\', '/')
    $asarStream = [IO.File]::Open($AsarPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $expand = {
            param($Node, [string]$Prefix)

            foreach ($property in $Node.files.PSObject.Properties) {
                $name = [string]$property.Name
                if (-not $name -or $name -in @(".", "..") -or $name.IndexOfAny([char[]]@('/', '\')) -ge 0) {
                    throw "ASAR 包含不安全路径: $name"
                }
                $relative = if ($Prefix) { Join-Path $Prefix $name } else { $name }
                $target = [IO.Path]::GetFullPath((Join-Path $destinationRoot $relative))
                if (-not $target.StartsWith($destinationRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
                    throw "ASAR 路径越界: $relative"
                }

                $child = $property.Value
                if ($child.PSObject.Properties["files"]) {
                    New-Item -ItemType Directory -Path $target -Force | Out-Null
                    & $expand $child $relative
                    continue
                }
                if ($child.PSObject.Properties["link"]) {
                    throw "暂不支持包含软链接的 ASAR: $relative"
                }

                $parent = Split-Path -Parent $target
                New-Item -ItemType Directory -Path $parent -Force | Out-Null
                if ($child.PSObject.Properties["unpacked"] -and [bool]$child.unpacked) {
                    $unpackedSource = Join-Path ($AsarPath + ".unpacked") ($relative -replace '/', '\')
                    Require-File $unpackedSource
                    Copy-Item -LiteralPath $unpackedSource -Destination $target -Force
                    continue
                }

                $offset = [int64]$child.offset
                $size = [int64]$child.size
                if ($offset -lt 0 -or $size -lt 0 -or ($dataStart + $offset + $size) -gt $asarStream.Length) {
                    throw "ASAR 文件边界无效: $relative (offset=$offset, size=$size, dataStart=$dataStart, archive=$($asarStream.Length))"
                }

                $output = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try {
                    $asarStream.Position = $dataStart + $offset
                    $remaining = $size
                    $buffer = [byte[]]::new(1024 * 1024)
                    while ($remaining -gt 0) {
                        $wanted = [int][Math]::Min([int64]$buffer.Length, $remaining)
                        $read = $asarStream.Read($buffer, 0, $wanted)
                        if ($read -le 0) {
                            throw "ASAR 文件内容不完整: $relative"
                        }
                        $output.Write($buffer, 0, $read)
                        $remaining -= $read
                    }
                }
                finally {
                    $output.Dispose()
                }
            }
        }
        & $expand $parsed["Header"] ""
    }
    finally {
        $asarStream.Dispose()
    }
}

function Get-AsarFileIntegrity {
    param([string]$Path)

    # 流式分块读取。绝不能用 ReadAllBytes：Claude 4.29+ 的 ion-dist.asar 有 180MB+，
    # 逐个文件整块读入会把 PowerShell 的 LOH 撑爆。
    $blockSize = $AsarIntegrityBlockSize
    $blocks = New-Object System.Collections.Generic.List[string]
    $wholeSha = [Security.Cryptography.SHA256]::Create()
    $blockSha = [Security.Cryptography.SHA256]::Create()
    $buffer = [byte[]]::new($blockSize)
    $stream = [IO.File]::OpenRead($Path)
    try {
        while ($true) {
            $filled = 0
            while ($filled -lt $blockSize) {
                $read = $stream.Read($buffer, $filled, $blockSize - $filled)
                if ($read -le 0) {
                    break
                }
                $filled += $read
            }
            if ($filled -le 0) {
                break
            }
            [void]$wholeSha.TransformBlock($buffer, 0, $filled, $null, 0)
            $blockHash = $blockSha.ComputeHash($buffer, 0, $filled)
            $blocks.Add(([BitConverter]::ToString($blockHash) -replace "-", "").ToLowerInvariant())
            if ($filled -lt $blockSize) {
                break
            }
        }
        [void]$wholeSha.TransformFinalBlock(([byte[]]::new(0)), 0, 0)
        $hash = ([BitConverter]::ToString($wholeSha.Hash) -replace "-", "").ToLowerInvariant()
        if ($blocks.Count -eq 0) {
            $blocks.Add($hash)
        }
        return [ordered]@{
            algorithm = "SHA256"
            hash = $hash
            blockSize = $blockSize
            blocks = @($blocks)
        }
    }
    finally {
        $stream.Dispose()
        $wholeSha.Dispose()
        $blockSha.Dispose()
    }
}

function Get-AsarIntegrityFromBytes {
    param([byte[]]$Bytes)

    $blockSize = $AsarIntegrityBlockSize
    $blocks = New-Object System.Collections.Generic.List[string]
    $wholeSha = [Security.Cryptography.SHA256]::Create()
    $blockSha = [Security.Cryptography.SHA256]::Create()
    try {
        $offset = 0
        while ($offset -lt $Bytes.Length) {
            $length = [Math]::Min($blockSize, $Bytes.Length - $offset)
            [void]$wholeSha.TransformBlock($Bytes, $offset, $length, $null, 0)
            $blockHash = $blockSha.ComputeHash($Bytes, $offset, $length)
            $blocks.Add(([BitConverter]::ToString($blockHash) -replace "-", "").ToLowerInvariant())
            $offset += $length
        }
        [void]$wholeSha.TransformFinalBlock(([byte[]]::new(0)), 0, 0)
        $hash = ([BitConverter]::ToString($wholeSha.Hash) -replace "-", "").ToLowerInvariant()
        if ($blocks.Count -eq 0) {
            $blocks.Add($hash)
        }
        return [ordered]@{
            algorithm = "SHA256"
            hash = $hash
            blockSize = $blockSize
            blocks = @($blocks)
        }
    }
    finally {
        $wholeSha.Dispose()
        $blockSha.Dispose()
    }
}

function Get-AsarEntryNode {
    param($Header, [string]$EntryPath)

    $node = $Header
    foreach ($segment in ($EntryPath -split '/')) {
        $files = $node.PSObject.Properties["files"]
        if ($null -eq $files) {
            return $null
        }
        $child = $files.Value.PSObject.Properties[$segment]
        if ($null -eq $child) {
            return $null
        }
        $node = $child.Value
    }
    return $node
}

function Read-AsarEntryBytes {
    param(
        [string]$AsarPath,
        $Parsed,
        [string]$EntryPath
    )

    $node = Get-AsarEntryNode $Parsed["Header"] $EntryPath
    if ($null -eq $node) {
        throw "app.asar 缺少条目: $EntryPath"
    }
    if ($node.PSObject.Properties["files"]) {
        throw "app.asar 条目是目录: $EntryPath"
    }
    if ($node.PSObject.Properties["link"]) {
        throw "app.asar 条目是软链接: $EntryPath"
    }
    if ($node.PSObject.Properties["unpacked"] -and [bool]$node.unpacked) {
        throw "app.asar 条目是 unpacked: $EntryPath"
    }

    $size = [int64]$node.size
    if ($size -le 0) {
        return [byte[]]::new(0)
    }

    $dataStart = [int64]8 + [int64]$Parsed["HeaderSize"]
    $bytes = [byte[]]::new($size)
    $stream = [IO.File]::Open($AsarPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $stream.Seek(($dataStart + [int64]$node.offset), [IO.SeekOrigin]::Begin) | Out-Null
        $read = 0
        while ($read -lt $bytes.Length) {
            $chunk = $stream.Read($bytes, $read, $bytes.Length - $read)
            if ($chunk -le 0) {
                throw "app.asar 条目内容不完整: $EntryPath"
            }
            $read += $chunk
        }
    }
    finally {
        $stream.Dispose()
    }
    return $bytes
}

function Write-AsarArchiveWithHeader {
    param(
        [string]$AsarPath,
        [string]$ResourcesPath,
        $Parsed,
        $Header,
        [byte[]]$Append
    )

    # app.asar 是主进程包，真实安装里含 unpacked / executable / link 条目，解包重打包会丢
    # 这些元数据甚至让应用起不来。这里只替换头部，原有 payload 原样流式拷贝（头内 offset
    # 相对 payload 起点，头长度变化不影响其正确性），再把新内容追加到 payload 末尾。
    $oldDataStart = [int64]8 + [int64]$Parsed["HeaderSize"]
    $oldPayloadLength = [int64](Get-Item -LiteralPath $AsarPath).Length - $oldDataStart
    if ($oldPayloadLength -lt 0) {
        throw "app.asar 长度异常: $AsarPath"
    }

    $headerStringBytes = [Text.Encoding]::UTF8.GetBytes(($Header | ConvertTo-Json -Depth 100 -Compress))
    $headerPayloadSize = Align-4 (4 + $headerStringBytes.Length)
    $headerSize = 4 + $headerPayloadSize
    $headerPickle = [byte[]]::new($headerSize)
    [Array]::Copy([BitConverter]::GetBytes([uint32]$headerPayloadSize), 0, $headerPickle, 0, 4)
    [Array]::Copy([BitConverter]::GetBytes([int32]$headerStringBytes.Length), 0, $headerPickle, 4, 4)
    [Array]::Copy($headerStringBytes, 0, $headerPickle, 8, $headerStringBytes.Length)

    $prefix = [byte[]]::new(8)
    [Array]::Copy([BitConverter]::GetBytes([uint32]4), 0, $prefix, 0, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]$headerSize), 0, $prefix, 4, 4)

    $temporary = "$AsarPath.zh-cn-new"
    Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
    Backup-ModifiedFile $ResourcesPath $AsarPath
    $source = [IO.File]::Open($AsarPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $output = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $output.Write($prefix, 0, $prefix.Length)
        $output.Write($headerPickle, 0, $headerPickle.Length)
        $source.Seek($oldDataStart, [IO.SeekOrigin]::Begin) | Out-Null
        $buffer = [byte[]]::new(1024 * 1024)
        while ($true) {
            $read = $source.Read($buffer, 0, $buffer.Length)
            if ($read -le 0) {
                break
            }
            $output.Write($buffer, 0, $read)
        }
        if ($null -ne $Append -and $Append.Length -gt 0) {
            $output.Write($Append, 0, $Append.Length)
        }
    }
    finally {
        $output.Dispose()
        $source.Dispose()
    }

    try {
        $verify = Read-AsarHeaderFromFile $temporary
        $expectedCount = @(Get-AsarEntryPaths $Header).Count
        $actualCount = @(Get-AsarEntryPaths $verify["Header"]).Count
        if ($actualCount -ne $expectedCount) {
            throw "app.asar 头部改写后条目数不一致: $expectedCount -> $actualCount"
        }
    }
    catch {
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue
        throw
    }

    Move-Item -LiteralPath $temporary -Destination $AsarPath -Force
}

function Set-AsarEntryContent {
    param(
        [string]$AsarPath,
        [string]$ResourcesPath,
        [string]$EntryPath,
        [byte[]]$Content
    )

    $parsed = Read-AsarHeaderFromFile $AsarPath
    $node = Get-AsarEntryNode $parsed["Header"] $EntryPath
    if ($null -eq $node) {
        throw "app.asar 缺少条目: $EntryPath"
    }
    if ($node.PSObject.Properties["link"]) {
        throw "app.asar 条目是软链接，拒绝改写: $EntryPath"
    }
    if ($node.PSObject.Properties["unpacked"] -and [bool]$node.unpacked) {
        throw "app.asar 条目是 unpacked，拒绝改写: $EntryPath"
    }

    $oldDataStart = [int64]8 + [int64]$parsed["HeaderSize"]
    $oldPayloadLength = [int64](Get-Item -LiteralPath $AsarPath).Length - $oldDataStart

    # 新内容追加到 payload 末尾，旧内容留在原地成为不再被引用的空洞，其它条目完全不受影响。
    $node.offset = "$oldPayloadLength"
    $node.size = [int64]$Content.Length
    if ($node.PSObject.Properties["integrity"]) {
        $integrity = Get-AsarIntegrityFromBytes $Content
        $node.integrity = [pscustomobject]@{
            algorithm = $integrity.algorithm
            hash = $integrity.hash
            blockSize = $integrity.blockSize
            blocks = @($integrity.blocks)
        }
    }

    Write-AsarArchiveWithHeader -AsarPath $AsarPath -ResourcesPath $ResourcesPath -Parsed $parsed -Header $parsed["Header"] -Append $Content
}

function Add-AsarEntryContent {
    param(
        [string]$AsarPath,
        [string]$ResourcesPath,
        [string]$EntryPath,
        [byte[]]$Content
    )

    $parsed = Read-AsarHeaderFromFile $AsarPath
    $segments = $EntryPath -split '/'
    if ($segments.Length -lt 2) {
        throw "app.asar 条目路径无效: $EntryPath"
    }
    $name = $segments[-1]
    $parentPath = $segments[0..($segments.Length - 2)] -join '/'
    $parentNode = Get-AsarEntryNode $parsed["Header"] $parentPath
    if ($null -eq $parentNode -or -not $parentNode.PSObject.Properties["files"]) {
        return $false
    }
    if ($null -ne $parentNode.files.PSObject.Properties[$name]) {
        return $false
    }

    $oldDataStart = [int64]8 + [int64]$parsed["HeaderSize"]
    $oldPayloadLength = [int64](Get-Item -LiteralPath $AsarPath).Length - $oldDataStart
    $integrity = Get-AsarIntegrityFromBytes $Content
    $node = [pscustomobject]@{
        size = [int64]$Content.Length
        offset = "$oldPayloadLength"
        integrity = [pscustomobject]@{
            algorithm = $integrity.algorithm
            hash = $integrity.hash
            blockSize = $integrity.blockSize
            blocks = @($integrity.blocks)
        }
    }
    Add-Member -InputObject $parentNode.files -NotePropertyName $name -NotePropertyValue $node

    Write-AsarArchiveWithHeader -AsarPath $AsarPath -ResourcesPath $ResourcesPath -Parsed $parsed -Header $parsed["Header"] -Append $Content
    return $true
}

function New-AsarArchive {
    param(
        [string]$SourceDirectory,
        [string]$DestinationPath
    )

    if (-not (Test-Path -LiteralPath $SourceDirectory -PathType Container)) {
        throw "ASAR 源目录不存在: $SourceDirectory"
    }
    if (-not $DestinationPath) {
        throw "缺少 ASAR 输出路径。"
    }

    [void](Initialize-ClaudeZhFastEngine)
    [ClaudeZh.FastAsarPacker]::Pack($SourceDirectory, $DestinationPath, $AsarIntegrityBlockSize)
}

function Remove-GeneratedFrontendWorkspace {
    param(
        [string]$ResourcesPath,
        [string]$WorkspacePath
    )

    if (-not (Test-Path -LiteralPath $WorkspacePath)) {
        return
    }
    $root = [IO.Path]::GetFullPath($ResourcesPath).TrimEnd('\', '/')
    $target = [IO.Path]::GetFullPath($WorkspacePath).TrimEnd('\', '/')
    if (-not $target.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -or
        (Split-Path -Leaf $target) -ne "ion-dist") {
        throw "拒绝清理非安装器工作目录: $WorkspacePath"
    }
    Remove-Item -LiteralPath $target -Recurse -Force
}

function Initialize-FrontendPatchTarget {
    param([string]$ResourcesPath)

    $mode = Get-FrontendBundleMode $ResourcesPath
    if ($mode -eq "Missing") {
        throw "未找到前端资源: $ResourcesPath\ion-dist 或 $ResourcesPath\ion-dist.asar"
    }
    if ($mode -eq "Directory") {
        return [pscustomobject]@{
            Mode = "Directory"
            ZeroDisk = $false
            ResourcesPath = $ResourcesPath
            Generated = $false
            WorkspacePath = Join-Path $ResourcesPath "ion-dist"
            AsarPath = $null
            MarkerPath = $null
        }
    }

    $asarPath = Join-Path $ResourcesPath "ion-dist.asar"
    $workspacePath = Join-Path $ResourcesPath "ion-dist"
    $markerPath = Join-Path $ResourcesPath ".zh-cn-asar-extracted"
    # 兼容防线：清理旧版中断残留的带标记临时 ion-dist 目录，遇无标记目录立即拒绝删除并中止。
    if (Test-Path -LiteralPath $workspacePath) {
        if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf)) {
            throw "发现未标记的 ion-dist 目录，为避免删除用户文件已停止: $workspacePath"
        }
        Remove-GeneratedFrontendWorkspace $ResourcesPath $workspacePath
    }
    Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue

    Backup-ModifiedFile $ResourcesPath $asarPath

    $script:SkipFrontendFileBackups = $true
    Write-Host "  已启用零落盘流式差量模式修补 ion-dist.asar（跳过解包碎文件到磁盘）" -ForegroundColor DarkGray
    Write-InstallElapsed "准备 ion-dist.asar 零落盘修补"
    return [pscustomobject]@{
        Mode = "Asar"
        ZeroDisk = $true
        ResourcesPath = $ResourcesPath
        Generated = $false
        WorkspacePath = $workspacePath
        AsarPath = $asarPath
        MarkerPath = $markerPath
    }
}

function Invoke-ZeroDiskFrontendPatch {
    param(
        $Target,
        [hashtable]$Pack,
        [string]$Lang
    )

    [void](Initialize-ClaudeZhFastEngine)

    # 先将桌面主进程词库落盘至 resources\<Lang>.json（供壳层补丁与卸载检测使用，不可遗漏）
    Copy-Item $Pack["Desktop"] (Join-Path $Target.ResourcesPath "$Lang.json") -Force
    Write-Host "  installed resources/$Lang.json" -ForegroundColor Green

    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $projectDir = Split-Path -Parent $scriptDir
    $localizedDynamic = Join-Path $projectDir "resources\dynamic-$Lang.json"

    $slashConfig = Get-SlashCommandGlossConfig $Lang
    $slashKeys = [string[]]@($slashConfig.Labels.PSObject.Properties.Name)
    [array]::Sort($slashKeys, [StringComparer]::Ordinal)
    $orderedLabels = [ordered]@{}
    foreach ($k in $slashKeys) { $orderedLabels[$k] = $slashConfig.Labels.PSObject.Properties[$k].Value }
    $encodedLabels = ConvertTo-Json -InputObject $orderedLabels -Compress -Depth 3
    $encodedLabels = $encodedLabels.Replace([string][char]0x2028, ([string][char]92 + 'u2028')).Replace([string][char]0x2029, ([string][char]92 + 'u2029'))

    $slashAlreadyPatched = ""
    if ($slashConfig.Profile.PSObject.Properties['already_patched_pattern'] -and $slashConfig.Profile.already_patched_pattern) {
        $slashAlreadyPatched = [string]$slashConfig.Profile.already_patched_pattern
    }
    $slashFallbackJson = ""
    if ($slashConfig.Profile.PSObject.Properties['fallback_anchors'] -and $slashConfig.Profile.fallback_anchors) {
        $fbItems = @($slashConfig.Profile.fallback_anchors)
        if ($fbItems.Count -eq 1) {
            $slashFallbackJson = "[" + (ConvertTo-Json -InputObject $fbItems[0] -Compress -Depth 4) + "]"
        } elseif ($fbItems.Count -gt 1) {
            $slashFallbackJson = ConvertTo-Json -InputObject $fbItems -Compress -Depth 4
        }
    }

    $workers = [Math]::Max(1, [Math]::Min([Environment]::ProcessorCount, 12))
    Write-Host "  [进度] 正在内存流水线修补 ion-dist.asar（$workers 线程 Aho-Corasick 零漂移引擎）..." -ForegroundColor DarkGray

    $res = [ClaudeZh.ZeroDiskAsarEngine]::PatchIonDistAsar(
        $Target.AsarPath,
        $Lang,
        $BaseLanguageList,
        $LanguageListPattern,
        $Pack["Frontend"],
        $Pack["Statsig"],
        $localizedDynamic,
        $Pack["FrontendHardcoded"],
        [string]$slashConfig.Profile.marker,
        [string]$slashConfig.Profile.module_pattern,
        [string]$slashConfig.Profile.anchor_pattern,
        $slashAlreadyPatched,
        [string]$slashConfig.Profile.replacement,
        $slashFallbackJson,
        [string]$slashConfig.Profile.suffix,
        $encodedLabels,
        $AsarIntegrityBlockSize,
        $workers
    )

    Write-Host "  installed ion-dist/i18n/$Lang.json" -ForegroundColor Green
    Write-Host "  installed ion-dist/i18n/statsig/$Lang.json" -ForegroundColor Green
    if ($res.DynamicInstalled) {
        Write-Host "  installed ion-dist/i18n/dynamic/$Lang.json" -ForegroundColor Green
    }
    if ($res.FrameShellInstalled) {
        Write-Host "  installed ion-dist/i18n/frame-shell/$Lang.json（$($res.FrameShellTranslatedKeys)/$($res.FrameShellTotalKeys) 条已翻译）" -ForegroundColor Green
    }
    Write-Host "  语言白名单注册：更新 $($res.RegisterChanged) 个文件，已注册 $($res.RegisterAlready) 个文件（共扫描 $($res.TotalJsFiles) 个前端脚本）" -ForegroundColor Green
    if ($res.IndexHtmlWhitelistChanged -gt 0 -or $res.IndexHtmlCatalogsPatched) {
        Write-Host "  已同步入口页 index.html 语言白名单（$($res.IndexHtmlWhitelistChanged) 处）与 i18n-catalogs 哈希索引" -ForegroundColor Green
    }
    Write-Host "  patched hardcoded frontend strings: $($res.HardcodedReplacements) replacements in $($res.HardcodedFiles) files" -ForegroundColor Green
    if ($res.SlashStatus -eq "updated") {
        Write-Host "  patched bilingual slash command menu (${Lang}): $($res.SlashFileName)" -ForegroundColor Green
    } elseif ($res.SlashStatus -eq "already") {
        Write-Host "  slash command gloss already installed: $($res.SlashFileName)" -ForegroundColor DarkGray
    } elseif ($res.SlashWarning) {
        Write-Host "  [WARNING] Slash command gloss skipped: $($res.SlashWarning)" -ForegroundColor DarkYellow
    }
    if ($res.DisplayNamesPatched -gt 0 -or $res.StaticLocaleTablesPatched -gt 0) {
        Write-Host "  已修补语言显示名：Intl 拦截 $($res.DisplayNamesPatched) 处，静态语言表 $($res.StaticLocaleTablesPatched) 处" -ForegroundColor Green
    } elseif ($res.DisplayNamesAlready -gt 0 -or $res.StaticLocaleTablesAlready -gt 0) {
        Write-Host "  no language display name changes needed" -ForegroundColor Green
    }
    if ($res.FrameShellFilesManifestUpdated) {
        Write-Host "  已同步 frame-shell.files.json 哈希清单（重算 $($res.FrameShellFilesManifestRehashed) 个文件）" -ForegroundColor Green
    }
    if ($res.MergeWarning) {
        Write-Host "  [提示] 词库不是有效 JSON，跳过中英合并: $($res.MergeWarning)" -ForegroundColor DarkYellow
    } elseif ($res.EnUsAbsentInArchive) {
        Write-Host "  19.56+ 原生直启模式：原包已移除根级 i18n/en-US.json（英文内联兜底，无需覆写）" -ForegroundColor Green
    } elseif ($res.SkippedEnUsMerge) {
        Write-Host "  19.x 原生直启模式：保留 i18n/en-US.json 原始英文（支持设置页自由切回英文）" -ForegroundColor Green
    } elseif ($res.MergedLocaleEntries -gt 0) {
        Write-Host "  ion-dist.asar 已把 $Lang 词库覆盖进 i18n/en-US.json（$($res.MergedLocaleEntries) 条）" -ForegroundColor Green
    }
    Write-Host ("  ion-dist.asar 已零落盘差量更新（原样复用 {0} 个未改动文件 / {1}，合并 {2} 个连续流式拷贝段）" -f $res.ReusedUnchangedEntries, (Format-ByteSize $res.ReusedUnchangedBytes), $res.MergedCopySegments) -ForegroundColor Green
    Write-InstallElapsed "零落盘差量修补并校验 ion-dist.asar"
}

function Complete-FrontendPatchTarget {
    param($Target)

    if ($null -eq $Target -or $Target.Mode -ne "Asar") {
        return
    }
    if ($Target.ZeroDisk) {
        return
    }
    if (-not (Test-Path -LiteralPath $Target.WorkspacePath -PathType Container)) {
        throw "ASAR 临时工作目录不存在: $($Target.WorkspacePath)"
    }

    $temporaryAsar = $Target.AsarPath + ".zh-cn-new"
    Remove-Item -LiteralPath $temporaryAsar -Force -ErrorAction SilentlyContinue
    Write-Host "  正在重新打包 ion-dist.asar..." -ForegroundColor DarkGray
    New-AsarArchive $Target.WorkspacePath $temporaryAsar
    try {
        if (-not (Test-AsarFrontendArchive $temporaryAsar)) {
            $detail = if ($script:LastFrontendProbeReason) { ": $($script:LastFrontendProbeReason)" } else { "" }
            throw "重新打包后的 ion-dist.asar 未通过结构校验${detail}。"
        }
        Move-Item -LiteralPath $temporaryAsar -Destination $Target.AsarPath -Force
        Write-Host "  ion-dist.asar 已更新" -ForegroundColor Green
        Write-InstallElapsed "重建并校验 ion-dist.asar"
        Sync-ClaudeExeAsarIntegrity $Target.ResourcesPath
    }
    finally {
        Remove-Item -LiteralPath $temporaryAsar -Force -ErrorAction SilentlyContinue
    }
}

function Close-FrontendPatchTarget {
    param($Target)

    try {
        if ($null -ne $Target -and $Target.Generated) {
            Remove-GeneratedFrontendWorkspace $Target.ResourcesPath $Target.WorkspacePath
            Remove-Item -LiteralPath $Target.MarkerPath -Force -ErrorAction SilentlyContinue
        }
    }
    finally {
        $script:SkipFrontendFileBackups = $false
    }
}




function Find-BytePattern {
    param(
        [byte[]]$Data,
        [byte[]]$Pattern
    )

    $matches = New-Object System.Collections.Generic.List[int]
    if (($Pattern.Length -eq 0) -or ($Data.Length -lt $Pattern.Length)) {
        return $matches
    }

    for ($i = 0; $i -le ($Data.Length - $Pattern.Length); $i++) {
        $found = $true
        for ($j = 0; $j -lt $Pattern.Length; $j++) {
            if ($Data[$i + $j] -ne $Pattern[$j]) {
                $found = $false
                break
            }
        }
        if ($found) {
            $matches.Add($i)
        }
    }

    return $matches
}


function Get-Sha256Hex {
    param([byte[]]$Bytes)

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([System.BitConverter]::ToString($hash) -replace "-", "").ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}



function Get-AsarHeaderHash {
    param([string]$AsarPath)

    Require-File $AsarPath
    [void](Initialize-ClaudeZhFastEngine)
    return [ClaudeZh.ZeroDiskAsarEngine]::GetAsarHeaderHash($AsarPath)
}

function Get-ClaudeExePathFromResources {
    param([string]$ResourcesPath)

    $appPath = Get-ClaudeAppPathFromResources $ResourcesPath
    $exePath = Join-Path $appPath "Claude.exe"
    if (-not (Test-Path $exePath)) {
        $exePath = Join-Path $appPath "claude.exe"
    }
    Require-File $exePath
    return $exePath
}

function Get-ClaudeExeIntegrityMarker {
    param(
        [string]$ExeText,
        [string]$AsarName
    )

    # Claude Desktop 4.4212+ 把 Electron 的 ASAR integrity 记录改成了 JSON 转义形式：
    #   {"file":"resources\\ion-dist.asar","alg":"SHA256","value":"<hash>"}
    # 旧版本用的是裸相对路径（单反斜杠或双反斜杠两种写法都出现过）：
    #   resources\ion-dist.asar","alg":"SHA256","value":"<hash>"
    # 按优先级依次尝试，返回第一个在 ExeText 中唯一命中的标记。
    $bs = [string][char]92
    $fw = [string][char]47
    $tail = '","alg":"SHA256","value":"'
    $candidates = @(
        ('{"file":"resources' + $bs + $bs + $AsarName + $tail),
        ('resources' + $bs + $bs + $AsarName + $tail),
        ('{"file":"resources' + $fw + $AsarName + $tail),
        ('resources' + $fw + $AsarName + $tail),
        ('resources' + $bs + $AsarName + $tail)
    )

    foreach ($candidate in $candidates) {
        $index = $ExeText.IndexOf($candidate, [System.StringComparison]::Ordinal)
        if ($index -lt 0) {
            continue
        }
        if ($ExeText.IndexOf($candidate, $index + 1, [System.StringComparison]::Ordinal) -ge 0) {
            throw "Could not find a unique Claude.exe $AsarName integrity marker. Claude bundle format may have changed."
        }
        return $candidate
    }

    throw "Could not find Claude.exe $AsarName integrity marker. Claude bundle format may have changed."
}

function Find-ClaudeExeIntegrityHashOffset {
    param(
        [string]$ExePath,
        [string]$AsarName
    )

    # 高速 Boyer-Moore-Horspool 单遍流式扫描（4MB 滑动窗口 + 跨块重叠无缝衔接）。
    # 正常安装流程直接复用顶层单次编译的 ClaudeZh.ExeIntegrityScanner；
    # 若被外部回归测试通过 AST 孤立提取单独调用，则在此自包含按需加载精简等价类型。
    if (-not ("ClaudeZh.ExeIntegrityScanner" -as [type])) {
        if (Get-Command Initialize-ClaudeZhFastEngine -ErrorAction SilentlyContinue) {
            [void](Initialize-ClaudeZhFastEngine)
        }
    }
    if (-not ("ClaudeZh.ExeIntegrityScanner" -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;

namespace ClaudeZh
{
    public static class ExeIntegrityScanner
    {
        private static readonly byte[] CommonTail = Encoding.ASCII.GetBytes("\",\"alg\":\"SHA256\",\"value\":\"");
        private static readonly int[] TailSkip = BuildBmhSkip(CommonTail);

        private static int[] BuildBmhSkip(byte[] pattern)
        {
            int[] skip = new int[256];
            int len = pattern.Length;
            for (int i = 0; i < 256; i++) skip[i] = len;
            for (int i = 0; i < len - 1; i++) skip[pattern[i]] = len - 1 - i;
            return skip;
        }

        private static byte[][] BuildCandidatePrefixes(string asarName)
        {
            string bs = "\\";
            string fw = "/";
            return new byte[][]
            {
                Encoding.ASCII.GetBytes("{\"file\":\"resources" + bs + bs + asarName),
                Encoding.ASCII.GetBytes("resources" + bs + bs + asarName),
                Encoding.ASCII.GetBytes("{\"file\":\"resources" + fw + asarName),
                Encoding.ASCII.GetBytes("resources" + fw + asarName),
                Encoding.ASCII.GetBytes("resources" + bs + asarName)
            };
        }

        private static bool MatchBackward(byte[] buf, int endPos, byte[] prefix)
        {
            int start = endPos - prefix.Length;
            if (start < 0) return false;
            for (int i = 0; i < prefix.Length; i++)
            {
                if (buf[start + i] != prefix[i]) return false;
            }
            return true;
        }

        public static long[] FindHashOffsets(string exePath, string[] asarNames)
        {
            int targetCount = asarNames.Length;
            byte[][][] prefixes = new byte[targetCount][][];
            int maxPrefixLen = 0;
            for (int t = 0; t < targetCount; t++)
            {
                prefixes[t] = BuildCandidatePrefixes(asarNames[t]);
                for (int c = 0; c < prefixes[t].Length; c++)
                {
                    if (prefixes[t][c].Length > maxPrefixLen) maxPrefixLen = prefixes[t][c].Length;
                }
            }
            int tailLen = CommonTail.Length;
            int tailLast = tailLen - 1;
            int maxPatLen = maxPrefixLen + tailLen;
            int[,] hitCounts = new int[targetCount, 5];
            long[,] firstOffsets = new long[targetCount, 5];
            for (int t = 0; t < targetCount; t++)
                for (int c = 0; c < 5; c++) firstOffsets[t, c] = -1L;

            const int chunkSize = 4 * 1024 * 1024;
            int overlap = maxPatLen - 1;
            byte[] buffer = new byte[chunkSize + overlap];

            using (FileStream fs = File.Open(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                int carry = 0;
                long basePos = 0L;
                while (true)
                {
                    int read = fs.Read(buffer, carry, chunkSize);
                    if (read <= 0) break;
                    int total = carry + read;
                    long blockFileOffset = basePos - carry;
                    int pos = 0;
                    int limit = total - tailLen;
                    while (pos <= limit)
                    {
                        int k = tailLast;
                        while (k >= 0 && buffer[pos + k] == CommonTail[k]) k--;
                        if (k < 0)
                        {
                            for (int t = 0; t < targetCount; t++)
                            {
                                byte[][] cands = prefixes[t];
                                for (int c = 0; c < cands.Length; c++)
                                {
                                    if (hitCounts[t, c] >= 2) continue;
                                    byte[] pref = cands[c];
                                    if (MatchBackward(buffer, pos, pref))
                                    {
                                        long absStart = blockFileOffset + (pos - pref.Length);
                                        if (hitCounts[t, c] == 0 || absStart != firstOffsets[t, c])
                                        {
                                            if (hitCounts[t, c] == 0) firstOffsets[t, c] = absStart;
                                            hitCounts[t, c]++;
                                        }
                                    }
                                }
                            }
                            pos += 1;
                        }
                        else
                        {
                            pos += TailSkip[buffer[pos + tailLast]];
                        }
                    }
                    if (total > overlap)
                    {
                        Buffer.BlockCopy(buffer, total - overlap, buffer, 0, overlap);
                        carry = overlap;
                    }
                    else
                    {
                        carry = total;
                    }
                    basePos += read;
                }
            }

            long[] results = new long[targetCount];
            for (int t = 0; t < targetCount; t++)
            {
                long found = -1L;
                for (int c = 0; c < 5; c++)
                {
                    if (hitCounts[t, c] == 0) continue;
                    if (hitCounts[t, c] > 1)
                        throw new InvalidOperationException("Could not find a unique Claude.exe " + asarNames[t] + " integrity marker. Claude bundle format may have changed.");
                    found = firstOffsets[t, c] + prefixes[t][c].Length + tailLen;
                    break;
                }
                if (found < 0)
                    throw new InvalidOperationException("Could not find Claude.exe " + asarNames[t] + " integrity marker. Claude bundle format may have changed.");
                results[t] = found;
            }
            return results;
        }

        public static long FindHashOffset(string exePath, string asarName)
        {
            return FindHashOffsets(exePath, new string[] { asarName })[0];
        }
    }
}
'@ -ErrorAction Stop | Out-Null
    }

    return [ClaudeZh.ExeIntegrityScanner]::FindHashOffset($ExePath, $AsarName)
}

function Assert-ClaudeExeIntegrityMarkers {
    param([string]$ResourcesPath)

    # 4.4212 曾出现「asar 已改完、Claude.exe 哈希却写不回去」的半坏状态。
    # 真正写入前先只读校验所有目标的标记并缓存双偏移，格式不兼容时零副作用地快速失败。
    $exePath = Get-ClaudeExePathFromResources $ResourcesPath
    $exeInfo = Get-Item -LiteralPath $exePath
    $targets = @(@("app.asar", "ion-dist.asar") | Where-Object {
        Test-Path -LiteralPath (Join-Path $ResourcesPath $_) -PathType Leaf
    })
    if ($targets.Count -eq 0) {
        return
    }

    Write-Host "  [进度] 正在单遍校验 Claude.exe 完整性标记..." -ForegroundColor DarkGray
    [void](Initialize-ClaudeZhFastEngine)
    $offsets = [ClaudeZh.ExeIntegrityScanner]::FindHashOffsets($exePath, [string[]]$targets)
    $cacheMap = @{}
    for ($i = 0; $i -lt $targets.Count; $i++) {
        $asarName = $targets[$i]
        $hashOffset = [int64]$offsets[$i]
        if (($hashOffset + 64) -gt $exeInfo.Length) {
            throw "Claude.exe $asarName integrity marker has invalid bounds."
        }
        $cacheMap[$asarName] = $hashOffset
    }
    $script:ClaudeExeIntegrityCache = @{
        ExePath = $exePath
        ExeLength = [int64]$exeInfo.Length
        Offsets = $cacheMap
    }
}


function Merge-LocaleJson {
    param([string]$TargetJson, [string]$OverrideJson)

    [void](Initialize-ClaudeZhFastEngine)
    $merged = [ClaudeZh.LocaleMerger]::Merge($TargetJson, $OverrideJson)
    return [pscustomobject]@{
        Changed = $merged.Changed
        Json = $merged.Json
    }
}

function Merge-LocaleOverride {
    param(
        [Parameter(Mandatory = $true)][string]$I18nDirectory,
        [Parameter(Mandatory = $true)][string]$Lang
    )

    # Claude 4.29+ 的主进程菜单和前端 i18n 都固定按 en-US 加载词库（渲染进程约 1 秒后
    # 还会把 locale 写回 en-US），只放 zh-CN.json 不会被选中。这里把所选中文词库合并
    # 覆盖进 en-US.json，才能覆盖那些只存在于词库、JS 里没有字面量的条目。
    $targetPath = Join-Path $I18nDirectory "en-US.json"
    $overridePath = Join-Path $I18nDirectory "$Lang.json"
    if (-not (Test-Path -LiteralPath $targetPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $overridePath -PathType Leaf)) {
        return 0
    }

    try {
        $merged = Merge-LocaleJson ([IO.File]::ReadAllText($targetPath, [Text.Encoding]::UTF8)) ([IO.File]::ReadAllText($overridePath, [Text.Encoding]::UTF8))
    }
    catch {
        Write-Host "  [提示] 词库不是有效 JSON，跳过中英合并: $($_.Exception.Message)" -ForegroundColor DarkYellow
        return 0
    }

    if ($merged.Changed -gt 0) {
        [IO.File]::WriteAllText($targetPath, $merged.Json, (New-Object System.Text.UTF8Encoding($false)))
    }
    return $merged.Changed
}

function Install-FrameShellLocale {
    param(
        [string]$ResourcesPath,
        [string]$FrontendPackPath,
        [string]$Lang
    )

    $htmlPath = Join-Path $ResourcesPath "ion-dist\frame-shell.html"
    $fsDir = Join-Path $ResourcesPath "ion-dist\i18n\frame-shell"
    if (-not (Test-Path -LiteralPath $htmlPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $fsDir -PathType Container)) {
        return $false
    }
    if (-not $FrontendPackPath -or -not (Test-Path -LiteralPath $FrontendPackPath -PathType Leaf)) {
        return $false
    }

    # 优先挑选官方非中文切片作为键集参考，确保二次重跑基准稳定。
    $refFile = $null
    foreach ($pref in @("en-US.json", "de-DE.json", "fr-FR.json", "ja-JP.json")) {
        $cand = Join-Path $fsDir $pref
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            $refFile = $cand
            break
        }
    }
    if (-not $refFile) {
        $allJson = @(Get-ChildItem -LiteralPath $fsDir -Filter "*.json" -File | Sort-Object Name)
        $nonZh = @($allJson | Where-Object { -not $_.Name.StartsWith("zh-", [StringComparison]::OrdinalIgnoreCase) })
        if ($nonZh.Count -gt 0) { $refFile = $nonZh[0].FullName }
        elseif ($allJson.Count -gt 0) { $refFile = $allJson[0].FullName }
    }
    if (-not $refFile) {
        return $false
    }

    [void](Initialize-ClaudeZhFastEngine)
    $refText = [IO.File]::ReadAllText($refFile, [Text.Encoding]::UTF8)
    $frontendText = [IO.File]::ReadAllText($FrontendPackPath, [Text.Encoding]::UTF8)
    $enUsPath = Join-Path $ResourcesPath "ion-dist\i18n\en-US.json"
    $enUsFallback = if (Test-Path -LiteralPath $enUsPath -PathType Leaf) {
        [IO.File]::ReadAllText($enUsPath, [Text.Encoding]::UTF8)
    } else {
        $null
    }

    $totalKeys = 0
    $translatedKeys = 0
    $refIsEnglish = [string]::Equals([IO.Path]::GetFileName($refFile), "en-US.json", [StringComparison]::OrdinalIgnoreCase)
    $sliceJson = [ClaudeZh.ZeroDiskAsarEngine]::BuildFrameShellCatalogJson(
        $refText, $frontendText, $Lang, $enUsFallback, $refIsEnglish, [ref]$totalKeys, [ref]$translatedKeys)
    $sliceBytes = $Utf8NoBom.GetBytes($sliceJson)
    $hash8 = [ClaudeZh.ZeroDiskAsarEngine]::ComputeShortSha256Hex($sliceBytes)

    $targetSlicePath = Join-Path $fsDir "$Lang.json"
    $writeSlice = $true
    if (Test-Path -LiteralPath $targetSlicePath -PathType Leaf) {
        $existingText = [IO.File]::ReadAllText($targetSlicePath, [Text.Encoding]::UTF8)
        if ([string]::Equals($existingText, $sliceJson, [StringComparison]::Ordinal)) {
            $writeSlice = $false
        }
    }
    if ($writeSlice) {
        [IO.File]::WriteAllBytes($targetSlicePath, $sliceBytes)
    }

    $origHtml = [IO.File]::ReadAllText($htmlPath, [Text.Encoding]::UTF8)
    $patchedHtml = [ClaudeZh.ZeroDiskAsarEngine]::PatchFrameShellHtml($origHtml, $Lang, $hash8)
    if (-not [string]::Equals($origHtml, $patchedHtml, [StringComparison]::Ordinal)) {
        Backup-ModifiedFile $ResourcesPath $htmlPath
        [IO.File]::WriteAllText($htmlPath, $patchedHtml, $Utf8NoBom)
    }

    # Directory 模式下同步根目录 frame-shell.files.json 中被改写脚本的 SHA-256 哈希
    $fsFilesManifest = Join-Path $ResourcesPath "ion-dist\frame-shell.files.json"
    if (Test-Path -LiteralPath $fsFilesManifest -PathType Leaf) {
        $origManBytes = [IO.File]::ReadAllBytes($fsFilesManifest)
        $manObj = [ClaudeZh.FastJson]::Parse([Text.Encoding]::UTF8.GetString($origManBytes))
        if ($manObj -is [ClaudeZh.JsonObject]) {
            $fileMap = New-Object 'System.Collections.Generic.Dictionary[string,byte[]]' ([StringComparer]::Ordinal)
            for ($mi = 0; $mi -lt $manObj.Keys.Count; $mi++) {
                $rk = [string]$manObj.Keys[$mi]
                $rel = if ($rk.StartsWith("/")) { $rk.Substring(1) } else { $rk }
                $diskFile = Join-Path (Join-Path $ResourcesPath "ion-dist") ($rel -replace '/', '\')
                if (Test-Path -LiteralPath $diskFile -PathType Leaf) {
                    $fileMap[$rel] = [IO.File]::ReadAllBytes($diskFile)
                }
            }
            $rehashed = 0
            $newManBytes = [ClaudeZh.ZeroDiskAsarEngine]::SyncFrameShellFilesManifestBytes($origManBytes, $fileMap, [ref]$rehashed)
            if ($rehashed -gt 0) {
                Backup-ModifiedFile $ResourcesPath $fsFilesManifest
                [IO.File]::WriteAllBytes($fsFilesManifest, $newManBytes)
                Write-Host "  已同步 Directory 模式 frame-shell.files.json（重算 $rehashed 个文件哈希）" -ForegroundColor Green
            }
        }
    }

    Write-Host "  installed ion-dist/i18n/frame-shell/$Lang.json（$translatedKeys/$totalKeys 条已翻译）" -ForegroundColor Green
    return $true
}

function Patch-DesktopShellLocale {
    param(
        [string]$ResourcesPath,
        [string]$Lang,
        [switch]$DeferIntegritySync,
        [string]$FrontendPackPath = "",
        [string]$FrameTypesPackPath = ""
    )

    $script:LastDesktopShellChanged = 0

    # Claude 4.29+ 的主进程界面（原生菜单栏、任务栏右键菜单）只从 app.asar 内的
    # resources/i18n 词库取文案；app.asar 含 unpacked / executable / 共享偏移条目，
    # 解包重打包会破坏主进程，因此这里单遍无损差量改写头部与 payload。
    $asarPath = Join-Path $ResourcesPath "app.asar"
    if (-not (Test-Path -LiteralPath $asarPath -PathType Leaf)) {
        Write-Host "  [提示] 未找到 app.asar，跳过主进程菜单汉化。" -ForegroundColor DarkYellow
        return
    }

    $desktopPack = Join-Path $ResourcesPath "$Lang.json"
    if (-not (Test-Path -LiteralPath $desktopPack -PathType Leaf)) {
        Write-Host "  [提示] 未找到桌面词库 $Lang.json，跳过主进程菜单汉化。" -ForegroundColor DarkYellow
        return
    }

    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $projectResDir = Join-Path (Split-Path -Parent $scriptDir) "resources"
    if (-not $FrontendPackPath) {
        $candidateFront = Join-Path $projectResDir "frontend-$Lang.json"
        if (Test-Path -LiteralPath $candidateFront -PathType Leaf) {
            $FrontendPackPath = $candidateFront
        }
    }
    if (-not $FrameTypesPackPath) {
        $candidateFrameTypes = Join-Path $projectResDir "frame-types-$Lang.json"
        if (Test-Path -LiteralPath $candidateFrameTypes -PathType Leaf) {
            $FrameTypesPackPath = $candidateFrameTypes
        }
    }
    $enUsFallback = $null
    $dirEnUsPath = Join-Path $ResourcesPath "ion-dist\i18n\en-US.json"
    if (Test-Path -LiteralPath $dirEnUsPath -PathType Leaf) {
        $enUsFallback = [IO.File]::ReadAllText($dirEnUsPath, [Text.Encoding]::UTF8)
    }

    $basePath = "resources/i18n/en-US.json"
    [void](Initialize-ClaudeZhFastEngine)
    $plan = [ClaudeZh.ZeroDiskAsarEngine]::PrepareDesktopShellPatch($asarPath, $desktopPack, $Lang, $FrontendPackPath, $enUsFallback, $FrameTypesPackPath)
    if ($plan.Skipped) {
        if ($plan.SkipReason -eq "missing_base") {
            Write-Host "  [提示] app.asar 内未找到 $basePath，当前版本可能不读取壳层词库，跳过主进程菜单汉化。" -ForegroundColor DarkYellow
        }
        else {
            Write-Host "  [提示] 词库不是有效 JSON，跳过主进程菜单汉化: $($plan.SkipError)" -ForegroundColor DarkYellow
        }
        return
    }

    $changed = 0
    if ($plan.NeedsWrite) {
        Backup-ModifiedFile $ResourcesPath $asarPath
        $res = [ClaudeZh.ZeroDiskAsarEngine]::CommitDesktopShellPatch($plan, $AsarIntegrityBlockSize)
        if ($res.SkippedEnUsMerge) {
            Write-Host "  19.x 主进程原生直启模式：保留 app.asar/$basePath 原始英文" -ForegroundColor Green
        }
        elseif ($res.MergedCount -gt 0) {
            $changed = $res.MergedCount
            Write-Host "  app.asar 已把 $Lang 词库覆盖进 $basePath（$changed 条）" -ForegroundColor Green
        }
        else {
            Write-Host "  app.asar 的 $basePath 已是最新中文词库" -ForegroundColor Green
        }
        if ($res.AddedLocale -or $res.UpdatedLocale) {
            Write-Host "  app.asar 已同步主进程词库 resources/i18n/$Lang.json" -ForegroundColor Green
            $changed = $changed + 1
        }
        if ($res.MainProcessActivationPatches -gt 0) {
            Write-Host "  app.asar 已完成 19.x 主进程语言激活补丁（$($res.MainProcessActivationPatches) 处：门控白名单/引导兜底/系统语言表）" -ForegroundColor Green
            $changed = $changed + $res.MainProcessActivationPatches
        }
        if ($res.MainProcessStaticPatches -gt 0) {
            Write-Host "  app.asar 已汉化主进程纯静态安全标题（$($res.MainProcessStaticPatches) 处）" -ForegroundColor Green
            $changed = $changed + $res.MainProcessStaticPatches
        }
        if ($res.NativeConsentPatches -gt 0) {
            Write-Host "  app.asar 已汉化原生授权弹窗与文件预览窗静态文案（$($res.NativeConsentPatches) 个文件）" -ForegroundColor Green
            $changed = $changed + $res.NativeConsentPatches
        }
        if ($res.FrameShellInstalled) {
            Write-Host "  app.asar 已补入框架壳层切片 resources/frame/shell/i18n/frame-shell/$Lang.json（$($res.FrameShellTranslatedKeys)/$($res.FrameShellTotalKeys) 条已翻译）" -ForegroundColor Green
            $changed = $changed + 1
        }
        if ($res.FrameTypesPatchedCount -gt 0) {
            Write-Host "  app.asar 已注入制品编辑器切片（$($res.FrameTypesPatchedCount) 套编辑器，$($res.FrameTypesTranslatedKeys)/$($res.FrameTypesTotalKeys) 条已翻译）" -ForegroundColor Green
            $changed = $changed + $res.FrameTypesPatchedCount
        }
        Write-InstallElapsed "单遍差量更新 app.asar"
    }
    else {
        Write-Host "  app.asar 已是最新中文状态，无需重写" -ForegroundColor Green
    }

    $script:LastDesktopShellChanged = $changed
    if ($changed -gt 0 -and -not $DeferIntegritySync) {
        # app.asar 头部变了，Claude.exe 内嵌的 ASAR 头哈希必须同步，否则应用校验失败。
        Sync-ClaudeExeAsarIntegrity $ResourcesPath
    }
}


function Sync-ClaudeExeAsarIntegrity {
    param([string]$ResourcesPath)

    $exePath = Get-ClaudeExePathFromResources $ResourcesPath
    $targets = @(@("app.asar", "ion-dist.asar") | Where-Object {
        Test-Path -LiteralPath (Join-Path $ResourcesPath $_) -PathType Leaf
    })
    if ($targets.Count -eq 0) {
        return
    }

    [void](Initialize-ClaudeZhFastEngine)
    $exeInfo = Get-Item -LiteralPath $exePath
    Write-Host "  [进度] 正在同步 Claude.exe ($(Format-ByteSize $exeInfo.Length)) ASAR 完整性哈希..." -ForegroundColor DarkGray

    # 优先复用 Assert-ClaudeExeIntegrityMarkers 缓存的偏移并定点复验；未命中缓存时一次性单遍扫描补齐。
    $resolvedOffsets = @{}
    $needScan = New-Object System.Collections.Generic.List[string]
    $cacheValid = ($null -ne $script:ClaudeExeIntegrityCache) -and
        ([string]::Equals([string]$script:ClaudeExeIntegrityCache.ExePath, $exePath, [StringComparison]::OrdinalIgnoreCase)) -and
        ([int64]$script:ClaudeExeIntegrityCache.ExeLength -eq [int64]$exeInfo.Length)

    foreach ($asarName in $targets) {
        if ($cacheValid -and $script:ClaudeExeIntegrityCache.Offsets.ContainsKey($asarName)) {
            $cachedOffset = [int64]$script:ClaudeExeIntegrityCache.Offsets[$asarName]
            if ([ClaudeZh.ExeIntegrityScanner]::VerifyCachedOffset($exePath, $cachedOffset, $asarName)) {
                $resolvedOffsets[$asarName] = $cachedOffset
                continue
            }
        }
        $needScan.Add($asarName)
    }

    if ($needScan.Count -gt 0) {
        $scanned = [ClaudeZh.ExeIntegrityScanner]::FindHashOffsets($exePath, $needScan.ToArray())
        for ($i = 0; $i -lt $needScan.Count; $i++) {
            $resolvedOffsets[$needScan[$i]] = [int64]$scanned[$i]
        }
        $script:ClaudeExeIntegrityCache = @{
            ExePath = $exePath
            ExeLength = [int64]$exeInfo.Length
            Offsets = $resolvedOffsets.Clone()
        }
    }

    # 先只读检查需要改写的目标，若任一目标需要更新再先备份后定点写回，避免 Copy-Item 共享冲突。
    $pendingWrites = New-Object System.Collections.Generic.List[object]
    $readStream = [System.IO.File]::Open($exePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        foreach ($asarName in $targets) {
            $asarPath = Join-Path $ResourcesPath $asarName
            $headerHash = Get-AsarHeaderHash $asarPath
            $hashOffset = [int64]$resolvedOffsets[$asarName]
            if (($hashOffset + 64) -gt $exeInfo.Length) {
                throw "Claude.exe $asarName integrity marker has invalid bounds."
            }
            $hashBytes = [byte[]]::new(64)
            $readStream.Seek($hashOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
            if ($readStream.Read($hashBytes, 0, $hashBytes.Length) -ne $hashBytes.Length) {
                throw "Claude.exe $asarName integrity marker has invalid bounds."
            }
            $currentHash = [System.Text.Encoding]::ASCII.GetString($hashBytes)
            if ($currentHash -eq $headerHash) {
                Write-Host "  Claude.exe $asarName integrity already matches" -ForegroundColor Green
                continue
            }
            if ($currentHash -notmatch '^[0-9a-fA-F]{64}$') {
                throw "Claude.exe $asarName integrity value is not a SHA256 hex string."
            }
            $pendingWrites.Add([pscustomobject]@{
                AsarName = $asarName
                HashOffset = $hashOffset
                CurrentHash = $currentHash
                HeaderHash = $headerHash
            })
        }
    }
    finally {
        $readStream.Dispose()
    }

    if ($pendingWrites.Count -eq 0) {
        return
    }

    Backup-AppFile $ResourcesPath $exePath
    $writeStream = [System.IO.File]::Open($exePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
    try {
        foreach ($item in $pendingWrites) {
            Write-Host "  [进度] 正在定点写回 Claude.exe 中 $($item.AsarName) 的完整性哈希（64 bytes）..." -ForegroundColor DarkGray
            $newHashBytes = [System.Text.Encoding]::ASCII.GetBytes($item.HeaderHash)
            $writeStream.Seek([int64]$item.HashOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
            $writeStream.Write($newHashBytes, 0, $newHashBytes.Length)
            Write-Host "  updated Claude.exe $($item.AsarName) integrity: $($item.CurrentHash) -> $($item.HeaderHash)" -ForegroundColor Green
        }
    }
    finally {
        $writeStream.Dispose()
    }
    Write-InstallElapsed "同步 Claude.exe 完整性哈希"
}

function Find-GoPclntabOffset {
    param(
        [byte[]]$Bytes,
        [string]$Latin1Text,
        [bool]$IsArm64,
        [uint64]$ExpectedTextStart
    )

    $quantum = if ($IsArm64) { 4 } else { 1 }
    $magicBytes = [byte[]](0xF1, 0xFF, 0xFF, 0xFF, 0x00, 0x00, $quantum, 0x08)
    $magic = [System.Text.Encoding]::GetEncoding(28591).GetString($magicBytes)
    $searchFrom = 0
    while ($true) {
        $i = $Latin1Text.IndexOf($magic, $searchFrom, [System.StringComparison]::Ordinal)
        if ($i -lt 0) { return -1 }
        $nfunc = [BitConverter]::ToUInt64($Bytes, $i + 8)
        $textStart = [BitConverter]::ToUInt64($Bytes, $i + 24)
        $pclnOff = [BitConverter]::ToUInt64($Bytes, $i + 64)
        $functabEnd = [uint64]$i + $pclnOff + $nfunc * 8 + 8
        if ($nfunc -gt 0 -and $nfunc -lt 500000 -and
            $textStart -eq $ExpectedTextStart -and
            $pclnOff -gt 0 -and
            $functabEnd -lt [uint64]$Bytes.Length) {
            return $i
        }
        $searchFrom = $i + 1
    }
}

function Resolve-GoFuncEntry {
    param(
        [byte[]]$Bytes,
        [string]$Latin1Text,
        [int64]$FunctabStart,
        [int64]$FunctabEnd,
        [string]$NameTab,
        [string]$FuncName,
        [switch]$Suffix,
        [uint32]$TextVSize
    )

    # 收集候选 nameOff。funcnametab 允许复用后缀，因此后缀匹配时既把命中位置
    # 本身当作 nameOff，也把它所在完整名字的起点当作候选。
    $enc = [System.Text.Encoding]::GetEncoding(28591)
    $candidates = New-Object System.Collections.Generic.List[int]
    $from = 0
    while ($true) {
        $i = $NameTab.IndexOf($FuncName + [char]0, $from, [System.StringComparison]::Ordinal)
        if ($i -lt 0) { break }
        if ($Suffix) {
            $prev = if ($i -gt 0) { $NameTab.LastIndexOf([char]0, $i - 1) } else { -1 }
            $candidates.Add($prev + 1)
        }
        $candidates.Add($i)
        $from = $i + 1
    }

    # functab 条目形如 [entryoff][funcoff]，funcoff 指向 _func，其 nameOff 正是候选值。
    # 用「entryoff + funcoff」双字模式回查表位置，把 nameOff 唯一地映射到 entryoff。
    $entries = @{}
    foreach ($nameOff in $candidates) {
        $namePat = $enc.GetString([BitConverter]::GetBytes([int32]$nameOff))
        $searchFrom = $FunctabStart
        while ($true) {
            $x = $Latin1Text.IndexOf($namePat, [int]$searchFrom, [System.StringComparison]::Ordinal)
            if ($x -lt 0 -or $x -ge ($Latin1Text.Length - 4)) { break }
            if ($x -ge ($FunctabStart + 4)) {
                $fdStart = [int64]($x - 4)
                $entryoff = [BitConverter]::ToUInt32($Bytes, $fdStart)
                $funcoff = [int64]($fdStart - $FunctabStart)
                if ([uint64]$entryoff -lt [uint64]$TextVSize -and $funcoff -ge 0) {
                    $pairBytes = New-Object byte[] 8
                    [BitConverter]::GetBytes([uint32]$entryoff).CopyTo($pairBytes, 0)
                    [BitConverter]::GetBytes([uint32]$funcoff).CopyTo($pairBytes, 4)
                    $pairPat = $enc.GetString($pairBytes)
                    $pairIdx = $Latin1Text.IndexOf($pairPat, [int]$FunctabStart, [System.StringComparison]::Ordinal)
                    if ($pairIdx -ge $FunctabStart -and $pairIdx -lt $FunctabEnd -and
                        ((($pairIdx - $FunctabStart) % 8) -eq 0)) {
                        $entries[[uint32]$entryoff] = [int64](($pairIdx - $FunctabStart) / 8)
                    }
                }
            }
            $searchFrom = $x + 1
        }
    }

    if ($entries.Count -eq 0) { return $null }
    $entry = [uint32]($entries.Keys | Sort-Object | Select-Object -First 1)
    return @($entry, [int64]$entries[$entry])
}

function Patch-CoworkService {
    param(
        [string]$ResourcesPath,
        [string]$Version = "",
        [switch]$ScanOnly
    )

    $svcPath = Join-Path $ResourcesPath "cowork-svc.exe"
    if (-not (Test-Path -LiteralPath $svcPath)) {
        return @("未找到 cowork-svc.exe，跳过")
    }

    $bytes = [System.IO.File]::ReadAllBytes($svcPath)
    $latin1 = [System.Text.Encoding]::GetEncoding(28591)
    # 若备份集中已有原始副本则优先使用，保证重复安装时仍能唯一定位原始指令
    $backupRoot = Join-Path $ResourcesPath ".zh-cn-backups"
    $backupFile = Get-ChildItem -Path $backupRoot -Recurse -Filter "cowork-svc.exe" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($backupFile) {
        $originalBytes = [System.IO.File]::ReadAllBytes($backupFile.FullName)
    } else {
        $originalBytes = $bytes
    }
    $originalLatin1Text = $latin1.GetString($originalBytes)

    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        return @("[警告] cowork-svc.exe 不是有效的 PE 文件，跳过。")
    }

    $peOff = [BitConverter]::ToUInt32($bytes, 0x3C)
    if ($peOff -lt 0 -or ($peOff + 24) -gt $bytes.Length) {
        return @("[警告] PE 头部偏移无效，跳过。")
    }

    $machine = [BitConverter]::ToUInt16($bytes, $peOff + 4)
    $isArm64 = ($machine -eq 0xAA64)
    $isX64 = ($machine -eq 0x8664)
    if (-not ($isArm64 -or $isX64)) {
        return @("[警告] 无法识别架构 (machine=0x$($machine.ToString('X4')))，跳过。")
    }

    $numSections = [BitConverter]::ToUInt16($bytes, $peOff + 6)
    $optSize = [BitConverter]::ToUInt16($bytes, $peOff + 20)
    $optOff = $peOff + 24
    $optMagic = [BitConverter]::ToUInt16($bytes, $optOff)
    $imageBase = if ($optMagic -eq 0x20B) {
        [BitConverter]::ToUInt64($bytes, $optOff + 24)
    } else {
        [BitConverter]::ToUInt32($bytes, $optOff + 28)
    }

    $textVAddr = [uint32]0
    $textRAddr = [uint32]0
    $textVSize = [uint32]0
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $peOff + 24 + $optSize + $i * 40
        if (($s + 40) -gt $bytes.Length) { break }
        $name = [System.Text.Encoding]::ASCII.GetString($bytes, $s, 8).TrimEnd([char]0)
        if ($name -eq ".text") {
            $textVSize = [BitConverter]::ToUInt32($bytes, $s + 8)
            $textVAddr = [BitConverter]::ToUInt32($bytes, $s + 12)
            $textRAddr = [BitConverter]::ToUInt32($bytes, $s + 20)
            break
        }
    }
    if ($textRAddr -eq 0) {
        return @("[警告] 未找到 .text 节区，跳过。")
    }

    $expectedTextStart = [uint64]$imageBase + [uint64]$textVAddr
    $pt = Find-GoPclntabOffset -Bytes $originalBytes -Latin1Text $originalLatin1Text -IsArm64 $isArm64 -ExpectedTextStart $expectedTextStart
    if ($pt -lt 0) {
        return @("[警告] 未找到 Go pclntab 符号表，跳过。")
    }

    $nfunc = [BitConverter]::ToUInt64($originalBytes, $pt + 8)
    $funcnameOff = [BitConverter]::ToUInt64($originalBytes, $pt + 32)
    $pclnOff = [BitConverter]::ToUInt64($originalBytes, $pt + 64)

    $nameTabStart = [int64]($pt + $funcnameOff)
    $nameTabEnd = [int64]($pt + $pclnOff)
    if ($nameTabEnd -gt $bytes.Length) { $nameTabEnd = $bytes.Length }
    $nameTab = $originalLatin1Text.Substring($nameTabStart, [int]($nameTabEnd - $nameTabStart))

    $functabStart = [int64]($pt + $pclnOff)
    $functabEnd = [int64]($functabStart + $nfunc * 8)
    # Go 的 functab entryoff 是相对 textStart 的偏移，不是 RVA
    $textEndEntry = [uint32]$textVSize

    $resolved = @{}
    foreach ($funcName in @("main.runService", "main.isWindowsService")) {
        $r = Resolve-GoFuncEntry -Bytes $originalBytes -Latin1Text $originalLatin1Text `
            -FunctabStart $functabStart -FunctabEnd $functabEnd -NameTab $nameTab `
            -FuncName $funcName -TextVSize $textEndEntry
        if ($null -eq $r) {
            return @("[警告] 未能唯一定位 $funcName，跳过。")
        }
        $resolved[$funcName] = $r
    }

    $runEntry = [uint32]$resolved["main.runService"][0]
    $runIdx = [int64]$resolved["main.runService"][1]
    $wsEntry = [uint32]$resolved["main.isWindowsService"][0]
    if (($runIdx + 1) -lt $nfunc) {
        $runEnd = [BitConverter]::ToUInt32($originalBytes, $functabStart + ($runIdx + 1) * 8)
    } else {
        $runEnd = [uint32]$textEndEntry
    }

    $runStartFile = [int64]($runEntry + $textRAddr)
    $runEndFile = [int64]($runEnd + $textRAddr)

    $sites = @()
    if ($isArm64) {
        for ($f = $runStartFile; ($f + 4) -le $runEndFile; $f += 4) {
            $w = [BitConverter]::ToUInt32($originalBytes, $f)
            if ((($w -shr 26) -band 0x3F) -ne 0x25) { continue }  # BL: 100101b
            $imm = $w -band 0x03FFFFFF
            if ($imm -ge 0x02000000) { $imm -= 0x04000000 }
            $insnEntry = [int64]($f - $textRAddr)
            if (($insnEntry + $imm * 4) -eq [int64]$wsEntry) { $sites += $f }
        }
    } else {
        for ($f = $runStartFile; ($f + 5) -le $runEndFile; $f++) {
            if ($originalBytes[$f] -ne 0xE8) { continue }
            $rel = [BitConverter]::ToInt32($originalBytes, $f + 1)
            $insnEntry = [int64]($f - $textRAddr)
            if (($insnEntry + 5 + $rel) -eq [int64]$wsEntry) { $sites += $f }
        }
    }

    $archLabel = if ($isArm64) { "ARM64" } else { "x64" }
    if ($sites.Count -ne 1) {
        return @("[警告] 在 runService 中找到 $($sites.Count) 处 isWindowsService 调用 (预期 1 处)，跳过。")
    }

    # 语义校验：isWindowsService() 的返回值就是「是否启用客户端签名校验」的开关，
    # 它紧接着被作为第 2 个参数传给 (*Server).InitSignatureVerification。若该调用
    # 不存在，说明二进制布局已变化，此时不应凭符号名猜测补丁点。
    $initR = Resolve-GoFuncEntry -Bytes $originalBytes -Latin1Text $originalLatin1Text `
        -FunctabStart $functabStart -FunctabEnd $functabEnd -NameTab $nameTab `
        -FuncName "InitSignatureVerification" -Suffix -TextVSize $textEndEntry
    if ($null -eq $initR) {
        return @("[警告] 未找到 InitSignatureVerification，无法校验补丁点语义，跳过。")
    }
    $initEntry = [uint64]$initR[0]
    $site = $sites[0]
    $hasInitCall = $false
    $scanEnd = [Math]::Min($site + 64, $runEndFile)
    for ($f = $site + 4; $f -lt $scanEnd; $f++) {
        if ($isArm64) {
            if ((($f - $site) % 4) -ne 0) { continue }
            $w = [BitConverter]::ToUInt32($originalBytes, $f)
            if ((($w -shr 26) -band 0x3F) -ne 0x25) { continue }
            $imm = $w -band 0x03FFFFFF
            if ($imm -ge 0x02000000) { $imm -= 0x04000000 }
            if ([uint64]([int64]($f - $textRAddr) + $imm * 4) -eq $initEntry) { $hasInitCall = $true; break }
        } else {
            if ($originalBytes[$f] -ne 0xE8) { continue }
            $rel = [BitConverter]::ToInt32($originalBytes, $f + 1)
            if ([uint64]([int64]($f - $textRAddr) + 5 + $rel) -eq $initEntry) { $hasInitCall = $true; break }
        }
    }
    if (-not $hasInitCall) {
        return @("[警告] 补丁点后未跟随 InitSignatureVerification 调用，布局已变化，跳过。")
    }

    $patch = if ($isArm64) { [byte[]](0x00, 0x00, 0x80, 0x52) } else { [byte[]](0x31, 0xC0, 0x90, 0x90, 0x90) }

    # 检查当前状态是否已是补丁
    $alreadyPatched = $true
    for ($k = 0; $k -lt $patch.Length; $k++) {
        if ($bytes[$site + $k] -ne $patch[$k]) { $alreadyPatched = $false; break }
    }
    if ($alreadyPatched) {
        return @("cowork-svc.exe ($archLabel) 已处于补丁状态，无需重复处理")
    }

    if ($ScanOnly) {
        return @("[ScanOnly] 定位成功 ($archLabel): runService@0x$($runEntry.ToString('X8')) isWindowsService@0x$($wsEntry.ToString('X8')) callSite=0x$($site.ToString('X'))")
    }

    # 备份原始文件
    $backupDir = Join-Path $backupRoot "init-backup"
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    $backupFileTarget = Join-Path $backupDir "cowork-svc.exe"
    if (-not (Test-Path -LiteralPath $backupFileTarget)) {
        Copy-Item -LiteralPath $svcPath -Destination $backupFileTarget -Force
    }

    # 写入补丁
    $stream = [System.IO.File]::Open($svcPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite)
    try {
        $stream.Seek($site, [System.IO.SeekOrigin]::Begin) | Out-Null
        $stream.Write($patch, 0, $patch.Length)
    } finally {
        $stream.Dispose()
    }

    return @("✓ cowork-svc.exe ($archLabel) 签名校验分支已修补 (callSite=0x$($site.ToString('X')))")
}



function Get-FrontendJsFilesContaining {
    param(
        [string]$AssetsDir,
        [string[]]$Needles
    )

    $jsFiles = @(Get-ChildItem (Join-Path $AssetsDir "*.js") -File -ErrorAction SilentlyContinue)
    if ($jsFiles.Count -eq 0) {
        Write-Host "  [提示] 目录中没有前端 JS 文件: $AssetsDir" -ForegroundColor DarkYellow
        return @()
    }

    $patterns = @($Needles | Where-Object { $_ })
    $keep = 0
    foreach ($needle in $patterns) {
        $keep = [Math]::Max($keep, $needle.Length - 1)
    }
    $matched = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    $buffer = [char[]]::new(1024 * 1024)
    foreach ($file in $jsFiles) {
        # 跨文件复用 2MB 字符缓冲，彻底避免在 7,500+ 文件循环内反复分配大对象堆垃圾。
        $reader = [System.IO.StreamReader]::new($file.FullName, [System.Text.Encoding]::UTF8)
        try {
            $carry = ""
            while (($read = $reader.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $chunk = $carry + [string]::new($buffer, 0, $read)
                foreach ($needle in $patterns) {
                    if ($chunk.Contains($needle)) {
                        $matched.Add($file)
                        $read = -1
                        break
                    }
                }
                if ($read -lt 0) {
                    break
                }
                $carry = if ($chunk.Length -gt $keep) { $chunk.Substring($chunk.Length - $keep) } else { $chunk }
            }
        }
        finally {
            $reader.Dispose()
        }
    }

    Write-Host "  located $($matched.Count)/$($jsFiles.Count) frontend JS files containing target text" -ForegroundColor DarkGray
    return @($matched)
}

function Resolve-FrontendAssetsDir {
    param([string]$ResourcesPath)

    # 已知布局（Claude 2.x 至 2.31226.1）：ion-dist\assets\v1
    $known = Join-Path $ResourcesPath "ion-dist\assets\v1"
    if (Test-Path (Join-Path $known "*.js")) {
        return $known
    }

    # 兼容未来版本的目录改名/层级变化：在 ion-dist 下递归（限深 3 层）找含 JS
    # bundle 的目录，优先带 index-*.js 的目录，并用语言白名单锚点确认是前端主
    # bundle，避免误选 worker 等辅助 JS 目录。
    $ionDist = Join-Path $ResourcesPath "ion-dist"
    if (-not (Test-Path $ionDist)) {
        return $null
    }

    $probeNeedle = '"en-US","de-DE","fr-FR","ko-KR","ja-JP"'
    $candidateDirs = @(Get-ChildItem $ionDist -Directory -Recurse -Depth 3 -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "*.js") } |
        Sort-Object @{ Expression = { Test-Path (Join-Path $_.FullName "index-*.js") }; Descending = $true })
    foreach ($dir in $candidateDirs) {
        $matched = @(Get-FrontendJsFilesContaining $dir.FullName @($probeNeedle))
        if ($matched.Count -gt 0) {
            return $dir.FullName
        }
    }

    # 锚点扫不到时退而求其次：主 bundle 目录几乎必含 index-*.js
    foreach ($dir in $candidateDirs) {
        if (Test-Path (Join-Path $dir.FullName "index-*.js")) {
            return $dir.FullName
        }
    }

    return $null
}

function Register-Language {
    param(
        [string]$ResourcesPath,
        [string]$Lang
    )

    $assetsDir = Resolve-FrontendAssetsDir $ResourcesPath
    if (-not $assetsDir) {
        throw "未找到前端 JS bundle（在 $ResourcesPath\ion-dist 下未定位到前端主 bundle）。Claude 前端目录结构可能已变化，请带上安装日志反馈。"
    }
    $jsFiles = @(Get-FrontendJsFilesContaining $assetsDir @('"en-US","de-DE","fr-FR","ko-KR","ja-JP"'))
    if ($jsFiles.Count -eq 0) {
        throw "未能注册中文语言：前端 bundle ($assetsDir) 中找不到语言白名单锚点，Claude 前端格式可能已经变化。"
    }

    $regex = [System.Text.RegularExpressions.Regex]::new($LanguageListPattern)
    $replacement = "$BaseLanguageList,`"$Lang`"]"
    $changed = 0
    $already = 0
    foreach ($file in $jsFiles) {
        $text = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
        if (-not $regex.IsMatch($text)) {
            continue
        }

        # Claude 2.9939.2 起同一 bundle 内有多份语言白名单（导航语言解析与语言可用性
        # 校验各一份），必须全部补上；正则会吞掉已存在的 zh 项，整体替换是幂等的。
        $updated = $regex.Replace($text, $replacement)
        if ($updated -eq $text) {
            Write-Host "  $Lang already registered: $($file.Name)" -ForegroundColor Green
            $already += 1
            continue
        }

        Backup-ModifiedFile $ResourcesPath $file.FullName
        [System.IO.File]::WriteAllText($file.FullName, $updated, $Utf8NoBom)
        Write-Host "  patched language whitelist for ${Lang}: $($file.Name)" -ForegroundColor Green
        $changed += 1
    }

    if (($changed + $already) -eq 0) {
        throw "未能注册中文语言，Claude 前端 bundle 格式可能已经变化。"
    }

    # 同步修补入口页 ion-dist\index.html（2 处语言白名单 + <meta name="i18n-catalogs"> 哈希索引）
    $indexHtmlPath = Join-Path $ResourcesPath "ion-dist\index.html"
    if (Test-Path -LiteralPath $indexHtmlPath -PathType Leaf) {
        [void](Initialize-ClaudeZhFastEngine)
        $baseFile = Join-Path $ResourcesPath "ion-dist\i18n\$Lang.json"
        $dynFile = Join-Path $ResourcesPath "ion-dist\i18n\dynamic\$Lang.json"
        $baseHash12 = if (Test-Path -LiteralPath $baseFile -PathType Leaf) {
            [ClaudeZh.ZeroDiskAsarEngine]::ComputeShortSha256Hex12([IO.File]::ReadAllBytes($baseFile))
        } else { $null }
        $dynHash12 = if (Test-Path -LiteralPath $dynFile -PathType Leaf) {
            [ClaudeZh.ZeroDiskAsarEngine]::ComputeShortSha256Hex12([IO.File]::ReadAllBytes($dynFile))
        } else { $null }
        $origIndexHtml = [IO.File]::ReadAllText($indexHtmlPath, [Text.Encoding]::UTF8)
        $wlChg = 0
        $catChg = $false
        $patchedIndexHtml = [ClaudeZh.ZeroDiskAsarEngine]::PatchIndexHtmlI18n(
            $origIndexHtml, $Lang, $BaseLanguageList, $LanguageListPattern,
            $baseHash12, $dynHash12, [ref]$wlChg, [ref]$catChg)
        if ($patchedIndexHtml -cne $origIndexHtml) {
            Backup-ModifiedFile $ResourcesPath $indexHtmlPath
            [IO.File]::WriteAllText($indexHtmlPath, $patchedIndexHtml, $Utf8NoBom)
            Write-Host "  已同步入口页 index.html 语言白名单（$wlChg 处）与 i18n-catalogs 索引" -ForegroundColor Green
        }
    }

    # 顺带汉化独立壳层页纯静态标题（frame-connect.html / frame-manage.html）
    foreach ($shName in @("frame-connect.html", "frame-manage.html")) {
        $shPath = Join-Path (Join-Path $ResourcesPath "ion-dist") $shName
        if (Test-Path -LiteralPath $shPath -PathType Leaf) {
            [void](Initialize-ClaudeZhFastEngine)
            $origSh = [IO.File]::ReadAllText($shPath, [Text.Encoding]::UTF8)
            $patchedSh = [ClaudeZh.ZeroDiskAsarEngine]::PatchIonStandaloneHtmlTitle($shName, $origSh, $Lang)
            if ($patchedSh -cne $origSh) {
                Backup-ModifiedFile $ResourcesPath $shPath
                [IO.File]::WriteAllText($shPath, $patchedSh, $Utf8NoBom)
            }
        }
    }
}

function Patch-LanguageDisplayNames {
    param([string]$ResourcesPath)

    $assetsDir = Resolve-FrontendAssetsDir $ResourcesPath
    $marker = "__claudeZhLabelPatch"
    if (-not $assetsDir) {
        Write-Host "  [提示] 未定位到前端 JS bundle，跳过语言显示名补丁。" -ForegroundColor DarkYellow
        return
    }
    $jsFiles = @(Get-FrontendJsFilesContaining $assetsDir @("Intl.DisplayNames", $marker))
    $patch = ';(()=>{const e=Intl.DisplayNames&&Intl.DisplayNames.prototype;if(!e||e.__claudeZhLabelPatch)return;const n=e.of;e.of=function(e){const t=String(e);return t==="zh-CN"?"简体中文":t==="zh-HK"?"繁體中文（香港）":t==="zh-TW"?"繁體中文（台灣）":n.call(this,e)},Object.defineProperty(e,"__claudeZhLabelPatch",{value:!0})})();'
    $patchedFiles = 0
    foreach ($file in $jsFiles) {
        $text = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
        if ($text.Contains($marker)) {
            Write-Host "  language display names already patched: $($file.Name)" -ForegroundColor Green
            continue
        }

        Backup-ModifiedFile $ResourcesPath $file.FullName
        [System.IO.File]::WriteAllText($file.FullName, ($text + $patch), $Utf8NoBom)
        Write-Host "  patched language display names: $($file.Name)" -ForegroundColor Green
        $patchedFiles += 1
    }

    # 19.x 静态语言显示名表（cv 11 语核心表与 Yr 45 语扩展表）幂等注入中文名称
    [void](Initialize-ClaudeZhFastEngine)
    $staticFiles = @(Get-FrontendJsFilesContaining $assetsDir @("Indonesian (Indonesia)", "Chinese (Traditional)"))
    $staticPatched = 0
    foreach ($file in $staticFiles) {
        $text = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
        $matched = $false
        $changed = $false
        $updated = [ClaudeZh.ZeroDiskAsarEngine]::PatchStaticLocaleTables($text, [ref]$matched, [ref]$changed)
        if ($matched -and $changed) {
            Backup-ModifiedFile $ResourcesPath $file.FullName
            [System.IO.File]::WriteAllText($file.FullName, $updated, $Utf8NoBom)
            Write-Host "  已注入静态语言名表（cv/Yr）: $($file.Name)" -ForegroundColor Green
            $staticPatched += 1
        }
    }

    if ($patchedFiles -eq 0 -and $staticPatched -eq 0) {
        Write-Host "  no language display name changes needed" -ForegroundColor Green
    }
}

function Unregister-Language {
    param([string]$ResourcesPath)

    $assetsDir = Resolve-FrontendAssetsDir $ResourcesPath
    if (-not $assetsDir) {
        # Claude 已被卸载或前端目录无法定位时安静跳过, 不阻断卸载流程
        Write-Host "  [提示] 未定位到前端 JS bundle($ResourcesPath\ion-dist)，跳过语言注销。" -ForegroundColor DarkYellow
        return
    }
    # 只移除补丁追加到白名单的中文项，保留原生语言对象键和其他语言列表。
    $jsFiles = @(Get-FrontendJsFilesContaining $assetsDir @('"en-US","de-DE","fr-FR","ko-KR","ja-JP"'))
    $regex = [System.Text.RegularExpressions.Regex]::new($LanguageListPattern)
    foreach ($file in $jsFiles) {
        $text = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
        $updated = $regex.Replace($text, "$BaseLanguageList]")
        if ($updated -cne $text) {
            [System.IO.File]::WriteAllText($file.FullName, $updated, $Utf8NoBom)
            Write-Host "  removed language whitelist entries: $($file.Name)" -ForegroundColor Green
        }
    }

    $indexHtmlPath = Join-Path $ResourcesPath "ion-dist\index.html"
    if (Test-Path -LiteralPath $indexHtmlPath -PathType Leaf) {
        [void](Initialize-ClaudeZhFastEngine)
        $origHtml = [IO.File]::ReadAllText($indexHtmlPath, [Text.Encoding]::UTF8)
        $cleanHtml = [ClaudeZh.ZeroDiskAsarEngine]::UnpatchIndexHtmlI18n($origHtml, $BaseLanguageList, $LanguageListPattern)
        if ($cleanHtml -cne $origHtml) {
            [IO.File]::WriteAllText($indexHtmlPath, $cleanHtml, $Utf8NoBom)
            Write-Host "  removed index.html language whitelist and i18n-catalogs entries" -ForegroundColor Green
        }
    }
}

function Get-FrontendHardcodedReplacements {
    param([string]$Language)

    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $projectDir = Split-Path -Parent $scriptDir
    $path = Join-Path $projectDir "resources\frontend-hardcoded-$Language.json"
    Require-File $path

    [void](Initialize-ClaudeZhFastEngine)
    return [ClaudeZh.AhoCorasickPatcher]::LoadSortedPairsFromJsonFile($path)
}

function Test-PlainUiTextReplacement {
    param([string]$Source)

    if ($Source.Contains("`n")) {
        return $false
    }
    foreach ($marker in @('"', '\', '=', ';', '=>')) {
        if ($Source.Contains($marker)) {
            return $false
        }
    }
    return $true
}

function Test-StructuralJsReplacement {
    param([string]$Source)

    # Lowercase single words (hours, tokens, matches...) are object keys or enum
    # values in the bundled JS, not visible text; they are translated by the DOM layer only.
    # Structural literal skip list: high-risk words used as icon names, key modifiers,
    # event suffixes, or core identifiers (#193, #204, #205, #206).
    $structuralLiterals = @(
        '"Search"', 'Search',
        '"Add"', 'Add',
        '"Copy"', 'Copy',
        '"Check"', 'Check',
        '"Tasks"', 'Tasks',
        '"Settings"', 'Settings',
        '"Command"', 'Command',
        '"Cancel"', 'Cancel',
        '"Sort"', 'Sort',
        '"Voice"', 'Voice',
        '"Default"', 'Default',
        '"Arguments"', 'Arguments',
        '"Normal"', 'Normal',
        '"All"', 'All',
        '"Application"', 'Application',
        '"Medium"', 'Medium',
        '"Motion"', 'Motion',
        '"Thinking"', 'Thinking',
        '"Verbose"', 'Verbose'
    )
    return ($Source -cmatch '^[a-z][A-Za-z0-9_]*$') -or ($structuralLiterals -contains $Source)
}

function Test-StructuralJsLiteralContext {
    param(
        [string]$Text,
        [int]$LiteralStart
    )

    # Protects not only the direct KEY:"X" form but also the minified shapes that
    # pass icon/enum names as values: destructure defaults (icon:i="Add"), ternary
    # branches (icon:d?"Check":"Copy", icon:f?"Add":void 0, icon:e.length===0?"A":"B",
    # nested chains), nullish coalescing (icon:f??"Add") and destructure alias defaults
    # (icon:c}=e;h=c===void 0?"Add":c, #204). Translating those strings breaks the
    # icon-name lookup and renders empty button glyphs (#193).
    $prefixStart = [Math]::Max(0, $LiteralStart - 160)
    $prefix = $Text.Substring($prefixStart, $LiteralStart - $prefixStart)
    $aliasPattern = '(?<![A-Za-z0-9_$-])[\w$-]*[Ii]con(?:Name)?\s*:\s*(?<alias>[A-Za-z0-9_$]+)\b.*?(?:=\s*\k<alias>\s*===\s*void 0\s*\?\s*|=\s*\k<alias>\s*!==\s*void 0\s*\?\s*\k<alias>\s*:\s*|(?<![A-Za-z0-9_$-])\k<alias>\s*\?\?\s*)$'
    if ([System.Text.RegularExpressions.Regex]::IsMatch($prefix, $aliasPattern)) {
        return $true
    }
    $shortPrefix = if ($prefix.Length -gt 96) { $prefix.Substring($prefix.Length - 96) } else { $prefix }
    return [System.Text.RegularExpressions.Regex]::IsMatch(
        $shortPrefix,
        '(?<![A-Za-z0-9_$-])(?:as|component|displayName|glyph|[\w$-]*[Ii]con(?:Name)?|name|role|type)\s*[:=]\s*(?:(?:(?:(?:[^?:"''`,;{}]|"[^"]{0,60}"|''[^'']{0,60}''|`[^`]{0,60}`){1,120}?)\?\??\s*(?:"[^"]{0,80}"|''[^'']{0,80}''|`[^`]{0,80}`)\s*:\s*)*)(?:(?:(?:[^?:"''`,;{}]|"[^"]{0,60}"|''[^'']{0,60}''|`[^`]{0,60}`){1,120}?)(?:\?\??)?\s*)?(?:=\s*)?$'
    )
}

function Replace-FrontendHardcodedText {
    param(
        [string]$Text,
        [string]$Source,
        [string]$Target
    )

    if (Test-StructuralJsReplacement $Source) {
        return @{ Text = $Text; Count = 0 }
    }

    if (-not (Test-PlainUiTextReplacement $Source)) {
        $occurrences = 0
        $index = $Text.IndexOf($Source, [System.StringComparison]::Ordinal)
        while ($index -ge 0) {
            $occurrences += 1
            $index = $Text.IndexOf($Source, $index + $Source.Length, [System.StringComparison]::Ordinal)
        }
        if ($occurrences -gt 0) {
            $Text = $Text.Replace($Source, $Target)
        }
        return @{ Text = $Text; Count = $occurrences }
    }

    if (-not $Text.Contains($Source)) {
        return @{ Text = $Text; Count = 0 }
    }

    $pattern = '(?<quote>["''`])' + [System.Text.RegularExpressions.Regex]::Escape($Source) + '\k<quote>'
    $script:__frontendReplacementCount = 0
    $patched = [System.Text.RegularExpressions.Regex]::Replace(
        $Text,
        $pattern,
        {
            param($match)
            if (Test-StructuralJsLiteralContext $Text $match.Index) {
                return $match.Value
            }
            $script:__frontendReplacementCount += 1
            $quote = $match.Groups["quote"].Value
            return "$quote$Target$quote"
        }
    )
    $count = $script:__frontendReplacementCount
    $script:__frontendReplacementCount = 0
    return @{ Text = $patched; Count = $count }
}












function Patch-HardcodedFrontendStrings {
    param(
        [string]$ResourcesPath,
        [string]$Language
    )

    $assetsDir = Resolve-FrontendAssetsDir $ResourcesPath
    if (-not $assetsDir) {
        throw "未找到前端 JS bundle: $(Join-Path $ResourcesPath 'ion-dist')"
    }
    $jsFiles = @(Get-ChildItem (Join-Path $assetsDir "*.js") -File -ErrorAction SilentlyContinue)

    $replacements = Get-FrontendHardcodedReplacements $Language

    $patchedFiles = 0
    $patchedStrings = 0

    $patcherReady = $false
    try {
        [void](Initialize-ClaudeZhFastEngine)
        $patcherReady = $true
    } catch {
        Write-Host "  native scan helper unavailable ($($_.Exception.Message)); using single-threaded fallback" -ForegroundColor DarkYellow
    }

    if ($patcherReady) {
        $ruleSet = [ClaudeZh.AhoCorasickPatcher]::BuildRuleSetFromPairs($replacements)
        Write-Host "  scanning frontend JS for hardcoded strings: $($jsFiles.Count) files, $($ruleSet.RuleCount) replacement rules" -ForegroundColor DarkGray
        $filePaths = [string[]]@($jsFiles | ForEach-Object { $_.FullName })
        $outputContents = [string[]]::new($filePaths.Count)
        $workers = [Math]::Max(1, [Math]::Min([Environment]::ProcessorCount, 12))
        $counts = [ClaudeZh.AhoCorasickPatcher]::PatchFiles($filePaths, $ruleSet, $workers, $outputContents)
        for ($i = 0; $i -lt $filePaths.Count; $i++) {
            if ($null -ne $outputContents[$i]) {
                Backup-ModifiedFile $ResourcesPath $filePaths[$i]
                [System.IO.File]::WriteAllText($filePaths[$i], $outputContents[$i], $Utf8NoBom)
                $patchedFiles += 1
                $patchedStrings += $counts[$i]
                Write-Host "  patched: $([System.IO.Path]::GetFileName($filePaths[$i])) ($($counts[$i]) replacements)" -ForegroundColor DarkGray
            }
        }
    } else {
        Write-Host "  scanning frontend JS for hardcoded strings: $($jsFiles.Count) files, $($replacements.Count) replacement rules" -ForegroundColor DarkGray
        foreach ($file in $jsFiles) {
            $text = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
            $patched = $text
            $count = 0
            foreach ($pair in $replacements) {
                $source = [string]$pair[0]
                $target = [string]$pair[1]
                if ((Test-StructuralJsReplacement $source) -or (-not $patched.Contains($source))) {
                    continue
                }
                $result = Replace-FrontendHardcodedText $patched $source $target
                if ($result["Count"] -gt 0) {
                    $patched = $result["Text"]
                    $count += $result["Count"]
                }
            }
            if ($patched -ne $text) {
                Backup-ModifiedFile $ResourcesPath $file.FullName
                [System.IO.File]::WriteAllText($file.FullName, $patched, $Utf8NoBom)
                $patchedFiles += 1
                $patchedStrings += $count
                Write-Host "  patched file: $($file.Name) ($count replacements)" -ForegroundColor DarkGray
            }
        }
    }

    Write-Host "  patched hardcoded frontend strings: $patchedStrings replacements in $patchedFiles files" -ForegroundColor Green
    Write-InstallElapsed "替换前端硬编码文本"
}







function Get-SlashCommandGlossConfig {
    param([string]$Language)

    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
    $resources = Join-Path (Split-Path -Parent $scriptDir) 'resources'
    $profile = Get-Content -LiteralPath (Join-Path $resources 'slash-command-menu-patch.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $catalogs = Get-Content -LiteralPath (Join-Path $resources 'slash-command-glosses.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $languageProperty = $catalogs.PSObject.Properties[$Language]
    if ($null -eq $languageProperty) { throw "Unsupported slash command gloss language: $Language" }
    $labels = $languageProperty.Value
    if (@($labels.PSObject.Properties).Count -eq 0) { throw 'Empty slash command gloss catalog' }
    foreach ($property in $labels.PSObject.Properties) {
        if ($property.Name -cnotmatch '^[a-z][a-z0-9-]*$' -or $property.Value -isnot [string] -or -not $property.Value.Trim()) {
            throw 'Invalid slash command gloss catalog'
        }
    }
    return @{ Profile = $profile; Labels = $labels }
}

function Get-SlashAnchorSpecs {
    param($Profile)

    $specs = New-Object System.Collections.Generic.List[object]
    $primaryRep = [string]$Profile.replacement
    if ($Profile.PSObject.Properties['anchor_pattern'] -and $Profile.anchor_pattern) {
        $ap = [string]$Profile.anchor_pattern
        $app = if ($Profile.PSObject.Properties['already_patched_pattern'] -and $Profile.already_patched_pattern) {
            [string]$Profile.already_patched_pattern
        } else {
            $idx = $ap.IndexOf('children:', [StringComparison]::Ordinal)
            if ($idx -ge 0) { $ap.Substring(0, $idx) + 'children:\[' + $ap.Substring($idx + 9) } else { $ap }
        }
        $specs.Add([pscustomobject]@{
            anchor_pattern = $ap
            already_patched_pattern = $app
            replacement = $primaryRep
        })
    }
    if ($Profile.PSObject.Properties['fallback_anchors'] -and $Profile.fallback_anchors) {
        foreach ($fb in @($Profile.fallback_anchors)) {
            if ($null -eq $fb -or -not $fb.PSObject.Properties['anchor_pattern'] -or -not $fb.anchor_pattern) { continue }
            $ap = [string]$fb.anchor_pattern
            $app = if ($fb.PSObject.Properties['already_patched_pattern'] -and $fb.already_patched_pattern) {
                [string]$fb.already_patched_pattern
            } else {
                $idx = $ap.IndexOf('children:', [StringComparison]::Ordinal)
                if ($idx -ge 0) { $ap.Substring(0, $idx) + 'children:\[' + $ap.Substring($idx + 9) } else { $ap }
            }
            $rep = if ($fb.PSObject.Properties['replacement'] -and $fb.replacement) { [string]$fb.replacement } else { $primaryRep }
            $specs.Add([pscustomobject]@{
                anchor_pattern = $ap
                already_patched_pattern = $app
                replacement = $rep
            })
        }
    }
    return $specs
}

function Get-SlashGlossReplacement {
    param($Match, $ReplacementTemplate, [switch]$Patched)

    $original = $Match.Value.Substring($Match.Value.IndexOf(':') + 1).TrimStart()
    if ($Patched) { $original = $original.Substring(1).TrimStart() }
    $values = @{ '__ORIGINAL__' = $original; '__ITEM__' = $Match.Groups[3].Value; '__JSX__' = $Match.Groups[1].Value }
    return [regex]::Replace([string]$ReplacementTemplate, '__ORIGINAL__|__ITEM__|__JSX__', { param($token) $values[$token.Value] })
}

function Convert-SlashCommandMenuText {
    param([string]$Text, $Profile, $Labels)

    if (-not [regex]::IsMatch($Text, $Profile.module_pattern)) {
        throw 'SlashCommandMenuPopupBody export not found'
    }
    $specs = Get-SlashAnchorSpecs $Profile
    if ($specs.Count -eq 0) {
        throw 'Expected exactly one slash menu label anchor'
    }
    $keys = [string[]]@($Labels.PSObject.Properties.Name)
    [array]::Sort($keys, [StringComparer]::Ordinal)
    $orderedLabels = [ordered]@{}
    foreach ($key in $keys) { $orderedLabels[$key] = $Labels.PSObject.Properties[$key].Value }
    $encoded = ConvertTo-Json -InputObject $orderedLabels -Compress -Depth 3
    $encoded = $encoded.Replace([string][char]0x2028, ([string][char]92 + 'u2028')).Replace([string][char]0x2029, ([string][char]92 + 'u2029'))
    $marker = [string]$Profile.marker
    $suffix = "`n" + $marker + $Profile.suffix.Replace('__LABELS__', $encoded)
    if ($Text.Contains($marker)) {
        $separator = "`n" + $marker
        if (([regex]::Matches($Text, [regex]::Escape($marker))).Count -ne 1 -or -not $Text.Contains($separator)) {
            throw 'Ambiguous slash command gloss marker'
        }
        $index = $Text.IndexOf($separator, [StringComparison]::Ordinal)
        $body = $Text.Substring(0, $index)
        $tail = $Text.Substring($index + $separator.Length)
        $parts = $Profile.suffix -split '__LABELS__', 2
        $left = $parts[0]
        $right = $parts[1]
        if (-not $tail.StartsWith($left, [StringComparison]::Ordinal) -or -not $tail.EndsWith($right, [StringComparison]::Ordinal)) {
            throw 'Unrecognized existing slash command helper'
        }
        $previous = $tail.Substring($left.Length, $tail.Length - $left.Length - $right.Length) | ConvertFrom-Json
        $rowMatched = $false
        $hadMismatch = $false
        foreach ($spec in $specs) {
            $anchors = [regex]::Matches($body, $spec.already_patched_pattern)
            if ($anchors.Count -eq 0) { continue }
            if ($anchors.Count -gt 1) { throw 'Existing slash menu row is missing or ambiguous' }
            $replacement = Get-SlashGlossReplacement $anchors[0] $spec.replacement -Patched
            $start = $anchors[0].Index
            if ($body.Length -ge $start + $replacement.Length -and $body.Substring($start, $replacement.Length) -ceq $replacement) {
                $rowMatched = $true
                break
            }
            $hadMismatch = $true
        }
        if (-not $rowMatched) {
            if ($hadMismatch) { throw 'Existing slash menu row does not match the patch' }
            throw 'Existing slash menu row is missing or ambiguous'
        }
        $same = @($previous.PSObject.Properties).Count -eq $keys.Count
        foreach ($key in $keys) {
            $property = $previous.PSObject.Properties[$key]
            if ($null -eq $property -or $property.Name -cne $key -or $property.Value -cne $orderedLabels[$key]) { $same = $false }
        }
        if ($same) { return @{ Text = $Text; Status = 'already' } }
        return @{ Text = $body + $suffix; Status = 'updated' }
    }
    if ($Text.Contains('__claudeZhSlashGloss') -or $Text.Contains('__claudeZhSlashLabels')) {
        throw 'Slash command helper name already exists'
    }
    $matchedAnchor = $null
    $matchedSpec = $null
    foreach ($spec in $specs) {
        $anchors = [regex]::Matches($Text, $spec.anchor_pattern)
        if ($anchors.Count -eq 0) { continue }
        if ($anchors.Count -gt 1) { throw 'Expected exactly one slash menu label anchor' }
        $matchedAnchor = $anchors[0]
        $matchedSpec = $spec
        break
    }
    if ($null -eq $matchedAnchor -or $null -eq $matchedSpec) { throw 'Expected exactly one slash menu label anchor' }
    if (-not [regex]::IsMatch($Text, [regex]::Escape($matchedAnchor.Groups[3].Value) + '\.type\s*===\s*"skill"')) {
        throw 'Slash menu skill row not found'
    }
    $replacement = Get-SlashGlossReplacement $matchedAnchor $matchedSpec.replacement
    $updated = $Text.Substring(0, $matchedAnchor.Index) + $replacement + $Text.Substring($matchedAnchor.Index + $matchedAnchor.Length)
    return @{ Text = $updated + $suffix; Status = 'updated' }
}

function Patch-SlashCommandMenu {
    param([string]$ResourcesPath, [string]$Language)

    $assetsDir = Resolve-FrontendAssetsDir $ResourcesPath
    if (-not $assetsDir) {
        Write-Host '  [WARNING] Slash command gloss skipped: frontend assets not found' -ForegroundColor DarkYellow
        return
    }
    $config = Get-SlashCommandGlossConfig $Language
    $candidates = @(
        foreach ($file in (Get-ChildItem (Join-Path $assetsDir '*.js') -File)) {
            $text = [IO.File]::ReadAllText($file.FullName, [Text.Encoding]::UTF8)
            if ($text.Contains('SlashCommandMenuPopupBody') -and [regex]::IsMatch($text, $config.Profile.module_pattern)) { @{ File = $file; Text = $text } }
        }
    )
    if ($candidates.Count -ne 1) {
        Write-Host '  [WARNING] Slash command gloss skipped: expected one menu component' -ForegroundColor DarkYellow
        return
    }
    $candidate = $candidates[0]
    try { $result = Convert-SlashCommandMenuText $candidate.Text $config.Profile $config.Labels }
    catch {
        Write-Host "  [WARNING] Slash command gloss skipped: $($_.Exception.Message)" -ForegroundColor DarkYellow
        return
    }
    if ($result.Status -eq 'already') {
        Write-Host "  slash command gloss already installed: $($candidate.File.Name)" -ForegroundColor DarkGray
        return
    }
    Backup-ModifiedFile $ResourcesPath $candidate.File.FullName
    [IO.File]::WriteAllText($candidate.File.FullName, $result.Text, $Utf8NoBom)
    Write-Host "  patched bilingual slash command menu (${Language}): $($candidate.File.Name)" -ForegroundColor Green
}

function Resolve-LocaleRollbackStatePath {
    param(
        [string]$ResourcesPath = "",
        [string]$RollbackStatePath = ""
    )

    if (-not [string]::IsNullOrWhiteSpace($RollbackStatePath)) {
        return $RollbackStatePath
    }
    if (-not [string]::IsNullOrWhiteSpace($ResourcesPath)) {
        return (Join-Path (Get-BackupRoot $ResourcesPath) "locale-rollback-state.json")
    }
    $localRoot = if ($env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA) { $env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA } else { $env:LOCALAPPDATA }
    if (-not [string]::IsNullOrWhiteSpace($localRoot)) {
        return (Join-Path (Join-Path $localRoot "Claude-3p") ".claude-zh-locale-rollback-state.json")
    }
    return $null
}

function Get-CoworkAccountSettingsFiles {
    param([string[]]$UserDataRoots)

    $results = New-Object System.Collections.Generic.List[string]
    foreach ($root in @($UserDataRoots)) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        $sessionsRoot = Join-Path $root "local-agent-mode-sessions"
        if (-not (Test-Path -LiteralPath $sessionsRoot -PathType Container)) { continue }
        # 严格限制 2 层子目录（<accountId>/<orgId>/cowork_account_settings.json），不碰任何其他会话文件
        $lvl1Dirs = @(Get-ChildItem -LiteralPath $sessionsRoot -Directory -ErrorAction SilentlyContinue)
        foreach ($d1 in $lvl1Dirs) {
            $lvl2Dirs = @(Get-ChildItem -LiteralPath $d1.FullName -Directory -ErrorAction SilentlyContinue)
            foreach ($d2 in $lvl2Dirs) {
                $candidate = Join-Path $d2.FullName "cowork_account_settings.json"
                if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                    $results.Add($candidate)
                }
            }
        }
    }
    return @($results)
}

function Write-FastJsonAtomic {
    param(
        [string]$Path,
        [object]$JsonObject
    )

    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $bytes = [ClaudeZh.FastJson]::SerializeToUtf8Bytes($JsonObject, 1024)
    $tmpPath = "$Path.zh-tmp-" + [guid]::NewGuid().ToString("N")
    try {
        [IO.File]::WriteAllBytes($tmpPath, $bytes)
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            Move-Item -LiteralPath $tmpPath -Destination $Path -Force
        }
        else {
            Move-Item -LiteralPath $tmpPath -Destination $Path -Force
        }
    }
    finally {
        if (Test-Path -LiteralPath $tmpPath -PathType Leaf) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Set-ClaudeLocale {
    param(
        [string]$Locale,
        [string]$ResourcesPath = "",
        [string]$RollbackStatePath = ""
    )

    $userDataRoots = @(Get-ClaudeUserDataRoots)
    if ($userDataRoots.Count -eq 0) {
        Write-Host "  [警告] 未找到 Claude 用户配置目录，跳过用户配置。" -ForegroundColor DarkYellow
        return
    }

    [void](Initialize-ClaudeZhFastEngine)

    $statePath = Resolve-LocaleRollbackStatePath -ResourcesPath $ResourcesPath -RollbackStatePath $RollbackStatePath
    $isZhTarget = ($Locale -in @("zh-CN", "zh-TW", "zh-HK"))
    $stateObj = $null
    $entriesObj = $null
    $stateDirty = $false
    if ($isZhTarget -and $statePath) {
        if (Test-Path -LiteralPath $statePath -PathType Leaf) {
            try {
                $parsedState = [ClaudeZh.FastJson]::Parse([IO.File]::ReadAllText($statePath, [Text.Encoding]::UTF8))
                if ($parsedState -is [ClaudeZh.JsonObject]) {
                    $stateObj = $parsedState
                    $entriesObj = $stateObj.GetOrNull("entries")
                }
            } catch { }
        }
        if (-not ($stateObj -is [ClaudeZh.JsonObject])) {
            $stateObj = New-Object ClaudeZh.JsonObject
            $stateObj.Set("version", [long]1)
        }
        if (-not ($entriesObj -is [ClaudeZh.JsonObject])) {
            $entriesObj = New-Object ClaudeZh.JsonObject
            $stateObj.Set("entries", $entriesObj)
        }
    }

    $recordOriginalIfAbsent = {
        param([string]$FilePath, [string]$Kind, [bool]$Existed, [bool]$HadLocale, [string]$OriginalLocale)
        if ($null -eq $entriesObj) { return }
        $key = [IO.Path]::GetFullPath($FilePath)
        # 仅首次记录原始语言基线，二次安装或切语绝不覆盖用户最初的语言值！
        if ($entriesObj.ContainsKey($key)) { return }
        $rec = New-Object ClaudeZh.JsonObject
        $rec.Set("kind", $Kind)
        $rec.Set("existed", $Existed)
        $rec.Set("had_locale", $HadLocale)
        $rec.Set("original_locale", $(if ($HadLocale) { $OriginalLocale } else { $null }))
        $entriesObj.Set($key, $rec)
        $script:LocaleRollbackStateDirtyFlag = $true
    }
    $script:LocaleRollbackStateDirtyFlag = $false

    # 1. 更新所有活跃用户目录的 config.json（完整保留其余全部键）
    foreach ($root in $userDataRoots) {
        $configPath = Join-Path $root "config.json"
        $existed = Test-Path -LiteralPath $configPath -PathType Leaf
        $cfgObj = New-Object ClaudeZh.JsonObject
        if ($existed) {
            try {
                $loaded = [ClaudeZh.FastJson]::Parse([IO.File]::ReadAllText($configPath, [Text.Encoding]::UTF8))
                if ($loaded -is [ClaudeZh.JsonObject]) {
                    $cfgObj = $loaded
                }
                else {
                    throw "JSON root is not an object"
                }
            }
            catch {
                $backup = "$configPath.bak-invalid"
                Copy-Item -LiteralPath $configPath -Destination $backup -Force
                Write-Host "  invalid JSON backed up: $backup" -ForegroundColor DarkYellow
                $cfgObj = New-Object ClaudeZh.JsonObject
            }
        }

        $hadLocale = $cfgObj.ContainsKey("locale")
        $origLocale = if ($hadLocale) { [string]$cfgObj.GetOrNull("locale") } else { $null }
        & $recordOriginalIfAbsent $configPath "config" $existed $hadLocale $origLocale

        if (-not $hadLocale -or -not [string]::Equals($origLocale, $Locale, [StringComparison]::Ordinal)) {
            $cfgObj.Set("locale", $Locale)
            Write-FastJsonAtomic -Path $configPath -JsonObject $cfgObj
            Write-Host "  locale=${Locale}: $configPath" -ForegroundColor Green
        }
        else {
            Write-Host "  locale already ${Locale}: $configPath" -ForegroundColor DarkGray
        }
    }

    # 2. 同步更新 3P 账号设置文件 cowork_account_settings.json 中的 __account_profile.locale
    #    严禁触碰 Local Storage、Cookies、Token 及任何聊天会话文件！
    $accountFiles = @(Get-CoworkAccountSettingsFiles -UserDataRoots $userDataRoots)
    foreach ($acctPath in $accountFiles) {
        try {
            $loadedAcct = [ClaudeZh.FastJson]::Parse([IO.File]::ReadAllText($acctPath, [Text.Encoding]::UTF8))
            if (-not ($loadedAcct -is [ClaudeZh.JsonObject])) { continue }
            $profileObj = $loadedAcct.GetOrNull("__account_profile")
            if (-not ($profileObj -is [ClaudeZh.JsonObject])) {
                $profileObj = New-Object ClaudeZh.JsonObject
                $loadedAcct.Set("__account_profile", $profileObj)
            }
            $hadAcctLocale = $profileObj.ContainsKey("locale")
            $origAcctLocale = if ($hadAcctLocale) { [string]$profileObj.GetOrNull("locale") } else { $null }
            & $recordOriginalIfAbsent $acctPath "cowork_account_settings" $true $hadAcctLocale $origAcctLocale

            if (-not $hadAcctLocale -or -not [string]::Equals($origAcctLocale, $Locale, [StringComparison]::Ordinal)) {
                $profileObj.Set("locale", $Locale)
                Write-FastJsonAtomic -Path $acctPath -JsonObject $loadedAcct
                Write-Host "  __account_profile.locale=${Locale}: $acctPath" -ForegroundColor Green
            }
            else {
                Write-Host "  __account_profile.locale already ${Locale}: $acctPath" -ForegroundColor DarkGray
            }
        }
        catch {
            Write-Host "  [警告] 跳过无法解析的账号语言设置文件: $acctPath ($($_.Exception.Message))" -ForegroundColor DarkYellow
        }
    }

    if ($script:LocaleRollbackStateDirtyFlag -and $statePath -and ($stateObj -is [ClaudeZh.JsonObject])) {
        Write-FastJsonAtomic -Path $statePath -JsonObject $stateObj
        Write-Host "  已保存语言回退基线快照: $statePath" -ForegroundColor DarkGray
    }
}

function Restore-ClaudeLocale {
    param(
        [string]$ResourcesPath = "",
        [string]$RollbackStatePath = ""
    )

    [void](Initialize-ClaudeZhFastEngine)
    $statePath = Resolve-LocaleRollbackStatePath -ResourcesPath $ResourcesPath -RollbackStatePath $RollbackStatePath

    # 优先按安装前保存的 locale-rollback-state.json 逐个精准回退
    if ($statePath -and (Test-Path -LiteralPath $statePath -PathType Leaf)) {
        try {
            $stateObj = [ClaudeZh.FastJson]::Parse([IO.File]::ReadAllText($statePath, [Text.Encoding]::UTF8))
            $entriesObj = if ($stateObj -is [ClaudeZh.JsonObject]) { $stateObj.GetOrNull("entries") } else { $null }
            if ($entriesObj -is [ClaudeZh.JsonObject]) {
                for ($i = 0; $i -lt $entriesObj.Keys.Count; $i++) {
                    $filePath = [string]$entriesObj.Keys[$i]
                    $rec = $entriesObj.Values[$i]
                    if (-not ($rec -is [ClaudeZh.JsonObject])) { continue }
                    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) { continue }

                    $kind = [string]$rec.GetOrNull("kind")
                    $existed = [bool]$rec.GetOrNull("existed")
                    $hadLocale = [bool]$rec.GetOrNull("had_locale")
                    $origLocaleVal = $rec.GetOrNull("original_locale")

                    try {
                        $doc = [ClaudeZh.FastJson]::Parse([IO.File]::ReadAllText($filePath, [Text.Encoding]::UTF8))
                        if (-not ($doc -is [ClaudeZh.JsonObject])) { continue }

                        if ($kind -eq "cowork_account_settings") {
                            $profileObj = $doc.GetOrNull("__account_profile")
                            if ($profileObj -is [ClaudeZh.JsonObject]) {
                                if ($hadLocale -and $null -ne $origLocaleVal) {
                                    $profileObj.Set("locale", [string]$origLocaleVal)
                                }
                                else {
                                    [void]$profileObj.Remove("locale")
                                }
                                Write-FastJsonAtomic -Path $filePath -JsonObject $doc
                                Write-Host "  已精准还原账号语言设置: $filePath" -ForegroundColor Green
                            }
                        }
                        else {
                            if ($hadLocale -and $null -ne $origLocaleVal) {
                                $doc.Set("locale", [string]$origLocaleVal)
                                Write-FastJsonAtomic -Path $filePath -JsonObject $doc
                                Write-Host "  已精准还原配置语言 ($([string]$origLocaleVal)): $filePath" -ForegroundColor Green
                            }
                            else {
                                [void]$doc.Remove("locale")
                                if (-not $existed -and $doc.Count -eq 0) {
                                    Remove-Item -LiteralPath $filePath -Force -ErrorAction SilentlyContinue
                                    Write-Host "  已清理安装前不存在的空配置文件: $filePath" -ForegroundColor Green
                                }
                                else {
                                    Write-FastJsonAtomic -Path $filePath -JsonObject $doc
                                    Write-Host "  已移除安装器新增的 locale 键: $filePath" -ForegroundColor Green
                                }
                            }
                        }
                    }
                    catch {
                        Write-Host "  [警告] 还原语言配置失败: $filePath ($($_.Exception.Message))" -ForegroundColor DarkYellow
                    }
                }
                Remove-Item -LiteralPath $statePath -Force -ErrorAction SilentlyContinue
                return
            }
        }
        catch {
            Write-Host "  [警告] 读取语言回退快照失败，降级为安全中文回退: $($_.Exception.Message)" -ForegroundColor DarkYellow
        }
    }

    # 无快照兜底：仅将值为 zh-CN/zh-TW/zh-HK 的项安全回退为 en-US，绝不误伤官方 1P 的 zh-Hans / zh-Hant！
    $zhSet = @("zh-CN", "zh-TW", "zh-HK")
    $userDataRoots = @(Get-ClaudeUserDataRoots)
    foreach ($root in $userDataRoots) {
        $configPath = Join-Path $root "config.json"
        if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) { continue }
        try {
            $doc = [ClaudeZh.FastJson]::Parse([IO.File]::ReadAllText($configPath, [Text.Encoding]::UTF8))
            if ($doc -is [ClaudeZh.JsonObject]) {
                $cur = [string]$doc.GetOrNull("locale")
                if ($cur -in $zhSet) {
                    $doc.Set("locale", "en-US")
                    Write-FastJsonAtomic -Path $configPath -JsonObject $doc
                    Write-Host "  locale=en-US (安全回退): $configPath" -ForegroundColor Green
                }
            }
        } catch { }
    }
    $accountFiles = @(Get-CoworkAccountSettingsFiles -UserDataRoots $userDataRoots)
    foreach ($acctPath in $accountFiles) {
        try {
            $doc = [ClaudeZh.FastJson]::Parse([IO.File]::ReadAllText($acctPath, [Text.Encoding]::UTF8))
            if ($doc -is [ClaudeZh.JsonObject]) {
                $profileObj = $doc.GetOrNull("__account_profile")
                if ($profileObj -is [ClaudeZh.JsonObject]) {
                    $cur = [string]$profileObj.GetOrNull("locale")
                    if ($cur -in $zhSet) {
                        $profileObj.Set("locale", "en-US")
                        Write-FastJsonAtomic -Path $acctPath -JsonObject $doc
                        Write-Host "  __account_profile.locale=en-US (安全回退): $acctPath" -ForegroundColor Green
                    }
                }
            }
        } catch { }
    }
}

function Get-ThirdPartyConfigLibraryPaths {
    $paths = @()
    $appDataRoots = @()
    $localAppDataRoots = @()
    if ($env:APPDATA) {
        $appDataRoots += $env:APPDATA
    }
    if ($env:CLAUDE_ZH_ORIGINAL_APPDATA) {
        $appDataRoots += $env:CLAUDE_ZH_ORIGINAL_APPDATA
    }
    if ($env:LOCALAPPDATA) {
        $localAppDataRoots += $env:LOCALAPPDATA
    }
    if ($env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA) {
        $localAppDataRoots += $env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA
    }
    if ($env:CLAUDE_ZH_ORIGINAL_USER_PROFILE) {
        $appDataRoots += Join-Path $env:CLAUDE_ZH_ORIGINAL_USER_PROFILE "AppData\Roaming"
        $localAppDataRoots += Join-Path $env:CLAUDE_ZH_ORIGINAL_USER_PROFILE "AppData\Local"
    }

    foreach ($localAppData in @($localAppDataRoots | Select-Object -Unique)) {
        $paths += Join-Path $localAppData "Claude-3p\configLibrary"
    }

    foreach ($localAppData in @($localAppDataRoots | Select-Object -Unique)) {
        $packageRoot = Join-Path $localAppData "Packages"
        $packageDirs = @(Get-ChildItem (Join-Path $packageRoot "*Claude_*") -Directory -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending)
        foreach ($packageDir in $packageDirs) {
            $paths += Join-Path $packageDir.FullName "LocalCache\Roaming\Claude-3p\configLibrary"
        }
    }

    foreach ($appData in @($appDataRoots | Select-Object -Unique)) {
        $paths += Join-Path $appData "Claude-3p\configLibrary"
    }

    return @($paths | Select-Object -Unique)
}

function Get-JsonObjectOrBackup {
    param([string]$Path)

    if (-not (Test-Path $Path -PathType Leaf)) {
        return [pscustomobject]@{}
    }

    try {
        $loaded = Get-Content $Path -Raw | ConvertFrom-Json
        if ($loaded -is [pscustomobject]) {
            return $loaded
        }
        throw "JSON root is not an object."
    }
    catch {
        $backup = "$Path.bak-invalid"
        Copy-Item $Path $backup -Force
        return [pscustomobject]@{}
    }
}

function Save-JsonNoBom {
    param(
        [string]$Path,
        [object]$Value,
        [int]$Depth = 20
    )

    $json = $Value | ConvertTo-Json -Depth $Depth
    [System.IO.File]::WriteAllText($Path, $json, $Utf8NoBom)
}

function Test-ThirdPartyApiConfig {
    param([object]$Config)

    if ($null -eq $Config) {
        return $false
    }

    foreach ($name in @(
        "inferenceGatewayApiKey",
        "inferenceGatewayBaseUrl",
        "inferenceGatewayAuthScheme",
        "inferenceProvider"
    )) {
        if (($Config.PSObject.Properties.Name -contains $name) -and ([string]$Config.$name).Trim()) {
            return $true
        }
    }

    return $false
}

function Add-OrSetJsonProperty {
    param(
        [pscustomobject]$Object,
        [string]$Name,
        [object]$Value
    )

    $Object | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
}

function Ensure-ConfigLibraryEntry {
    param(
        [pscustomobject]$Meta,
        [string]$ConfigId
    )

    Add-OrSetJsonProperty $Meta "appliedId" $ConfigId

    $entries = @()
    if ($Meta.PSObject.Properties.Name -contains "entries" -and $Meta.entries) {
        $entries = @($Meta.entries)
    }

    foreach ($entry in $entries) {
        if ($entry -is [pscustomobject] -and [string]$entry.id -eq $ConfigId) {
            Add-OrSetJsonProperty $Meta "entries" $entries
            return
        }
    }

    $entries += [pscustomobject]@{ id = $ConfigId; name = "Default" }
    Add-OrSetJsonProperty $Meta "entries" $entries
}

function Get-ExistingThirdPartyConfigLibraryPaths {
    $paths = @()
    foreach ($configLibrary in @(Get-ThirdPartyConfigLibraryPaths)) {
        $metaPath = Join-Path $configLibrary "_meta.json"
        if (-not (Test-Path $metaPath -PathType Leaf)) {
            continue
        }

        $meta = Get-JsonObjectOrBackup $metaPath
        $configId = ""
        if ($meta.PSObject.Properties.Name -contains "appliedId") {
            $configId = ([string]$meta.appliedId).Trim()
        }
        if (-not $configId) {
            continue
        }

        $configPath = Join-Path $configLibrary "$configId.json"
        if (Test-Path $configPath -PathType Leaf) {
            $config = Get-JsonObjectOrBackup $configPath
            if (Test-ThirdPartyApiConfig $config) {
                $paths += $configLibrary
            }
        }
    }

    return @($paths | Select-Object -Unique)
}

function Set-ThirdPartyConfigAutoUpdates {
    param([bool]$Enabled)

    $libraryPaths = @(Get-ExistingThirdPartyConfigLibraryPaths)
    if ($libraryPaths.Count -eq 0) {
        return $false
    }

    $updatedCount = 0
    foreach ($configLibrary in $libraryPaths) {
        $metaPath = Join-Path $configLibrary "_meta.json"

        $meta = Get-JsonObjectOrBackup $metaPath
        $configId = ""
        if ($meta.PSObject.Properties.Name -contains "appliedId") {
            $configId = ([string]$meta.appliedId).Trim()
        }

        $configPath = Join-Path $configLibrary "$configId.json"
        $config = Get-JsonObjectOrBackup $configPath
        Add-OrSetJsonProperty $config "disableAutoUpdates" (-not $Enabled)
        Ensure-ConfigLibraryEntry $meta $configId

        New-Item -ItemType Directory -Path $configLibrary -Force | Out-Null
        Save-JsonNoBom $configPath $config
        Save-JsonNoBom $metaPath $meta

        $updatedCount++
    }

    Write-Host "  已更新 Claude-3p 配置库自动更新设置: $updatedCount 个配置" -ForegroundColor DarkGray
    return $true
}

function Get-ClaudePolicyRegistryPath {
    if (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_POLICY_REG_PATH)) {
        return $env:CLAUDE_ZH_POLICY_REG_PATH
    }

    $sid = if (-not [string]::IsNullOrWhiteSpace($OriginalUserSid)) {
        $OriginalUserSid.Trim()
    } else {
        [string]$env:CLAUDE_ZH_ORIGINAL_USER_SID
    }
    if ($sid) {
        $currentSid = ""
        try {
            $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        } catch {}
        if ($currentSid -and [string]::Equals($sid, $currentSid, [StringComparison]::OrdinalIgnoreCase)) {
            return "HKCU:\SOFTWARE\Policies\Claude"
        }
        if (Test-Path "Registry::HKEY_USERS\$sid") {
            return "Registry::HKEY_USERS\$sid\SOFTWARE\Policies\Claude"
        }
    }

    return "HKCU:\SOFTWARE\Policies\Claude"
}

function Get-ClaudeMachinePolicyRegistryPath {
    if (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_POLICY_HKLM_PATH)) {
        return $env:CLAUDE_ZH_POLICY_HKLM_PATH
    }
    return "HKLM:\SOFTWARE\Policies\Claude"
}

function Get-ClaudeAutoUpdatePolicyStatePaths {
    param([string]$ResourcesPath = "")

    if (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_POLICY_STATE_FILE)) {
        return @($env:CLAUDE_ZH_POLICY_STATE_FILE)
    }

    $paths = New-Object System.Collections.Generic.List[string]
    if ($ResourcesPath -and (Test-Path -LiteralPath $ResourcesPath -PathType Container)) {
        $paths.Add((Join-Path (Get-BackupRoot $ResourcesPath) "autoupdate-policy-state.json"))
    }
    $localAppData = if (-not [string]::IsNullOrWhiteSpace($OriginalLocalAppData)) {
        $OriginalLocalAppData
    } elseif (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA)) {
        $env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA
    } elseif (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $env:LOCALAPPDATA
    } else {
        [Environment]::GetFolderPath("LocalApplicationData")
    }
    if ($localAppData) {
        $paths.Add((Join-Path $localAppData "ClaudeDesktop-ZH-CN\autoupdate-policy-state.json"))
    }
    return @($paths)
}

function Get-RegistryCustomValueNames {
    param([string]$RegPath)

    if (-not $RegPath -or -not (Test-Path -LiteralPath $RegPath)) {
        return @()
    }
    try {
        $item = Get-Item -LiteralPath $RegPath -ErrorAction Stop
        return @($item.GetValueNames())
    }
    catch {
        return @()
    }
}

function Get-ClaudeAutoUpdatePolicyStatus {
    $userPath = Get-ClaudePolicyRegistryPath
    $hklmPath = Get-ClaudeMachinePolicyRegistryPath

    $hklmValues = @(Get-RegistryCustomValueNames $hklmPath)
    $hklmHasAny = $hklmValues.Count -gt 0
    $hklmDisabled = $false
    if ($hklmHasAny) {
        try {
            $v = (Get-ItemProperty -LiteralPath $hklmPath -Name "disableAutoUpdates" -ErrorAction Stop).disableAutoUpdates
            $hklmDisabled = ($v -eq 1 -or $v -eq $true -or "$v" -eq "1" -or "$v" -eq "true")
        }
        catch {
        }
    }

    $hkcuDisabled = $false
    if (Test-Path -LiteralPath $userPath) {
        try {
            $v = (Get-ItemProperty -LiteralPath $userPath -Name "disableAutoUpdates" -ErrorAction Stop).disableAutoUpdates
            $hkcuDisabled = ($v -eq 1 -or $v -eq $true -or "$v" -eq "1" -or "$v" -eq "true")
        }
        catch {
        }
    }

    # 按 Claude 源码 Q2() 规则：只要 HKLM\SOFTWARE\Policies\Claude 下存在任意策略值，就会屏蔽所有 HKCU 策略值
    $effectiveDisabled = if ($hklmHasAny) { $hklmDisabled } else { $hkcuDisabled }
    return [ordered]@{
        PolicyPath = $userPath
        MachinePolicyPath = $hklmPath
        HklmHasAny = $hklmHasAny
        HklmDisabled = $hklmDisabled
        HkcuDisabled = $hkcuDisabled
        HklmBlocksHkcu = ($hklmHasAny -and -not $hklmDisabled)
        EffectiveDisabled = $effectiveDisabled
    }
}

function Apply-ClaudeAutoUpdateProtection {
    param(
        [string]$ResourcesPath = "",
        [switch]$KeepAutoUpdates
    )

    $shouldKeep = $KeepAutoUpdates.IsPresent -or ($env:CLAUDE_ZH_KEEP_AUTO_UPDATES -match '^(1|true|TRUE|yes|YES)$')
    if ($shouldKeep) {
        $restored = Restore-ClaudeAutoUpdateProtection -ResourcesPath $ResourcesPath -QuietIfAbsent
        Write-Host "  已按你的选择保留 Claude 官方后台自动更新（注意：官方频繁自动更新可能导致汉化失效或挂起切换）。" -ForegroundColor DarkYellow
        return [ordered]@{ Action = "kept"; RestoredPrevious = ($restored.Action -eq "restored"); EffectiveDisabled = (Get-ClaudeAutoUpdatePolicyStatus).EffectiveDisabled }
    }

    $status = Get-ClaudeAutoUpdatePolicyStatus
    if ($status.HklmDisabled) {
        Write-Host "  系统级策略（HKLM）已禁用 Claude 自动更新，无需重复写入。" -ForegroundColor Green
        return [ordered]@{ Action = "already_hklm"; EffectiveDisabled = $true }
    }
    if ($status.HklmBlocksHkcu) {
        Write-Host "  [提示] 检测到机器级策略 $($status.MachinePolicyPath) 已存在其他配置，官方机制下它会屏蔽当前用户策略。" -ForegroundColor Yellow
        Write-Host "         本工具不擅自改动企业级策略；如需暂停自动更新，请在机器策略中设置 disableAutoUpdates=1。" -ForegroundColor DarkYellow
        return [ordered]@{ Action = "blocked_by_hklm"; EffectiveDisabled = $false }
    }

    $policyPath = $status.PolicyPath
    $statePaths = @(Get-ClaudeAutoUpdatePolicyStatePaths -ResourcesPath $ResourcesPath)
    $existingState = $null
    foreach ($sp in $statePaths) {
        if (Test-Path -LiteralPath $sp -PathType Leaf) {
            try {
                $existingState = Get-Content -LiteralPath $sp -Raw -Encoding UTF8 | ConvertFrom-Json
                break
            } catch {}
        }
    }

    if ($null -eq $existingState) {
        $keyExisted = Test-Path -LiteralPath $policyPath
        $valueExisted = $false
        $prevValue = $null
        $prevKind = "DWord"
        if ($keyExisted) {
            try {
                $regKey = Get-Item -LiteralPath $policyPath -ErrorAction Stop
                $names = @($regKey.GetValueNames())
                if ($names -contains "disableAutoUpdates") {
                    $valueExisted = $true
                    $prevValue = $regKey.GetValue("disableAutoUpdates")
                    $prevKind = [string]$regKey.GetValueKind("disableAutoUpdates")
                }
            } catch {}
        }
        $snapshot = [ordered]@{
            appliedBy = "claude-ag-zh"
            policyPath = $policyPath
            keyExisted = $keyExisted
            valueExisted = $valueExisted
            previousValue = $prevValue
            previousKind = $prevKind
            savedAt = (Get-Date).ToString("o")
        }
        $utf8NoBomEnc = [System.Text.UTF8Encoding]::new($false)
        $snapshotJson = ($snapshot | ConvertTo-Json -Depth 6) + "`n"
        $savedAny = $false
        foreach ($sp in $statePaths) {
            try {
                $dir = Split-Path -Parent $sp
                if ($dir -and -not (Test-Path -LiteralPath $dir)) {
                    New-Item -ItemType Directory -Path $dir -Force | Out-Null
                }
                $tmpSp = "$sp.tmp-" + [guid]::NewGuid().ToString("N")
                [System.IO.File]::WriteAllText($tmpSp, $snapshotJson, $utf8NoBomEnc)
                Move-Item -LiteralPath $tmpSp -Destination $sp -Force
                $savedAny = $true
            }
            catch {
                Write-Host "  [提示] 写入自动更新策略快照失败 ($sp): $($_.Exception.Message)" -ForegroundColor DarkYellow
            }
        }
        if (-not $savedAny) {
            Write-Host "  [警告] 未能保存自动更新策略回退快照，后续卸载时可能需要手动恢复。" -ForegroundColor Yellow
        }
    }

    # 严格遵守官方策略白名单：仅写入唯一官方键 disableAutoUpdates=1 (REG_DWORD)，
    # 绝不在策略键下写入任何非官方标记值，100% 保留用户本地与第三方中转站配置。
    New-Item -Path $policyPath -Force | Out-Null
    New-ItemProperty -Path $policyPath -Name "disableAutoUpdates" -Value 1 -PropertyType DWord -Force | Out-Null

    $verifyVal = (Get-ItemProperty -LiteralPath $policyPath -Name "disableAutoUpdates" -ErrorAction Stop).disableAutoUpdates
    if ($verifyVal -ne 1) {
        throw "写入防偷更策略后回读校验失败: $policyPath\disableAutoUpdates=$verifyVal"
    }

    Write-Host "  已开启防后台偷更保护（写入官方策略 disableAutoUpdates=1，不影响第三方中转与本地配置；卸载恢复官方版时自动还原）" -ForegroundColor Green
    return [ordered]@{ Action = "applied"; PolicyPath = $policyPath; EffectiveDisabled = $true }
}

function Restore-ClaudeAutoUpdateProtection {
    param(
        [string]$ResourcesPath = "",
        [switch]$QuietIfAbsent
    )

    $statePaths = @(Get-ClaudeAutoUpdatePolicyStatePaths -ResourcesPath $ResourcesPath)
    $snapshot = $null
    foreach ($sp in $statePaths) {
        if (Test-Path -LiteralPath $sp -PathType Leaf) {
            try {
                $snapshot = Get-Content -LiteralPath $sp -Raw -Encoding UTF8 | ConvertFrom-Json
                break
            } catch {}
        }
    }

    if ($null -eq $snapshot) {
        if (-not $QuietIfAbsent) {
            Write-Host "  未检测到由本工具写入的自动更新策略快照，保留本机既有策略不变。" -ForegroundColor DarkGray
        }
        return [ordered]@{ Action = "no_snapshot" }
    }

    $policyPath = if ($snapshot.PSObject.Properties["policyPath"] -and -not [string]::IsNullOrWhiteSpace([string]$snapshot.policyPath)) {
        [string]$snapshot.policyPath
    } else {
        Get-ClaudePolicyRegistryPath
    }
    # 单元测试隔离时优先走环境覆盖路径
    if (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_ZH_POLICY_REG_PATH)) {
        $policyPath = $env:CLAUDE_ZH_POLICY_REG_PATH
    }

    if ([bool]$snapshot.valueExisted) {
        $kind = if ($snapshot.PSObject.Properties["previousKind"] -and $snapshot.previousKind) { [string]$snapshot.previousKind } else { "DWord" }
        New-Item -Path $policyPath -Force | Out-Null
        New-ItemProperty -Path $policyPath -Name "disableAutoUpdates" -Value $snapshot.previousValue -PropertyType $kind -Force | Out-Null
        Write-Host "  已将自动更新策略还原为汉化前原值（disableAutoUpdates=$($snapshot.previousValue)）: $policyPath" -ForegroundColor Green
    }
    else {
        if (Test-Path -LiteralPath $policyPath) {
            Remove-ItemProperty -LiteralPath $policyPath -Name "disableAutoUpdates" -ErrorAction SilentlyContinue
            $remainingVals = @(Get-RegistryCustomValueNames $policyPath)
            $remainingSubs = @(Get-ChildItem -LiteralPath $policyPath -ErrorAction SilentlyContinue)
            if (-not [bool]$snapshot.keyExisted -and $remainingVals.Count -eq 0 -and $remainingSubs.Count -eq 0) {
                Remove-Item -LiteralPath $policyPath -Force -ErrorAction SilentlyContinue
            }
        }
        Write-Host "  已移除防后台偷更策略并恢复官方自动更新: $policyPath" -ForegroundColor Green
    }

    foreach ($sp in $statePaths) {
        if (Test-Path -LiteralPath $sp -PathType Leaf) {
            Remove-Item -LiteralPath $sp -Force -ErrorAction SilentlyContinue
        }
    }

    return [ordered]@{ Action = "restored"; PolicyPath = $policyPath }
}

function Set-ClaudeManagedAutoUpdates {
    param([bool]$Enabled)

    if ($Enabled) {
        $r = Restore-ClaudeAutoUpdateProtection -QuietIfAbsent
        if ($r.Action -eq "no_snapshot") {
            $policyPath = Get-ClaudePolicyRegistryPath
            if (Test-Path -LiteralPath $policyPath) {
                Remove-ItemProperty -LiteralPath $policyPath -Name "disableAutoUpdates" -ErrorAction SilentlyContinue
            }
            Write-Host "  已移除 Claude Desktop 自动更新禁用策略: $policyPath" -ForegroundColor DarkGray
        }
    } else {
        [void](Apply-ClaudeAutoUpdateProtection)
    }
}

function Set-ClaudeAutoUpdates {
    param([bool]$Enabled)

    # 统一使用官方原生注册表策略（HKCU\SOFTWARE\Policies\Claude\disableAutoUpdates），
    # 不改写用户的第三方配置库 JSON，同时兼容 1P 官方与 3P 中转双模式。
    Set-ClaudeManagedAutoUpdates $Enabled

    if ($Enabled) {
        Write-Host "允许更新成功" -ForegroundColor Green
    } else {
        Write-Host "禁止更新成功" -ForegroundColor Green
    }
}

function Get-ClaudeAppUserModelId {
    param([string]$ShortcutPath)

    # 优先从原快捷方式字节中提取 AUMID，如 Claude_pzs8sxrjxfjjc!Claude
    if (Test-Path -LiteralPath $ShortcutPath) {
        try {
            $data = [System.IO.File]::ReadAllBytes($ShortcutPath)
            $text = [System.Text.Encoding]::Unicode.GetString($data)
            $match = [regex]::Match($text, '(?:[A-Za-z0-9]+\.)*Claude_[A-Za-z0-9]+![A-Za-z0-9]+')
            if ($match.Success) {
                return $match.Value
            }
        } catch {
        }
    }

    # 回退：从 AppX 包推导 PackageFamilyName + AppId
    try {
        $package = Get-ClaudeAppxPackages | Select-Object -First 1
        if ($package) {
            $manifest = Join-Path $package.InstallLocation "AppxManifest.xml"
            $appId = "Claude"
            if (Test-Path -LiteralPath $manifest) {
                try {
                    $xml = New-Object System.Xml.XmlDocument
                    $xml.Load($manifest)
                    $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
                    $ns.AddNamespace("d", "http://schemas.microsoft.com/appx/manifest/foundation/windows10")
                    $appNode = $xml.SelectSingleNode("//d:Application", $ns)
                    if ($appNode -and $appNode.Id) {
                        $appId = [string]$appNode.Id
                    }
                } catch {
                }
            }
            return "$($package.PackageFamilyName)!$appId"
        }
    } catch {
    }

    return ""
}

function Rebuild-ClaudeDesktopShortcut {
    param(
        [string]$ShortcutPath,
        [string]$ClaudePath
    )

    $aumid = Get-ClaudeAppUserModelId $ShortcutPath
    if (-not $aumid) {
        Write-Host "  [警告] 无法确定 AppUserModelID，跳过快捷方式重建: $ShortcutPath" -ForegroundColor Yellow
        return $false
    }

    $backup = "$ShortcutPath.broken.bak"
    if (-not (Test-Path -LiteralPath $backup)) {
        Copy-Item -LiteralPath $ShortcutPath $backup -Force
        Write-Host "  已备份原快捷方式: $backup" -ForegroundColor DarkGray
    }

    try {
        $iconCandidates = @(
            (Join-Path $ClaudePath "Assets\Square44x44Logo.png"),
            (Join-Path $ClaudePath "Assets\Square150x150Logo.png"),
            (Join-Path $ClaudePath "Assets\icon.png"),
            (Join-Path $ClaudePath "app\claude.exe")
        )
        $iconLocation = ""
        foreach ($candidate in $iconCandidates) {
            if (Test-Path -LiteralPath $candidate) {
                $iconLocation = $candidate
                break
            }
        }

        $ws = New-Object -ComObject WScript.Shell
        $shellShortcut = $ws.CreateShortcut($ShortcutPath)
        $shellShortcut.TargetPath = (Join-Path $env:WINDIR "explorer.exe")
        $shellShortcut.Arguments = "shell:AppsFolder\$aumid"
        $shellShortcut.WorkingDirectory = $env:WINDIR
        $shellShortcut.Description = "Claude Desktop"
        if ($iconLocation) {
            $shellShortcut.IconLocation = $iconLocation
        }
        $shellShortcut.Save()

        Write-Host "  [重建] 快捷方式已按当前版本重建，AUMID: $aumid" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "  [警告] 快捷方式重建失败: $ShortcutPath - $($_.Exception.Message)" -ForegroundColor Yellow
        return $false
    }
}

function Repair-ClaudeDesktopShortcut {
    param([string]$ClaudePath)

    if (-not $ClaudePath) {
        return
    }

    # 从安装路径提取当前 AppX 版本号，如 Claude_1.40609.0.0_x64__pzs8sxrjxfjjc
    $currentVersion = ""
    if ($ClaudePath -match 'Claude_(\d+\.\d+\.\d+\.\d+)_') {
        $currentVersion = $Matches[1]
    }
    if (-not $currentVersion) {
        Write-Host "  [跳过] 无法从安装路径识别版本号: $ClaudePath" -ForegroundColor DarkYellow
        return
    }

    # 查找桌面（用户桌面 + 公共桌面）上的 Claude 快捷方式
    $shortcutPaths = @()
    foreach ($folderName in @("Desktop", "CommonDesktopDirectory")) {
        $folder = [Environment]::GetFolderPath($folderName)
        if ($folder -and (Test-Path -LiteralPath $folder)) {
            $shortcutPaths += @(Get-ChildItem -LiteralPath $folder -Filter "Claude*.lnk" -Force -ErrorAction SilentlyContinue |
                ForEach-Object { $_.FullName })
        }
    }
    $shortcutPaths = @($shortcutPaths | Where-Object { $_ } | Select-Object -Unique)
    if ($shortcutPaths.Count -eq 0) {
        Write-Host "  未找到桌面 Claude 快捷方式，跳过修复。" -ForegroundColor DarkGray
        return
    }

    $needleUtf16 = [System.Text.Encoding]::Unicode.GetBytes("Claude_")
    $needleAscii = [System.Text.Encoding]::ASCII.GetBytes("Claude_")
    $newVersionUtf16 = [System.Text.Encoding]::Unicode.GetBytes($currentVersion)
    $newVersionAscii = [System.Text.Encoding]::ASCII.GetBytes($currentVersion)

    foreach ($shortcutPath in $shortcutPaths) {
        try {
            $data = [System.IO.File]::ReadAllBytes($shortcutPath)
        } catch {
            Write-Host "  [警告] 无法读取快捷方式: $shortcutPath" -ForegroundColor DarkYellow
            continue
        }

        # 第一遍：找出所有版本号，判断是否有不等长（需要整文件重建）
        $needsRebuild = $false
        $versionRefs = [System.Collections.Generic.List[object]]::new()
        foreach ($mode in @('utf16', 'ascii')) {
            $needle = if ($mode -eq 'utf16') { $needleUtf16 } else { $needleAscii }
            foreach ($index in Find-BytePattern $data $needle) {
                $verStart = $index + $needle.Length
                $chars = New-Object System.Collections.Generic.List[char]
                $pos = $verStart
                if ($mode -eq 'utf16') {
                    while (($pos + 1) -lt $data.Length -and $data[$pos + 1] -eq 0 -and
                        ((($data[$pos] -ge 0x30) -and ($data[$pos] -le 0x39)) -or ($data[$pos] -eq 0x2E))) {
                        $chars.Add([char]$data[$pos])
                        $pos += 2
                    }
                } else {
                    while ($pos -lt $data.Length -and
                        ((($data[$pos] -ge 0x30) -and ($data[$pos] -le 0x39)) -or ($data[$pos] -eq 0x2E))) {
                        $chars.Add([char]$data[$pos])
                        $pos += 1
                    }
                }
                $oldVersion = -join $chars
                if (($oldVersion -notmatch '^\d+\.\d+\.\d+\.\d+$') -or ($oldVersion -eq $currentVersion)) {
                    continue
                }
                $versionRefs.Add([pscustomobject]@{
                    Mode = $mode
                    Offset = $verStart
                    OldVersion = $oldVersion
                })
                if ($oldVersion.Length -ne $currentVersion.Length) {
                    $needsRebuild = $true
                }
            }
        }

        if ($versionRefs.Count -eq 0) {
            Write-Host "  快捷方式版本已是最新: $shortcutPath" -ForegroundColor DarkGray
            continue
        }

        # 等长：原地字节替换，保留 .lnk 原始结构
        if (-not $needsRebuild) {
            $repaired = $false
            foreach ($ref in $versionRefs) {
                if ($ref.Mode -eq 'utf16') {
                    [System.Array]::Copy($newVersionUtf16, 0, $data, [int]$ref.Offset, $newVersionUtf16.Length)
                } else {
                    [System.Array]::Copy($newVersionAscii, 0, $data, [int]$ref.Offset, $newVersionAscii.Length)
                }
                Write-Host "  快捷方式版本号: $($ref.OldVersion) -> $currentVersion" -ForegroundColor Green
                $repaired = $true
            }
            if ($repaired) {
                $backup = "$shortcutPath.broken.bak"
                if (-not (Test-Path -LiteralPath $backup)) {
                    Copy-Item -LiteralPath $shortcutPath $backup -Force
                    Write-Host "  已备份原快捷方式: $backup" -ForegroundColor DarkGray
                }
                [System.IO.File]::WriteAllBytes($shortcutPath, $data)
                Write-Host "  已更新快捷方式: $shortcutPath" -ForegroundColor Green
            }
            continue
        }

        # 版本号长度不一致：.lnk 是二进制结构，直接增删字节会破坏文件，改为整文件重建
        Write-Host "  [重建] $shortcutPath 内版本号长度不一致（$($(($versionRefs | ForEach-Object { $_.OldVersion }) -join ', '))），改为按当前版本重建快捷方式..." -ForegroundColor Yellow
        [void](Rebuild-ClaudeDesktopShortcut $shortcutPath $ClaudePath)
    }
}

function Test-ServiceControlAvailable {
    # Get-Service / Stop-Service / Start-Service 只在 Windows 上存在；非 Windows 上的
    # PowerShell 7 没有这些 cmdlet，且 CommandNotFoundException 不受
    # -ErrorAction SilentlyContinue 抑制，因此必须先探测可用性。
    return [bool](Get-Command -Name Get-Service -ErrorAction SilentlyContinue)
}

function Test-IsAdministrator {
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Get-CoworkVMServiceStatus {
    $serviceName = "CoworkVMService"
    $result = [ordered]@{
        Available = $false
        Found = $false
        Status = "Unknown"
        Running = $false
    }
    if (-not (Test-ServiceControlAvailable)) {
        return $result
    }
    $result.Available = $true
    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if (-not $service) {
        $result.Status = "NotFound"
        return $result
    }
    $result.Found = $true
    $result.Status = [string]$service.Status
    # 除 Stopped 外的任何状态（Running / StartPending / ContinuePending / StopPending / PausePending）均视作活跃占用
    $result.Running = ($service.Status -ne "Stopped")
    return $result
}

function Stop-CoworkVMService {
    $serviceName = "CoworkVMService"
    $result = [ordered]@{
        Found = $false
        WasRunning = $false
        Stopped = $true
        AccessDenied = $false
        Error = ""
    }
    if (-not (Test-ServiceControlAvailable)) {
        return $result
    }

    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if (-not $service) {
        return $result
    }

    $result.Found = $true
    if ($service.Status -ne "Stopped") {
        $result.WasRunning = $true
        $result.Stopped = $false
        try {
            Write-Host "  正在停止 $serviceName 服务..." -ForegroundColor DarkGray
            Stop-Service -Name $serviceName -Force -ErrorAction Stop
            $deadline = (Get-Date).AddSeconds(10)
            while ((Get-Date) -lt $deadline) {
                $cur = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
                if (-not $cur -or $cur.Status -eq "Stopped") {
                    $result.Stopped = $true
                    break
                }
                Start-Sleep -Milliseconds 300
            }
            if (-not $result.Stopped) {
                $curFinal = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
                $result.Stopped = (-not $curFinal -or $curFinal.Status -eq "Stopped")
                if (-not $result.Stopped) {
                    $result.Error = "等待 $serviceName 停止超时（当前状态: $($curFinal.Status)）"
                    Write-Host "  [警告] $($result.Error)" -ForegroundColor DarkYellow
                }
            }
        }
        catch {
            $errMsg = [string]$_.Exception.Message
            $result.Error = $errMsg
            $isDenied = ($errMsg -match '拒绝访问|Access is denied|Cannot open|无法打开|权限|UnauthorizedAccess|0x80070005') -or (-not (Test-IsAdministrator))
            $result.AccessDenied = $isDenied
            if ($isDenied) {
                Write-Host "  [警告] 停止 $serviceName 服务失败（需要管理员权限）: $errMsg" -ForegroundColor DarkYellow
            }
            else {
                Write-Host "  [提示] 停止 $serviceName 服务: $errMsg" -ForegroundColor DarkGray
            }
        }
    }
    return $result
}

function Start-CoworkVMService {
    $serviceName = "CoworkVMService"
    if (-not (Test-ServiceControlAvailable)) {
        return
    }

    $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if (-not $service) {
        Write-Host "  [提示] 未找到 $serviceName 服务，跳过。" -ForegroundColor DarkGray
        return
    }

    if ($service.Status -eq "Running") {
        Write-Host "  $serviceName 已在运行" -ForegroundColor Green
        return
    }

    try {
        Start-Service -Name $serviceName -ErrorAction Stop
        Start-Sleep -Seconds 2
        $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        Write-Host "  $serviceName 已启动，当前状态: $($service.Status)" -ForegroundColor Green
    }
    catch {
        Write-Host "  [警告] 启动 $serviceName 失败: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function Get-CCSwitchSkillsDirectory {
    $userProfile = $env:USERPROFILE
    if (-not $userProfile) {
        $userProfile = [Environment]::GetFolderPath("UserProfile")
    }
    if (-not $userProfile) {
        throw "无法确定当前用户目录，无法定位 CC Switch skills。"
    }

    return Join-Path $userProfile ".cc-switch\skills"
}

function Get-ClaudeSkillsPluginBasePaths {
    $paths = @()
    if ($env:LOCALAPPDATA) {
        $paths += Join-Path $env:LOCALAPPDATA "Claude-3p\local-agent-mode-sessions\skills-plugin"
    }
    if ($env:APPDATA) {
        $paths += Join-Path $env:APPDATA "Claude-3p\local-agent-mode-sessions\skills-plugin"
    }

    return @($paths | Where-Object { $_ } | Select-Object -Unique)
}

function Find-ClaudeDesktopSkillsPluginRoot {
    $candidates = @()
    foreach ($base in Get-ClaudeSkillsPluginBasePaths) {
        if (-not (Test-Path -LiteralPath $base -PathType Container)) {
            continue
        }

        foreach ($orgDir in Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue) {
            foreach ($pluginDir in Get-ChildItem -LiteralPath $orgDir.FullName -Directory -ErrorAction SilentlyContinue) {
                $manifestPath = Join-Path $pluginDir.FullName "manifest.json"
                $skillsDir = Join-Path $pluginDir.FullName "skills"
                if ((Test-Path -LiteralPath $manifestPath -PathType Leaf) -and (Test-Path -LiteralPath $skillsDir -PathType Container)) {
                    $manifest = Get-Item -LiteralPath $manifestPath
                    $candidates += [pscustomobject]@{
                        Path = $pluginDir.FullName
                        ManifestLastWriteTime = $manifest.LastWriteTimeUtc
                    }
                }
            }
        }
    }

    if ($candidates.Count -eq 0) {
        $searched = (Get-ClaudeSkillsPluginBasePaths) -join "; "
        throw "未找到 Claude Desktop skills plugin 目录。已搜索: $searched"
    }

    return ($candidates | Sort-Object ManifestLastWriteTime -Descending | Select-Object -First 1).Path
}

function Read-SkillFrontmatter {
    param([string]$SkillMdPath)

    $text = Get-Content $SkillMdPath -Raw -Encoding UTF8
    $lines = $text -split "`r?`n"
    if ($lines.Count -eq 0 -or $lines[0].Trim() -ne "---") {
        return @{}
    }

    $end = -1
    for ($i = 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i].Trim() -eq "---") {
            $end = $i
            break
        }
    }
    if ($end -lt 0) {
        return @{}
    }

    $data = @{}
    $key = ""
    $valueLines = @()
    $flushFrontmatterValue = {
        if ($key) {
            $data[$key] = (($valueLines | ForEach-Object { $_.Trim() }) -join "`n").Trim()
        }
        $key = ""
        $valueLines = @()
    }

    for ($i = 1; $i -lt $end; $i++) {
        $line = $lines[$i]
        if (-not $line.Trim()) {
            if ($key -and $valueLines.Count -gt 0) {
                $valueLines += ""
            }
            continue
        }

        if ($line -match '^\s') {
            if ($key) {
                $valueLines += $line.Trim()
            }
            continue
        }

        $match = [regex]::Match($line, '^([A-Za-z0-9_-]+):(?:\s*(.*))?$')
        if (-not $match.Success) {
            continue
        }

        . $flushFrontmatterValue
        $key = $match.Groups[1].Value
        $value = $match.Groups[2].Value.Trim()
        if ($value) {
            $valueLines = @($value)
        } else {
            $valueLines = @()
        }
    }
    . $flushFrontmatterValue

    return $data
}

function Get-CCSwitchSkills {
    param([string]$SkillsDirectory)

    if (-not (Test-Path -LiteralPath $SkillsDirectory -PathType Container)) {
        throw "CC Switch skills 目录不存在: $SkillsDirectory"
    }

    $skills = @()
    foreach ($dir in Get-ChildItem -LiteralPath $SkillsDirectory -Directory -ErrorAction SilentlyContinue | Sort-Object Name) {
        $skillMd = Join-Path $dir.FullName "SKILL.md"
        if (-not (Test-Path -LiteralPath $skillMd -PathType Leaf)) {
            continue
        }

        $frontmatter = Read-SkillFrontmatter $skillMd
        $name = ""
        if ($frontmatter.ContainsKey("name")) {
            $name = ([string]$frontmatter["name"]).Trim()
        }
        if (-not $name) {
            $name = $dir.Name
        }
        if (-not $name -or $name -eq "." -or $name -eq ".." -or $name.Contains("/") -or $name.Contains("\")) {
            Write-Host "  [跳过] skill 名称无效: $name" -ForegroundColor DarkYellow
            continue
        }

        $description = ""
        if ($frontmatter.ContainsKey("description")) {
            $description = ([string]$frontmatter["description"]).Trim()
        }

        $skills += [pscustomobject]@{
            Name = $name
            Description = $description
            Path = $dir.FullName
        }
    }

    return $skills
}

function Ensure-SkillsManifestList {
    param([pscustomobject]$Manifest)

    if (-not ($Manifest.PSObject.Properties.Name -contains "skills") -or $null -eq $Manifest.skills -or ($Manifest.skills -is [string])) {
        Add-OrSetJsonProperty $Manifest "skills" @()
    }
}

function Get-ReparsePointTarget {
    param([string]$Path)

    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq [System.IO.FileAttributes]::ReparsePoint)) {
            return ""
        }

        if ($item.PSObject.Properties.Name -contains "Target" -and $item.Target) {
            if ($item.Target -is [array]) {
                return [string]$item.Target[0]
            }
            return [string]$item.Target
        }
        if ($item.PSObject.Properties.Name -contains "LinkTarget" -and $item.LinkTarget) {
            return [string]$item.LinkTarget
        }
    }
    catch {
        return ""
    }

    return ""
}

function Resolve-ExistingPath {
    param([string]$Path)

    try {
        return [System.IO.Path]::GetFullPath($Path)
    }
    catch {
        return ""
    }
}

function Test-PathWithinDirectory {
    param(
        [string]$Path,
        [string]$Parent
    )

    $fullPath = Resolve-ExistingPath $Path
    $fullParent = Resolve-ExistingPath $Parent
    if (-not $fullPath -or -not $fullParent) {
        return $false
    }

    $fullParent = $fullParent.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    return $fullPath.Equals($fullParent, [System.StringComparison]::OrdinalIgnoreCase) -or
        $fullPath.StartsWith($fullParent + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase) -or
        $fullPath.StartsWith($fullParent + [System.IO.Path]::AltDirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)
}

function Remove-ReparsePoint {
    param([string]$Path)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [System.IO.FileAttributes]::Directory) -eq [System.IO.FileAttributes]::Directory) {
        [System.IO.Directory]::Delete($Path, $false)
    } else {
        [System.IO.File]::Delete($Path)
    }
}

function Sync-CCSwitchSkills {
    $skillsDirectory = Get-CCSwitchSkillsDirectory
    $pluginRoot = Find-ClaudeDesktopSkillsPluginRoot
    $desktopSkillsDirectory = Join-Path $pluginRoot "skills"
    $manifestPath = Join-Path $pluginRoot "manifest.json"
    $manifest = Get-JsonObjectOrBackup $manifestPath
    Ensure-SkillsManifestList $manifest

    $manifestSkills = @($manifest.skills)
    $existingNames = @{}
    foreach ($item in $manifestSkills) {
        if ($item -is [pscustomobject] -and $item.PSObject.Properties.Name -contains "name" -and [string]$item.name) {
            $existingNames[[string]$item.name] = $true
        }
    }

    $ccSkills = @(Get-CCSwitchSkills $skillsDirectory)
    $now = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $linked = 0
    $manifestAdded = 0
    $skipped = 0

    Write-Host "Claude Desktop skills plugin: $pluginRoot"
    Write-Host "CC Switch skills source: $skillsDirectory"

    foreach ($skill in $ccSkills) {
        $target = Join-Path $desktopSkillsDirectory $skill.Name
        if ((Test-Path -LiteralPath $target) -or $existingNames.ContainsKey($skill.Name)) {
            Write-Host "  同名 skill 已存在，跳过: $($skill.Name)" -ForegroundColor DarkYellow
            $skipped++
            continue
        }

        New-Item -ItemType SymbolicLink -Path $target -Target $skill.Path | Out-Null
        $linked++
        Write-Host "  同步软链接: $($skill.Name) -> $($skill.Path)" -ForegroundColor Green

        $manifestItem = [pscustomobject][ordered]@{
            skillId = $skill.Name
            name = $skill.Name
            description = $skill.Description
            creatorType = "user"
            syncManaged = $false
            updatedAt = $now
            enabled = $true
        }
        $manifestSkills += $manifestItem
        $existingNames[$skill.Name] = $true
        $manifestAdded++
        Write-Host "  写入 manifest: $($skill.Name)" -ForegroundColor Green
    }

    if ($manifestAdded -gt 0) {
        Add-OrSetJsonProperty $manifest "skills" $manifestSkills
        Add-OrSetJsonProperty $manifest "lastUpdated" ([Int64]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()))
        $backup = Join-Path $pluginRoot "manifest.json.bak-before-cc-switch-sync"
        Copy-Item $manifestPath $backup -Force
        Save-JsonNoBom $manifestPath $manifest
    }

    Write-Host "同步完成：新增软链接 $linked 个，新增 manifest $manifestAdded 条，跳过 $skipped 个。" -ForegroundColor Green
}

function Unsync-CCSwitchSkills {
    $skillsDirectory = Get-CCSwitchSkillsDirectory
    $pluginRoot = Find-ClaudeDesktopSkillsPluginRoot
    $desktopSkillsDirectory = Join-Path $pluginRoot "skills"
    $manifestPath = Join-Path $pluginRoot "manifest.json"
    $manifest = Get-JsonObjectOrBackup $manifestPath
    Ensure-SkillsManifestList $manifest
    $removedNames = @{}
    $skipped = 0

    Write-Host "Claude Desktop skills plugin: $pluginRoot"
    Write-Host "CC Switch skills source: $skillsDirectory"

    foreach ($targetItem in Get-ChildItem -LiteralPath $desktopSkillsDirectory -Force -ErrorAction SilentlyContinue) {
        $target = $targetItem.FullName
        $targetItem = Get-Item -LiteralPath $target -Force
        if (-not (($targetItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq [System.IO.FileAttributes]::ReparsePoint)) {
            Write-Host "  不是 CC Switch 同步软链接，跳过: $($targetItem.Name)" -ForegroundColor DarkYellow
            $skipped++
            continue
        }

        $linkTarget = Get-ReparsePointTarget $target
        if (-not $linkTarget) {
            Write-Host "  无法解析软链接目标，跳过: $target" -ForegroundColor DarkYellow
            $skipped++
            continue
        }
        if (-not [System.IO.Path]::IsPathRooted($linkTarget)) {
            $linkTarget = Join-Path $desktopSkillsDirectory $linkTarget
        }
        $resolvedTarget = Resolve-ExistingPath $linkTarget
        if (-not (Test-PathWithinDirectory $resolvedTarget $skillsDirectory)) {
            Write-Host "  软链接目标不在 CC Switch skills 目录内，跳过: $($targetItem.Name)" -ForegroundColor DarkYellow
            $skipped++
            continue
        }

        Remove-ReparsePoint $target
        $removedNames[$targetItem.Name] = $true
        Write-Host "  删除同步: $($targetItem.Name) -> $resolvedTarget" -ForegroundColor Green
    }

    if ($removedNames.Count -gt 0) {
        $oldManifestSkills = @($manifest.skills)
        $keptSkills = @()
        foreach ($item in $oldManifestSkills) {
            if ($item -is [pscustomobject] -and $item.PSObject.Properties.Name -contains "name" -and $removedNames.ContainsKey([string]$item.name)) {
                continue
            }
            $keptSkills += $item
        }
        $removedManifestCount = $oldManifestSkills.Count - $keptSkills.Count
        Add-OrSetJsonProperty $manifest "skills" $keptSkills
        Add-OrSetJsonProperty $manifest "lastUpdated" ([Int64]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()))
        $backup = Join-Path $pluginRoot "manifest.json.bak-before-cc-switch-sync"
        Copy-Item $manifestPath $backup -Force
        Save-JsonNoBom $manifestPath $manifest
        Write-Host "取消同步完成：删除 $($removedNames.Count) 个软链接，删除 $removedManifestCount 条 manifest 记录，跳过 $skipped 个。" -ForegroundColor Green
    } else {
        Write-Host "取消同步完成：删除 0 个，跳过 $skipped 个。" -ForegroundColor Green
    }
}

function Remove-LanguageFiles {
    param([string]$ResourcesPath)

    $targets = @(
        (Join-Path $ResourcesPath "ion-dist\i18n\zh-CN.json"),
        (Join-Path $ResourcesPath "zh-CN.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\statsig\zh-CN.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\dynamic\zh-CN.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\frame-shell\zh-CN.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\zh-TW.json"),
        (Join-Path $ResourcesPath "zh-TW.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\statsig\zh-TW.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\dynamic\zh-TW.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\frame-shell\zh-TW.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\zh-HK.json"),
        (Join-Path $ResourcesPath "zh-HK.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\statsig\zh-HK.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\dynamic\zh-HK.json"),
        (Join-Path $ResourcesPath "ion-dist\i18n\frame-shell\zh-HK.json")
    )

    $failed = @()
    foreach ($target in $targets) {
        Remove-Item $target -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path $target)) {
            Write-Host "  removed: $target" -ForegroundColor Green
        } else {
            $failed += $target
            Write-Host "  [警告] 未能删除: $target" -ForegroundColor DarkYellow
        }
    }

    if ($failed.Count -gt 0) {
        Write-Host "  [警告] 有 $($failed.Count) 个中文资源未能删除，卸载可能不完整；" -ForegroundColor Yellow
        Write-Host "         请确认脚本以管理员身份运行后重试卸载。" -ForegroundColor DarkYellow
    }
    return $failed.Count
}

function Test-ClaudeDesktopProcessPath {
    param([string]$Path)

    if (-not $Path) {
        return $false
    }
    return ($Path -match "WindowsApps\\(?:AnthropicPBC\.)?Claude_" -or $Path -match "AnthropicClaude\\app-")
}

function Get-ClaudeDesktopProcesses {
    $procs = @()
    foreach ($proc in Get-Process -Name "claude" -ErrorAction SilentlyContinue) {
        try {
            $path = $proc.MainModule.FileName
            if (Test-ClaudeDesktopProcessPath $path) {
                $procs += $proc
            }
        } catch {
            # MainModule inaccessible (permission or 32/64 mismatch) — skip rather than risk killing Claude Code.
        }
    }
    return @($procs | Sort-Object Id -Unique)
}

function Get-ClaudeCoworkProcesses {
    $procs = @()
    $cimItems = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -ieq "cowork-svc.exe" })
    $svcFound = (Get-CoworkVMServiceStatus).Found

    foreach ($item in $cimItems) {
        # cowork-svc.exe 以 NT AUTHORITY\SYSTEM 运行时，非管理员读取 Win32_Process.ExecutablePath 为空；
        # 若本机存在 CoworkVMService 服务，不能因路径为空而误判为 0 个进程，必须将其纳入检测列表。
        $pathMatched = Test-ClaudeDesktopProcessPath $item.ExecutablePath
        $systemServiceFallback = ([string]::IsNullOrWhiteSpace($item.ExecutablePath) -and $svcFound)
        if (-not ($pathMatched -or $systemServiceFallback)) {
            continue
        }
        $proc = Get-Process -Id $item.ProcessId -ErrorAction SilentlyContinue
        if ($proc) {
            $procs += $proc
        }
    }

    # 兜底：若 CIM 查询异常或权限受限，但服务存在，再通过进程名探测 cowork-svc
    if ($procs.Count -eq 0 -and $svcFound) {
        foreach ($proc in Get-Process -Name "cowork-svc" -ErrorAction SilentlyContinue) {
            $procs += $proc
        }
    }
    return @($procs | Sort-Object Id -Unique)
}

function Get-ClaudeAuxiliaryPackageProcesses {
    $procs = @()
    $items = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object {
            $_.ProcessId -ne $PID -and
            $_.Name -ine "claude.exe" -and
            $_.Name -ine "cowork-svc.exe" -and
            (Test-ClaudeDesktopProcessPath $_.ExecutablePath)
        })
    foreach ($item in $items) {
        $proc = Get-Process -Id $item.ProcessId -ErrorAction SilentlyContinue
        if ($proc) {
            $procs += $proc
        }
    }
    return @($procs | Sort-Object Id -Unique)
}

function Wait-ProcessesExit {
    param(
        [object[]]$Processes,
        [int]$TimeoutSeconds = 10
    )

    $remaining = @($Processes)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        if ($remaining.Count -eq 0) { return @() }
        # 进程提前退出时不再固定等待一秒；超时上限与兜底策略不变。
        Start-Sleep -Milliseconds 100
        $remaining = @($remaining | Where-Object {
            try { -not $_.HasExited } catch { $false }
        })
    }
    return @($remaining)
}

function Stop-ClaudeProcessesGracefully {
    param(
        [int]$TimeoutSeconds = 10
    )

    $desktopProcs = @(Get-ClaudeDesktopProcesses)
    $coworkProcs = @(Get-ClaudeCoworkProcesses)
    $auxProcs = @(Get-ClaudeAuxiliaryPackageProcesses)
    $svcState = Get-CoworkVMServiceStatus
    if (($desktopProcs.Count + $coworkProcs.Count + $auxProcs.Count) -eq 0 -and -not $svcState.Running) {
        return $true
    }

    # 先停 CoworkVMService 服务再关桌面进程。
    #
    # cowork-svc.exe 由 services.exe 托管，是 Claude 的后台打包系统服务（NT AUTHORITY\SYSTEM）。
    # 如果先关桌面进程、后停服务，或非管理员误判无进程而跳过停服，
    # 服务会持续占用旧版 MSIX AppX 容器，导致覆写报占用或挂起更新切换撞 0x80073D02。
    $svcStop = Stop-CoworkVMService

    foreach ($proc in $desktopProcs) {
        Write-Host "  正在请求 Claude Desktop 优雅退出 (PID $($proc.Id))..." -ForegroundColor DarkGray
        try {
            if ($proc.MainWindowHandle -ne 0) {
                [void]$proc.CloseMainWindow()
            } else {
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                try {
                    $null = & taskkill /PID $proc.Id 2>&1
                }
                finally {
                    $ErrorActionPreference = $prevEap
                }
            }
        } catch {
            # 继续等待，必要时只终止 Claude Desktop 自身，不终止进程树。
        }
    }

    $remainingDesktop = @(Wait-ProcessesExit $desktopProcs $TimeoutSeconds)
    if ($remainingDesktop.Count -gt 0) {
        Write-Host "  Claude Desktop 优雅退出超时（${TimeoutSeconds}秒），仅强制终止 Desktop 主进程..." -ForegroundColor DarkYellow
        foreach ($proc in $remainingDesktop) {
            try {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            } catch {
                # 已退出或无法终止
            }
        }
        # 强杀后进程句柄不会立刻释放（Claude.exe 有 238MB，页回收要时间）。
        # 这里等到进程真正消失，再等文件可写，避免后面误判成权限问题。
        [void](Wait-ProcessesExit $remainingDesktop 10)
    }

    # 清理同包目录下的辅助进程（如 chrome-native-host / claude-ssh-broker），避免其继续锁定 AppX 包容器。
    $auxProcs = @(Get-ClaudeAuxiliaryPackageProcesses)
    if ($auxProcs.Count -gt 0) {
        foreach ($proc in $auxProcs) {
            Write-Host "  正在停止 Claude 包内辅助进程 $($proc.ProcessName) (PID $($proc.Id))..." -ForegroundColor DarkGray
            try {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            } catch {
                # 已退出或权限不足
            }
        }
        [void](Wait-ProcessesExit $auxProcs 5)
    }

    # cowork-svc.exe 不叫 claude.exe，旧逻辑不会停它；恢复/覆盖或挂起更新切换时它可能继续占用容器。
    $svcStopSecond = Stop-CoworkVMService
    $coworkProcs = @(Get-ClaudeCoworkProcesses)
    if ($coworkProcs.Count -gt 0) {
        foreach ($proc in $coworkProcs) {
            Write-Host "  正在停止 Claude Cowork 服务进程 (PID $($proc.Id))..." -ForegroundColor DarkGray
            try {
                Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            } catch {
                # 已退出或权限不足
            }
        }
        $remainingCowork = @(Wait-ProcessesExit $coworkProcs 5)
        foreach ($proc in $remainingCowork) {
            Write-Host "  [警告] 未能停止 Cowork 进程 PID $($proc.Id)，可能需要管理员权限或手动结束。" -ForegroundColor DarkYellow
        }
    }

    $stillDesktop = @(Get-ClaudeDesktopProcesses)
    $stillCowork = @(Get-ClaudeCoworkProcesses)
    $stillAux = @(Get-ClaudeAuxiliaryPackageProcesses)
    $stillSvc = Get-CoworkVMServiceStatus
    if (($stillDesktop.Count + $stillCowork.Count + $stillAux.Count) -eq 0 -and -not $stillSvc.Running) {
        Write-Host "  Claude Desktop/Cowork 已停止" -ForegroundColor Green
        return $true
    }
    if ($stillSvc.Running) {
        $needAdminHint = if ($svcStop.AccessDenied -or $svcStopSecond.AccessDenied -or -not (Test-IsAdministrator)) { "（需要管理员权限）" } else { "" }
        Write-Host "  [警告] CoworkVMService 仍处于 $($stillSvc.Status) 状态$needAdminHint，未能完全停止。" -ForegroundColor DarkYellow
    }
    return $false
}

function Stop-ClaudeProcesses {
    $killed = Stop-ClaudeProcessesGracefully -TimeoutSeconds 10
    if ($killed) {
        Write-Host "  Claude Desktop 已停止" -ForegroundColor Green
    } else {
        $svc = Get-CoworkVMServiceStatus
        if ($svc.Running) {
            Write-Host "  [警告] Claude 后台服务 CoworkVMService 仍在运行，停止系统服务需要管理员权限。" -ForegroundColor DarkYellow
        } else {
            Write-Host "  已强制停止 Claude Desktop" -ForegroundColor Green
        }
    }
}

function Restart-Claude {
    param(
        [string]$ClaudePath,
        [switch]$StartCoworkFirst
    )

    Stop-ClaudeProcesses

    if ($StartCoworkFirst) {
        Write-Step "启动 CoworkVMService"
        Start-CoworkVMService
    }

    # AppX(MSIX) 安装优先用包激活启动: 进程带包身份, 更新检查走 msix 路径
    # (直接启动 exe 会被更新器误判为 Squirrel 解包安装而报 "Can not find Squirrel",
    #  Cowork 客户端校验也只能靠签名回退)
    try {
        $app = Get-StartApps -ErrorAction Stop | Where-Object { $_.AppID -like "*Claude_*!*" } | Select-Object -First 1
        if ($app -and $app.AppID) {
            Start-Process -FilePath "explorer.exe" -ArgumentList "shell:AppsFolder\$($app.AppID)"
            Write-Host "  已通过 AppX 激活重启 Claude Desktop ($($app.AppID))" -ForegroundColor Green
            return
        }
    } catch {
        Write-Host "  [提示] AppX 激活不可用($($_.Exception.Message))，改用直接启动。" -ForegroundColor DarkYellow
    }

    $exe = Get-ClaudeExePath $ClaudePath
    if ($exe) {
        Start-Process -FilePath "explorer.exe" -ArgumentList "`"$exe`""
        Write-Host "  restarted Claude Desktop" -ForegroundColor Green
        Write-Host "  [提示] MSIX 安装建议从开始菜单启动 Claude，以获得完整功能(自动更新/Cowork)。" -ForegroundColor DarkYellow
        return
    }

    Write-Host "  [警告] 未找到 Claude.exe，请手动启动 Claude Desktop。" -ForegroundColor DarkYellow
}

function Install-WindowsLanguagePack {
    $label = Get-LanguageLabel $LanguageCode

    # 单实例互斥锁：使用会话级 Local\ 锁防止普通用户在管理员创建过同名锁后报权限拒绝，
    # 且竞争失败时明确抛错返回非零退出码（避免静默 return 被调用方误判为成功）。
    $mutex = New-Object System.Threading.Mutex($false, "Local\ClaudeDesktopZhCn-Installer")
    $mutexAcquired = $false
    $patchTarget = $null
    try {
        try {
            $mutexAcquired = $mutex.WaitOne(0)
        } catch [System.Threading.AbandonedMutexException] {
            $mutexAcquired = $true
        }
        if (-not $mutexAcquired) {
            throw "另一个 Claude Desktop 中文补丁进程正在运行，请等待其完成后再试。"
        }

        Write-Host "=== Claude Desktop Windows $label 补丁 ===" -ForegroundColor Cyan
        Write-Step "[1/7] 检查语言资源"
        $pack = Get-LanguageResources $LanguageCode

        Write-Step "关闭 Claude Desktop"
        Stop-ClaudeProcesses

        # 若系统正卡在挂起的 MSIX 延迟更新态（0x200000），先自动完成注册切换，再对新版安装中文补丁
        [void](Resolve-ClaudePendingMsixUpdate)

        Write-Step "[2/7] 查找 Claude Desktop"
        $paths = Get-ClaudeResourcesPath
        $claudePath = $paths["App"]
        $resourcesPath = $paths["Resources"]
        $installKind = $paths["InstallKind"]
        Write-Host "  app: $claudePath" -ForegroundColor Green
        Write-Host "  resources: $resourcesPath" -ForegroundColor Green
        if ($installKind -eq "AppX") {
            Write-Host "  安装类型: 商店版 (MSIX/AppX)" -ForegroundColor DarkGray
        }
        # 先只读校验完整性标记，再动任何 asar：4.4212 曾出现「asar 已改、exe 哈希写不回」
        # 的半坏状态，这里在结构不兼容时零副作用地快速失败。
        Assert-ClaudeExeIntegrityMarkers $resourcesPath

        Write-Step "修复桌面 Claude 快捷方式"
        Repair-ClaudeDesktopShortcut $claudePath

        Write-Step "[3/7] 准备写入权限"
        Assert-WriteAccess $resourcesPath "安装"
        Remove-LegacyAppxForkArtifacts
        $patchTarget = Initialize-FrontendPatchTarget $resourcesPath

        if ($patchTarget.Mode -eq "Asar" -and $patchTarget.ZeroDisk) {
            Write-Step "[4/7] 写入 $label 资源"
            Write-Step "[5/7] 注册中文语言"
            Write-Step "[6/7] 汉化硬编码界面文本"
            Invoke-ZeroDiskFrontendPatch $patchTarget $pack $LanguageCode
            $ftPath = if ($pack.ContainsKey("FrameTypes")) { [string]$pack["FrameTypes"] } else { "" }
            Patch-DesktopShellLocale $resourcesPath $LanguageCode -DeferIntegritySync -FrontendPackPath $pack["Frontend"] -FrameTypesPackPath $ftPath
            Sync-ClaudeExeAsarIntegrity $resourcesPath
            Close-FrontendPatchTarget $patchTarget
            $usedAsarFrontend = $true
            $patchTarget = $null
        }
        else {
            Write-Step "[4/7] 写入 $label 资源"
            Install-LanguageFiles $resourcesPath $pack $LanguageCode

            Write-Step "[5/7] 注册中文语言"
            Register-Language $resourcesPath $LanguageCode

            Write-Step "[6/7] 汉化硬编码界面文本"
            Patch-HardcodedFrontendStrings $resourcesPath $LanguageCode
            Patch-SlashCommandMenu $resourcesPath $LanguageCode
            Patch-LanguageDisplayNames $resourcesPath
            [void](Install-FrameShellLocale $resourcesPath $pack["Frontend"] $LanguageCode)
            # 19.x 入口页含 i18n-catalogs 时已原生直启中文，跳过覆写 en-US.json 保留切回英文能力；旧版仍合并
            $dirIndexHtml = Join-Path $resourcesPath "ion-dist\index.html"
            $dirIsV19Native = (Test-Path -LiteralPath $dirIndexHtml -PathType Leaf) -and
                ([IO.File]::ReadAllText($dirIndexHtml, [Text.Encoding]::UTF8).IndexOf("i18n-catalogs", [StringComparison]::OrdinalIgnoreCase) -ge 0)
            if ($dirIsV19Native) {
                Write-Host "  19.x 原生直启模式：保留 ion-dist/i18n/en-US.json 原始英文" -ForegroundColor Green
            }
            else {
                $mergedFrontend = Merge-LocaleOverride (Join-Path $resourcesPath "ion-dist\i18n") $LanguageCode
                if ($mergedFrontend -gt 0) {
                    Write-Host "  ion-dist.asar 已把 $LanguageCode 词库覆盖进 i18n/en-US.json（$mergedFrontend 条）" -ForegroundColor Green
                }
            }
            $ftPath = if ($pack.ContainsKey("FrameTypes")) { [string]$pack["FrameTypes"] } else { "" }
            Patch-DesktopShellLocale $resourcesPath $LanguageCode -DeferIntegritySync -FrontendPackPath $pack["Frontend"] -FrameTypesPackPath $ftPath
            Complete-FrontendPatchTarget $patchTarget
            if ($patchTarget.Mode -ne "Asar" -and $script:LastDesktopShellChanged -gt 0) {
                Sync-ClaudeExeAsarIntegrity $resourcesPath
            }
            Close-FrontendPatchTarget $patchTarget
            $usedAsarFrontend = $patchTarget.Mode -eq "Asar"
            $patchTarget = $null
        }

        $appVersion = Get-ClaudeExeProductVersion $claudePath
        Patch-CoworkService $resourcesPath $appVersion

        Write-Step "[7/7] 写入用户语言配置"
        Set-ClaudeLocale $LanguageCode -ResourcesPath $resourcesPath

        Write-Step "配置防后台偷更保护"
        [void](Apply-ClaudeAutoUpdateProtection -ResourcesPath $resourcesPath -KeepAutoUpdates:$KeepAutoUpdates)

        Write-Step "归还受保护目录所有权"
        [void](Restore-WindowsAppsOwnership -ResourcesPath $resourcesPath -InstallKind $installKind)

        Write-Step "启动后台服务并重启 Claude Desktop"
        Restart-Claude $claudePath -StartCoworkFirst

        Write-Host ""
        Write-Host "安装完成。如果界面未立即切换，请在 Language 中选择 $label。" -ForegroundColor Green
        if ($usedAsarFrontend) {
            Write-Host "提示：Claude 4.29+ 将前端打包为 ion-dist.asar，主进程菜单词库在 app.asar 内；安装器已重建 ion-dist.asar、就地改写 app.asar 并更新 Claude.exe 完整性哈希；同时已自动修补 cowork-svc.exe 签名校验，解决 Cowork 报 RPC pipe closed 的问题。" -ForegroundColor DarkYellow
        }
        else {
            Write-Host "提示：本补丁仅写入中文资源，不改动 app.asar / Claude.exe；官方账号登录界面请直接使用 Claude 自带的语言设置。" -ForegroundColor DarkGray
        }
    }
    catch {
        Write-Host ""
        Write-Host "安装过程中出现错误，Claude Desktop 可能处于不完整状态。" -ForegroundColor Red
        Write-Host "  建议运行卸载命令恢复原始状态：install-windows.bat → 选择卸载。" -ForegroundColor DarkYellow
        Write-Host "  详细日志: $script:InstallLogPath" -ForegroundColor DarkGray
        if ($script:DetectedMultipleClaudeInstalls) {
            Write-MultipleClaudeFailureHint
        }
        throw
    }
    finally {
        if ($null -ne $patchTarget) {
            Close-FrontendPatchTarget $patchTarget
        }
        if ($mutexAcquired) {
            try { $mutex.ReleaseMutex() } catch {}
        }
        $mutex.Dispose()
    }
}

function Uninstall-WindowsLanguagePack {
    Write-Host "=== Claude Desktop Windows 中文补丁卸载 ===" -ForegroundColor Cyan

    $paths = Get-ClaudeResourcesPath
    $claudePath = $paths["App"]
    $resourcesPath = $paths["Resources"]

    # 旧版本提供过 Frida 常驻模式，相关脚本已移除。这里只做一次性兜底清理，
    # 让从旧版升级的用户不会残留计划任务和便携运行时。
    Remove-LegacyFridaResident

    # 卸载路径同样要写回备份、重同步 exe 哈希，所以也得先把权限拿到。
    # 之前只有安装流程调过，ACL 一旦被系统修复 / 安全软件 / 手动 icacls 重置，
    # 预清理会在 Restore-LatestBackup 或 Sync-ClaudeExeAsarIntegrity 处抛错，
    # 外层 catch 直接退出，连后面 [3/7] 的兜底都轮不到。
    #
    # 但如果这台机器上根本没有补丁可卸（例如装的是商店版、从来没打上过），
    # 就不该为了「清理」去接管系统目录的所有权 —— 那只会让用户看到一个
    # 与卸载无关的权限错误。这种情况跳过授权，后面的步骤都是幂等的空操作。
    $hasBackup = Test-Path -LiteralPath (Get-BackupRoot $resourcesPath)
    $langCandidates = @(
        (Join-Path $resourcesPath "zh-CN.json"),
        (Join-Path $resourcesPath "zh-TW.json"),
        (Join-Path $resourcesPath "zh-HK.json"),
        (Join-Path $resourcesPath "ion-dist\i18n\zh-CN.json"),
        (Join-Path $resourcesPath "ion-dist\i18n\zh-TW.json"),
        (Join-Path $resourcesPath "ion-dist\i18n\zh-HK.json")
    )
    $hasLang = @($langCandidates | Where-Object { Test-Path -LiteralPath $_ }).Count -gt 0

    # 没有补丁可卸时直接退出：既不用关 Claude，也不用去改写 Claude.exe。
    # 之前这里会先关掉 Claude，再去写 Claude.exe 的完整性哈希 —— 在没打过补丁
    # 的机器上这一步必然因权限被拒而报错，用户看到的是「恢复官方文件失败」
    # 外加 Claude 被平白关掉，两头都亏。
    if (-not ($hasBackup -or $hasLang)) {
        Write-Host "  未检测到中文补丁（无备份、无中文资源），无需恢复。" -ForegroundColor DarkGray
        [void](Restore-ClaudeAutoUpdateProtection -ResourcesPath $resourcesPath -QuietIfAbsent)
        Write-Host "  Claude Desktop 未做任何改动，也没有被关闭。" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "卸载完成（无补丁可卸）。" -ForegroundColor Green
        return
    }

    $uninstallMutex = New-Object System.Threading.Mutex($false, "Local\ClaudeDesktopZhCn-Installer")
    $uninstallMutexAcquired = $false
    try {
    try {
        $uninstallMutexAcquired = $uninstallMutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $uninstallMutexAcquired = $true
    }
    if (-not $uninstallMutexAcquired) {
        throw "另一个 Claude Desktop 中文补丁进程正在运行，请等待其完成后再试。"
    }

    Write-Step "关闭 Claude Desktop"
    Stop-ClaudeProcesses
    Remove-LegacyAppxForkArtifacts

    if ($hasBackup -or $hasLang) {
        Write-Step "确认写入权限"
        Assert-WriteAccess $resourcesPath "卸载"
    }

    Write-Step "[1/4] 恢复前端 bundle 和 app.asar"
    $workspacePath = Join-Path $resourcesPath "ion-dist"
    $markerPath = Join-Path $resourcesPath ".zh-cn-asar-extracted"
    if ((Test-Path -LiteralPath $markerPath -PathType Leaf) -and (Test-Path -LiteralPath $workspacePath)) {
        Remove-GeneratedFrontendWorkspace $resourcesPath $workspacePath
        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
    }
    Restore-LatestBackup $resourcesPath
    Sync-ClaudeExeAsarIntegrity $resourcesPath

    Write-Step "[2/4] 删除中文资源"
    Remove-LanguageFiles $resourcesPath

    Write-Step "[3/4] 移除 zh-CN 语言注册"
    Unregister-Language $resourcesPath

    Write-Step "[4/4] 恢复用户语言配置与官方自动更新策略"
    Restore-ClaudeLocale -ResourcesPath $resourcesPath
    [void](Restore-ClaudeAutoUpdateProtection -ResourcesPath $resourcesPath)
    [void](Restore-WindowsAppsOwnership -ResourcesPath $resourcesPath -InstallKind $paths["InstallKind"])

    Write-Host ""
    Write-Host "卸载完成。请重启 Claude Desktop 使更改生效。" -ForegroundColor Green
    } finally {
        if ($uninstallMutexAcquired) {
            try { $uninstallMutex.ReleaseMutex() } catch {}
        }
        $uninstallMutex.Dispose()
    }
}

function Remove-LegacyFridaResident {
    # Frida 常驻模式已从本项目中移除。仅清理旧版本可能留下的计划任务、
    # 进程和便携运行时，避免升级后残留后台任务。
    $taskNames = @("ClaudeDesktopZhCn-FridaZh", "ClaudeDesktopZhCn-FridaResident")
    foreach ($taskName in $taskNames) {
        try {
            $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            if ($existing) {
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
                Write-Host "  已移除旧的 Frida 常驻计划任务: $taskName" -ForegroundColor Green
            }
        }
        catch {
        }
    }

    foreach ($pattern in @("frida_launch_zh_win.py", "run_frida_zh_win.ps1")) {
        try {
            Get-CimInstance Win32_Process -Filter "Name = 'python.exe' OR Name = 'pythonw.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -and $_.CommandLine.Contains($pattern) } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        }
        catch {
        }
    }

    $runtimeDir = Join-Path $env:LOCALAPPDATA "claude-zh"
    if (Test-Path -LiteralPath $runtimeDir) {
        try {
            Remove-Item -LiteralPath $runtimeDir -Recurse -Force -ErrorAction Stop
            Write-Host "  已清理旧的 Frida 便携运行时: $runtimeDir" -ForegroundColor Green
        }
        catch {
            Write-Host "  [提示] 无法清理 $runtimeDir（可忽略）: $($_.Exception.Message)" -ForegroundColor DarkYellow
        }
    }
}

function Invoke-SelfTest {
    # 自检只读不写：不关闭 Claude、不改写 asar / Claude.exe、不动 ACL。
    # 目的是验证调用链（参数解析、Claude 探测、备份检测、资源加载）没有断。
    Write-Host "=== 自检模式（只读，不修改任何文件） ===" -ForegroundColor Cyan

    Write-Host "[1/4] 解析结果" -ForegroundColor Cyan
    Write-Host "  Action=$Action Language=$LanguageCode SelfTest=$($SelfTest.IsPresent)" -ForegroundColor DarkGray

    Write-Host "[2/4] 探测 Claude 安装" -ForegroundColor Cyan
    $pendingSelf = Get-ClaudePendingMsixUpdate
    if ($pendingSelf.HasPendingUpdate -and $pendingSelf.ActiveBroken) {
        Write-Host "  [只读诊断] 检测到挂起延迟更新（$($pendingSelf.ActiveVersion) -> $($pendingSelf.PendingVersion)），且旧版核心归档已损坏。" -ForegroundColor Yellow
        Write-Host "  挂起新版路径: $($pendingSelf.PendingLocation)" -ForegroundColor DarkGray
        $appPath = $pendingSelf.PendingLocation
        $resourcesPath = Join-Path $pendingSelf.PendingLocation "app\resources"
        if (-not (Test-Path -LiteralPath $resourcesPath)) {
            $resourcesPath = Join-Path $pendingSelf.PendingLocation "resources"
        }
    }
    else {
        $paths = Get-ClaudeResourcesPath
        $resourcesPath = $paths["Resources"]
        $appPath = $paths["App"]
    }
    Write-Host "  App: $appPath" -ForegroundColor DarkGray
    Write-Host "  Resources: $resourcesPath" -ForegroundColor DarkGray

    Write-Host "[3/4] 检查现有补丁状态" -ForegroundColor Cyan
    $backupRoot = Get-BackupRoot $resourcesPath
    $hasBackup = Test-Path -LiteralPath $backupRoot
    $langCandidates = @(
        (Join-Path $resourcesPath "zh-CN.json"),
        (Join-Path $resourcesPath "zh-TW.json"),
        (Join-Path $resourcesPath "zh-HK.json"),
        (Join-Path $resourcesPath "ion-dist\i18n\zh-CN.json"),
        (Join-Path $resourcesPath "ion-dist\i18n\zh-TW.json"),
        (Join-Path $resourcesPath "ion-dist\i18n\zh-HK.json")
    )
    $foundLang = @($langCandidates | Where-Object { Test-Path -LiteralPath $_ })
    Write-Host "  备份目录存在: $hasBackup" -ForegroundColor DarkGray
    Write-Host "  中文资源数量: $($foundLang.Count)" -ForegroundColor DarkGray
    foreach ($lang in $foundLang) {
        Write-Host "    $lang" -ForegroundColor DarkGray
    }

    Write-Host "[4/4] 校验内嵌前端资源" -ForegroundColor Cyan
    $resourceRoot = Split-Path -Parent $PSScriptRoot
    $frontendFiles = @(
        (Join-Path $resourceRoot "resources\frontend-zh-CN.json"),
        (Join-Path $resourceRoot "resources\frontend-hardcoded-zh-CN.json")
    )
    $missing = @($frontendFiles | Where-Object { -not (Test-Path -LiteralPath $_) })
    if ($missing.Count -gt 0) {
        foreach ($file in $missing) {
            Write-Host "  缺失: $file" -ForegroundColor Red
        }
        throw "自检失败：中文资源不完整。"
    }
    Write-Host "  中文资源完整" -ForegroundColor Green

    Write-Host "=== 自检通过（未做任何修改） ===" -ForegroundColor Green
}

function Invoke-PreInstallCleanup {
    if ($script:PreInstallCleanupDone) {
        return
    }
    $script:PreInstallCleanupDone = $true

    Write-Host "=== 安装前清理旧中文补丁 ===" -ForegroundColor Cyan

    $paths = Get-ClaudeResourcesPath
    $resourcesPath = $paths["Resources"]
    $backupRoot = Get-BackupRoot $resourcesPath
    $backup = $null
    if (Test-Path $backupRoot) {
        $backup = Get-ChildItem $backupRoot -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name |
            Select-Object -First 1
    }
    if (-not $backup) {
        Write-Host "  未找到旧中文补丁备份，跳过预卸载。" -ForegroundColor DarkYellow
        return
    }

    Uninstall-WindowsLanguagePack
}

$LanguageCode = $Language

try {
    # 交互选择也必须放在 try 里（issue #199）：选择阶段抛异常（例如检测不到
    # Claude 安装、预清理失败、配置文件损坏）时，如果没人接住，PowerShell
    # 进程会直接退出，用户看到的就是"窗口一闪而过"。
    if ($Interactive) {
        $interactiveSelection = Read-InteractiveSelection
        $Action = $interactiveSelection.Action
        $Language = $interactiveSelection.Language
        $LanguageCode = $Language
    }

    if ($SelfTest) {
        Invoke-SelfTest
        Stop-InstallLog
        exit 0
    }

    switch ($Action) {
        "install" {
            [void](Resolve-ClaudePendingMsixUpdate)
            Invoke-PreInstallCleanup
            Install-WindowsLanguagePack
        }
        "upgrade-claude" {
            [void](Invoke-ClaudeSafeUpgrade)
            Invoke-PreInstallCleanup
            Install-WindowsLanguagePack
        }
        "uninstall" {
            [void](Resolve-ClaudePendingMsixUpdate)
            Uninstall-WindowsLanguagePack
        }
        "disable-updates" { Set-ClaudeAutoUpdates $false }
        "enable-updates" { Set-ClaudeAutoUpdates $true }
        "sync-skills" { Sync-CCSwitchSkills }
        "unsync-skills" { Unsync-CCSwitchSkills }
    }

    Stop-InstallLog
    if ($Interactive) {
        # 成功后也留一个停顿，否则管理员窗口会瞬间关闭，用户看不到结果（issue #199）
        Write-Host ""
        [void](Read-Host "操作完成，按 Enter 关闭此窗口")
    }
    exit 0
}
catch {
    Write-Host ""
    Write-Host "[错误] $($_.Exception.Message)" -ForegroundColor Red
    if ($_.ScriptStackTrace) {
        Write-Host "[错误] 出错位置: $($_.ScriptStackTrace)" -ForegroundColor DarkGray
    }
    if ($script:InstallLogPath -and (Test-Path -LiteralPath $script:InstallLogPath)) {
        Write-Host "[错误] 详细日志已写入: $($script:InstallLogPath)" -ForegroundColor Red
    }
    Stop-InstallLog
    if ($Interactive) {
        [void](Read-Host "安装未完成，按 Enter 退出")
    }
    exit 1
}

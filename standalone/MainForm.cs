using System.Diagnostics;
using System.Drawing.Drawing2D;

namespace ClaudeZhStandalone;

public sealed class MainForm : Form
{
    private const int MaxLogLength = 120_000;
    private static readonly Color Background = Color.FromArgb(247, 245, 241);
    private static readonly Color Ink = Color.FromArgb(47, 40, 42);
    private static readonly Color Muted = Color.FromArgb(124, 111, 107);
    private static readonly Color Accent = Color.FromArgb(184, 86, 65);
    private static readonly Color BannerBg = Color.FromArgb(255, 248, 236);
    private static readonly Color BannerBorder = Color.FromArgb(223, 180, 128);

    private readonly Label status = new() { Dock = DockStyle.Fill, Text = "准备就绪 · 选择目标应用与语言后开始", Font = new Font("Microsoft YaHei UI", 10F), ForeColor = Ink, TextAlign = ContentAlignment.MiddleLeft };
    private readonly TextBox log = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None, BackColor = Color.FromArgb(251, 249, 245), ForeColor = Ink, Font = new Font("Consolas", 9.5F) };
    private readonly Button upgradeClaude = new() { Text = "升级官方版", Dock = DockStyle.Fill, Height = 40, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Accent, Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold) };
    private readonly Button restore = new() { Text = "恢复官方文件", Dock = DockStyle.Fill, Height = 40, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Ink };
    private readonly Button close = new() { Text = "退出", Dock = DockStyle.Fill, Height = 40, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Ink };
    private readonly Button install = new() { Text = "开始汉化   →", Dock = DockStyle.Fill, Height = 48, FlatStyle = FlatStyle.Flat, BackColor = Accent, ForeColor = Color.White, Font = new Font("Microsoft YaHei UI", 11F, FontStyle.Bold) };
    private readonly CheckBox blockAutoUpdate = new() { Text = "暂停后台偷更（防清零打不开；要更新点底部「升级官方版」）", Checked = true, ForeColor = Ink };
    private readonly CheckBox ownership = new() { Text = "需要时接管 WindowsApps 目录所有权（完成后自动归还系统所有权）", Dock = DockStyle.Fill, Height = 38, ForeColor = Muted };
    private readonly ProgressBar progress = new() { Dock = DockStyle.Bottom, Style = ProgressBarStyle.Marquee, Height = 4, Visible = false };
    private readonly ComboBox targetApp = new() { DropDownStyle = ComboBoxStyle.DropDownList, Font = new Font("Microsoft YaHei UI", 10.5F), Width = 240 };
    private readonly ComboBox language = new() { DropDownStyle = ComboBoxStyle.DropDownList, Font = new Font("Microsoft YaHei UI", 10.5F), Width = 260 };
    private readonly Label targetHint = new() { AutoSize = true, ForeColor = Muted, Location = new Point(2, 116) };

    // 更新识别与热更新控件
    private readonly Label versionBadge = new() { AutoSize = true, ForeColor = Muted, Font = new Font("Microsoft YaHei UI", 9F), TextAlign = ContentAlignment.MiddleRight };
    private readonly Button checkUpdateBtn = new() { Text = "检查更新", AutoSize = false, Size = new Size(92, 32), FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Ink, Font = new Font("Microsoft YaHei UI", 9F) };
    private readonly Panel updateBannerHost = new() { Dock = DockStyle.Fill, Padding = new Padding(26, 0, 26, 12), BackColor = Background, Visible = false };
    private readonly Label updateBannerText = new() { Dock = DockStyle.Fill, ForeColor = Ink, Font = new Font("Microsoft YaHei UI", 9.5F), TextAlign = ContentAlignment.MiddleLeft };
    private readonly Button updatePrimaryBtn = new() { Text = "一键更新资源", Dock = DockStyle.Fill, FlatStyle = FlatStyle.Flat, BackColor = Accent, ForeColor = Color.White, Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Bold) };
    private readonly Button updateDetailBtn = new() { Text = "查看详情", Dock = DockStyle.Fill, FlatStyle = FlatStyle.Flat, BackColor = Color.White, ForeColor = Ink, Font = new Font("Microsoft YaHei UI", 9F) };
    private TableLayoutPanel rootLayout = null!;
    private RowStyle updateBannerRow = null!;
    private UpdateCheckResult? lastUpdateCheck;
    private ClaudeOfficialUpdateCheckResult? lastClaudeOfficialCheck;
    private bool checkingUpdate;
    private bool busy;
    private bool suppressAutoUpdateWarning;

    public MainForm()
    {
        Text = "Claude Desktop & Antigravity 中文助手";
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(1040, 770);
        MinimumSize = new Size(920, 670);
        Font = new Font("Microsoft YaHei UI", 9F);
        BackColor = Background;
        Icon = AppIcon.Create();
        ShowIcon = true;

        updateBannerRow = new RowStyle(SizeType.Absolute, 0);
        rootLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(0) };
        rootLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 114));
        rootLayout.RowStyles.Add(updateBannerRow);
        rootLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 228));
        rootLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        rootLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 92));
        Controls.Add(rootLayout);
        rootLayout.Controls.Add(Header(), 0, 0);
        rootLayout.Controls.Add(BuildUpdateBanner(), 0, 1);
        rootLayout.Controls.Add(LanguageCard(), 0, 2);
        rootLayout.Controls.Add(LogCard(), 0, 3);
        rootLayout.Controls.Add(Footer(), 0, 4);

        RefreshVersionBadge();
        UpdateTargetUI();

        Shown += async (_, _) =>
        {
            await Task.WhenAll(CheckUpdateAsync(silent: true), CheckClaudeOfficialUpdateAsync(silent: true));
        };
        FormClosing += (_, e) =>
        {
            if (!busy) return;
            e.Cancel = true;
            MessageBox.Show("当前任务正在执行，请等待结束后再退出。", "请稍候", MessageBoxButtons.OK, MessageBoxIcon.Information);
        };
    }

    private Control Header()
    {
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, Padding = new Padding(30, 24, 26, 10), BackColor = Background };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 78));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 220));

        using var headerIcon = AppIcon.Create(96);
        var icon = new PictureBox { Image = headerIcon.ToBitmap(), Size = new Size(62, 62), SizeMode = PictureBoxSizeMode.Zoom, Anchor = AnchorStyles.Left };
        var titles = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(0, 3, 0, 0) };
        titles.Controls.Add(new Label { Text = "Claude Desktop & Antigravity 中文助手", Font = new Font("Microsoft YaHei UI", 19F, FontStyle.Bold), AutoSize = true, ForeColor = Ink });
        titles.Controls.Add(new Label { Text = "支持双桌面端本地汉化与无损还原  /  独立 Windows 版（支持在线热更）", Font = new Font("Microsoft YaHei UI", 9F), AutoSize = true, ForeColor = Muted, Padding = new Padding(0, 7, 0, 0) });

        var rightBox = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(0, 4, 0, 0), RightToLeft = RightToLeft.Yes };
        checkUpdateBtn.FlatAppearance.BorderColor = Color.FromArgb(215, 207, 198);
        checkUpdateBtn.Click += async (_, _) => await CheckUpdateAsync(silent: false);
        rightBox.Controls.Add(checkUpdateBtn);
        versionBadge.Padding = new Padding(0, 6, 0, 0);
        rightBox.Controls.Add(versionBadge);

        layout.Controls.Add(icon, 0, 0);
        layout.Controls.Add(titles, 1, 0);
        layout.Controls.Add(rightBox, 2, 0);
        return layout;
    }

    private Control BuildUpdateBanner()
    {
        var card = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, Padding = new Padding(16, 8, 14, 8), BackColor = BannerBg };
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 134));
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 96));
        card.Paint += (_, e) =>
        {
            using var pen = new Pen(BannerBorder, 1);
            e.Graphics.DrawRectangle(pen, 0, 0, card.Width - 1, card.Height - 1);
        };
        updatePrimaryBtn.FlatAppearance.BorderSize = 0;
        updatePrimaryBtn.Margin = new Padding(8, 2, 0, 2);
        updateDetailBtn.FlatAppearance.BorderColor = BannerBorder;
        updateDetailBtn.Margin = new Padding(8, 2, 0, 2);

        updatePrimaryBtn.Click += async (_, _) => await OnUpdatePrimaryActionAsync();
        updateDetailBtn.Click += (_, _) =>
        {
            try { Updater.OpenReleasePage(lastUpdateCheck?.ReleaseUrl); }
            catch (Exception ex) { AppendLog($"无法打开发布页：{ex.Message}"); }
        };

        card.Controls.Add(updateBannerText, 0, 0);
        card.Controls.Add(updatePrimaryBtn, 1, 0);
        card.Controls.Add(updateDetailBtn, 2, 0);
        updateBannerHost.Controls.Add(card);
        return updateBannerHost;
    }

    private void SetUpdateBannerVisible(bool visible)
    {
        updateBannerHost.Visible = visible;
        updateBannerRow.Height = visible ? 68 : 0;
    }

    private void RefreshVersionBadge(string? suffix = null)
    {
        var (effectiveVer, hotUpdated) = Updater.GetCurrentVersionState();
        var baseText = hotUpdated ? $"资源 v{effectiveVer}（已热更）" : $"当前版本 v{effectiveVer}";
        versionBadge.Text = string.IsNullOrWhiteSpace(suffix) ? baseText : $"{baseText} · {suffix}";
    }

    private async Task CheckUpdateAsync(bool silent)
    {
        if (checkingUpdate || busy) return;
        checkingUpdate = true;
        checkUpdateBtn.Enabled = false;
        if (!silent)
        {
            checkUpdateBtn.Text = "检查中…";
            status.Text = "正在检查最新汉化资源版本…";
        }
        try
        {
            var result = await Updater.CheckAsync();
            lastUpdateCheck = result;
            if (IsDisposed || Disposing) return;

            if (result.Status == "hot_update_available")
            {
                var sizeMb = result.PayloadSize > 0 ? $"{result.PayloadSize / 1024.0 / 1024.0:F1} MB" : "约 8 MB";
                var summary = result.Notes.Length > 0 ? $" · {result.Notes[0]}" : "";
                updateBannerText.Text = $"发现新版本 v{result.LatestVersion}（资源包 {sizeMb}，免重下整包）{summary}";
                updatePrimaryBtn.Text = "一键更新资源";
                SetUpdateBannerVisible(true);
                RefreshVersionBadge($"有新版 v{result.LatestVersion}");
                if (!silent)
                {
                    status.Text = result.Message;
                    AppendLog($"[更新检查] {result.Message}");
                }
            }
            else if (result.Status == "shell_update_required")
            {
                updateBannerText.Text = $"发现新版主程序 v{result.LatestVersion}（需更新程序外壳以启用全部新特性）";
                updatePrimaryBtn.Text = "下载新版程序";
                SetUpdateBannerVisible(true);
                RefreshVersionBadge($"需升级 v{result.LatestVersion}");
                if (!silent)
                {
                    status.Text = result.Message;
                    AppendLog($"[更新检查] {result.Message}");
                }
            }
            else if (result.Status == "up_to_date")
            {
                SetUpdateBannerVisible(false);
                RefreshVersionBadge("已是最新");
                if (!silent)
                {
                    status.Text = result.Message;
                    AppendLog($"[更新检查] {result.Message}");
                }
            }
            else
            {
                RefreshVersionBadge(silent ? null : "未连接");
                if (!silent)
                {
                    status.Text = result.Message;
                    AppendLog($"[更新检查] {result.Message}");
                }
            }
        }
        finally
        {
            checkingUpdate = false;
            if (!IsDisposed && !Disposing)
            {
                checkUpdateBtn.Text = "检查更新";
                checkUpdateBtn.Enabled = !busy;
            }
        }
    }

    private async Task OnUpdatePrimaryActionAsync()
    {
        if (busy || lastUpdateCheck is null) return;
        if (lastUpdateCheck.Status == "shell_update_required")
        {
            try { Updater.OpenReleasePage(lastUpdateCheck.ReleaseUrl); }
            catch (Exception ex) { AppendLog($"无法打开发布页：{ex.Message}"); }
            return;
        }
        if (lastUpdateCheck.Status != "hot_update_available" || lastUpdateCheck.Manifest is null) return;

        busy = true;
        install.Enabled = restore.Enabled = targetApp.Enabled = language.Enabled = blockAutoUpdate.Enabled = ownership.Enabled = checkUpdateBtn.Enabled = updatePrimaryBtn.Enabled = false;
        progress.Style = ProgressBarStyle.Continuous;
        progress.Value = 0;
        progress.Visible = true;
        log.Clear();
        AppendLog($"开始在线热更新至 v{lastUpdateCheck.LatestVersion}（无需重下整包，将执行 SHA-256 校验）…");

        var reporter = new Progress<(int Percent, string Message)>(p =>
        {
            if (IsDisposed || Disposing) return;
            progress.Value = Math.Clamp(p.Percent, 0, 100);
            status.Text = p.Message;
        });

        try
        {
            var applied = await Updater.ApplyHotUpdateAsync(lastUpdateCheck.Manifest, reporter);
            AppendLog($"校验和：{applied.Sha256}");
            AppendLog($"生效目录：{applied.PayloadRoot}");
            AppendLog(applied.Message);
            status.Text = applied.Message;
            SetUpdateBannerVisible(false);
            RefreshVersionBadge("已是最新");
            lastUpdateCheck = null;
        }
        catch (Exception ex)
        {
            status.Text = "在线更新失败，原有资源不受影响，可继续离线使用。";
            AppendLog($"[热更新失败] {ex.Message}");
        }
        finally
        {
            busy = false;
            progress.Style = ProgressBarStyle.Marquee;
            progress.Visible = false;
            install.Enabled = restore.Enabled = targetApp.Enabled = checkUpdateBtn.Enabled = updatePrimaryBtn.Enabled = true;
            UpdateTargetUI();
        }
    }

    private async Task CheckClaudeOfficialUpdateAsync(bool silent)
    {
        try
        {
            var res = await ClaudeOfficialUpdater.CheckAsync();
            lastClaudeOfficialCheck = res;
            if (IsDisposed || Disposing) return;
            UpdateTargetUI();
            if (!silent && !string.IsNullOrWhiteSpace(res.Message))
            {
                AppendLog($"[Claude 官方版检查] {res.Message}");
            }
        }
        catch { }
    }

    private async Task OnUpgradeClaudeClickedAsync()
    {
        if (busy || IsAntigravity) return;
        upgradeClaude.Enabled = false;
        status.Text = "正在检测 Claude 官方最新正式版本…";
        try
        {
            var info = await ClaudeOfficialUpdater.CheckAsync();
            lastClaudeOfficialCheck = info;
            UpdateTargetUI();

            var detailLine = info.Status switch
            {
                "pending_ready" => $"本机已就绪挂起官方新版 {info.PendingVersion}（当前 {info.CurrentVersion}），将直接免重下安全切换。",
                "update_available" => $"发现官方新版 {info.LatestVersion}（当前 {(string.IsNullOrEmpty(info.CurrentVersion) ? "未知" : info.CurrentVersion)}{(info.Size > 0 ? $"，安装包约 {info.Size / 1024.0 / 1024.0:F0} MB" : "")}），将从官方源下载并校验 Anthropic 数字签名与 SHA-256 后安全升级。",
                "up_to_date" => $"当前 Claude（{info.CurrentVersion}）已是官方最新正式版。继续将重新校对中文补丁并保持防偷更保护。",
                _ => $"未能预先读取官方版本号（{info.Message}），点击「是」将由提权安装器再次尝试检测并升级。",
            };

            var confirm = MessageBox.Show(
                $"{detailLine}\n\n" +
                "安全升级流程将执行以下步骤（彻底避免半夜偷更清零文件打不开）：\n" +
                "1. 请求 Windows 管理员权限并彻底关闭 Claude 及后台服务 CoworkVMService；\n" +
                "2. 无占用干净安装已验签的官方新版（或直接切换本地挂起新版）；\n" +
                $"3. 自动重新注入{LanguageName}（{LanguageCode}）补丁并保持防后台偷更保护，最后重新打开 Claude。\n\n" +
                "请先保存正在进行的对话与工作，确定开始一键安全升级吗？",
                "一键安全升级 Claude 官方版",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (confirm != DialogResult.Yes)
            {
                status.Text = "已取消升级。";
                return;
            }
        }
        finally
        {
            if (!IsDisposed && !Disposing) upgradeClaude.Enabled = !busy;
        }

        await RunAsync("upgrade-claude", skipRunningPrompt: true);
        await CheckClaudeOfficialUpdateAsync(silent: true);
    }

    private Control LanguageCard()
    {
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(26, 18, 26, 16), BackColor = Color.White, Margin = new Padding(26, 0, 26, 0) };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 63));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 37));

        var left = new Panel { Dock = DockStyle.Fill, Padding = new Padding(2, 0, 20, 0) };
        left.Controls.Add(new Label { Text = "01   选择目标应用与语言", Font = new Font("Microsoft YaHei UI", 11F, FontStyle.Bold), ForeColor = Ink, AutoSize = true, Location = new Point(2, 6) });
        left.Controls.Add(new Label { Text = "目标应用", ForeColor = Muted, AutoSize = true, Location = new Point(2, 42) });
        targetApp.Items.AddRange(new object[] { "Claude Desktop（桌面端）", "Antigravity（桌面端）" });
        targetApp.SelectedIndex = 0;
        targetApp.Location = new Point(2, 66);
        targetApp.SelectedIndexChanged += (_, _) => UpdateTargetUI();
        left.Controls.Add(targetApp);

        left.Controls.Add(new Label { Text = "界面语言", ForeColor = Muted, AutoSize = true, Location = new Point(256, 42) });
        language.Items.AddRange(new object[] { "简体中文（zh-CN）", "繁體中文（台灣 · zh-TW）", "繁體中文（香港 · zh-HK）" });
        language.SelectedIndex = 0;
        language.Location = new Point(256, 66);
        left.Controls.Add(language);
        left.Controls.Add(targetHint);

        var right = new Panel { Dock = DockStyle.Fill, Padding = new Padding(14, 14, 2, 0) };
        install.FlatAppearance.BorderSize = 0;
        install.Click += async (_, _) => await RunAsync("install");
        install.Dock = DockStyle.Top;
        right.Controls.Add(install);
        blockAutoUpdate.Dock = DockStyle.None;
        blockAutoUpdate.Location = new Point(2, 68);
        blockAutoUpdate.Width = 316;
        blockAutoUpdate.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        blockAutoUpdate.Height = 46;
        blockAutoUpdate.CheckedChanged += (_, _) =>
        {
            if (suppressAutoUpdateWarning || busy || IsAntigravity || blockAutoUpdate.Checked) return;
            var confirm = MessageBox.Show(
                "微软商店版（MSIX）Claude 在后台自动更新时，系统会把已汉化的旧版核心文件清零，导致下次直接打不开。\n\n" +
                "保持勾选并非永久不更新：它仅写入官方原生策略 disableAutoUpdates=1 挡住半夜偷更，不会影响第三方中转配置；以后想升官方新版，只需点本程序底部「升级官方版」即可一键安全升级并自动重新汉化！\n\n" +
                "确定仍要取消勾选、允许 Claude 继续在后台静默自动更新吗？",
                "取消防偷更保护风险提醒",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes)
            {
                suppressAutoUpdateWarning = true;
                try { blockAutoUpdate.Checked = true; }
                finally { suppressAutoUpdateWarning = false; }
            }
        };
        right.Controls.Add(blockAutoUpdate);
        ownership.Dock = DockStyle.None;
        ownership.Location = new Point(2, 118);
        ownership.Width = 316;
        ownership.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        ownership.Height = 46;
        right.Controls.Add(ownership);

        layout.Controls.Add(left, 0, 0);
        layout.Controls.Add(right, 1, 0);
        return layout;
    }

    private Control LogCard()
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(26, 18, 26, 14), BackColor = Background };
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, BackColor = Color.White, Padding = new Padding(18, 14, 18, 16) };
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 32));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.Controls.Add(new Label { Text = "02   执行进度与日志", Font = new Font("Microsoft YaHei UI", 10F, FontStyle.Bold), ForeColor = Ink, Dock = DockStyle.Fill }, 0, 0);
        layout.Controls.Add(status, 0, 1);
        layout.Controls.Add(log, 0, 2);
        panel.Controls.Add(layout);
        panel.Controls.Add(progress);
        progress.BringToFront();
        return panel;
    }

    private Control Footer()
    {
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, Padding = new Padding(26, 14, 26, 20), BackColor = Background };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 188));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 152));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 100));
        layout.Controls.Add(new Label { Text = "本地补丁 · 保留备份 · 支持一键安全升级官方版与在线热更", ForeColor = Muted, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
        layout.Controls.Add(upgradeClaude, 1, 0);
        layout.Controls.Add(restore, 2, 0);
        layout.Controls.Add(close, 3, 0);
        upgradeClaude.Margin = restore.Margin = close.Margin = new Padding(8, 0, 0, 0);
        upgradeClaude.FlatAppearance.BorderColor = Accent;
        upgradeClaude.Click += async (_, _) => await OnUpgradeClaudeClickedAsync();
        close.Click += (_, _) => Close();
        restore.Click += async (_, _) =>
        {
            var appName = IsAntigravity ? "Antigravity" : "Claude Desktop";
            if (MessageBox.Show($"将关闭 {appName}，并使用备份恢复官方文件。继续吗？", "恢复官方文件", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                await RunAsync("uninstall", skipRunningPrompt: true);
        };
        return layout;
    }

    private bool IsAntigravity => targetApp.SelectedIndex == 1;
    private string TargetCode => IsAntigravity ? "antigravity" : "claude";
    private string TargetName => IsAntigravity ? "Antigravity" : "Claude Desktop";
    private string LanguageCode => IsAntigravity ? "zh-CN" : language.SelectedIndex switch { 1 => "zh-TW", 2 => "zh-HK", _ => "zh-CN" };
    private string LanguageName => IsAntigravity ? "简体中文" : language.SelectedIndex switch { 1 => "繁體中文（台灣）", 2 => "繁體中文（香港）", _ => "简体中文" };

    private void UpdateTargetUI()
    {
        if (IsAntigravity)
        {
            language.SelectedIndex = 0;
            language.Enabled = false;
            blockAutoUpdate.Visible = false;
            ownership.Checked = false;
            ownership.Visible = false;
            upgradeClaude.Visible = false;
            var det = Installer.DetectAntigravity();
            targetHint.ForeColor = Muted;
            targetHint.Text = det.Installed
                ? $"已检测到 Antigravity（{(string.IsNullOrEmpty(det.Version) ? "桌面版" : det.Version)} · {(det.Patched ? "已汉化" : "未汉化")}）。点击开始后才会修改。"
                : "未在默认用户目录检测到 Antigravity；点击开始后会再次检查。";
        }
        else
        {
            language.Enabled = !busy;
            blockAutoUpdate.Visible = true;
            blockAutoUpdate.Enabled = !busy;
            ownership.Visible = true;
            ownership.Enabled = !busy;
            upgradeClaude.Visible = true;
            upgradeClaude.Enabled = !busy;
            var stab = Installer.DetectClaudeStability();
            var guardText = stab.AutoUpdateBlocked
                ? "防半夜偷更：已开启"
                : stab.HklmBlocksHkcu
                    ? "防半夜偷更：受企业策略接管"
                    : "防半夜偷更：未开启（汉化时自动开启）";

            var official = lastClaudeOfficialCheck;
            if (!string.IsNullOrEmpty(stab.PendingUpdateVersion))
            {
                upgradeClaude.Text = $"升级官方版 ({stab.PendingUpdateVersion})";
                targetHint.ForeColor = Accent;
                targetHint.Text = $"检测到挂起新版（{stab.PendingUpdateVersion}）导致打不开，点「升级官方版」或「开始汉化」自动切换修复。";
            }
            else if (stab.ActiveArchiveBroken)
            {
                upgradeClaude.Text = "升级官方版";
                targetHint.ForeColor = Accent;
                targetHint.Text = "检测到当前商店版核心归档受损（0 字节），点击「升级官方版」或「开始汉化」将自动提权修复。";
            }
            else if (official is not null && official.Status == "update_available" && !string.IsNullOrEmpty(official.LatestVersion))
            {
                upgradeClaude.Text = $"升级官方版 ({official.LatestVersion})";
                targetHint.ForeColor = Accent;
                targetHint.Text = $"发现 Claude 官方新版 {official.LatestVersion}！点底部「升级官方版」可一键安全升级并自动重汉化。";
            }
            else
            {
                upgradeClaude.Text = "升级官方版";
                targetHint.ForeColor = Muted;
                targetHint.Text = $"点击开始后才会关闭并修改 Claude Desktop。{guardText}；想更新请点底部「升级官方版」。";
            }
        }
    }

    private async Task RunAsync(string action, bool skipRunningPrompt = false)
    {
        if (busy) return;

        if (!skipRunningPrompt && !IsAntigravity && Installer.IsClaudeRunning())
        {
            var answer = MessageBox.Show(
                "检测到 Claude Desktop 正在运行。\n\n" +
                "安装补丁需要改写 Claude.exe，运行中的实例会锁住文件导致失败。\n\n" +
                "是否现在关闭 Claude Desktop 并继续？",
                "请先关闭 Claude", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;
        }
        else if (!skipRunningPrompt && IsAntigravity && Installer.IsAntigravityRunning())
        {
            var answer = MessageBox.Show(
                "检测到 Antigravity 正在运行。\n\n" +
                "安装或恢复补丁需要关闭 Antigravity 并修改其资源目录。\n\n" +
                "是否现在关闭 Antigravity 并继续？",
                "请先关闭 Antigravity", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;
        }

        busy = true;
        install.Enabled = upgradeClaude.Enabled = restore.Enabled = targetApp.Enabled = language.Enabled = blockAutoUpdate.Enabled = ownership.Enabled = checkUpdateBtn.Enabled = updatePrimaryBtn.Enabled = false;
        progress.Style = ProgressBarStyle.Marquee;
        progress.Visible = true;
        status.Text = action switch
        {
            "upgrade-claude" => $"正在安全升级 Claude 官方版并自动安装{LanguageName}，请稍候…",
            "install" => $"正在为 {TargetName} 安装{LanguageName}，请稍候…",
            _ => $"正在恢复 {TargetName} 官方文件…",
        };
        log.Clear();
        var (effectiveVer, hotUpdated) = Updater.GetCurrentVersionState();
        AppendLog(action switch
        {
            "upgrade-claude" => $"开始：使用 v{effectiveVer}{(hotUpdated ? "（热更资源）" : "")} 一键安全升级 Claude 官方版并自动安装{LanguageName}（{LanguageCode}）。",
            "install" => $"开始：使用 v{effectiveVer}{(hotUpdated ? "（热更资源）" : "")} 检测 {TargetName} 并安装{LanguageName}（{LanguageCode}）。",
            _ => $"开始：为 {TargetName} 恢复官方文件。",
        });
        var payloadRoot = Installer.PayloadRoot;
        try
        {
            var result = await Installer.RunAsync(action, LanguageCode, ownership.Checked,
                Path.Combine(Path.GetTempPath(), "ClaudeDesktop-ZH-CN"),
                Path.Combine(payloadRoot, "scripts"), Path.Combine(payloadRoot, "resources"),
                AppendLog, target: TargetCode, keepAutoUpdates: !IsAntigravity && (action == "install" || action == "upgrade-claude") && !blockAutoUpdate.Checked);
            var success = result.ExitCode == 0;
            status.Text = success
                ? (action == "upgrade-claude"
                    ? $"Claude 官方版已安全升级并完成{LanguageName}汉化。"
                    : action == "install" ? $"{TargetName} {LanguageName}安装完成。" : $"已恢复 {TargetName} 官方文件。")
                : "操作未完成，请查看日志。";
            AppendLog(success ? "执行器返回成功。" : $"执行器退出码：{result.ExitCode}");
            if (!success && result.Output.Contains("被进程占用", StringComparison.Ordinal))
            {
                AppendLog($"提示：失败原因是文件仍被进程占用，不是权限问题。请完全退出 {TargetName} 后重试。");
            }
            AppendLog($"日志：{result.LogPath}");
        }
        catch (Exception ex) { status.Text = "执行失败，请查看日志。"; AppendLog(ex.ToString()); }
        finally
        {
            busy = false;
            progress.Visible = false;
            install.Enabled = upgradeClaude.Enabled = restore.Enabled = targetApp.Enabled = checkUpdateBtn.Enabled = updatePrimaryBtn.Enabled = true;
            UpdateTargetUI();
        }
    }

    private void AppendLog(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || IsDisposed || Disposing) return;
        if (InvokeRequired)
        {
            try { BeginInvoke(() => AppendLog(text)); } catch { }
            return;
        }
        if (log.TextLength > MaxLogLength)
        {
            log.Text = log.Text[(log.TextLength - MaxLogLength / 2)..];
            log.SelectionStart = log.TextLength;
        }
        log.AppendText(text + Environment.NewLine);
    }
}

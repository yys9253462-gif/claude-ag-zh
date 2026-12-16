using System.Text.Json;

namespace ClaudeZhStandalone;

internal static class EntryPoint
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Contains("--self-test"))
        {
            try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }
            Installer.UseEmbeddedOnlyForSelfTest = true;
            return SelfTest().GetAwaiter().GetResult();
        }
        if (args.Contains("--check-update-json"))
        {
            try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }
            var check = Updater.CheckAsync().GetAwaiter().GetResult();
            Console.WriteLine(JsonSerializer.Serialize(check));
            return check.Status == "error" ? 1 : 0;
        }
        if (args.Contains("--apply-update-json"))
        {
            try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }
            return ApplyUpdateCli().GetAwaiter().GetResult();
        }
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
        return 0;
    }

    private static async Task<int> ApplyUpdateCli()
    {
        var check = await Updater.CheckAsync();
        if (check.Status != "hot_update_available" || check.Manifest is null)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                ok = false,
                status = check.Status,
                message = check.Message,
                effective_version = check.EffectiveVersion,
            }));
            return check.Status == "up_to_date" ? 0 : 1;
        }
        try
        {
            var applied = await Updater.ApplyHotUpdateAsync(check.Manifest);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                ok = applied.Ok,
                version = applied.Version,
                payload_root = applied.PayloadRoot,
                active_payload_root = Installer.PayloadRoot,
                sha256 = applied.Sha256,
                message = applied.Message,
            }));
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = ex.Message }));
            return 1;
        }
    }

    private static async Task<int> SelfTest()
    {
        var root = Path.Combine(Path.GetTempPath(), "ClaudeDesktop-ZH-CN-self-test");
        Directory.CreateDirectory(root);
        var scripts = Path.Combine(Installer.PayloadRoot, "scripts");
        var resources = Path.Combine(Installer.PayloadRoot, "resources");
        var agResources = Path.Combine(resources, "antigravity");
        if (!File.Exists(Path.Combine(scripts, "install_windows.ps1")) ||
            !File.Exists(Path.Combine(scripts, "install_antigravity_windows.ps1")) ||
            !File.Exists(Path.Combine(resources, "frontend-zh-CN.json")) ||
            !File.Exists(Path.Combine(resources, "frontend-hardcoded-zh-CN.json")) ||
            !File.Exists(Path.Combine(agResources, "dom-translator.js")) ||
            !File.Exists(Path.Combine(agResources, "menu-translator.js")) ||
            !File.Exists(Path.Combine(agResources, "swarm-translator.js")) ||
            !File.Exists(Path.Combine(agResources, "swarm-redirects-hook.js")))
        {
            Console.Error.WriteLine("内嵌资源不完整。");
            return 1;
        }

        // 1) Claude 直连路径（-SelfTest 只读模式）
        var direct = await Installer.RunDirectSelfTest(Path.Combine(scripts, "install_windows.ps1"), Path.Combine(root, "direct"), Console.WriteLine);
        Console.WriteLine($"SELF_TEST_DIRECT_EXIT={direct.ExitCode}");
        if (direct.ExitCode != 0)
        {
            Console.Error.WriteLine("直连执行路径失败。");
            return 1;
        }

        // 2) Claude 提权包装路径（非提权自检）
        var wrapperDir = Path.Combine(root, "wrapper");
        Directory.CreateDirectory(wrapperDir);
        var wrapperCheck = await Installer.RunWrapperSelfTest(Path.Combine(scripts, "install_windows.ps1"), wrapperDir, Console.WriteLine);
        Console.WriteLine($"SELF_TEST_WRAPPER_EXIT={wrapperCheck.ExitCode}");
        if (wrapperCheck.ExitCode != 0)
        {
            Console.Error.WriteLine("提权包装路径失败。");
            return 1;
        }

        // 3) Antigravity 只读自检路径
        var agCheck = await Installer.RunAntigravitySelfTest(Path.Combine(scripts, "install_antigravity_windows.ps1"), Path.Combine(root, "antigravity"), Console.WriteLine);
        Console.WriteLine($"SELF_TEST_ANTIGRAVITY_EXIT={agCheck.ExitCode}");
        if (agCheck.ExitCode != 0)
        {
            Console.Error.WriteLine("Antigravity 自检路径失败。");
            return 1;
        }

        Console.WriteLine("SELF_TEST_OK");
        return 0;
    }
}

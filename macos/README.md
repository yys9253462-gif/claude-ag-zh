# Claude & Antigravity 中文助手 · macOS 便携版 0.13.4

这是 Mac 专用的双端启动器与离线汉化资源包，不依赖 Windows 可执行程序或 Magpie。

- **Antigravity 简体中文全面汉化（v0.13.4 同源 · 适配 `v2.43.1.0`）**：
  - 7,903 条主界面与斜杠命令词条 + 1,548 条动态正则规则，官方全站可译词库覆盖率达 99.65%，完整覆盖全部核心斜杠命令、21 个内置技能（含 `memory`）、官方市场插件与窗口控件新模块；
  - 完整内嵌 `/swarm` 蜂群面板专精翻译器与协议响应拦截钩子，本地与远程安全外壳协议（SSH）蜂群双端生效；
  - 原生菜单栏、托盘、加载页汉化及对话/章节标题原生自动中文生成；
  - 采用就地无损归档差量修补，不触碰 `app.asar.unpacked` 原生扩展，自动同步 `ElectronAsarIntegrity` 摘要并保留原应用权限清单重签。
- **Claude Desktop 三语全面汉化（适配 `19.56994.1.0` · 开箱直启中文）**：支持简体中文（`zh-CN`）、繁體中文（台灣 `zh-TW`）、繁體中文（香港 `zh-HK`），内置 76,505 前端词条 + 3,044 桌面词条 + 55 动态词条 + 4,430 画布与幻灯片编辑器词条 + 4,810 硬编码规则 + 126 条斜杠命令，兼容无根级 `i18n/en-US.json` 新归档布局，解除跨进程语言死锁并自动覆盖框架壳层、画布/幻灯片编辑器与本地执行授权窗。

**验证状态：已在构建机完成打包、真实 Antigravity 归档沙箱差量修补/完整性哈希同步/无损还原实测、Shell 语法检查、ZIP 字节一致性与 Unix 执行权限校验；尚未在真实 macOS 实机上验收 `codesign` 临时签名、图形确认框与启动流程。**

## 使用前提

- macOS 11 或更新版本（支持 Apple Silicon 与 Intel）。
- 目标应用位于 `/Applications` 或用户 `~/Applications` 目录：
  - Antigravity：`/Applications/Antigravity.app` 或 `~/Applications/Antigravity.app`
  - Claude Desktop：`/Applications/Claude.app` 或 `~/Applications/Claude.app`
- 已安装 **Python 3.10 或更新版本**（支持 Homebrew `/opt/homebrew/bin/python3`、python.org `/usr/local/bin/python3` 或系统 `/usr/bin/python3`）。
- 若目标应用安装在系统 `/Applications` 目录，修改与重签名时需要输入 Mac 管理员登录密码（密码由系统 `sudo` 读取，绝不记录到日志）。

## 使用方法

- **内置在线检查更新与 8 兆资源热更新**：在操作菜单末尾选择「检查并在线更新汉化资源」，自动拉取最新更新清单并经 `SHA-256` 逐字节校验后原地更新脚本与词库，无需重新下载整包镜像；如外壳本体有大版本改动，将自动提示前往下载页。
- **方式一（推荐 · 原生 `.dmg` 镜像）**：双击打开 `ClaudeDesktop-ZH-CN-macOS-0.13.4.dmg`，将 `ClaudeDesktop-ZH-CN.app` 拖入右侧 `Applications` 文件夹后打开（也可直接在镜像窗口双击 `打开中文助手.command`）。
- **方式二（便携 `.zip` 压缩包）**：解压 `ClaudeDesktop-ZH-CN-macOS-0.13.4.zip`，保持 `.app` 与其内部目录完整。

1. 打开后按以下流程操作：
2. 双击 `ClaudeDesktop-ZH-CN.app`（或双击备用入口 `打开中文助手.command`）。
3. 在弹出的操作选择窗口中选择目标应用与操作（例如「Antigravity · 简体中文（含蜂群与全部斜杠命令）」），点击「下一步」。此时不会修改或关闭任何应用。
4. 保存当前工作后，在确认框点击「开始执行」。如需管理员权限，在终端窗口输入登录密码（输入时不会回显字符）。
5. 完成后工具会自动尝试重新打开目标应用，检查中文界面、斜杠命令与蜂群面板是否生效。

> 本工具没有 Apple Developer ID 签名或公证。如 macOS 提示无法验证开发者，请在「系统设置 → 隐私与安全性」中选择「仍要打开」，或在终端直接运行 `bash "打开中文助手.command"`（请勿全局关闭 Gatekeeper）。

## 无损恢复与日志

- 重新打开本工具，选择对应应用的「恢复官方原版（使用备份）」即可将完整官方备份无损恢复（含官方原签名）。
- 官方备份保存在应用同级目录：
  - Antigravity：`Antigravity.backup-before-zh-CN-<时间戳>.app`
  - Claude Desktop：`Claude.backup-before-zh-CN-<时间戳>.app`
- 命令行高级用法（直接调用 Antigravity 补丁器）：
  ```bash
  python3 -I "ClaudeDesktop-ZH-CN.app/Contents/Resources/scripts/patch_antigravity_macos.py" --app "/Applications/Antigravity.app"
  python3 -I "ClaudeDesktop-ZH-CN.app/Contents/Resources/scripts/patch_antigravity_macos.py" --app "/Applications/Antigravity.app" --restore
  ```
- 运行日志统一保存在 `~/Library/Logs/ClaudeDesktop-ZH-CN/`。

## 开发与校验

重新打包 `.zip`（跨平台，仅需 Python 标准库）或在 macOS 构建原生 `.dmg`（`bash macos/build_dmg.sh`）：

```bash
python3 -I macos/package.py
```

产物位于 `artifacts/macos/ClaudeDesktop-ZH-CN-macOS-0.13.4.zip` 与同名 `.sha256` 校验文件。

仅做只读资源完整性检查（不关闭也不修改本机任何应用）：

```bash
bash "ClaudeDesktop-ZH-CN.app/Contents/Resources/launch.command" --check
```

## 许可

MIT。详见包内 `LICENSE`、`NOTICE.md`、`UPSTREAM.lock.json` 以及 `resources/antigravity/LICENSE*`。本项目为非官方汉化工具。

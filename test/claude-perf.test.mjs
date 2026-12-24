import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const mainScript = join(repoRoot, "scripts", "install_windows.ps1");

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function computeIntegrity(buf, blockSize = 4 * 1024 * 1024) {
  const hash = sha256Hex(buf);
  const blocks = [];
  for (let off = 0; off < buf.length; off += blockSize) {
    blocks.push(sha256Hex(buf.subarray(off, Math.min(buf.length, off + blockSize))));
  }
  if (blocks.length === 0) blocks.push(hash);
  return { algorithm: "SHA256", hash, blockSize, blocks };
}

function buildAsar(headerTree, payloadChunks) {
  const headerJsonBuf = Buffer.from(JSON.stringify(headerTree), "utf8");
  const alignedLen = Math.ceil(headerJsonBuf.length / 4) * 4;
  const headerPadded = Buffer.alloc(alignedLen, 0);
  headerJsonBuf.copy(headerPadded);

  const prefix = Buffer.alloc(16);
  prefix.writeUInt32LE(4, 0);
  prefix.writeUInt32LE(8 + alignedLen, 4);
  prefix.writeUInt32LE(4 + alignedLen, 8);
  prefix.writeInt32LE(headerJsonBuf.length, 12);

  return {
    buffer: Buffer.concat([prefix, headerPadded, ...payloadChunks]),
    headerHash: sha256Hex(headerJsonBuf),
  };
}

function runPsScript(code) {
  return spawnSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", code],
    { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 }
  );
}

// 从 install_windows.ps1 安全加载所需函数与统一 C# 引擎（不执行脚本顶层主流程）
function psLoadHelperSnippet(functionNames) {
  const escapedScript = mainScript.replaceAll("'", "''");
  const escapedNames = functionNames.map((n) => `'${n}'`).join(", ");
  return `
    $ErrorActionPreference = 'Stop'
    $scriptPath = '${escapedScript}'
    $PSScriptRoot = Split-Path -Parent $scriptPath
    $Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $BaseLanguageList = '["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"'
    $LanguageListPattern = [System.Text.RegularExpressions.Regex]::Escape($BaseLanguageList) + '(?:(?:,"zh-CN")|(?:,"zh-TW")|(?:,"zh-HK"))*\\]'
    $AsarIntegrityBlockSize = 4 * 1024 * 1024
    $script:CurrentBackupSetPath = $null
    $script:SkipFrontendFileBackups = $false
    $script:ClaudeExeIntegrityCache = $null
    $script:LastDesktopShellChanged = 0

    $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$null, [ref]$null)
    $engineAssign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Extent.Text.StartsWith('$script:ClaudeZhFastEngineSource') }, $true)
    Invoke-Expression $engineAssign.Extent.Text

    $scriptsDirLiteral = "'" + (Split-Path -Parent $scriptPath).Replace("'", "''") + "'"
    foreach ($fnName in @(${escapedNames})) {
      $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fnName }, $true)
      if ($null -eq $fn) { throw "未找到函数定义: $fnName" }
      Invoke-Expression ($fn.Extent.Text.Replace('$PSScriptRoot', $scriptsDirLiteral))
    }
  `;
}

test("Aho-Corasick 零漂移引擎与参考旧算法在三语词库、三类冲突、$0/$data 与前向级联上逐字节完全等价", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "claude-ac-equiv-"));
  try {
    // 构造涵盖全部危险边界与冲突类型的综合 JS 样本
    const sampleJs = [
      'const a = { label:"Weekly review", title:"Appearance", alt:"Weekly review", alt2:"Appearance" };',
      'const b = sHt={nextRun:"Next run",name:"Name"}; const c = {nextRun:"Next run",name:"Name",solo:"Next run"};',
      'const d = {"aria-label":"Sort by", label:"Sort by", btn:"Sort by", x:"New project", y:="New project"};',
      'const e = zJt={all:"All",active:"Active",archived:"Archived"};',
      'const f = {defaultMessage:"Scheduled",id:"cXAlMRerxW", other:"Scheduled"};',
      'const g = { p1:"Add server policy", p2:\'Add server policy\', p3:"Write a message...", p4:`Write a message...` };',
      'const h = { esc:"\\"Active\\"", shared:"Active"Active", iconAlias:((icon)=>{const {icon:c}=e;let h=c===void 0?"Active":c;return h}), ternary:{icon:ok?"Active":"Archived", displayName:"Active"} };',
      'const i = { help:{body:"Applies to both the Cowork and Code tabs.\\n\\nExtra"} };',
      'const j = { dollar1:"Use $0 instead of $0.", dollar2:"$data" };',
      'const k = { lower:"matches", skip:"Search", keep:"Archived" };',
    ].join("\n");

    const samplePath = join(tempRoot, "sample.js");
    await writeFile(samplePath, sampleJs, "utf8");

    const psCode = `
      ${psLoadHelperSnippet([
        "Initialize-ClaudeZhFastEngine",
        "Require-File",
        "Get-FrontendHardcodedReplacements",
        "Test-PlainUiTextReplacement",
        "Test-StructuralJsReplacement",
        "Test-StructuralJsLiteralContext",
        "Replace-FrontendHardcodedText",
      ])}
      [void](Initialize-ClaudeZhFastEngine)

      $sampleText = [IO.File]::ReadAllText('${samplePath.replaceAll("'", "''")}', [Text.Encoding]::UTF8)

      # 1. 验证三语完整词库（zh-CN / zh-TW / zh-HK）
      foreach ($lang in @('zh-CN', 'zh-TW', 'zh-HK')) {
        $pairs = Get-FrontendHardcodedReplacements $lang
        # 抽选样本中确实命中的真实规则以及全部含 $0 / $data 的规则，与参考旧算法逐条比对
        $ruleSet = [ClaudeZh.AhoCorasickPatcher]::BuildRuleSetFromPairs($pairs)
        $ws = $ruleSet.CreateWorkspace()
        $acCount = 0
        $acText = $ruleSet.PatchText($sampleText, $ws, [ref]$acCount)

        # 参考旧算法：逐条按原顺序执行 Replace-FrontendHardcodedText
        $refText = $sampleText
        $refCount = 0
        for ($r = 0; $r -lt $pairs.Length; $r++) {
          $src = [string]$pairs[$r][0]
          $dst = [string]$pairs[$r][1]
          if (-not $refText.Contains($src)) { continue }
          $res = Replace-FrontendHardcodedText $refText $src $dst
          if ($res['Count'] -gt 0) {
            $refText = $res['Text']
            $refCount += $res['Count']
          }
        }
        if ($refCount -eq 0 -or [string]::Equals($refText, $sampleText, [StringComparison]::OrdinalIgnoreCase)) {
          $refText = $sampleText
          $refCount = 0
        }

        if ($acCount -ne $refCount) {
          throw "[$lang] 替换计数不一致: AC=$acCount vs REF=$refCount"
        }
        if (-not [string]::Equals($acText, $refText, [StringComparison]::Ordinal)) {
          throw "[$lang] 替换输出存在字节差异！"
        }
        Write-Output "LANG_OK=$lang COUNT=$acCount"
      }

      # 2. 专门验证译文含 $0 / $data 不被正则模板展开 + 人为构造前向级联规则（含 direct 边界拼接级联与 plain 整串级联）
      $customPairs = [string[][]]@(
        [string[]]@('Use fallback pattern', '请改用 $0 和 $data 替代。'),
        [string[]]@('="ALPHA_PART', '="BETA_PART'),
        [string[]]@('="BETA_PART_TAIL"', '="DIRECT_CASCADED_OK"'),
        [string[]]@('PLAIN_STAGE_ONE', 'PLAIN_STAGE_TWO'),
        [string[]]@('PLAIN_STAGE_TWO', 'PLAIN_CASCADED_OK'),
        [string[]]@('label:"Inner Text"', 'label:"外层优先译文"'),
        [string[]]@('Inner Text', '内层纯文本译文')
      )
      $customInput = 'const t = ["Use fallback pattern", "PLAIN_STAGE_ONE", {x="ALPHA_PART_TAIL", label:"Inner Text", plain:"Inner Text", icon:"Inner Text"}];'
      $customRs = [ClaudeZh.AhoCorasickPatcher]::BuildRuleSetFromPairs($customPairs)
      $customWs = $customRs.CreateWorkspace()
      $cAcCount = 0
      $cAcText = $customRs.PatchText($customInput, $customWs, [ref]$cAcCount)

      $cRefText = $customInput
      $cRefCount = 0
      foreach ($p in $customPairs) {
        if (-not $cRefText.Contains($p[0])) { continue }
        $r = Replace-FrontendHardcodedText $cRefText $p[0] $p[1]
        if ($r['Count'] -gt 0) { $cRefText = $r['Text']; $cRefCount += $r['Count'] }
      }

      if ($cAcCount -ne $cRefCount -or -not [string]::Equals($cAcText, $cRefText, [StringComparison]::Ordinal)) {
        throw "自定义规则等价性失败: AC=($cAcCount)$cAcText vs REF=($cRefCount)$cRefText"
      }
      if (-not $cAcText.Contains('请改用 $0 和 $data 替代。')) { throw '$0 或 $data 译文被破坏' }
      if (-not $cAcText.Contains('="DIRECT_CASCADED_OK"')) { throw 'direct 边界拼接前向级联未被局部窗口重扫捕获' }
      if (-not $cAcText.Contains('"PLAIN_CASCADED_OK"')) { throw 'plain 整串前向级联未被局部窗口重扫捕获' }
      if (-not $cAcText.Contains('label:"外层优先译文"')) { throw '外层 direct 规则未优先于内层 plain 规则' }
      if (-not $cAcText.Contains('plain:"内层纯文本译文"')) { throw '内层 plain 规则未生效' }
      if (-not $cAcText.Contains('icon:"Inner Text"')) { throw '结构上下文 icon: 保护失效' }
      Write-Output "CUSTOM_OK=1 COUNT=$cAcCount"
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, `等价性校验失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /LANG_OK=zh-CN COUNT=[1-9]\d*/);
    assert.match(res.stdout, /LANG_OK=zh-TW COUNT=[1-9]\d*/);
    assert.match(res.stdout, /LANG_OK=zh-HK COUNT=[1-9]\d*/);
    assert.match(res.stdout, /CUSTOM_OK=1 COUNT=7/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("零落盘差量修补 ion-dist.asar 与单遍修补 app.asar 保持元数据无损、空文件 blocks 合法、头哈希同步与整包还原", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "claude-zerodisk-e2e-"));
  try {
    const appDir = join(tempRoot, "app");
    const resDir = join(appDir, "resources");
    await mkdir(resDir, { recursive: true });

    // 构造模拟 ion-dist.asar
    const indexJsBuf = Buffer.from(
      'const langs=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];\n' +
      'const ui={label:"Weekly review",btn:"New project",icon:"Active",plain:"Archived"};\n' +
      'const dn=new Intl.DisplayNames(["en"],{type:"language"});\n',
      "utf8"
    );
    const slashJsBuf = Buffer.from(
      'function renderMenu(t){const row={children:jsx(Highlight,{text:item.label,query:q,highlightClassName:"font-semibold"})};if(item.type==="skill")return row;return null;}\n' +
      'export { renderMenu as SlashCommandMenuPopupBody };\n',
      "utf8"
    );
    const unchangedJsBuf = Buffer.from('console.log("unchanged_unique_payload_42");\n', "utf8");
    const emptyBinBuf = Buffer.alloc(0);
    const dedupBinBuf = Buffer.from("SHARED_OFFSET_BINARY_BLOCK_99999", "utf8");
    const toolBinBuf = Buffer.from("EXEC_TOOL_BYTES", "utf8");
    const enUsJsonBuf = Buffer.from(JSON.stringify({ "1": "Hello", "app.title": "Claude", keepOnly: "KeepMe" }), "utf8");
    const dynamicEnBuf = Buffer.from(JSON.stringify({ dynKey: "DynamicEn" }), "utf8");

    const ionChunks = [indexJsBuf, slashJsBuf, unchangedJsBuf, dedupBinBuf, toolBinBuf, enUsJsonBuf, dynamicEnBuf];
    let off = 0;
    const offIndex = off; off += indexJsBuf.length;
    const offSlash = off; off += slashJsBuf.length;
    const offUnchanged = off; off += unchangedJsBuf.length;
    const offEmpty = off; // 0 字节
    const offDedup = off; off += dedupBinBuf.length;
    const offTool = off; off += toolBinBuf.length;
    const offEnUs = off; off += enUsJsonBuf.length;
    const offDyn = off; off += dynamicEnBuf.length;

    const unchangedIntegrity = computeIntegrity(unchangedJsBuf);
    const ionHeader = {
      files: {
        assets: {
          files: {
            v1: {
              files: {
                "index-abc.js": { size: indexJsBuf.length, offset: String(offIndex), integrity: computeIntegrity(indexJsBuf) },
                "slash-menu.js": { size: slashJsBuf.length, offset: String(offSlash), integrity: computeIntegrity(slashJsBuf) },
                "unchanged.js": { size: unchangedJsBuf.length, offset: String(offUnchanged), integrity: unchangedIntegrity },
                "empty.bin": { size: 0, offset: String(offEmpty), integrity: computeIntegrity(emptyBinBuf) },
                "dedup-a.bin": { size: dedupBinBuf.length, offset: String(offDedup), integrity: computeIntegrity(dedupBinBuf) },
                "dedup-b.bin": { size: dedupBinBuf.length, offset: String(offDedup), integrity: computeIntegrity(dedupBinBuf) },
                "native.node": { size: 123, unpacked: true },
                "tool.bin": { size: toolBinBuf.length, offset: String(offTool), executable: true, integrity: computeIntegrity(toolBinBuf) },
              },
            },
          },
        },
        i18n: {
          files: {
            "en-US.json": { size: enUsJsonBuf.length, offset: String(offEnUs), integrity: computeIntegrity(enUsJsonBuf) },
            dynamic: {
              files: {
                "en-US.json": { size: dynamicEnBuf.length, offset: String(offDyn), integrity: computeIntegrity(dynamicEnBuf) },
              },
            },
          },
        },
      },
    };
    const origIon = buildAsar(ionHeader, ionChunks);
    const ionAsarPath = join(resDir, "ion-dist.asar");
    await writeFile(ionAsarPath, origIon.buffer);

    // 构造模拟 app.asar（含共享 offset、unpacked、executable、link）
    const appEnUsBuf = Buffer.from(JSON.stringify({ "File": "File", "Edit": "Edit", "KeepOnly": "Raw" }), "utf8");
    const fontBuf = Buffer.from("FAKE_WOFF2_FONT_DATA", "utf8");
    const appHeader = {
      files: {
        resources: {
          files: {
            i18n: {
              files: {
                "en-US.json": { size: appEnUsBuf.length, offset: "0", integrity: computeIntegrity(appEnUsBuf) },
              },
            },
          },
        },
        fonts: {
          files: {
            "f1.woff2": { size: fontBuf.length, offset: String(appEnUsBuf.length), integrity: computeIntegrity(fontBuf) },
            "f2.woff2": { size: fontBuf.length, offset: String(appEnUsBuf.length), integrity: computeIntegrity(fontBuf) },
          },
        },
        "native.dll": { size: 999, unpacked: true },
        "runner.exe": { size: fontBuf.length, offset: String(appEnUsBuf.length), executable: true, integrity: computeIntegrity(fontBuf) },
        "symlink.txt": { link: "fonts/f1.woff2" },
      },
    };
    const origApp = buildAsar(appHeader, [appEnUsBuf, fontBuf]);
    const appAsarPath = join(resDir, "app.asar");
    await writeFile(appAsarPath, origApp.buffer);

    // 构造模拟 Claude.exe（内嵌两个 ASAR 头部哈希）
    const exePath = join(appDir, "Claude.exe");
    const exeMarkerBlock =
      `{"file":"resources\\\\app.asar","alg":"SHA256","value":"${origApp.headerHash}"}` +
      "   PADDING   " +
      `{"file":"resources\\\\ion-dist.asar","alg":"SHA256","value":"${origIon.headerHash}"}`;
    const origExeBuf = Buffer.concat([Buffer.alloc(4096, 0x90), Buffer.from(exeMarkerBlock, "ascii"), Buffer.alloc(1024, 0x00)]);
    await writeFile(exePath, origExeBuf);

    const origIonSha = sha256Hex(origIon.buffer);
    const origAppSha = sha256Hex(origApp.buffer);
    const origExeSha = sha256Hex(origExeBuf);

    const psCode = `
      ${psLoadHelperSnippet([
        "Initialize-ClaudeZhFastEngine",
        "Write-InstallElapsed",
        "Format-ByteSize",
        "Require-File",
        "Get-BackupRoot",
        "Get-ClaudeAppPathFromResources",
        "Get-ClaudeExePathFromResources",
        "New-BackupSet",
        "Get-RelativeResourcePath",
        "Backup-ModifiedFile",
        "Backup-AppFile",
        "Restore-LatestBackup",
        "Get-LanguageResources",
        "Get-FrontendBundleMode",
        "Test-AsarFrontendArchive",
        "Get-AsarHeaderHash",
        "Find-ClaudeExeIntegrityHashOffset",
        "Assert-ClaudeExeIntegrityMarkers",
        "Get-SlashCommandGlossConfig",
        "Remove-GeneratedFrontendWorkspace",
        "Initialize-FrontendPatchTarget",
        "Invoke-ZeroDiskFrontendPatch",
        "Complete-FrontendPatchTarget",
        "Close-FrontendPatchTarget",
        "Patch-DesktopShellLocale",
        "Sync-ClaudeExeAsarIntegrity",
        "New-AsarArchive",
        "Read-AsarHeader",
        "Read-AsarHeaderFromFile",
        "Get-AsarEntryNode",
        "Read-AsarEntryBytes",
        "Align-4",
        "Get-UInt32LE",
        "Get-Int32LE",
      ])}

      $resDir = '${resDir.replaceAll("'", "''")}'
      $pack = Get-LanguageResources 'zh-CN'

      # 1. 只读校验并缓存双偏移
      Assert-ClaudeExeIntegrityMarkers $resDir

      # 2. 零落盘初始化 + 修补 ion-dist.asar + 单遍修补 app.asar + 统一同步 Claude.exe
      $target = Initialize-FrontendPatchTarget $resDir
      if (-not $target.ZeroDisk) { throw '未启用 ZeroDisk 模式' }
      if (Test-Path -LiteralPath (Join-Path $resDir 'ion-dist')) { throw '零落盘模式不应创建 ion-dist 临时目录！' }

      Invoke-ZeroDiskFrontendPatch $target $pack 'zh-CN'
      if (Test-Path -LiteralPath (Join-Path $resDir 'ion-dist')) { throw '修补后不应残留 ion-dist 目录！' }
      if (-not (Test-Path -LiteralPath (Join-Path $resDir 'zh-CN.json'))) { throw '缺失磁盘 resources/zh-CN.json' }

      Patch-DesktopShellLocale $resDir 'zh-CN' -DeferIntegritySync
      Sync-ClaudeExeAsarIntegrity $resDir
      Close-FrontendPatchTarget $target

      # 3. 逐项校验新 ion-dist.asar 与 app.asar
      $ionParsed = Read-AsarHeaderFromFile (Join-Path $resDir 'ion-dist.asar')
      $ionHeader = $ionParsed['Header']
      $v1 = $ionHeader.files.assets.files.v1.files

      $emptyBlocks = @($v1.'empty.bin'.integrity.blocks)
      if ($emptyBlocks.Count -ne 1 -or $emptyBlocks[0] -ne 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') {
        throw "空文件 blocks 违反规范: $($emptyBlocks -join ',')"
      }
      if (-not [bool]$v1.'native.node'.unpacked -or $null -ne $v1.'native.node'.PSObject.Properties['offset']) {
        throw 'unpacked 节点被损坏或被伪造了 offset'
      }
      if (-not [bool]$v1.'tool.bin'.executable) {
        throw 'executable 标记丢失'
      }
      if ($v1.'dedup-a.bin'.offset -ne $v1.'dedup-b.bin'.offset) {
        throw '共享 offset 去重条目未保持共享偏移'
      }
      if ($v1.'unchanged.js'.integrity.hash -ne '${unchangedIntegrity.hash}') {
        throw '未改动文件的 integrity 哈希发生漂移'
      }

      $patchedIndex = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionParsed 'assets/v1/index-abc.js'))
      if (-not $patchedIndex.Contains('"zh-CN"]')) { throw '语言白名单未注册 zh-CN' }
      if (-not $patchedIndex.Contains('__claudeZhLabelPatch')) { throw '语言显示名补丁未追加' }
      if (-not $patchedIndex.Contains('icon:"Active"')) { throw 'icon 结构上下文保护失效' }
      if ($patchedIndex.Contains('plain:"Archived"')) { throw '硬编码文本未替换' }

      $patchedSlash = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionParsed 'assets/v1/slash-menu.js'))
      if (-not $patchedSlash.Contains('/*__claudeZhSlashGloss_v1__*/')) { throw '斜杠命令菜单未注入双语补丁' }

      if ($null -eq (Get-AsarEntryNode $ionHeader 'i18n/zh-CN.json')) { throw '缺 i18n/zh-CN.json' }
      if ($null -eq (Get-AsarEntryNode $ionHeader 'i18n/statsig/zh-CN.json')) { throw '缺 i18n/statsig/zh-CN.json' }
      if ($null -eq (Get-AsarEntryNode $ionHeader 'i18n/dynamic/zh-CN.json')) { throw '缺 i18n/dynamic/zh-CN.json' }

      $appParsed = Read-AsarHeaderFromFile (Join-Path $resDir 'app.asar')
      $appHeader = $appParsed['Header']
      if (-not [bool]$appHeader.files.'native.dll'.unpacked) { throw 'app.asar unpacked 丢失' }
      if (-not [bool]$appHeader.files.'runner.exe'.executable) { throw 'app.asar executable 丢失' }
      if ($appHeader.files.'symlink.txt'.link -ne 'fonts/f1.woff2') { throw 'app.asar link 丢失' }
      if ($appHeader.files.fonts.files.'f1.woff2'.offset -ne $appHeader.files.fonts.files.'f2.woff2'.offset) { throw 'app.asar 共享 offset 损坏' }
      if ($null -eq (Get-AsarEntryNode $appHeader 'resources/i18n/zh-CN.json')) { throw 'app.asar 未补入 zh-CN.json' }

      # 校验 Claude.exe 内嵌哈希与新头部哈希严格匹配（不含 4 字节对齐填充）
      $newIonHash = Get-AsarHeaderHash (Join-Path $resDir 'ion-dist.asar')
      $newAppHash = Get-AsarHeaderHash (Join-Path $resDir 'app.asar')
      $exeText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes('${exePath.replaceAll("'", "''")}'))
      if (-not $exeText.Contains($newIonHash)) { throw "Claude.exe 未写入新 ion-dist.asar 哈希 $newIonHash" }
      if (-not $exeText.Contains($newAppHash)) { throw "Claude.exe 未写入新 app.asar 哈希 $newAppHash" }

      # 4. 专门校验零落盘引擎与 FastAsarPacker 对 0 字节文件计算出的 blocks 必须为单元素空串 SHA-256
      $emptySha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      $calcEmpty = [ClaudeZh.ZeroDiskAsarEngine]::ComputeIntegrity([byte[]]::new(0), $AsarIntegrityBlockSize)
      $calcEmptyJson = [ClaudeZh.FastJson]::Serialize($calcEmpty) | ConvertFrom-Json
      $calcEmptyBlocks = @($calcEmptyJson.blocks)
      if ($calcEmptyBlocks.Count -ne 1 -or $calcEmptyBlocks[0] -ne $emptySha) {
        throw "ZeroDiskAsarEngine.ComputeIntegrity 空文件 blocks 异常: $($calcEmptyBlocks -join ',')"
      }

      # 同时走端到端 upsert 路径（将 0 字节 statsig 词库写入临时 ion-dist.asar 副本并读回校验）
      $zeroStatsigPath = Join-Path '${tempRoot.replaceAll("'", "''")}' 'zero-statsig.json'
      [IO.File]::WriteAllBytes($zeroStatsigPath, [byte[]]::new(0))
      $zeroPack = $pack.Clone()
      $zeroPack['Statsig'] = $zeroStatsigPath
      Invoke-ZeroDiskFrontendPatch $target $zeroPack 'zh-CN'
      $zeroIonParsed = Read-AsarHeaderFromFile (Join-Path $resDir 'ion-dist.asar')
      $zeroStatsigNode = Get-AsarEntryNode $zeroIonParsed['Header'] 'i18n/statsig/zh-CN.json'
      $zeroStatsigBlocks = @($zeroStatsigNode.integrity.blocks)
      if ([int64]$zeroStatsigNode.size -ne 0 -or $zeroStatsigBlocks.Count -ne 1 -or $zeroStatsigBlocks[0] -ne $emptySha) {
        throw "ZeroDiskAsarEngine 端到端 0 字节 upsert 条目 blocks 异常: $($zeroStatsigBlocks -join ',')"
      }

      # 校验 New-AsarArchive / FastAsarPacker 打包真实 0 字节文件时的 blocks 必须为单元素空串 SHA-256
      $packSrcDir = Join-Path '${tempRoot.replaceAll("'", "''")}' 'packer-empty-src'
      $packDstAsar = Join-Path '${tempRoot.replaceAll("'", "''")}' 'packer-empty.asar'
      New-Item -ItemType Directory -Path $packSrcDir -Force | Out-Null
      [IO.File]::WriteAllBytes((Join-Path $packSrcDir 'zero.bin'), [byte[]]::new(0))
      [IO.File]::WriteAllText((Join-Path $packSrcDir 'nonempty.txt'), 'ok', $Utf8NoBom)
      New-AsarArchive $packSrcDir $packDstAsar
      $packedParsed = Read-AsarHeaderFromFile $packDstAsar
      $packedZeroNode = Get-AsarEntryNode $packedParsed['Header'] 'zero.bin'
      $packedZeroBlocks = @($packedZeroNode.integrity.blocks)
      if ([int64]$packedZeroNode.size -ne 0 -or $packedZeroBlocks.Count -ne 1 -or $packedZeroBlocks[0] -ne $emptySha) {
        throw "FastAsarPacker 打包 0 字节文件 blocks 异常: $($packedZeroBlocks -join ',')"
      }

      # 5. 二次幂等重跑验证（用正常词库恢复，并检验 slash-menu.js 幂等热更新不抛错）
      Invoke-ZeroDiskFrontendPatch $target $pack 'zh-CN'

      # 6. 模拟卸载恢复：还原历史整包备份并同步哈希
      Restore-LatestBackup $resDir
      Sync-ClaudeExeAsarIntegrity $resDir
      Write-Output 'E2E_ZERODISK_OK=1'
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, `零落盘端到端测试失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /E2E_ZERODISK_OK=1/);

    // 校验整包还原后三份核心文件与原始文件逐字节 100% 一致
    assert.equal(sha256Hex(await readFile(ionAsarPath)), origIonSha, "卸载恢复后 ion-dist.asar 必须逐字节还原为原版");
    assert.equal(sha256Hex(await readFile(appAsarPath)), origAppSha, "卸载恢复后 app.asar 必须逐字节还原为原版");
    assert.equal(sha256Hex(await readFile(exePath)), origExeSha, "卸载恢复后 Claude.exe 必须逐字节还原为原版");
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("Directory 旧版模式、未标记目录安全防线与恶意 ASAR 路径穿越拦截均正常生效", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "claude-dir-guard-"));
  try {
    // 1. 测试未标记 ion-dist 目录防线（存在 ion-dist.asar 且存在无标记 ion-dist 目录时必须拒绝删除）
    const guardResDir = join(tempRoot, "guard", "resources");
    await mkdir(join(guardResDir, "ion-dist"), { recursive: true });
    await writeFile(join(guardResDir, "ion-dist", "user-keep.txt"), "keep", "utf8");
    const dummyAsar = buildAsar({ files: { "a.txt": { size: 1, offset: "0" } } }, [Buffer.from("x")]);
    await writeFile(join(guardResDir, "ion-dist.asar"), dummyAsar.buffer);

    // 2. 测试 Directory 旧版模式（无 ion-dist.asar，仅 ion-dist 目录）
    const dirModeRes = join(tempRoot, "dirmode", "resources");
    await mkdir(join(dirModeRes, "ion-dist", "assets", "v1"), { recursive: true });
    await mkdir(join(dirModeRes, "ion-dist", "i18n"), { recursive: true });
    await writeFile(
      join(dirModeRes, "ion-dist", "assets", "v1", "index-1.js"),
      'const m={btn:"New project",icon:"Active",state:"Archived"};\n',
      "utf8"
    );
    await writeFile(join(dirModeRes, "ion-dist", "i18n", "en-US.json"), '{"hello":"Hello"}', "utf8");
    await writeFile(join(dirModeRes, "ion-dist", "i18n", "zh-CN.json"), '{"hello":"你好","extra":"附加"}', "utf8");

    // 3. 构造恶意路径穿越 ASAR
    const evilAsarPath = join(tempRoot, "evil.asar");
    const evilAsar = buildAsar({ files: { "..": { files: { "pwn.txt": { size: 3, offset: "0" } } } } }, [Buffer.from("pwn")]);
    await writeFile(evilAsarPath, evilAsar.buffer);

    const psCode = `
      ${psLoadHelperSnippet([
        "Initialize-ClaudeZhFastEngine",
        "Write-InstallElapsed",
        "Require-File",
        "Get-BackupRoot",
        "New-BackupSet",
        "Get-RelativeResourcePath",
        "Backup-ModifiedFile",
        "Get-FrontendBundleMode",
        "Remove-GeneratedFrontendWorkspace",
        "Initialize-FrontendPatchTarget",
        "Resolve-FrontendAssetsDir",
        "Get-FrontendJsFilesContaining",
        "Get-FrontendHardcodedReplacements",
        "Test-PlainUiTextReplacement",
        "Test-StructuralJsReplacement",
        "Test-StructuralJsLiteralContext",
        "Replace-FrontendHardcodedText",
        "Patch-HardcodedFrontendStrings",
        "Merge-LocaleJson",
        "Merge-LocaleOverride",
      ])}

      # 1. 未标记目录必须抛错且不得删除用户文件
      $guardBlocked = $false
      try {
        [void](Initialize-FrontendPatchTarget '${guardResDir.replaceAll("'", "''")}')
      } catch {
        if ($_.Exception.Message -match '未标记的 ion-dist 目录') { $guardBlocked = $true }
      }
      if (-not $guardBlocked) { throw '未拦截无标记 ion-dist 目录' }
      if (-not (Test-Path -LiteralPath '${join(guardResDir, "ion-dist", "user-keep.txt").replaceAll("'", "''")}')) {
        throw '无标记目录内的用户文件被误删'
      }

      # 2. Directory 旧版模式完整工作（Aho-Corasick 替换 + C# 词库合并 + 单文件备份）
      $dirRes = '${dirModeRes.replaceAll("'", "''")}'
      $t = Initialize-FrontendPatchTarget $dirRes
      if ($t.Mode -ne 'Directory' -or $t.ZeroDisk) { throw 'Directory 模式识别异常' }
      Patch-HardcodedFrontendStrings $dirRes 'zh-CN'
      $merged = Merge-LocaleOverride (Join-Path $dirRes 'ion-dist\\i18n') 'zh-CN'
      if ($merged -ne 2) { throw "Directory 模式词库合并条数错误: $merged" }
      $jsOut = [IO.File]::ReadAllText((Join-Path $dirRes 'ion-dist\\assets\\v1\\index-1.js'), [Text.Encoding]::UTF8)
      if ($jsOut.Contains('"Archived"') -or -not $jsOut.Contains('icon:"Active"')) { throw "Directory 模式硬编码替换结果异常: $jsOut" }
      if (-not (Test-Path -LiteralPath (Join-Path $dirRes '.zh-cn-backups'))) { throw 'Directory 模式未创建单文件备份' }

      # 3. 恶意 ASAR 路径穿越必须被拒绝
      [void](Initialize-ClaudeZhFastEngine)
      if ([ClaudeZh.ZeroDiskAsarEngine]::TestAsarFrontendArchive('${evilAsarPath.replaceAll("'", "''")}')) {
        throw '恶意路径穿越 ASAR 不应通过检验'
      }
      $evilRejected = $false
      try {
        [void]([ClaudeZh.ZeroDiskAsarEngine]::PrepareDesktopShellPatch('${evilAsarPath.replaceAll("'", "''")}', '${join(dirModeRes, "ion-dist", "i18n", "zh-CN.json").replaceAll("'", "''")}', 'zh-CN'))
      } catch {
        if ($_.Exception.Message -match '不安全路径') { $evilRejected = $true }
      }
      if (-not $evilRejected) { throw 'PrepareDesktopShellPatch 未拦截恶意路径穿越' }

      Write-Output 'DIR_AND_GUARD_OK=1'
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, `安全防线与 Directory 模式校验失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /DIR_AND_GUARD_OK=1/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("Find-ClaudeExeIntegrityHashOffset 孤立 AST 提取在 1MB 与 4MB 跨块边界高精度定位并拦截重复标记", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "claude-bmh-boundary-"));
  try {
    // 1. 故意横跨 4MB (4194304) 读取块边界
    const fake4mExe = join(tempRoot, "claude-4m.exe");
    const marker = '{"file":"resources\\\\ion-dist.asar","alg":"SHA256","value":"';
    const hash = "b".repeat(64);
    const pos4m = 4 * 1024 * 1024 - 19;
    const buf4m = Buffer.alloc(pos4m + marker.length + 64 + 64, 0x72); // 填充 0x72('r') 制造高干扰噪声
    buf4m.write(marker + hash + '"}', pos4m, "ascii");
    await writeFile(fake4mExe, buf4m);

    // 2. 构造含重复标记的异常文件
    const dupExe = join(tempRoot, "claude-dup.exe");
    const dupBuf = Buffer.from(marker + hash + '"}' + "xxx" + marker + hash + '"}', "ascii");
    await writeFile(dupExe, dupBuf);

    const psCode = `
      $ast = [System.Management.Automation.Language.Parser]::ParseFile('${mainScript.replaceAll("'", "''")}', [ref]$null, [ref]$null)
      $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Find-ClaudeExeIntegrityHashOffset' }, $true)
      Invoke-Expression $fn.Extent.Text

      $off4m = Find-ClaudeExeIntegrityHashOffset -ExePath '${fake4mExe.replaceAll("'", "''")}' -AsarName 'ion-dist.asar'
      Write-Output "OFF4M=$off4m"

      $dupCaught = $false
      try {
        [void](Find-ClaudeExeIntegrityHashOffset -ExePath '${dupExe.replaceAll("'", "''")}' -AsarName 'ion-dist.asar')
      } catch {
        if ($_.Exception.Message -match 'Could not find a unique') { $dupCaught = $true }
      }
      if (-not $dupCaught) { throw '未拦截重复完整性标记' }
      Write-Output 'DUP_REJECTED=1'
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    assert.match(res.stdout, new RegExp(`OFF4M=${pos4m + marker.length}\\b`), "跨 4MB 分块边界必须精确返回哈希偏移");
    assert.match(res.stdout, /DUP_REJECTED=1/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("独立版权限快速预检遵守无补丁不提权、占用不误判与去重包装脚本编译契约", async () => {
  const program = await readFile(join(repoRoot, "standalone", "Program.cs"), "utf8");
  assert.match(program, /ShouldElevateUpfront\(/, "独立版应前置毫秒级权限预检");
  assert.match(program, /HasInstalledPatchArtifacts\(/, "独立版卸载预检需检查是否存在补丁或备份");
  assert.match(program, /action == "uninstall" && !HasInstalledPatchArtifacts\(resourcesDir\)/, "无补丁可卸时必须短路返回 false，绝不提权");
  assert.match(program, /IsDirectoryAccessDenied\(/, "写权限预检通过只读/探针区分权限拒绝与进程占用");
  assert.match(program, /return win32 == 5;/, "仅将 ERROR_ACCESS_DENIED(5) 判为无权限，排除 32/33 文件占用");
  assert.doesNotMatch(program, /public static class QEC/, "提权包装脚本不再重复编译 QEC，统一交由安装脚本单次编译");
});

test("斜杠命令菜单三代锚点（C# 与 PS）同时兼容 19.x tF 形态、18.x React Compiler 形态与旧版内联形态、126 条三语词表与二次幂等", { skip: process.platform !== "win32" }, async () => {
  // 1. 静态核查三语词表完整性、无「您」与补丁配置结构
  const glosses = JSON.parse(await readFile(join(repoRoot, "resources", "slash-command-glosses.json"), "utf8"));
  const patchProfile = JSON.parse(await readFile(join(repoRoot, "resources", "slash-command-menu-patch.json"), "utf8"));
  const cnKeys = Object.keys(glosses["zh-CN"]).sort();
  const twKeys = Object.keys(glosses["zh-TW"]).sort();
  const hkKeys = Object.keys(glosses["zh-HK"]).sort();
  assert.equal(cnKeys.length, 126, "斜杠命令三语词表应包含 126 条命令（98 原有 + 7 内置技能 + 17 别名 + 4 设计子命令）");
  assert.deepEqual(twKeys, cnKeys, "zh-TW 键集合必须与 zh-CN 完全一致");
  assert.deepEqual(hkKeys, cnKeys, "zh-HK 键集合必须与 zh-CN 完全一致");
  for (const lang of ["zh-CN", "zh-TW", "zh-HK"]) {
    for (const [k, v] of Object.entries(glosses[lang])) {
      assert.match(k, /^[a-z][a-z0-9-]*$/);
      assert.ok(typeof v === "string" && v.trim().length > 0);
      assert.equal(v.includes("您"), false, `${lang}.${k} 不得含敬称「您」`);
    }
  }
  for (const requiredCmd of [
    "auto-mode-setup", "clear", "commit", "commit-push-pr", "create-pr", "focus", "goal", "insights", "logs",
    "output-style", "pr-comments", "recap", "release-notes", "reload-plugins", "reload-skills", "remote-control",
    "reset-limits", "send-to-project", "usage-credits", "branch", "doctor", "hooks", "ultraplan", "voice",
    "docx", "draft-design-system", "frontend-design", "pdf", "pdf-reading", "pptx", "xlsx",
    "allowed-tools", "bashes", "bug", "continue", "cost", "marketplace", "name", "new", "plugins", "rc",
    "remote", "reset", "settings", "share", "side", "tp", "workflow",
    "design-consent", "design-login", "design-revoke", "design-sync"
  ]) {
    assert.ok(glosses["zh-CN"][requiredCmd], `缺少新增命令 ${requiredCmd}`);
  }
  assert.ok(Array.isArray(patchProfile.fallback_anchors) && patchProfile.fallback_anchors.length >= 2, "必须提供兼容 18.x 与旧版内联形态的双重 fallback_anchors");
  assert.match(patchProfile.replacement, /ms-2 text-secondary/, "新版主替换模板必须使用 ms-2 text-secondary");

  const tempRoot = await mkdtemp(join(tmpdir(), "claude-slash-dual-"));
  try {
    // 2. 构造真实 19.28495.1.0 tF 形态、18.57950.2.0 React Compiler 形态与旧版内联形态三代样本
    const v19SlashJs =
      'function tF(e,t,n){let r=e.shownLabel??e.label,i=e.onThisComputer,a=e.isPlugin,c=gl("span",{dir:n&&bq(r)?"ltr":void 0,className:Tc("min-w-0 truncate",i&&"text-secondary"),children:vp(r,t)});' +
      'return VC(hx,An(e.wrapLabel?.(c)??c,a&&gl(fX,{variant:"neutral",size:"xs",children:"Plugin"})))}\n' +
      'function renderV19(e){return e.type==="skill"?tF(e,q,!0):null;}\n' +
      'export { renderV19 as SlashCommandMenuPopupBody };\n';

    const modernSlashJs =
      'function renderModern(e){let{item:t,query:g}=$e(e),a=(t.type==="skill"?t.shownLabel:void 0)??t.label,' +
      'o=x&&bq(a)?"ltr":void 0,c=t.type==="skill"&&t.onThisComputer&&"text-secondary",' +
      'l=J1($,40,c)?K1($,40,c,Tc("min-w-0 truncate",c)):$[41],' +
      'u=G1($,42,gl(vk,{text:a,query:g,highlightClassName:"font-semibold"})),' +
      'd=G1($,43,gl("span",{dir:o,className:l,children:u})),f=t.disabled||void 0;' +
      'return gl("div",{"aria-hidden":!0,className:Tc(t.type==="skill"&&t.wrapLabel?"whitespace-normal":"truncate"),children:d});}\n' +
      'export { renderModern as SlashCommandMenuPopupBody };\n';

    const legacySlashJs =
      'function renderLegacy(t){const row={children:jsx(Highlight,{text:item.label,query:q,highlightClassName:"font-semibold"})};' +
      'if(item.type==="skill")return row;return null;}\n' +
      'export { renderLegacy as SlashCommandMenuPopupBody };\n';

    const brokenNoSkillJs = modernSlashJs.replaceAll('t.type==="skill"', 't.type==="other"');

    // 构造使用 19.x tF 形态的模拟 ion-dist.asar，验证 C# 零落盘引擎端到端命中 + 幂等 + 切换语言
    const resDir = join(tempRoot, "resources");
    await mkdir(resDir, { recursive: true });
    const indexJsBuf = Buffer.from(
      'const langs=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];\n',
      "utf8"
    );
    const v19SlashBuf = Buffer.from(v19SlashJs, "utf8");
    const enUsBuf = Buffer.from(JSON.stringify({ "+0zv6gS/c6": "Image" }), "utf8");
    const ionHeader = {
      files: {
        assets: {
          files: {
            v1: {
              files: {
                "index-abc.js": { size: indexJsBuf.length, offset: "0", integrity: computeIntegrity(indexJsBuf) },
                "ccc334009-D6Ew7vpl.js": { size: v19SlashBuf.length, offset: String(indexJsBuf.length), integrity: computeIntegrity(v19SlashBuf) },
              },
            },
          },
        },
        i18n: {
          files: {
            "en-US.json": { size: enUsBuf.length, offset: String(indexJsBuf.length + v19SlashBuf.length), integrity: computeIntegrity(enUsBuf) },
          },
        },
      },
    };
    const v19Asar = buildAsar(ionHeader, [indexJsBuf, v19SlashBuf, enUsBuf]);
    await writeFile(join(resDir, "ion-dist.asar"), v19Asar.buffer);
    await writeFile(join(tempRoot, "v19.js"), v19SlashJs, "utf8");
    await writeFile(join(tempRoot, "modern.js"), modernSlashJs, "utf8");
    await writeFile(join(tempRoot, "legacy.js"), legacySlashJs, "utf8");
    await writeFile(join(tempRoot, "noskill.js"), brokenNoSkillJs, "utf8");

    const psCode = `
      ${psLoadHelperSnippet([
        "Initialize-ClaudeZhFastEngine",
        "Write-InstallElapsed",
        "Format-ByteSize",
        "Require-File",
        "Get-BackupRoot",
        "New-BackupSet",
        "Get-RelativeResourcePath",
        "Backup-ModifiedFile",
        "Get-LanguageResources",
        "Get-FrontendBundleMode",
        "Test-AsarFrontendArchive",
        "Get-SlashCommandGlossConfig",
        "Get-SlashAnchorSpecs",
        "Get-SlashGlossReplacement",
        "Convert-SlashCommandMenuText",
        "Remove-GeneratedFrontendWorkspace",
        "Initialize-FrontendPatchTarget",
        "Invoke-ZeroDiskFrontendPatch",
        "Read-AsarHeader",
        "Read-AsarHeaderFromFile",
        "Get-AsarEntryNode",
        "Read-AsarEntryBytes",
        "Align-4",
        "Get-UInt32LE",
        "Get-Int32LE",
      ])}
      [void](Initialize-ClaudeZhFastEngine)

      $v19Text = [IO.File]::ReadAllText('${join(tempRoot, "v19.js").replaceAll("'", "''")}', [Text.Encoding]::UTF8)
      $modernText = [IO.File]::ReadAllText('${join(tempRoot, "modern.js").replaceAll("'", "''")}', [Text.Encoding]::UTF8)
      $legacyText = [IO.File]::ReadAllText('${join(tempRoot, "legacy.js").replaceAll("'", "''")}', [Text.Encoding]::UTF8)
      $noSkillText = [IO.File]::ReadAllText('${join(tempRoot, "noskill.js").replaceAll("'", "''")}', [Text.Encoding]::UTF8)

      # 1. PS 回退模式测试：19.x tF 主锚点首次命中 -> 二次幂等 -> 切换 zh-TW 热更新
      $cfgCn = Get-SlashCommandGlossConfig 'zh-CN'
      $cfgTw = Get-SlashCommandGlossConfig 'zh-TW'

      $v1 = Convert-SlashCommandMenuText $v19Text $cfgCn.Profile $cfgCn.Labels
      if ($v1.Status -ne 'updated') { throw "PS 19.x 首次应返回 updated，实际: $($v1.Status)" }
      if (-not $v1.Text.Contains('children:[vp(r,t),e.type==="skill"&&e.anthropicDefined===!0&&__claudeZhSlashGloss(e.label)?gl("span",{className:"ms-2 text-secondary",children:__claudeZhSlashGloss(e.label)}):null]')) {
        throw "PS 19.x 替换文本不符合预期: $($v1.Text)"
      }
      if (-not $v1.Text.Contains('"pdf-reading":"读取 PDF 文档"') -or -not $v1.Text.Contains('"design-sync":"同步设计稿"')) {
        throw 'PS 19.x 未注入完整 126 条词表'
      }
      $v2 = Convert-SlashCommandMenuText $v1.Text $cfgCn.Profile $cfgCn.Labels
      if ($v2.Status -ne 'already' -or $v2.Text -cne $v1.Text) { throw 'PS 19.x 二次幂等重跑失败' }

      # 2. PS 回退模式测试：18.x React Compiler 回退锚点首次命中 -> 二次幂等 -> 切换 zh-TW 热更新
      $m1 = Convert-SlashCommandMenuText $modernText $cfgCn.Profile $cfgCn.Labels
      if ($m1.Status -ne 'updated') { throw "PS 18.x 首次应返回 updated，实际: $($m1.Status)" }
      if (-not $m1.Text.Contains('children:[u,t.type==="skill"&&t.anthropicDefined===!0&&__claudeZhSlashGloss(t.label)?gl("span",{className:"ms-2 text-secondary",children:__claudeZhSlashGloss(t.label)}):null]')) {
        throw "PS 18.x 替换文本不符合预期: $($m1.Text)"
      }

      $m2 = Convert-SlashCommandMenuText $m1.Text $cfgCn.Profile $cfgCn.Labels
      if ($m2.Status -ne 'already' -or $m2.Text -cne $m1.Text) { throw 'PS 18.x 二次幂等重跑失败' }

      $m3 = Convert-SlashCommandMenuText $m1.Text $cfgTw.Profile $cfgTw.Labels
      if ($m3.Status -ne 'updated' -or -not $m3.Text.Contains('"reload-plugins":"重新載入外掛程式"')) {
        throw 'PS 18.x 切语热更新失败'
      }

      # 3. PS 回退模式测试：旧版内联夹具通过第二回退锚点命中与二次幂等
      $l1 = Convert-SlashCommandMenuText $legacyText $cfgCn.Profile $cfgCn.Labels
      if ($l1.Status -ne 'updated' -or -not $l1.Text.Contains('ms-2 text-muted-as-secondary')) {
        throw 'PS 旧版回退锚点未生效'
      }
      $l2 = Convert-SlashCommandMenuText $l1.Text $cfgCn.Profile $cfgCn.Labels
      if ($l2.Status -ne 'already' -or $l2.Text -cne $l1.Text) { throw 'PS 旧版二次幂等失败' }

      # 4. 反向断言：缺失 skill 校验行必须被拒绝
      $rejected = $false
      try { [void](Convert-SlashCommandMenuText $noSkillText $cfgCn.Profile $cfgCn.Labels) }
      catch { $rejected = $true }
      if (-not $rejected) { throw '缺失 skill 行的异常文件未被拒绝' }

      # 5. C# 零落盘引擎端到端（19.x tF 形态）：首次命中 -> 二次幂等 -> 切换 zh-TW
      $resDir = '${resDir.replaceAll("'", "''")}'
      $packCn = Get-LanguageResources 'zh-CN'
      $packTw = Get-LanguageResources 'zh-TW'
      $target = Initialize-FrontendPatchTarget $resDir
      Invoke-ZeroDiskFrontendPatch $target $packCn 'zh-CN'

      $ionParsed1 = Read-AsarHeaderFromFile (Join-Path $resDir 'ion-dist.asar')
      $slashOut1 = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionParsed1 'assets/v1/ccc334009-D6Ew7vpl.js'))
      if (-not $slashOut1.Contains('ms-2 text-secondary') -or -not $slashOut1.Contains('children:[vp(r,t),e.type==="skill"')) {
        throw "C# 引擎 19.x 斜杠菜单未正确注入: $slashOut1"
      }
      if (-not $slashOut1.Contains('"commit-push-pr":"提交并创建 PR"') -or -not $slashOut1.Contains('"docx":"Word 文档处理"')) {
        throw 'C# 引擎未写入完整 126 条斜杠词表'
      }

      # 二次幂等
      Invoke-ZeroDiskFrontendPatch $target $packCn 'zh-CN'
      $ionParsed2 = Read-AsarHeaderFromFile (Join-Path $resDir 'ion-dist.asar')
      $slashOut2 = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionParsed2 'assets/v1/ccc334009-D6Ew7vpl.js'))
      if ($slashOut2 -cne $slashOut1) { throw 'C# 引擎 19.x 斜杠菜单二次重跑发生内容漂移' }

      # 切语 zh-TW 热更新
      Invoke-ZeroDiskFrontendPatch $target $packTw 'zh-TW'
      $ionParsed3 = Read-AsarHeaderFromFile (Join-Path $resDir 'ion-dist.asar')
      $slashOut3 = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionParsed3 'assets/v1/ccc334009-D6Ew7vpl.js'))
      if (-not $slashOut3.Contains('"commit-push-pr":"提交並建立 PR"') -or -not $slashOut3.Contains('"docx":"Word 文件處理"')) {
        throw 'C# 引擎切语热更新失败'
      }

      Write-Output 'SLASH_DUAL_ANCHOR_OK=1'
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, `双锚点斜杠单测失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /SLASH_DUAL_ANCHOR_OK=1/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("Frame Shell 双 ASAR（ion-dist + app.asar）与 Directory 模式独立切片生成、meta 注入、shell-manifest 哈希同步与幂等重跑", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "claude-frameshell-"));
  try {
    const resDir = join(tempRoot, "app", "resources");
    await mkdir(resDir, { recursive: true });

    // 1. 构造含 frame-shell.html 与 i18n/frame-shell/de-DE.json 的模拟 ion-dist.asar
    const ionIndexJsBuf = Buffer.from(
      'const langs=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];\n',
      "utf8"
    );
    const ionEnUsBuf = Buffer.from(JSON.stringify({
      "+0zv6gS/c6": "Image",
      "+4zh1/luZI": "Start new chat",
      "untranslatedFrameKey": "English Fallback Value",
    }), "utf8");
    const ionDeSliceBuf = Buffer.from(JSON.stringify({
      "+0zv6gS/c6": "Bild",
      "+4zh1/luZI": "Neuen Chat starten",
      "untranslatedFrameKey": "Deutscher Wert",
    }), "utf8");
    const ionDeHash8 = sha256Hex(ionDeSliceBuf).slice(0, 8);
    const ionHtmlBuf = Buffer.from(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="frame-shell-i18n" data-shipped="en-US,de-DE,fr-FR" data-catalogs="de-DE:${ionDeHash8},fr-FR:8aa0d07c"><title>Artifact</title></head><body></body></html>`,
      "utf8"
    );

    const ionChunks = [ionIndexJsBuf, ionEnUsBuf, ionDeSliceBuf, ionHtmlBuf];
    let o = 0;
    const oIdx = o; o += ionIndexJsBuf.length;
    const oEn = o; o += ionEnUsBuf.length;
    const oDe = o; o += ionDeSliceBuf.length;
    const oHtml = o; o += ionHtmlBuf.length;

    const ionHeader = {
      files: {
        assets: { files: { v1: { files: { "index-abc.js": { size: ionIndexJsBuf.length, offset: String(oIdx), integrity: computeIntegrity(ionIndexJsBuf) } } } } },
        "frame-shell.html": { size: ionHtmlBuf.length, offset: String(oHtml), integrity: computeIntegrity(ionHtmlBuf) },
        i18n: {
          files: {
            "en-US.json": { size: ionEnUsBuf.length, offset: String(oEn), integrity: computeIntegrity(ionEnUsBuf) },
            "frame-shell": {
              files: {
                "de-DE.json": { size: ionDeSliceBuf.length, offset: String(oDe), integrity: computeIntegrity(ionDeSliceBuf) },
              },
            },
          },
        },
      },
    };
    await writeFile(join(resDir, "ion-dist.asar"), buildAsar(ionHeader, ionChunks).buffer);

    // 2. 构造含 resources/frame/shell/（含全部 6 个独有旧键与 shell-manifest.json）的模拟 app.asar
    const appEnUsBuf = Buffer.from(JSON.stringify({ "File": "File", "Edit": "Edit" }), "utf8");
    const appDeSliceBuf = Buffer.from(JSON.stringify({
      "+0zv6gS/c6": "Bild",
      "+AjSatu6Iu": "{count, plural, one {# Berechtigung erlauben} other {# Berechtigungen erlauben}}",
      "5oH9ivHQMl": "Kann lesen und Änderungen vornehmen",
      "LS8BpPL34g": "Details",
      "ZtLZM0wAa4": "Kein passender Konnektor gefunden",
      "phwbaFrIn9": "Kann nur lesen",
      "piImN8Yj4m": "Diese Nutzung wird auf deine Nutzungslimits angerechnet.",
      "untranslatedFrameKey": "Deutscher Wert",
    }), "utf8");
    const appDeHash8 = sha256Hex(appDeSliceBuf).slice(0, 8);
    const appHtmlBuf = Buffer.from(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="frame-shell-i18n" data-shipped="en-US,de-DE" data-catalogs="de-DE:${appDeHash8}"><title>Artifact</title></head><body></body></html>`,
      "utf8"
    );
    const appManifestBuf = Buffer.from(JSON.stringify({
      v: 1,
      flavour: "emulator",
      assetBase: "/_shell/",
      entries: { html: "frame-shell.html", shell: "frame-shell.js" },
      files: {
        "frame-shell.html": { bytes: appHtmlBuf.length, contentType: "text/html; charset=utf-8", sha256: sha256Hex(appHtmlBuf) },
        "i18n/frame-shell/de-DE.json": { bytes: appDeSliceBuf.length, contentType: "application/json; charset=utf-8", sha256: sha256Hex(appDeSliceBuf) },
      },
    }), "utf8");

    const appChunks = [appEnUsBuf, appDeSliceBuf, appHtmlBuf, appManifestBuf];
    let ao = 0;
    const aoEn = ao; ao += appEnUsBuf.length;
    const aoDe = ao; ao += appDeSliceBuf.length;
    const aoHtml = ao; ao += appHtmlBuf.length;
    const aoMan = ao; ao += appManifestBuf.length;

    const appHeader = {
      files: {
        resources: {
          files: {
            i18n: { files: { "en-US.json": { size: appEnUsBuf.length, offset: String(aoEn), integrity: computeIntegrity(appEnUsBuf) } } },
            frame: {
              files: {
                shell: {
                  files: {
                    "frame-shell.html": { size: appHtmlBuf.length, offset: String(aoHtml), integrity: computeIntegrity(appHtmlBuf) },
                    "shell-manifest.json": { size: appManifestBuf.length, offset: String(aoMan), integrity: computeIntegrity(appManifestBuf) },
                    i18n: {
                      files: {
                        "frame-shell": {
                          files: {
                            "de-DE.json": { size: appDeSliceBuf.length, offset: String(aoDe), integrity: computeIntegrity(appDeSliceBuf) },
                          },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
        "keep.node": { size: 42, unpacked: true },
      },
    };
    await writeFile(join(resDir, "app.asar"), buildAsar(appHeader, appChunks).buffer);

    // 3. 构造 Directory 模式测试目录（含 frame-shell 与不含 frame-shell 两种）
    const dirRes = join(tempRoot, "dir-mode", "resources");
    await mkdir(join(dirRes, "ion-dist", "i18n", "frame-shell"), { recursive: true });
    await writeFile(join(dirRes, "ion-dist", "i18n", "en-US.json"), ionEnUsBuf);
    await writeFile(join(dirRes, "ion-dist", "i18n", "frame-shell", "de-DE.json"), ionDeSliceBuf);
    await writeFile(join(dirRes, "ion-dist", "frame-shell.html"), ionHtmlBuf);

    const oldDirRes = join(tempRoot, "old-dir-mode", "resources");
    await mkdir(join(oldDirRes, "ion-dist", "i18n"), { recursive: true });

    const psCode = `
      ${psLoadHelperSnippet([
        "Initialize-ClaudeZhFastEngine",
        "Write-InstallElapsed",
        "Format-ByteSize",
        "Require-File",
        "Get-BackupRoot",
        "New-BackupSet",
        "Get-RelativeResourcePath",
        "Backup-ModifiedFile",
        "Get-LanguageResources",
        "Get-FrontendBundleMode",
        "Test-AsarFrontendArchive",
        "Get-SlashCommandGlossConfig",
        "Remove-GeneratedFrontendWorkspace",
        "Initialize-FrontendPatchTarget",
        "Invoke-ZeroDiskFrontendPatch",
        "Install-FrameShellLocale",
        "Patch-DesktopShellLocale",
        "Read-AsarHeader",
        "Read-AsarHeaderFromFile",
        "Get-AsarEntryNode",
        "Read-AsarEntryBytes",
        "Align-4",
        "Get-UInt32LE",
        "Get-Int32LE",
      ])}
      [void](Initialize-ClaudeZhFastEngine)

      $resDir = '${resDir.replaceAll("'", "''")}'
      $packCn = Get-LanguageResources 'zh-CN'
      $packTw = Get-LanguageResources 'zh-TW'

      # 1. 首次零落盘修补 ion-dist.asar 与 app.asar
      $target = Initialize-FrontendPatchTarget $resDir
      Invoke-ZeroDiskFrontendPatch $target $packCn 'zh-CN'
      Patch-DesktopShellLocale $resDir 'zh-CN' -DeferIntegritySync -FrontendPackPath $packCn['Frontend']

      # 校验 ion-dist.asar frame-shell 切片与 meta 注入
      $ionP = Read-AsarHeaderFromFile (Join-Path $resDir 'ion-dist.asar')
      $ionSliceBytes = Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'i18n/frame-shell/zh-CN.json'
      $ionSliceObj = [Text.Encoding]::UTF8.GetString($ionSliceBytes) | ConvertFrom-Json
      if ($ionSliceObj.'+0zv6gS/c6' -ne '图片') { throw "ion-dist frame-shell 主词库投影失败: $($ionSliceObj.'+0zv6gS/c6')" }
      if ($ionSliceObj.untranslatedFrameKey -ne 'English Fallback Value') { throw "ion-dist 未译键应回退英文而非德文: $($ionSliceObj.untranslatedFrameKey)" }
      $ionHash8 = [ClaudeZh.ZeroDiskAsarEngine]::ComputeShortSha256Hex($ionSliceBytes)
      $ionHtmlAfter = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'frame-shell.html'))
      if (-not $ionHtmlAfter.Contains('data-shipped="en-US,de-DE,fr-FR,zh-CN"')) { throw "ion-dist data-shipped 未正确注入: $ionHtmlAfter" }
      if (-not $ionHtmlAfter.Contains("zh-CN:$ionHash8")) { throw "ion-dist data-catalogs 哈希不匹配: $ionHtmlAfter" }

      # 校验 app.asar frame-shell 切片（含全部 6 个独有旧键）、HTML 注入、shell-manifest.json 字节与 SHA-256 严格一致
      $appP = Read-AsarHeaderFromFile (Join-Path $resDir 'app.asar')
      if (-not [bool]$appP['Header'].files.'keep.node'.unpacked) { throw 'app.asar unpacked 元数据丢失' }
      $appSliceBytes = Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/frame/shell/i18n/frame-shell/zh-CN.json'
      $appHtmlBytes = Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/frame/shell/frame-shell.html'
      $appManBytes = Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/frame/shell/shell-manifest.json'

      $appSliceObj = [Text.Encoding]::UTF8.GetString($appSliceBytes) | ConvertFrom-Json
      if ($appSliceObj.'+0zv6gS/c6' -ne '图片') { throw 'app.asar frame-shell 主词库投影失败' }
      if ($appSliceObj.'LS8BpPL34g' -ne '详情' -or -not $appSliceObj.'+AjSatu6Iu'.Contains('允许 # 项权限')) {
        throw 'app.asar 独有旧键三语回退表未生效'
      }
      foreach ($k6 in @('+AjSatu6Iu', '5oH9ivHQMl', 'LS8BpPL34g', 'ZtLZM0wAa4', 'phwbaFrIn9', 'piImN8Yj4m')) {
        $v6 = [string]$appSliceObj.PSObject.Properties[$k6].Value
        if ($v6 -notmatch '[\u4e00-\u9fff]') { throw "app.asar 独有旧键 $k6 未翻译为中文: $v6" }
      }
      if ($appSliceObj.untranslatedFrameKey -ne 'English Fallback Value') { throw "app.asar 未译键应回退英文而非德文: $($appSliceObj.untranslatedFrameKey)" }

      $appHash8 = [ClaudeZh.ZeroDiskAsarEngine]::ComputeShortSha256Hex($appSliceBytes)
      $appHtmlAfter = [Text.Encoding]::UTF8.GetString($appHtmlBytes)
      if (-not $appHtmlAfter.Contains('data-shipped="en-US,de-DE,zh-CN"') -or -not $appHtmlAfter.Contains("zh-CN:$appHash8")) {
        throw "app.asar frame-shell.html 注入失败: $appHtmlAfter"
      }

      # 模拟 frameLocalWorker.js _t() 对 shell-manifest.json 做逐字节长度与 64 位 SHA-256 校验
      $sha = [Security.Cryptography.SHA256]::Create()
      $actualHtmlSha = [BitConverter]::ToString($sha.ComputeHash($appHtmlBytes)).Replace('-', '').ToLowerInvariant()
      $actualSliceSha = [BitConverter]::ToString($sha.ComputeHash($appSliceBytes)).Replace('-', '').ToLowerInvariant()
      $manObj = [Text.Encoding]::UTF8.GetString($appManBytes) | ConvertFrom-Json
      $manHtml = $manObj.files.'frame-shell.html'
      $manSlice = $manObj.files.'i18n/frame-shell/zh-CN.json'
      if ([int64]$manHtml.bytes -ne $appHtmlBytes.Length -or $manHtml.sha256 -ne $actualHtmlSha) {
        throw "shell-manifest.json frame-shell.html 校验失败"
      }
      if ([int64]$manSlice.bytes -ne $appSliceBytes.Length -or $manSlice.sha256 -ne $actualSliceSha -or $manSlice.contentType -ne 'application/json; charset=utf-8') {
        throw "shell-manifest.json zh-CN 切片条目校验失败"
      }

      # 2. 二次幂等重跑验证：app.asar 零重写（NeedsWrite == false），ion-dist HTML 逐字节不变
      $plan2 = [ClaudeZh.ZeroDiskAsarEngine]::PrepareDesktopShellPatch((Join-Path $resDir 'app.asar'), (Join-Path $resDir 'zh-CN.json'), 'zh-CN', $packCn['Frontend'], $null)
      if ($plan2.NeedsWrite) { throw 'app.asar 二次幂等重跑不应触发 NeedsWrite' }
      Invoke-ZeroDiskFrontendPatch $target $packCn 'zh-CN'
      $ionP2 = Read-AsarHeaderFromFile (Join-Path $resDir 'ion-dist.asar')
      $ionHtmlAfter2 = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP2 'frame-shell.html'))
      if ($ionHtmlAfter2 -cne $ionHtmlAfter) { throw 'ion-dist frame-shell.html 二次重跑发生漂移' }

      # 3. 切换语言到 zh-TW 验证替换旧 zh-CN 且不重复追加
      Invoke-ZeroDiskFrontendPatch $target $packTw 'zh-TW'
      Patch-DesktopShellLocale $resDir 'zh-TW' -DeferIntegritySync -FrontendPackPath $packTw['Frontend']
      $appPTw = Read-AsarHeaderFromFile (Join-Path $resDir 'app.asar')
      $appTwSliceObj = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appPTw 'resources/frame/shell/i18n/frame-shell/zh-TW.json')) | ConvertFrom-Json
      if ($appTwSliceObj.'LS8BpPL34g' -ne '詳細資料' -or -not $appTwSliceObj.'+AjSatu6Iu'.Contains('允許 # 項權限')) {
        throw '切换 zh-TW 后独有旧键繁体台湾译文错误'
      }
      $appTwHtml = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appPTw 'resources/frame/shell/frame-shell.html'))
      if ($appTwHtml.Contains('zh-CN') -or -not $appTwHtml.Contains('data-shipped="en-US,de-DE,zh-TW"')) {
        throw "切换 zh-TW 后 frame-shell.html 残留旧语言码: $appTwHtml"
      }

      # 4. Directory 模式 Install-FrameShellLocale（存在时写入+备份，旧版无目录时静默返回 false）
      $dirRes = '${dirRes.replaceAll("'", "''")}'
      $dirOk = Install-FrameShellLocale $dirRes $packCn['Frontend'] 'zh-CN'
      if (-not $dirOk) { throw 'Directory 模式 Install-FrameShellLocale 应返回 true' }
      if (-not (Test-Path -LiteralPath (Join-Path $dirRes 'ion-dist\\i18n\\frame-shell\\zh-CN.json'))) { throw 'Directory 模式未写出切片' }
      $dirHtml = [IO.File]::ReadAllText((Join-Path $dirRes 'ion-dist\\frame-shell.html'), [Text.Encoding]::UTF8)
      if (-not $dirHtml.Contains('data-shipped="en-US,de-DE,fr-FR,zh-CN"')) { throw "Directory 模式 HTML 未注入: $dirHtml" }

      $oldDirSkipped = Install-FrameShellLocale '${oldDirRes.replaceAll("'", "''")}' $packCn['Frontend'] 'zh-CN'
      if ($oldDirSkipped) { throw '旧版无 frame-shell 目录时应静默跳过返回 false' }

      Write-Output 'FRAME_SHELL_E2E_OK=1'
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, `Frame Shell 单测失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /FRAME_SHELL_E2E_OK=1/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("19.x 全链路语言激活（主进程门控/引导/系统表 + index.html + cv/Yr + 0 德语泄漏 + frame-shell.files.json + Design/Slides + 原生授权窗）与幂等切语", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "claude-v19-full-"));
  try {
    const resDir = join(tempRoot, "app", "resources");
    await mkdir(resDir, { recursive: true });

    // 1. 构造 19.x 模拟 ion-dist.asar
    const indexJsBuf = Buffer.from(
      'const langs=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];\n' +
      'const dn=new Intl.DisplayNames(["en"],{type:"language"});\n',
      "utf8"
    );
    const cvJsBuf = Buffer.from(
      'var cv={"en-US":{name:"English (United States)",localName:"English (United States)"},"id-ID":{name:"Indonesian (Indonesia)",localName:"Indonesia (Indonesia)"}};export{cv};\n',
      "utf8"
    );
    const yrJsBuf = Buffer.from(
      'var Yr={"zh-Hans":{name:"Chinese (Simplified)",localName:"\\u4E2D\\u6587\\uFF08\\u7B80\\u4F53\\uFF09"},"zh-Hant":{name:"Chinese (Traditional)",localName:"\\u4E2D\\u6587\\uFF08\\u7E41\\u9AD4\\uFF09"}};export{Yr};\n',
      "utf8"
    );
    const fsChunkBuf = Buffer.from('const ui={btn:"New project",lbl:"Weekly review"};\n', "utf8");
    const indexHtmlBuf = Buffer.from(
      '<!doctype html><html><head><meta charset="UTF-8">' +
      '<meta name="i18n-catalogs" data-i18n-catalogs="de-DE:3a54960aa07b.5c9360a079b4,fr-FR:4b3466c94de3.0cb817188021">' +
      '<script>var t=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];</script>' +
      '<script>var h=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];</script>' +
      '</head><body></body></html>',
      "utf8"
    );
    const connectHtmlBuf = Buffer.from('<!doctype html><html><head><title>Connect</title></head><body></body></html>', "utf8");
    const manageHtmlBuf = Buffer.from('<!doctype html><html><head><title>Share</title></head><body></body></html>', "utf8");
    const fsFilesManBuf = Buffer.from(
      JSON.stringify({
        "/assets/v1/frame-shell-test.js": sha256Hex(fsChunkBuf),
        "/assets/v1/index-abc.js": sha256Hex(indexJsBuf),
      }),
      "utf8"
    );
    const ionEnUsBuf = Buffer.from(JSON.stringify({ "+0zv6gS/c6": "Image", keepEn: "Original English" }), "utf8");
    const ionDynEnBuf = Buffer.from(JSON.stringify({
      "5nUga8tagy": "Big coding tasks. Claude plans and runs the workflow.",
      "V79eYmgxZF": "Higher effort means more thorough responses.",
      "existingKey": "English Dyn",
    }), "utf8");

    const ionBlobs = [
      ["assets/v1/index-abc.js", indexJsBuf],
      ["assets/v1/cebcee31a-test.js", cvJsBuf],
      ["assets/v1/c12f1cf7e-test.js", yrJsBuf],
      ["assets/v1/frame-shell-test.js", fsChunkBuf],
      ["index.html", indexHtmlBuf],
      ["frame-connect.html", connectHtmlBuf],
      ["frame-manage.html", manageHtmlBuf],
      ["frame-shell.files.json", fsFilesManBuf],
      ["i18n/en-US.json", ionEnUsBuf],
      ["i18n/dynamic/en-US.json", ionDynEnBuf],
    ];
    const ionHeader = { files: {} };
    const ionChunks = [];
    let ioff = 0;
    for (const [rel, buf] of ionBlobs) {
      const parts = rel.split("/");
      let node = ionHeader;
      for (const p of parts.slice(0, -1)) {
        node.files[p] = node.files[p] || { files: {} };
        node = node.files[p];
      }
      node.files[parts[parts.length - 1]] = { size: buf.length, offset: String(ioff), integrity: computeIntegrity(buf) };
      ionChunks.push(buf);
      ioff += buf.length;
    }
    await writeFile(join(resDir, "ion-dist.asar"), buildAsar(ionHeader, ionChunks).buffer);

    // 2. 构造 19.x 模拟 app.asar（含全部 3 处主进程激活锚点、tier_1 静态标题、local_exec_consent、file_viewer、Frame Shell 德语防泄漏、Design & Slides）
    const gatedJsBuf = Buffer.from(
      'var r="en-US.de-DE.fr-FR.ko-KR.ja-JP.es-419.es-ES.it-IT.hi-IN.pt-BR.id-ID.am.vi.zh-Hans.zh-Hant".split(".");\n',
      "utf8"
    );
    const mainChunkBuf = Buffer.from(
      'var qMe={en:"en-US",de:"de-DE",fr:"fr-FR",ko:"ko-KR",ja:"ja-JP","es-419":"es-419",es:"es-ES",it:"it-IT",hi:"hi-IN",pt:"pt-BR",id:"id-ID"};\n' +
      'function u5o(e,c){return{featureFlagsOrgUuid:e.orgUuid,locale:c?.locale??null,growthbook:{features:{}}}}\n',
      "utf8"
    );
    const staticTier1Buf = Buffer.from(
      'Menu.buildFromTemplate([{label:"Window",submenu:[{role:"close"},{role:"close",accelerator:"CmdOrCtrl+Shift+W"},{label:"Full Screen",accelerator:"F11",click:()=>0}]}]);\n' +
      'dialog.showMessageBox({title:"Folder access request",message:V.length===1?"Allow Claude to access this folder?":`Allow Claude to access these ${V.length} folders?`});\n' +
      'dialog.showMessageBox({title:"File Access Request",message:`Allow Claude to ${o} this file?`});\n' +
      'dialog.showMessageBox({title:"Claude\\u2019s workspace disk is nearly full",message:`full ${r.n(i)}`});\n' +
      'dialog.showErrorBox("Claude Desktop failed to launch","err");dialog.showErrorBox("A JavaScript error occurred in the main process",t);\n',
      "utf8"
    );
    const consentHtmlBuf = Buffer.from(
      '<html><body><span>Disconnecting clears the stored credentials for this connector on\nthis device.</span><button class="btn" id="cancel" type="button">Cancel</button></body></html>',
      "utf8"
    );
    const consentJsBuf = Buffer.from(
      'function f(e){switch(e.kind){' +
      'case"disconnect":return{title:`Disconnect from ${e.connectorName}?`,desc:"Claude will stop using this connector until you connect again.",primaryLabel:"Disconnect",secondaryLabel:"Cancel"};' +
      'case"host-mcp-sign-in":return{title:"Open this site to sign in?",desc:`Your sign-in will be stored on ${e.host}, not on this computer.`,primaryLabel:"Open",secondaryLabel:"Cancel"};' +
      'case"plugin-programs":return{title:`Let the ${e.pluginName} plugin start programs on this computer?`,desc:e.sharedBy===void 0?"They can use your files. If you didn\'t upload or change this plugin, don\'t allow it.":`Only ${e.sharedBy}`,primaryLabel:"Allow",secondaryLabel:"Don\'t allow"};' +
      'case"apply":return{title:"Apply settings from your organization?",primaryLabel:"Allow",secondaryLabel:"Quit"};}}' +
      'e.textContent="Only allow these if you trust your organization\'s IT and expect them to be configured. If you quit, none of your organization\'s settings are applied and Claude asks again the next time it opens.";',
      "utf8"
    );
    const viewerHtmlBuf = Buffer.from('<html><head><title>Preview</title></head><body></body></html>', "utf8");
    const appEnUsBuf = Buffer.from(JSON.stringify({ "File": "File", "Edit": "Edit" }), "utf8");
    const appDeFsBuf = Buffer.from(JSON.stringify({
      "+0zv6gS/c6": "Bild",
      "ESGGdCzpFr": "Gilt auch für später eingeladene Gäste.",
      "JALmXV2vGl": "Nie",
      "bZKPsC9hoa": "In {days, plural, one {# Tag} other {# Tagen}}",
      "pP3ugdc+X2": "Öffentlicher Link und Gastzugriff enden",
      "unknownGermanOnlyKey": "Nur Deutsch Wert",
    }), "utf8");
    const appFsHtmlBuf = Buffer.from(
      `<!doctype html><html><head><meta name="frame-shell-i18n" data-shipped="en-US,de-DE" data-catalogs="de-DE:${sha256Hex(appDeFsBuf).slice(0, 8)}"></head></html>`,
      "utf8"
    );
    const appFsManBuf = Buffer.from(JSON.stringify({
      v: 1,
      files: {
        "frame-shell.html": { bytes: appFsHtmlBuf.length, contentType: "text/html; charset=utf-8", sha256: sha256Hex(appFsHtmlBuf) },
        "i18n/frame-shell/de-DE.json": { bytes: appDeFsBuf.length, contentType: "application/json; charset=utf-8", sha256: sha256Hex(appDeFsBuf) },
      },
    }), "utf8");
    const designDeBuf = Buffer.from(JSON.stringify({ "aa11bb": "Entwurf", "cc22dd": "DeutschOnly" }), "utf8");
    const designHtmlBuf = Buffer.from(
      '<!doctype html><html><head><template id="appifact-catalogues"><script src="artifact-type/i18n/de-DE.js" data-frame-by-hash></script><script src="artifact-type/i18n/pt-BR.js" data-frame-by-hash></script></template>' +
      '<script>(function(){var i=["de-DE","es-419","es-ES","fr-FR","hi-IN","id-ID","it-IT","ja-JP","ko-KR","pt-BR"].indexOf(l);})()</script></head>' +
      '<body><div><p style="color:#888">Loading…</p></div></body></html>',
      "utf8"
    );
    const designThumbBuf = Buffer.from(JSON.stringify({ v: 1, captureOmits: ["artifact-type/app.js", "artifact-type/i18n/de-DE.js"] }), "utf8");
    const slidesDeBuf = Buffer.from(JSON.stringify({ "ee33ff": "Folie", "gg44hh": "DeutschSlide" }), "utf8");
    const slidesHtmlBuf = Buffer.from(
      '<!doctype html><html><head><title>Slides</title><template id="appifact-catalogues"><script src="artifact-type/i18n/de-DE.js" data-frame-by-hash></script><script src="artifact-type/i18n/pt-BR.js" data-frame-by-hash></script></template>' +
      '<script>(function(){var i=["de-DE","es-419","es-ES","fr-FR","hi-IN","id-ID","it-IT","ja-JP","ko-KR","pt-BR"].indexOf(l);})()</script></head><body></body></html>',
      "utf8"
    );

    const appBlobs = [
      [".vite/build/index.chunk-BAcBb4Uo.js", gatedJsBuf],
      [".vite/build/index.chunk-ChZLEha3.js", mainChunkBuf],
      [".vite/build/index.chunk-static.js", staticTier1Buf],
      [".vite/renderer/local_exec_consent/localExecConsent.html", consentHtmlBuf],
      [".vite/renderer/local_exec_consent/assets/main-CWEwRd2r.js", consentJsBuf],
      [".vite/renderer/file_viewer/fileViewer.html", viewerHtmlBuf],
      ["resources/i18n/en-US.json", appEnUsBuf],
      ["resources/frame/shell/frame-shell.html", appFsHtmlBuf],
      ["resources/frame/shell/shell-manifest.json", appFsManBuf],
      ["resources/frame/shell/i18n/frame-shell/de-DE.json", appDeFsBuf],
      ["resources/frame/types/design/index.html", designHtmlBuf],
      ["resources/frame/types/design/artifact-type/i18n/de-DE.js", designDeBuf],
      ["resources/frame/types/design/artifact-type/thumbnail/thumbnail.json", designThumbBuf],
      ["resources/frame/types/slides/index.html", slidesHtmlBuf],
      ["resources/frame/types/slides/artifact-type/i18n/de-DE.js", slidesDeBuf],
    ];
    const appHeader = { files: {} };
    const appChunks = [];
    let aoff = 0;
    for (const [rel, buf] of appBlobs) {
      const parts = rel.split("/");
      let node = appHeader;
      for (const p of parts.slice(0, -1)) {
        node.files[p] = node.files[p] || { files: {} };
        node = node.files[p];
      }
      node.files[parts[parts.length - 1]] = { size: buf.length, offset: String(aoff), integrity: computeIntegrity(buf) };
      appChunks.push(buf);
      aoff += buf.length;
    }
    await writeFile(join(resDir, "app.asar"), buildAsar(appHeader, appChunks).buffer);

    // 临时构造 frame-types-zh-CN.json 与 frame-types-zh-TW.json 供测试
    const ftCnPath = join(tempRoot, "frame-types-zh-CN.json");
    const ftTwPath = join(tempRoot, "frame-types-zh-TW.json");
    await writeFile(ftCnPath, JSON.stringify({ "aa11bb": "画布草稿", "ee33ff": "幻灯片页" }), "utf8");
    await writeFile(ftTwPath, JSON.stringify({ "aa11bb": "畫布草稿", "ee33ff": "投影片頁" }), "utf8");

    const psCode = `
      ${psLoadHelperSnippet([
        "Initialize-ClaudeZhFastEngine",
        "Write-InstallElapsed",
        "Format-ByteSize",
        "Require-File",
        "Get-BackupRoot",
        "New-BackupSet",
        "Get-RelativeResourcePath",
        "Backup-ModifiedFile",
        "Get-LanguageResources",
        "Get-FrontendBundleMode",
        "Test-AsarFrontendArchive",
        "Get-SlashCommandGlossConfig",
        "Remove-GeneratedFrontendWorkspace",
        "Initialize-FrontendPatchTarget",
        "Invoke-ZeroDiskFrontendPatch",
        "Patch-DesktopShellLocale",
        "Read-AsarHeader",
        "Read-AsarHeaderFromFile",
        "Get-AsarEntryNode",
        "Read-AsarEntryBytes",
        "Align-4",
        "Get-UInt32LE",
        "Get-Int32LE",
      ])}
      [void](Initialize-ClaudeZhFastEngine)

      $resDir = '${resDir.replaceAll("'", "''")}'
      $ftCn = '${ftCnPath.replaceAll("'", "''")}'
      $ftTw = '${ftTwPath.replaceAll("'", "''")}'
      $packCn = Get-LanguageResources 'zh-CN'
      $packTw = Get-LanguageResources 'zh-TW'

      # 1. 首次零落盘修补 ion-dist.asar 与单遍修补 app.asar
      $target = Initialize-FrontendPatchTarget $resDir
      Invoke-ZeroDiskFrontendPatch $target $packCn 'zh-CN'
      Patch-DesktopShellLocale $resDir 'zh-CN' -DeferIntegritySync -FrontendPackPath $packCn['Frontend'] -FrameTypesPackPath $ftCn

      # 校验 ion-dist.asar：index.html、cv/Yr、dynamic 底表合并、en-US 保持干净、frame-shell.files.json 全量哈希同步
      $ionP = Read-AsarHeaderFromFile (Join-Path $resDir 'ion-dist.asar')
      $idxHtml = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'index.html'))
      $zhBaseBytes = Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'i18n/zh-CN.json'
      $zhDynBytes = Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'i18n/dynamic/zh-CN.json'
      $expBase12 = [ClaudeZh.ZeroDiskAsarEngine]::ComputeShortSha256Hex12($zhBaseBytes)
      $expDyn12 = [ClaudeZh.ZeroDiskAsarEngine]::ComputeShortSha256Hex12($zhDynBytes)
      if (-not $idxHtml.Contains("zh-CN:$expBase12.$expDyn12")) { throw "index.html data-i18n-catalogs 未写入精确 12+12 哈希: $idxHtml" }
      if (([regex]::Matches($idxHtml, '"zh-CN"\]')).Count -ne 2) { throw "index.html 两处语言白名单未全部注入: $idxHtml" }

      $cvOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'assets/v1/cebcee31a-test.js'))
      $yrOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'assets/v1/c12f1cf7e-test.js'))
      if (-not $cvOut.Contains('"zh-CN":{name:"Chinese (Simplified)",localName:"简体中文"}')) { throw "cv 静态表未注入 zh-CN: $cvOut" }
      if (-not $yrOut.Contains('"zh-TW":{name:"Chinese (Traditional, Taiwan)",localName:"繁體中文（台灣）"}')) { throw "Yr 静态表未注入 zh-TW: $yrOut" }

      $ionEnAfter = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'i18n/en-US.json')) | ConvertFrom-Json
      if ($ionEnAfter.'+0zv6gS/c6' -ne 'Image') { throw '19.x 模式不应污染 ion-dist/i18n/en-US.json！' }

      $zhDynObj = [Text.Encoding]::UTF8.GetString($zhDynBytes) | ConvertFrom-Json
      if (-not $zhDynObj.'5nUga8tagy') { throw 'dynamic/zh-CN.json 缺失 19.x 新增键兜底！' }

      $connectOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'frame-connect.html'))
      $manageOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'frame-manage.html'))
      if (-not $connectOut.Contains('<title>连接</title>') -or -not $manageOut.Contains('<title>共享</title>')) { throw 'frame-connect/manage 标题未汉化' }

      $fsChunkAfter = Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'assets/v1/frame-shell-test.js'
      $fsManAfter = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'ion-dist.asar') $ionP 'frame-shell.files.json')) | ConvertFrom-Json
      $sha = [Security.Cryptography.SHA256]::Create()
      $expFsChunkSha = [BitConverter]::ToString($sha.ComputeHash($fsChunkAfter)).Replace('-', '').ToLowerInvariant()
      if ($fsManAfter.'/assets/v1/frame-shell-test.js' -ne $expFsChunkSha) { throw 'frame-shell.files.json 未重算修改脚本哈希！' }

      # 校验 app.asar：3 处激活补丁、tier_1 静态标题、授权窗、0 德语泄漏、en-US 保持干净、Design & Slides
      $appP = Read-AsarHeaderFromFile (Join-Path $resDir 'app.asar')
      $gatedOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP '.vite/build/index.chunk-BAcBb4Uo.js'))
      if (-not $gatedOut.Contains('.zh-Hans.zh-Hant.zh-CN.zh-TW.zh-HK".split(".")')) { throw "PATCH-APP-1 未生效: $gatedOut" }

      $mainOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP '.vite/build/index.chunk-ChZLEha3.js'))
      if (-not $mainOut.Contains('locale:c?.locale??"zh-CN",growthbook:')) { throw "PATCH-APP-2 未生效: $mainOut" }
      if (-not $mainOut.Contains(',id:"id-ID",zh:"zh-CN"}')) { throw "PATCH-APP-3 未生效: $mainOut" }

      $tier1Out = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP '.vite/build/index.chunk-static.js'))
      if (-not $tier1Out.Contains('label:"窗口"') -or -not $tier1Out.Contains('label:"全屏"') -or
          -not $tier1Out.Contains('title:"文件夹访问请求"') -or -not $tier1Out.Contains('title:"文件访问请求"') -or
          -not $tier1Out.Contains('title:"Claude 工作区磁盘空间即将耗尽"') -or -not $tier1Out.Contains('dialog.showErrorBox("Claude Desktop 启动失败"') -or
          -not $tier1Out.Contains('\`Allow Claude to \${o} this file?\`')) {
        throw "tier_1 静态锚点或动态模板红线校验失败: $tier1Out"
      }

      $cHtmlOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP '.vite/renderer/local_exec_consent/localExecConsent.html'))
      $cJsOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP '.vite/renderer/local_exec_consent/assets/main-CWEwRd2r.js'))
      $vHtmlOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP '.vite/renderer/file_viewer/fileViewer.html'))
      if (-not $cHtmlOut.Contains('断开连接会清除此设备上已存储的该连接器凭据。') -or -not $cHtmlOut.Contains('>取消</button>')) { throw "localExecConsent.html 未汉化: $cHtmlOut" }
      if (-not $cJsOut.Contains('title:"应用来自你所在组织的设置？"') -or -not $cJsOut.Contains('\`Disconnect from \${e.connectorName}?\`')) { throw "local_exec_consent JS 汉化或动态模板保护失败: $cJsOut" }
      if (-not $vHtmlOut.Contains('<title>预览</title>')) { throw "fileViewer.html 标题未汉化" }

      $appEnAfter = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/i18n/en-US.json')) | ConvertFrom-Json
      if ($appEnAfter.File -ne 'File') { throw '19.x 主进程模式不应污染 app.asar/resources/i18n/en-US.json！' }

      $appFsSlice = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/frame/shell/i18n/frame-shell/zh-CN.json')) | ConvertFrom-Json
      if ($appFsSlice.ESGGdCzpFr -ne '包含之后受邀的访客。' -or $appFsSlice.JALmXV2vGl -ne '永不' -or $appFsSlice.'pP3ugdc+X2' -ne '公开链接与访客访问截止时间') {
        throw 'Frame Shell 4 个新增独占键未正确补齐！'
      }
      if ($null -ne $appFsSlice.PSObject.Properties['unknownGermanOnlyKey']) {
        throw 'Frame Shell 绝不能泄漏未知德语原文键！'
      }

      # Design & Slides 制品编辑器切片核验
      $designSlice = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/frame/types/design/artifact-type/i18n/zh-CN.js')) | ConvertFrom-Json
      if ($designSlice.aa11bb -ne '画布草稿' -or $null -ne $designSlice.PSObject.Properties['cc22dd']) { throw 'Design 切片投影异常或泄漏德语' }
      $designHtmlOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/frame/types/design/index.html'))
      if (-not $designHtmlOut.Contains('artifact-type/i18n/zh-CN.js') -or -not $designHtmlOut.Contains(',"pt-BR","zh-CN"]') -or -not $designHtmlOut.Contains('>正在加载…</p>')) {
        throw "Design index.html 注入失败: $designHtmlOut"
      }
      $designThumbOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/frame/types/design/artifact-type/thumbnail/thumbnail.json')) | ConvertFrom-Json
      if (-not ($designThumbOut.captureOmits -contains 'artifact-type/i18n/zh-CN.js')) { throw 'Design thumbnail.json captureOmits 未追加 zh-CN.js' }

      $slidesHtmlOut = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appP 'resources/frame/types/slides/index.html'))
      if (-not $slidesHtmlOut.Contains('<title>幻灯片</title>') -or -not $slidesHtmlOut.Contains(',"pt-BR","zh-CN"]')) {
        throw "Slides index.html 注入失败: $slidesHtmlOut"
      }

      # 2. 二次幂等重跑验证：app.asar 必须 NeedsWrite == false！
      $planIdem = [ClaudeZh.ZeroDiskAsarEngine]::PrepareDesktopShellPatch((Join-Path $resDir 'app.asar'), (Join-Path $resDir 'zh-CN.json'), 'zh-CN', $packCn['Frontend'], $null, $ftCn)
      if ($planIdem.NeedsWrite) { throw 'app.asar 19.x 二次幂等重跑不应触发 NeedsWrite！' }

      # 3. 切换语言到 zh-TW 验证 u5o / qMe / Design / Slides / index.html 原地切换无残留 zh-CN
      Invoke-ZeroDiskFrontendPatch $target $packTw 'zh-TW'
      Patch-DesktopShellLocale $resDir 'zh-TW' -DeferIntegritySync -FrontendPackPath $packTw['Frontend'] -FrameTypesPackPath $ftTw
      $appPTw = Read-AsarHeaderFromFile (Join-Path $resDir 'app.asar')
      $mainTw = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appPTw '.vite/build/index.chunk-ChZLEha3.js'))
      if (-not $mainTw.Contains('locale:c?.locale??"zh-TW",growthbook:') -or -not $mainTw.Contains(',id:"id-ID",zh:"zh-TW"}')) {
        throw "切语 zh-TW 后主进程激活补丁未原地更新: $mainTw"
      }
      $slidesTw = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes (Join-Path $resDir 'app.asar') $appPTw 'resources/frame/types/slides/index.html'))
      if ($slidesTw.Contains('zh-CN') -or -not $slidesTw.Contains('<title>簡報</title>') -or -not $slidesTw.Contains(',"pt-BR","zh-TW"]')) {
        throw "切语 zh-TW 后 Slides index.html 残留旧语种: $slidesTw"
      }

      Write-Output 'V19_FULL_ACTIVATION_OK=1'
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, `19.x 全链路激活单测失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /V19_FULL_ACTIVATION_OK=1/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("视窗真实用户目录发现（Claude-3p/Claude-Data/跳过已迁出墓碑）、账号设置同步与 locale-rollback-state 精准回退", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "claude-locale-sync-"));
  try {
    const fakeLocal = join(tempRoot, "AppData", "Local");
    const fakeRoaming = join(tempRoot, "AppData", "Roaming");
    const fakeRes = join(tempRoot, "app", "resources");

    // 1. 活跃 3P 目录（含 config.json + cowork_account_settings.json + 禁止触碰的 LevelDB 哨兵文件）
    const dir3p = join(fakeLocal, "Claude-3p");
    const sessDir = join(dir3p, "local-agent-mode-sessions", "6527d311", "00000000");
    const lvlDir = join(dir3p, "Local Storage", "leveldb");
    await mkdir(sessDir, { recursive: true });
    await mkdir(lvlDir, { recursive: true });
    await writeFile(join(dir3p, "config.json"), JSON.stringify({ updaterLastSeenVersion: "19.28495.1", locale: "en-US", nested: { keep: [1, 2] } }), "utf8");
    await writeFile(join(sessDir, "cowork_account_settings.json"), JSON.stringify({ __account_profile: { avatar: "blue" }, __created_at: 123456 }), "utf8");
    const sentinelLevelDb = join(lvlDir, "CURRENT");
    await writeFile(sentinelLevelDb, "MANIFEST-000001\n", "utf8");

    // 2. 活跃 1P 迁出目录（原有官方 1P zh-Hans，卸载必须精准还原回 zh-Hans！）
    const dir1pData = join(fakeLocal, "Claude-Data", "claude_pzs8sxrjxfjjc");
    await mkdir(dir1pData, { recursive: true });
    await writeFile(join(dir1pData, "config.json"), JSON.stringify({ locale: "zh-Hans", keep1p: true }), "utf8");

    // 3. 已迁出的旧 MSIX 虚拟目录（含 .user-data-left.* 墓碑，必须跳过！）
    const dirMigrated = join(fakeLocal, "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude");
    await mkdir(dirMigrated, { recursive: true });
    await writeFile(join(dirMigrated, ".user-data-left.claude_pzs8sxrjxfjjc"), '{"v":1}', "utf8");
    await writeFile(join(dirMigrated, "config.json"), JSON.stringify({ locale: "stale" }), "utf8");

    await mkdir(fakeRoaming, { recursive: true });
    await mkdir(fakeRes, { recursive: true });

    const psCode = `
      ${psLoadHelperSnippet([
        "Initialize-ClaudeZhFastEngine",
        "Get-BackupRoot",
        "Get-ClaudeAppxPackages",
        "Test-ClaudeUserDataMigratedAway",
        "Get-ClaudeUserDataRoots",
        "Get-ClaudeConfigPaths",
        "Resolve-LocaleRollbackStatePath",
        "Get-CoworkAccountSettingsFiles",
        "Write-FastJsonAtomic",
        "Set-ClaudeLocale",
        "Restore-ClaudeLocale",
      ])}
      [void](Initialize-ClaudeZhFastEngine)

      $env:LOCALAPPDATA = '${fakeLocal.replaceAll("'", "''")}'
      $env:APPDATA = '${fakeRoaming.replaceAll("'", "''")}'
      $env:CLAUDE_ZH_ORIGINAL_LOCALAPPDATA = ''
      $env:CLAUDE_ZH_ORIGINAL_APPDATA = ''
      $env:CLAUDE_ZH_ORIGINAL_USER_PROFILE = ''

      $resDir = '${fakeRes.replaceAll("'", "''")}'
      $roots = @(Get-ClaudeUserDataRoots)
      if ($roots.Count -ne 2) { throw "应只命中 2 个活跃目录（Claude-3p 与 Claude-Data），实际: $($roots -join '; ')" }
      foreach ($r in $roots) {
        if ($r.Contains('LocalCache')) { throw "已迁出留有墓碑文件的目录不应被选中: $r" }
      }

      # 安装 zh-CN -> 再切语 zh-TW（验证首次原始快照不被覆盖）
      Set-ClaudeLocale 'zh-CN' -ResourcesPath $resDir
      $cfg3p = [IO.File]::ReadAllText('${join(dir3p, "config.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      $acct3p = [IO.File]::ReadAllText('${join(sessDir, "cowork_account_settings.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      if ($cfg3p.locale -ne 'zh-CN' -or $cfg3p.updaterLastSeenVersion -ne '19.28495.1') { throw '3P config.json 写入或字段保留失败' }
      if ($acct3p.__account_profile.locale -ne 'zh-CN' -or $acct3p.__account_profile.avatar -ne 'blue' -or $acct3p.__created_at -ne 123456) { throw 'cowork_account_settings.json 写入或字段保留失败' }

      $staleCfg = [IO.File]::ReadAllText('${join(dirMigrated, "config.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      if ($staleCfg.locale -ne 'stale') { throw '已迁出目录 config.json 不应被修改！' }

      Set-ClaudeLocale 'zh-TW' -ResourcesPath $resDir
      $acct3pTw = [IO.File]::ReadAllText('${join(sessDir, "cowork_account_settings.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      if ($acct3pTw.__account_profile.locale -ne 'zh-TW') { throw '切语 zh-TW 未更新 cowork_account_settings.json' }

      # 卸载精准还原
      Restore-ClaudeLocale -ResourcesPath $resDir
      $cfg3pAfter = [IO.File]::ReadAllText('${join(dir3p, "config.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      $cfg1pAfter = [IO.File]::ReadAllText('${join(dir1pData, "config.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      $acct3pAfter = [IO.File]::ReadAllText('${join(sessDir, "cowork_account_settings.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      if ($cfg3pAfter.locale -ne 'en-US') { throw "3P config.json 未精准还原回 en-US: $($cfg3pAfter.locale)" }
      if ($cfg1pAfter.locale -ne 'zh-Hans') { throw "1P Claude-Data config.json 未精准还原回 zh-Hans: $($cfg1pAfter.locale)" }
      if ($null -ne $acct3pAfter.__account_profile.PSObject.Properties['locale'] -or $acct3pAfter.__account_profile.avatar -ne 'blue') {
        throw '安装前无 locale 键的 cowork_account_settings.json 卸载后应精准移除该键且保留其他字段'
      }

      # 无快照兜底：设 3P 为 zh-CN，保留 1P 为 zh-Hans，验证兜底还原不伤 1P zh-Hans
      $cfg3pAfter.locale = 'zh-CN'
      [IO.File]::WriteAllText('${join(dir3p, "config.json").replaceAll("'", "''")}', ($cfg3pAfter | ConvertTo-Json -Depth 10), $Utf8NoBom)
      Restore-ClaudeLocale -ResourcesPath $resDir
      $cfg3pFb = [IO.File]::ReadAllText('${join(dir3p, "config.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      $cfg1pFb = [IO.File]::ReadAllText('${join(dir1pData, "config.json").replaceAll("'", "''")}', [Text.Encoding]::UTF8) | ConvertFrom-Json
      if ($cfg3pFb.locale -ne 'en-US' -or $cfg1pFb.locale -ne 'zh-Hans') { throw '无快照安全回退逻辑错误（误伤 1P zh-Hans 或未还原 3P zh-CN）' }

      Write-Output 'WIN_LOCALE_SYNC_ROLLBACK_OK=1'
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, `视窗目录同步与回退单测失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /WIN_LOCALE_SYNC_ROLLBACK_OK=1/);
    assert.equal(await readFile(sentinelLevelDb, "utf8"), "MANIFEST-000001\n", "严禁触碰 Local Storage LevelDB 文件");
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("适配 Claude 19.56994+ 新布局（无根级 i18n/en-US.json、无 i18n/statsig/）：门禁通过、完整修补并输出具体诊断原因", { skip: process.platform !== "win32" }, async () => {
  const tempRoot = await mkdtemp(join(tmpdir(), "claude-v1956-"));
  try {
    const resDir = join(tempRoot, "resources");
    await mkdir(resDir, { recursive: true });

    const packAsarFromEntries = (entries) => {
      const header = { files: {} };
      const chunks = [];
      let off = 0;
      for (const [rel, buf] of entries) {
        const parts = rel.split("/");
        let node = header;
        for (const p of parts.slice(0, -1)) {
          node.files[p] = node.files[p] || { files: {} };
          node = node.files[p];
        }
        node.files[parts[parts.length - 1]] = { size: buf.length, offset: String(off), integrity: computeIntegrity(buf) };
        chunks.push(buf);
        off += buf.length;
      }
      return buildAsar(header, chunks).buffer;
    };

    const indexJsBuf = Buffer.from(
      'const SUPPORTED=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];\nconsole.log(SUPPORTED);\n',
      "utf8"
    );
    const indexHtmlBuf = Buffer.from(
      '<!doctype html><html><head>' +
      '<meta name="i18n-catalogs" data-i18n-catalogs="de-DE:23d31257441a.b095b42c78b2">' +
      '<script>var e=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];' +
      'var h=["en-US","de-DE","fr-FR","ko-KR","ja-JP","es-419","es-ES","it-IT","hi-IN","pt-BR","id-ID"];</script>' +
      '</head><body></body></html>',
      "utf8"
    );
    const fsHtmlBuf = Buffer.from(
      '<!doctype html><html><head><meta name="frame-shell-i18n" data-shipped="en-US,de-DE,fr-FR,ko-KR,ja-JP,es-419,es-ES,it-IT,hi-IN,pt-BR,id-ID" data-catalogs="de-DE:af1fb8d0"></head><body></body></html>',
      "utf8"
    );
    const dynEnBuf = Buffer.from(JSON.stringify({
      "5nUga8tagy": "Big coding tasks. Claude plans and runs the workflow.",
      "V79eYmgxZF": "Higher effort means more thorough responses.",
    }), "utf8");
    const deLocaleBuf = Buffer.from(JSON.stringify({ "+0zv6gS/c6": "Bild" }), "utf8");
    const deFsBuf = Buffer.from(JSON.stringify({
      "+0zv6gS/c6": "Bild",
      "ESGGdCzpFr": "Deutscher Gast-Hinweis",
      "onlyInGermanUnknownKey": "Nicht leaken",
    }), "utf8");

    // 1. 标准 19.56994+ 归档：无根级 i18n/en-US.json、无 i18n/statsig/
    const ionPath = join(resDir, "ion-dist.asar");
    await writeFile(
      ionPath,
      packAsarFromEntries([
        ["assets/v1/index-CyRUiuD2.js", indexJsBuf],
        ["index.html", indexHtmlBuf],
        ["frame-shell.html", fsHtmlBuf],
        ["i18n/de-DE.json", deLocaleBuf],
        ["i18n/dynamic/en-US.json", dynEnBuf],
        ["i18n/frame-shell/de-DE.json", deFsBuf],
      ])
    );

    // 2. 各种非法/残缺归档样本，用于验证 DiagnoseAsarFrontendArchive 不吞错且返回具体诊断
    const zeroPath = join(tempRoot, "zero.asar");
    const noBundlePath = join(tempRoot, "no-bundle.asar");
    const noI18nPath = join(tempRoot, "no-i18n.asar");
    const zhOnlyPath = join(tempRoot, "zh-only.asar");
    await writeFile(zeroPath, Buffer.alloc(0));
    await writeFile(noBundlePath, packAsarFromEntries([["i18n/dynamic/en-US.json", dynEnBuf]]));
    await writeFile(noI18nPath, packAsarFromEntries([["assets/v1/index-CyRUiuD2.js", indexJsBuf]]));
    await writeFile(
      zhOnlyPath,
      packAsarFromEntries([
        ["assets/v1/index-CyRUiuD2.js", indexJsBuf],
        ["i18n/zh-CN.json", Buffer.from('{"a":"甲"}', "utf8")],
      ])
    );

    const psCode = `
      ${psLoadHelperSnippet([
        "Initialize-ClaudeZhFastEngine",
        "Write-InstallElapsed",
        "Format-ByteSize",
        "Require-File",
        "Get-BackupRoot",
        "New-BackupSet",
        "Get-RelativeResourcePath",
        "Backup-ModifiedFile",
        "Get-LanguageResources",
        "Get-FrontendBundleMode",
        "Test-AsarFrontendArchive",
        "Test-FrontendBundleAvailable",
        "Get-SlashCommandGlossConfig",
        "Remove-GeneratedFrontendWorkspace",
        "Initialize-FrontendPatchTarget",
        "Invoke-ZeroDiskFrontendPatch",
        "Read-AsarHeader",
        "Read-AsarHeaderFromFile",
        "Get-AsarEntryNode",
        "Read-AsarEntryBytes",
        "Align-4",
        "Get-UInt32LE",
        "Get-Int32LE",
      ])}
      [void](Initialize-ClaudeZhFastEngine)

      $resDir = '${resDir.replaceAll("'", "''")}'
      $ionPath = '${ionPath.replaceAll("'", "''")}'

      # A. 校验 19.56994+ 布局通过门禁，且各类异常归档返回具体诊断而非吞错
      if (-not (Test-FrontendBundleAvailable $resDir)) {
        throw "19.56994+ 布局应通过前端门禁，实测被拒: $($script:LastFrontendProbeReason)"
      }

      if (Test-AsarFrontendArchive '${zeroPath.replaceAll("'", "''")}') { throw '0 字节截断归档必须被拒绝' }
      if ($script:LastFrontendProbeReason -notmatch '截断|0 字节') { throw "0 字节诊断信息不明确: $($script:LastFrontendProbeReason)" }

      if (Test-AsarFrontendArchive '${noBundlePath.replaceAll("'", "''")}') { throw '缺少 index-*.js 的归档必须被拒绝' }
      if ($script:LastFrontendProbeReason -notmatch 'index-\\*\\.js') { throw "缺少主脚本诊断信息不明确: $($script:LastFrontendProbeReason)" }

      if (Test-AsarFrontendArchive '${noI18nPath.replaceAll("'", "''")}') { throw '缺少 i18n 的归档必须被拒绝' }
      if ($script:LastFrontendProbeReason -notmatch 'i18n') { throw "缺少 i18n 诊断信息不明确: $($script:LastFrontendProbeReason)" }

      if (Test-AsarFrontendArchive '${zhOnlyPath.replaceAll("'", "''")}') { throw '仅有自建 zh-CN.json 的归档不得误判为官方前端包' }

      # B. 端到端零落盘修补 19.56994+ 归档（创建缺失的 i18n/statsig/ 目录、写入 zh-CN/dynamic/frame-shell、跳过不存在的 en-US.json）
      $packCn = Get-LanguageResources 'zh-CN'
      $target = Initialize-FrontendPatchTarget $resDir
      Invoke-ZeroDiskFrontendPatch $target $packCn 'zh-CN'

      if (-not (Test-AsarFrontendArchive $ionPath)) {
        throw "修补重打包后的 19.56994+ 归档未通过复检: $($script:LastFrontendProbeReason)"
      }
      $parsed = Read-AsarHeaderFromFile $ionPath
      $h = $parsed['Header']
      if ($null -ne (Get-AsarEntryNode $h 'i18n/en-US.json')) { throw '19.56994+ 不应无故捏造根级 i18n/en-US.json' }
      if ($null -eq (Get-AsarEntryNode $h 'i18n/zh-CN.json')) { throw '缺少写入的 i18n/zh-CN.json' }
      if ($null -eq (Get-AsarEntryNode $h 'i18n/statsig/zh-CN.json')) { throw 'EnsureDirectoryNode 未创建缺失的 i18n/statsig/zh-CN.json' }
      if ($null -eq (Get-AsarEntryNode $h 'i18n/dynamic/zh-CN.json')) { throw '缺少写入的 i18n/dynamic/zh-CN.json' }
      if ($null -eq (Get-AsarEntryNode $h 'i18n/frame-shell/zh-CN.json')) { throw '缺少写入的 i18n/frame-shell/zh-CN.json' }

      $fsSlice = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes $ionPath $parsed 'i18n/frame-shell/zh-CN.json')) | ConvertFrom-Json
      if ($fsSlice.ESGGdCzpFr -ne '包含之后受邀的访客。') { throw 'frame-shell 切片中文条目缺失' }
      if ($null -ne $fsSlice.PSObject.Properties['onlyInGermanUnknownKey']) { throw '无 en-US.json 底表时严禁泄漏德语原文到中文切片！' }

      $idxHtmlAfter = [Text.Encoding]::UTF8.GetString((Read-AsarEntryBytes $ionPath $parsed 'index.html'))
      if (-not $idxHtmlAfter.Contains('zh-CN:')) { throw "index.html 未写入 zh-CN 哈希索引: $idxHtmlAfter" }

      Write-Output 'WIN_V1956_LAYOUT_OK=1'
    `;

    const res = runPsScript(psCode);
    assert.equal(res.status, 0, `19.56994+ 视窗新布局回归测试失败:\n${res.stdout}\n${res.stderr}`);
    assert.match(res.stdout, /WIN_V1956_LAYOUT_OK=1/);
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

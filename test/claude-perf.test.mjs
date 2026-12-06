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

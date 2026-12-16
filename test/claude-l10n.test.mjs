import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const resourcesDir = join(repoRoot, "resources");

const LOCALES = ["zh-CN", "zh-TW", "zh-HK"];

// 与 scripts/install_windows.ps1（Test-StructuralJsReplacement）及 scripts/patch_claude_zh_cn.py 保持同步的高危结构字面量黑名单
const STRUCTURAL_JS_LITERALS = new Set([
  '"Search"', "Search",
  '"Add"', "Add",
  '"Copy"', "Copy",
  '"Check"', "Check",
  '"Tasks"', "Tasks",
  '"Settings"', "Settings",
  '"Command"', "Command",
  '"Cancel"', "Cancel",
  '"Sort"', "Sort",
  '"Voice"', "Voice",
  '"Default"', "Default",
  '"Arguments"', "Arguments",
  '"Normal"', "Normal",
  '"All"', "All",
  '"Application"', "Application",
  '"Medium"', "Medium",
  '"Motion"', "Motion",
  '"Thinking"', "Thinking",
  '"Verbose"', "Verbose",
]);

// 纯小写单标识符正则（脚本层静态替换会自动跳过，仅允许历史上保留的 5 个在线文档对象模型翻译遗留词，严禁新增）
const STRUCTURAL_JS_IDENTIFIER_RE = /^[a-z][A-Za-z0-9_]*$/;
const LEGACY_DOM_ONLY_IDENTIFIERS = new Set(["tokens", "matches", "seconds", "days", "minutes"]);

// 富文本标签正则（覆盖开标签、闭标签与自闭标签，含数字索引标签）
const RICH_TAG_RE = /<\/?([a-zA-Z0-9_.-]+)(?:\s[^<>]*)?\s*\/?>/g;

// 读取资源文件并严检 UTF-8 无字节序标记、纯换行符（LF）与末尾换行
async function readCleanJsonResource(relName) {
  const fullPath = join(resourcesDir, relName);
  const bytes = await readFile(fullPath);

  const hasBom = bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
  assert.equal(hasBom, false, `${relName} 不得包含 UTF-8 字节序标记（BOM）`);
  assert.equal(bytes.includes(0x0d), false, `${relName} 必须使用纯换行符（LF），不得包含回车符（CR/CRLF）`);
  assert.ok(bytes.length > 0 && bytes[bytes.length - 1] === 0x0a, `${relName} 必须以换行符（LF）结尾`);

  const text = bytes.toString("utf8");
  const data = JSON.parse(text);
  return { text, data };
}

// 递归解析 ICU 消息格式（MessageFormat），校验花括号平衡、参数名、参数类型、复数与选择分支及单引号转义
function parseIcuMessage(msg) {
  const n = msg.length;
  const varsInfo = new Map();
  const selectKeys = new Map();

  function addVarType(name, type) {
    let set = varsInfo.get(name);
    if (!set) {
      set = new Set();
      varsInfo.set(name, set);
    }
    set.add(type);
  }

  function skipWs(pos) {
    while (pos < n && /\s/.test(msg[pos])) pos += 1;
    return pos;
  }

  function parseSection(pos, stopAtBrace, inPlural) {
    while (pos < n) {
      const ch = msg[pos];
      if (ch === "'") {
        // 单引号转义规则：'' 表示字面单引号；'{ 或 '} 或复数块内 '# 开启字面引号区段
        if (pos + 1 < n && msg[pos + 1] === "'") {
          pos += 2;
          continue;
        }
        if (pos + 1 < n && (msg[pos + 1] === "{" || msg[pos + 1] === "}" || (inPlural && msg[pos + 1] === "#"))) {
          pos += 2;
          while (pos < n) {
            if (msg[pos] === "'") {
              if (pos + 1 < n && msg[pos + 1] === "'") {
                pos += 2;
                continue;
              }
              pos += 1;
              break;
            }
            pos += 1;
          }
          continue;
        }
        pos += 1;
        continue;
      }
      if (ch === "}") {
        if (stopAtBrace) return { pos: pos + 1, error: null };
        return { pos, error: `位置 ${pos} 存在多余右花括号` };
      }
      if (ch === "{") {
        const res = parseArg(pos + 1);
        if (res.error) return res;
        pos = res.pos;
        continue;
      }
      pos += 1;
    }
    if (stopAtBrace) return { pos, error: "缺少闭合右花括号" };
    return { pos, error: null };
  }

  function parseArg(pos) {
    pos = skipWs(pos);
    const nameStart = pos;
    while (pos < n && msg[pos] !== "," && msg[pos] !== "}" && msg[pos] !== "{" && !/\s/.test(msg[pos])) {
      pos += 1;
    }
    const argName = msg.slice(nameStart, pos);
    if (!argName) return { pos, error: `位置 ${nameStart} 存在空占位符名称` };

    pos = skipWs(pos);
    if (pos >= n) return { pos, error: `占位符 ${argName} 未闭合` };
    if (msg[pos] === "}") {
      addVarType(argName, "simple");
      return { pos: pos + 1, error: null };
    }
    if (msg[pos] !== ",") {
      return { pos, error: `占位符 ${argName} 后出现非法字符 ${msg[pos]}` };
    }
    pos = skipWs(pos + 1);

    const typeStart = pos;
    while (pos < n && msg[pos] !== "," && msg[pos] !== "}" && msg[pos] !== "{" && !/\s/.test(msg[pos])) {
      pos += 1;
    }
    const argType = msg.slice(typeStart, pos);
    if (!argType) return { pos, error: `占位符 ${argName} 缺少参数类型` };
    addVarType(argName, argType);

    pos = skipWs(pos);
    if (pos >= n) return { pos, error: `占位符 ${argName},${argType} 未闭合` };
    if (msg[pos] === "}") return { pos: pos + 1, error: null };
    if (msg[pos] !== ",") {
      return { pos, error: `占位符 ${argName},${argType} 语法异常` };
    }
    pos += 1;

    if (argType === "plural" || argType === "select" || argType === "selectordinal") {
      return parseBranches(pos, argName, argType);
    }

    // 数值、日期、时间等带样式或骨架的参数段
    let depth = 0;
    while (pos < n) {
      if (msg[pos] === "{") {
        depth += 1;
      } else if (msg[pos] === "}") {
        if (depth === 0) return { pos: pos + 1, error: null };
        depth -= 1;
      }
      pos += 1;
    }
    return { pos, error: `占位符 ${argName},${argType} 样式未闭合` };
  }

  function parseBranches(pos, argName, argType) {
    const isPlural = argType === "plural" || argType === "selectordinal";
    const keys = [];
    while (pos < n) {
      pos = skipWs(pos);
      if (pos >= n) return { pos, error: `${argType} 参数 ${argName} 未闭合` };
      if (msg[pos] === "}") {
        if (keys.length === 0) return { pos, error: `${argType} 参数 ${argName} 没有任何分支` };
        if (!keys.includes("other")) {
          return { pos, error: `${argType} 参数 ${argName} 缺少兜底分支 other` };
        }
        if (argType === "select") {
          let selSet = selectKeys.get(argName);
          if (!selSet) {
            selSet = new Set();
            selectKeys.set(argName, selSet);
          }
          for (const k of keys) selSet.add(k);
        }
        return { pos: pos + 1, error: null };
      }

      // 复数可选偏移声明 offset:N
      if (isPlural && msg.startsWith("offset:", pos)) {
        pos += 7;
        const numStart = pos;
        if (pos < n && msg[pos] === "-") pos += 1;
        while (pos < n && msg[pos] >= "0" && msg[pos] <= "9") pos += 1;
        if (pos === numStart || (msg[numStart] === "-" && pos === numStart + 1)) {
          return { pos, error: `${argType} 参数 ${argName} 的 offset 数值无效` };
        }
        continue;
      }

      const keyStart = pos;
      while (pos < n && !/\s/.test(msg[pos]) && msg[pos] !== "{" && msg[pos] !== "}") {
        pos += 1;
      }
      const branchKey = msg.slice(keyStart, pos);
      if (!branchKey) return { pos, error: `${argType} 参数 ${argName} 存在空分支键` };

      pos = skipWs(pos);
      if (pos >= n || msg[pos] !== "{") {
        return { pos, error: `${argType} 参数 ${argName} 分支 ${branchKey} 缺少左花括号` };
      }
      keys.push(branchKey);

      const res = parseSection(pos + 1, true, isPlural);
      if (res.error) {
        return { pos: res.pos, error: `${argType} 参数 ${argName} 分支 ${branchKey}: ${res.error}` };
      }
      pos = res.pos;
    }
    return { pos, error: `${argType} 参数 ${argName} 未闭合` };
  }

  const root = parseSection(0, false, false);
  return { varsInfo, selectKeys, error: root.error };
}

function formatIcuSignature(parsed) {
  const varsPart = [...parsed.varsInfo.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([name, types]) => `${name}:${[...types].sort().join(",")}`)
    .join("|");
  const selectPart = [...parsed.selectKeys.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([name, keys]) => `${name}=${[...keys].sort().join(",")}`)
    .join("|");
  return `${varsPart}#${selectPart}`;
}

function extractRichTagSignature(msg) {
  const tags = [];
  for (const m of msg.matchAll(RICH_TAG_RE)) {
    const raw = m[0];
    const name = m[1];
    if (raw.startsWith("</")) tags.push(`</${name}>`);
    else if (raw.endsWith("/>")) tags.push(`<${name}/>`);
    else tags.push(`<${name}>`);
  }
  tags.sort();
  return tags.join("|");
}

function isOuterDoubleQuoted(str) {
  return str.length >= 2 && str.startsWith('"') && str.endsWith('"');
}

function countUnescapedDoubleQuotes(str) {
  let count = 0;
  for (let i = 0; i < str.length; i += 1) {
    if (str[i] === "\\") {
      i += 1;
      continue;
    }
    if (str[i] === '"') count += 1;
  }
  return count;
}

function assertKeySetAligned(baseLabel, baseKeys, targetLabel, targetKeys) {
  const baseSet = new Set(baseKeys);
  const targetSet = new Set(targetKeys);
  const missingInTarget = baseKeys.filter((k) => !targetSet.has(k));
  const extraInTarget = targetKeys.filter((k) => !baseSet.has(k));
  assert.equal(
    missingInTarget.length,
    0,
    `${targetLabel} 相对 ${baseLabel} 缺失 ${missingInTarget.length} 个键，示例: ${missingInTarget.slice(0, 5).join(", ")}`
  );
  assert.equal(
    extraInTarget.length,
    0,
    `${targetLabel} 相对 ${baseLabel} 多出 ${extraInTarget.length} 个键，示例: ${extraInTarget.slice(0, 5).join(", ")}`
  );
}

test("三语前端、桌面、动态、制品编辑器、硬编码与斜杠命令词库编码纯换行无空值且键集合完全对齐", async () => {
  // 1. 校验三语前端、桌面、动态与制品编辑器（Design/Slides）主词库
  const keyCountByPrefix = {};
  for (const prefix of ["frontend", "desktop", "dynamic", "frame-types"]) {
    const loaded = {};
    for (const lang of LOCALES) {
      const fileName = `${prefix}-${lang}.json`;
      const { data } = await readCleanJsonResource(fileName);
      assert.ok(data && typeof data === "object" && !Array.isArray(data), `${fileName} 顶层必须是键值对象`);
      const keys = Object.keys(data);
      assert.ok(keys.length > 0, `${fileName} 不得为空词库`);

      const emptyKeys = [];
      for (const k of keys) {
        const val = data[k];
        if (typeof val !== "string" || val.trim().length === 0) {
          emptyKeys.push(k);
        }
      }
      assert.equal(
        emptyKeys.length,
        0,
        `${fileName} 存在 ${emptyKeys.length} 个空值或非字符串条目，示例: ${emptyKeys.slice(0, 5).join(", ")}`
      );
      loaded[lang] = keys;
    }
    assertKeySetAligned(`${prefix}-zh-CN.json`, loaded["zh-CN"], `${prefix}-zh-TW.json`, loaded["zh-TW"]);
    assertKeySetAligned(`${prefix}-zh-CN.json`, loaded["zh-CN"], `${prefix}-zh-HK.json`, loaded["zh-HK"]);
    keyCountByPrefix[prefix] = loaded["zh-CN"].length;
  }
  assert.ok(keyCountByPrefix["dynamic"] >= 55, `dynamic 词库键数不足，期望 >= 55，实际 ${keyCountByPrefix["dynamic"]}`);
  assert.ok(keyCountByPrefix["frame-types"] >= 4178, `frame-types 词库键数不足，期望 >= 4178，实际 ${keyCountByPrefix["frame-types"]}`);

  // 2. 校验三语硬编码词库数组格式、无重复源键、无空字符串及键集合完全对齐
  const hcKeysByLang = {};
  for (const lang of LOCALES) {
    const fileName = `frontend-hardcoded-${lang}.json`;
    const { data } = await readCleanJsonResource(fileName);
    assert.ok(Array.isArray(data) && data.length > 0, `${fileName} 顶层必须是非空二维数组`);

    const seen = new Set();
    const keys = [];
    for (let i = 0; i < data.length; i += 1) {
      const item = data[i];
      assert.ok(
        Array.isArray(item) && item.length === 2 && typeof item[0] === "string" && typeof item[1] === "string",
        `${fileName} 第 ${i} 项必须是长度为 2 的字符串数组`
      );
      const [src, dst] = item;
      assert.ok(src.trim().length > 0 && dst.trim().length > 0, `${fileName} 第 ${i} 项存在空字符串: ${JSON.stringify(item)}`);
      assert.equal(seen.has(src), false, `${fileName} 存在重复源键: ${src}`);
      seen.add(src);
      keys.push(src);
    }
    hcKeysByLang[lang] = keys;
  }
  assertKeySetAligned("frontend-hardcoded-zh-CN.json", hcKeysByLang["zh-CN"], "frontend-hardcoded-zh-TW.json", hcKeysByLang["zh-TW"]);
  assertKeySetAligned("frontend-hardcoded-zh-CN.json", hcKeysByLang["zh-CN"], "frontend-hardcoded-zh-HK.json", hcKeysByLang["zh-HK"]);

  // 3. 校验三语斜杠命令词表（含 126+ 词条完整性、无空值与三语键集严格对齐）
  const { data: slashGlosses } = await readCleanJsonResource("slash-command-glosses.json");
  assert.ok(slashGlosses && typeof slashGlosses === "object" && !Array.isArray(slashGlosses), "slash-command-glosses.json 顶层必须是对象");
  for (const lang of LOCALES) {
    const map = slashGlosses[lang];
    assert.ok(map && typeof map === "object" && !Array.isArray(map), `slash-command-glosses.json 缺少 ${lang} 语言映射`);
    const keys = Object.keys(map);
    assert.ok(keys.length >= 126, `slash-command-glosses.json 中 ${lang} 条目数不足，期望 >= 126，实际 ${keys.length}`);
    for (const k of keys) {
      assert.ok(typeof map[k] === "string" && map[k].trim().length > 0, `slash-command-glosses.json [${lang}][${k}] 译文不能为空`);
    }
  }
  assertKeySetAligned("slash-command-glosses[zh-CN]", Object.keys(slashGlosses["zh-CN"]), "slash-command-glosses[zh-TW]", Object.keys(slashGlosses["zh-TW"]));
  assertKeySetAligned("slash-command-glosses[zh-CN]", Object.keys(slashGlosses["zh-CN"]), "slash-command-glosses[zh-HK]", Object.keys(slashGlosses["zh-HK"]));
});

test("三语前端、桌面、动态、制品编辑器与斜杠命令全量词条递归 ICU 语法合法且跨语言变量与富文本标签完全一致", async () => {
  // 解析器自身正反用例防假绿：确保失衡花括号、空参数名、缺失兜底分支等必然报错
  assert.equal(parseIcuMessage("已邀请 {count, plural, =0 {无人} other {# 人}} 到 <link>{org}</link>").error, null);
  assert.equal(parseIcuMessage("转义示例 '{not_a_var}' 与 ''单引号'' 和 {ok}").error, null);
  assert.notEqual(parseIcuMessage("缺少闭合 {name").error, null, "未闭合左花括号必须报错");
  assert.notEqual(parseIcuMessage("多余闭合 name}").error, null, "孤立右花括号必须报错");
  assert.notEqual(parseIcuMessage("空参数名 {}").error, null, "空参数名必须报错");
  assert.notEqual(parseIcuMessage("{n, plural, one {# 个}}").error, null, "复数缺少 other 分支必须报错");
  assert.notEqual(parseIcuMessage("{kind, select, a {甲} other {{broken}").error, null, "嵌套分支缺少右花括号必须报错");

  for (const prefix of ["frontend", "desktop", "dynamic", "frame-types"]) {
    const packs = {};
    for (const lang of LOCALES) {
      packs[lang] = (await readCleanJsonResource(`${prefix}-${lang}.json`)).data;
    }

    const cnPack = packs["zh-CN"];
    const syntaxErrors = [];
    const crossLangErrors = [];

    for (const key of Object.keys(cnPack)) {
      const cnParsed = parseIcuMessage(cnPack[key]);
      if (cnParsed.error) {
        syntaxErrors.push(`${prefix}-zh-CN[${key}]: ${cnParsed.error}`);
        continue;
      }
      const cnSig = formatIcuSignature(cnParsed);
      const cnTags = extractRichTagSignature(cnPack[key]);

      for (const lang of ["zh-TW", "zh-HK"]) {
        const val = packs[lang][key];
        const parsed = parseIcuMessage(val);
        if (parsed.error) {
          syntaxErrors.push(`${prefix}-${lang}[${key}]: ${parsed.error}`);
          continue;
        }
        const sig = formatIcuSignature(parsed);
        if (sig !== cnSig) {
          crossLangErrors.push(`${prefix}-${lang}[${key}] 占位符/分支签名漂移: CN=${cnSig} vs ${lang}=${sig}`);
        }
        const tags = extractRichTagSignature(val);
        if (tags !== cnTags) {
          crossLangErrors.push(`${prefix}-${lang}[${key}] 富文本标签漂移: CN=${cnTags} vs ${lang}=${tags}`);
        }
      }
    }

    assert.equal(
      syntaxErrors.length,
      0,
      `${prefix} 发现 ${syntaxErrors.length} 条递归 ICU 语法错误，示例:\n${syntaxErrors.slice(0, 10).join("\n")}`
    );
    assert.equal(
      crossLangErrors.length,
      0,
      `${prefix} 发现 ${crossLangErrors.length} 条三语占位符/标签不一致，示例:\n${crossLangErrors.slice(0, 10).join("\n")}`
    );
  }

  // 斜杠命令三语词条同样纳入递归 ICU 与富文本标签守卫
  const { data: slashGlosses } = await readCleanJsonResource("slash-command-glosses.json");
  const slashSyntaxErrors = [];
  const slashCrossErrors = [];
  for (const key of Object.keys(slashGlosses["zh-CN"])) {
    const cnParsed = parseIcuMessage(slashGlosses["zh-CN"][key]);
    if (cnParsed.error) {
      slashSyntaxErrors.push(`slash-command-glosses[zh-CN][${key}]: ${cnParsed.error}`);
      continue;
    }
    const cnSig = formatIcuSignature(cnParsed);
    const cnTags = extractRichTagSignature(slashGlosses["zh-CN"][key]);
    for (const lang of ["zh-TW", "zh-HK"]) {
      const val = slashGlosses[lang][key];
      const parsed = parseIcuMessage(val);
      if (parsed.error) {
        slashSyntaxErrors.push(`slash-command-glosses[${lang}][${key}]: ${parsed.error}`);
        continue;
      }
      if (formatIcuSignature(parsed) !== cnSig) {
        slashCrossErrors.push(`slash-command-glosses[${lang}][${key}] 占位符/分支签名漂移`);
      }
      if (extractRichTagSignature(val) !== cnTags) {
        slashCrossErrors.push(`slash-command-glosses[${lang}][${key}] 富文本标签漂移`);
      }
    }
  }
  assert.equal(slashSyntaxErrors.length, 0, `slash-command-glosses 发现 ICU 语法错误:\n${slashSyntaxErrors.slice(0, 10).join("\n")}`);
  assert.equal(slashCrossErrors.length, 0, `slash-command-glosses 发现三语占位符/标签不一致:\n${slashCrossErrors.slice(0, 10).join("\n")}`);
});

test("三语硬编码词库遵守外层双引号成对契约与非结构性安全规范", async () => {
  for (const lang of LOCALES) {
    const fileName = `frontend-hardcoded-${lang}.json`;
    const { data } = await readCleanJsonResource(fileName);

    const quoteViolations = [];
    const structuralViolations = [];

    for (const [src, dst] of data) {
      const srcOuterQuoted = isOuterDoubleQuoted(src);
      const dstOuterQuoted = isOuterDoubleQuoted(dst);
      if (srcOuterQuoted !== dstOuterQuoted) {
        quoteViolations.push(`外层双引号不成对: ${src} -> ${dst}`);
      } else if (srcOuterQuoted) {
        const srcQuotes = countUnescapedDoubleQuotes(src);
        const dstQuotes = countUnescapedDoubleQuotes(dst);
        if (srcQuotes % 2 !== 0 || dstQuotes % 2 !== 0 || srcQuotes !== dstQuotes) {
          quoteViolations.push(`带外层双引号规则内部引号未配对 (${srcQuotes} vs ${dstQuotes}): ${src} -> ${dst}`);
        }
      }

      if (STRUCTURAL_JS_LITERALS.has(src)) {
        structuralViolations.push(`命中高危结构字面量黑名单: ${src}`);
      } else if (STRUCTURAL_JS_IDENTIFIER_RE.test(src) && !LEGACY_DOM_ONLY_IDENTIFIERS.has(src)) {
        structuralViolations.push(`新增禁止的纯小写单标识符规则: ${src}`);
      }
    }

    assert.equal(
      quoteViolations.length,
      0,
      `${fileName} 发现 ${quoteViolations.length} 条双引号契约违规，示例:\n${quoteViolations.slice(0, 10).join("\n")}`
    );
    assert.equal(
      structuralViolations.length,
      0,
      `${fileName} 发现 ${structuralViolations.length} 条结构性安全规范违规，示例:\n${structuralViolations.slice(0, 10).join("\n")}`
    );
  }
});

test("三语清单文件的词条计数与实际前端及桌面词库键数严格吻合", async () => {
  const manifestSpecs = [
    { file: "manifest.json", language: "zh-CN" },
    { file: "manifest-zh-TW.json", language: "zh-TW" },
    { file: "manifest-zh-HK.json", language: "zh-HK" },
  ];

  for (const spec of manifestSpecs) {
    const { data: manifest } = await readCleanJsonResource(spec.file);
    const { data: fe } = await readCleanJsonResource(`frontend-${spec.language}.json`);
    const { data: dt } = await readCleanJsonResource(`desktop-${spec.language}.json`);

    assert.equal(manifest.language, spec.language, `${spec.file} 语言标识不匹配`);
    assert.equal(
      manifest.frontend_strings,
      Object.keys(fe).length,
      `${spec.file} 的 frontend_strings (${manifest.frontend_strings}) 与 frontend-${spec.language}.json 实际键数 (${Object.keys(fe).length}) 不符`
    );
    assert.equal(
      manifest.desktop_shell_strings,
      Object.keys(dt).length,
      `${spec.file} 的 desktop_shell_strings (${manifest.desktop_shell_strings}) 与 desktop-${spec.language}.json 实际键数 (${Object.keys(dt).length}) 不符`
    );
  }
});

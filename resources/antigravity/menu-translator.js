// Antigravity Chinese Localization Engine - Menu
(function() {
  const menuTranslationMap = {
    'File': '文件', 'Edit': '编辑', 'View': '视图', 'Window': '窗口', 'Help': '帮助',
    'New Conversation': '新建对话', 'New Window': '新建窗口', 'Close Window': '关闭窗口',
    'Check for Updates': '检查更新', 'Checking for Updates...': '正在检查更新...',
    'Downloading Update...': '正在下载更新...', 'Restart to Update': '重启以应用更新',
    'Undo': '撤销', 'Redo': '重做', 'Cut': '剪切', 'Copy': '复制', 'Paste': '粘贴',
    'Paste and Match Style': '粘贴并匹配样式', 'Delete': '删除', 'Select All': '全选',
    'Minimize': '最小化', 'Maximize': '最大化', 'Close': '关闭', 'Quit': '退出', 'Exit': '退出',
    'Quit Antigravity': '退出 Antigravity', 'About Antigravity': '关于 Antigravity',
    'Services': '服务', 'Hide Antigravity': '隐藏 Antigravity',
    'Hide Others': '隐藏其他', 'Show All': '显示全部', 'Force Reload': '强制重新加载',
    'Reload': '重新加载', 'Actual Size': '实际大小', 'Zoom In': '放大', 'Zoom Out': '缩小',
    'Toggle Full Screen': '切换全屏', 'Toggle Developer Tools': '切换开发者工具',
    'Split': '分屏', 'Split Right': '向右分屏', 'Split Down': '向下分屏', 'Replace With New': '替换为新建',
    // v2.38.0 新增原生菜单、弹出菜单与系统托盘项
    'Docs': '文档',
    'Connect to WSL': '连接到 WSL',
    'Reopen Locally': '在本地重新打开',
    'Open Antigravity': '打开 Antigravity',
    'Show Antigravity': '显示 Antigravity',
    'No agents running': '当前无运行中的智能体',
    'Review in Hub': '在 Hub 中审查',
    'Deny && Stop': '拒绝并停止',
    'Deny & Stop': '拒绝并停止',
    'Stop': '停止',
    'Stop all agents': '停止所有智能体',
    'Stop all desktop agents': '停止所有桌面智能体',
    'No updates available': '暂无可用更新',
    'Connection info…': '连接信息…',
    'Connection info...': '连接信息…'
  };

  // 中→英反向兜底表（覆盖顶层与全部可唯一反查菜单项，免疫 Electron 重建 MenuItem 剥离自定义属性）
  const zhToEnFallbackMap = {
    '文件': 'File',
    '编辑': 'Edit',
    '视图': 'View',
    '窗口': 'Window',
    '帮助': 'Help'
  };
  for (const [en, zh] of Object.entries(menuTranslationMap)) {
    if (!zhToEnFallbackMap[zh]) {
      zhToEnFallbackMap[zh] = en;
    }
  }

  // macOS 自动更新菜单步骤英文与中文双向映射，确保点击回调 updater_1.updateActions[menuItem.label] 始终有效
  const updateStepEnToZh = {
    'Check for Updates': '检查更新',
    'Checking for Updates...': '正在检查更新...',
    'Downloading Update...': '正在下载更新...',
    'Restart to Update': '重启以应用更新',
    'No updates available': '暂无可用更新'
  };
  const updateStepZhToEn = Object.fromEntries(
    Object.entries(updateStepEnToZh).map(([en, zh]) => [zh, en])
  );

  // 计算机操作托盘行末尾状态映射（dist/computer/desktopTrayController.js rowHeader）
  const computerTrayStatusMap = {
    'Needs confirmation': '需要确认',
    'Needs permission': '需要权限',
    "You're in control": '您正在控制',
    'Working': '工作中'
  };

  function resolveMenuLabel(label) {
    if (typeof label !== 'string' || !label) return null;
    if (menuTranslationMap[label]) return menuTranslationMap[label];
    // 动态托盘运行中智能体计数（dist/tray.js updateTrayAgentCount）
    const runningMatch = label.match(/^(\d+)\s+agents?\s+running$/i);
    if (runningMatch) {
      return `${runningMatch[1]} 个运行中的智能体`;
    }
    // 计算机操作托盘行状态后缀（保留前置智能体名与应用名原样，仅译末尾状态）
    const computerTrayMatch = label.match(/^(.+?\s*·\s*)(Needs confirmation|Needs permission|You're in control|Working)$/);
    if (computerTrayMatch) {
      return `${computerTrayMatch[1]}${computerTrayStatusMap[computerTrayMatch[2]]}`;
    }
    // 兼容 Windows Electron 常见的助记符写法（例如 '&File', 'E&xit'），跳过 '&&' 转义字面量
    if (label.includes('&') && !label.includes('&&')) {
      const mnemonicMatch = label.match(/&([A-Za-z])/);
      const plain = label.replace(/&([A-Za-z])/g, '$1');
      if (menuTranslationMap[plain]) {
        return mnemonicMatch
          ? `${menuTranslationMap[plain]} (&${mnemonicMatch[1].toUpperCase()})`
          : menuTranslationMap[plain];
      }
    }
    return null;
  }

  function reverseLookupOrigLabel(item) {
    if (!item || typeof item !== 'object') return null;
    if (typeof item._agOrigLabel === 'string' && item._agOrigLabel) return item._agOrigLabel;
    if (typeof item.label !== 'string' || !item.label) return null;
    if (zhToEnFallbackMap[item.label]) return zhToEnFallbackMap[item.label];
    // 兼容 Windows 助记符译法如 "文件 (&F)" -> "File"
    const stripped = item.label.replace(/\s*\(&[A-Za-z]\)$/, '');
    if (stripped !== item.label && zhToEnFallbackMap[stripped]) {
      return zhToEnFallbackMap[stripped];
    }
    return null;
  }

  function setOrigLabel(item, origLabel) {
    if (!item || typeof item !== 'object' || typeof origLabel !== 'string' || !origLabel) return;
    try {
      Object.defineProperty(item, '_agOrigLabel', {
        value: origLabel,
        enumerable: false,
        configurable: true
      });
    } catch {}
  }

  function isUpdateMenuItem(menuItem) {
    if (!menuItem || typeof menuItem !== 'object') return false;
    return (
      menuItem.id === 'check-for-updates' ||
      Boolean(updateStepEnToZh[menuItem.label]) ||
      Boolean(updateStepZhToEn[menuItem.label]) ||
      Boolean(menuItem._agOrigLabel && updateStepEnToZh[menuItem._agOrigLabel])
    );
  }

  // 为 updater.updateActions 注入中文键代理别名，确保无论何处以中文 label 查找都能命中原始英文动作
  function registerUpdaterActionAliases() {
    try {
      const updater = require('./updater');
      const actions = updater && updater.updateActions;
      if (!actions || typeof actions !== 'object') return;
      for (const [en, zh] of Object.entries(updateStepEnToZh)) {
        if (!Object.prototype.hasOwnProperty.call(actions, zh)) {
          Object.defineProperty(actions, zh, {
            configurable: true,
            enumerable: false,
            get() { return actions[en]; },
            set(v) { actions[en] = v; }
          });
        }
      }
    } catch {}
  }

  // 拦截 check-for-updates 项的动态 item.label = step 赋值（dist/updater.js updateMenuState），
  // 保留原生 Electron MenuItem 原型 setter 通知，防止更新状态切换后菜单退回英文
  function installUpdateItemLabelInterceptor(menuItem) {
    if (!isUpdateMenuItem(menuItem) || menuItem._agLabelIntercepted) return;
    let proto = Object.getPrototypeOf(menuItem);
    let protoDesc = null;
    while (proto && proto !== Object.prototype) {
      const d = Object.getOwnPropertyDescriptor(proto, 'label');
      if (d && (typeof d.get === 'function' || typeof d.set === 'function')) {
        protoDesc = d;
        break;
      }
      proto = Object.getPrototypeOf(proto);
    }
    const ownDesc = Object.getOwnPropertyDescriptor(menuItem, 'label');
    if (ownDesc && ownDesc.configurable === false) return;

    try {
      if (protoDesc && typeof protoDesc.set === 'function') {
        Object.defineProperty(menuItem, 'label', {
          configurable: true,
          enumerable: true,
          get() {
            return typeof protoDesc.get === 'function' ? protoDesc.get.call(this) : '';
          },
          set(nextVal) {
            let mapped = nextVal;
            if (typeof nextVal === 'string' && updateStepEnToZh[nextVal]) {
              setOrigLabel(this, nextVal);
              mapped = updateStepEnToZh[nextVal];
            }
            protoDesc.set.call(this, mapped);
          }
        });
      } else {
        let currentLabel = menuItem.label;
        Object.defineProperty(menuItem, 'label', {
          configurable: true,
          enumerable: true,
          get() {
            return currentLabel;
          },
          set(nextVal) {
            if (typeof nextVal === 'string' && updateStepEnToZh[nextVal]) {
              setOrigLabel(this, nextVal);
              currentLabel = updateStepEnToZh[nextVal];
            } else {
              currentLabel = nextVal;
            }
          }
        });
      }
      Object.defineProperty(menuItem, '_agLabelIntercepted', { value: true, enumerable: false });
    } catch {}
  }

  // 保护更新菜单项的 click 回调：向原始回调透传原始英文 label，杜绝 macOS 检查更新无响应
  function wrapUpdateItemClick(menuItem) {
    if (!menuItem || typeof menuItem !== 'object' || typeof menuItem.click !== 'function') return;
    if (menuItem._agClickWrapped || !isUpdateMenuItem(menuItem)) return;

    const origClick = menuItem.click;
    const wrappedClick = function(itemArg, browserWindow, event) {
      let forwardedItem = itemArg;
      if (itemArg && typeof itemArg === 'object' && typeof itemArg.label === 'string') {
        const enStep =
          updateStepZhToEn[itemArg.label] ||
          (itemArg._agOrigLabel && updateStepEnToZh[itemArg._agOrigLabel] ? itemArg._agOrigLabel : null);
        if (enStep && enStep !== itemArg.label) {
          try {
            forwardedItem = Object.create(itemArg, {
              label: { value: enStep, enumerable: true, configurable: true }
            });
          } catch {}
        }
      }
      return origClick.call(this, forwardedItem, browserWindow, event);
    };
    try {
      menuItem.click = wrappedClick;
      Object.defineProperty(menuItem, '_agClickWrapped', { value: true, enumerable: false });
    } catch {}
  }

  // 为已翻译菜单的 items 数组实例挂接原英文 label 兼容查找（优先 _agOrigLabel，缺失时自动中→英兜底反查），
  // 防止 dist/menu.js 按 'File'/'Edit'/'View'/'Help' 异步插入菜单项失败
  function installOrigLabelFindCompat(items) {
    if (!Array.isArray(items) || items._agFindWrapped) return;
    const nativeFind = Array.prototype.find;
    try {
      Object.defineProperty(items, 'find', {
        configurable: true,
        writable: true,
        enumerable: false,
        value: function(predicate, thisArg) {
          const direct = nativeFind.call(this, predicate, thisArg);
          if (direct !== undefined || typeof predicate !== 'function') return direct;
          for (let i = 0; i < this.length; i++) {
            const it = this[i];
            const origLabel = reverseLookupOrigLabel(it);
            if (!origLabel || origLabel === it.label) continue;
            try {
              const proxy = Object.create(it, {
                label: { value: origLabel, enumerable: true, configurable: true }
              });
              if (predicate.call(thisArg, proxy, i, this)) {
                return it;
              }
            } catch {}
          }
          return undefined;
        }
      });
      Object.defineProperty(items, '_agFindWrapped', { value: true, enumerable: false });
    } catch {}
  }

  function translateMenu(menuItem) {
    if (!menuItem || typeof menuItem !== 'object') return;
    installUpdateItemLabelInterceptor(menuItem);
    wrapUpdateItemClick(menuItem);
    if (typeof menuItem.label === 'string' && menuItem.label) {
      const translated = resolveMenuLabel(menuItem.label);
      if (translated && translated !== menuItem.label) {
        if (!menuItem._agOrigLabel) {
          setOrigLabel(menuItem, menuItem.label);
        }
        menuItem.label = translated;
      }
    }
    if (menuItem.submenu && Array.isArray(menuItem.submenu.items)) {
      installOrigLabelFindCompat(menuItem.submenu.items);
      menuItem.submenu.items.forEach(translateMenu);
    }
    if (Array.isArray(menuItem.submenu)) {
      menuItem.submenu.forEach(translateMenu);
    }
  }

  // 跨 Realm 安全判定普通模板对象（纯对象原型的原型为 null；Electron MenuItem 等类实例返回 false）
  function isPlainTemplateObject(item) {
    if (!item || typeof item !== 'object') return false;
    const proto = Object.getPrototypeOf(item);
    return proto === null || Object.getPrototypeOf(proto) === null;
  }

  // 浅克隆纯模板字面量对象执行翻译并记录原始英文标签树，绝不污染调用方原 template，
  // 且对既有 MenuItem 类实例（如 dist/tray.js withSection 传入的 menu.items）原样透传以保留原型存取器
  function cloneAndTranslateTemplateItem(item) {
    if (!item || typeof item !== 'object') {
      return { cloned: item, meta: null };
    }
    if (!isPlainTemplateObject(item)) {
      translateMenu(item);
      return {
        cloned: item,
        meta: { origLabel: item._agOrigLabel || null, submenu: null }
      };
    }
    const cloned = Object.assign({}, item);
    const meta = { origLabel: null, submenu: null };
    if (typeof cloned.label === 'string' && cloned.label) {
      const translated = resolveMenuLabel(cloned.label);
      if (translated && translated !== cloned.label) {
        meta.origLabel = cloned.label;
        cloned.label = translated;
      }
    }
    wrapUpdateItemClick(cloned);
    if (Array.isArray(cloned.submenu)) {
      const subCloned = [];
      const subMeta = [];
      for (let i = 0; i < cloned.submenu.length; i++) {
        const res = cloneAndTranslateTemplateItem(cloned.submenu[i]);
        subCloned.push(res.cloned);
        subMeta.push(res.meta);
      }
      cloned.submenu = subCloned;
      meta.submenu = subMeta;
    } else if (cloned.submenu && Array.isArray(cloned.submenu.items)) {
      installOrigLabelFindCompat(cloned.submenu.items);
      cloned.submenu.items.forEach(translateMenu);
    }
    return { cloned, meta };
  }

  // 将克隆阶段记录的原始英文标签递归回写到原生 buildFromTemplate 新建的 MenuItem 实例
  function restoreOrigLabelsOnBuiltMenu(menu, metaList) {
    if (!menu || typeof menu !== 'object' || !Array.isArray(menu.items)) return;
    installOrigLabelFindCompat(menu.items);
    for (let i = 0; i < menu.items.length; i++) {
      const item = menu.items[i];
      const meta = Array.isArray(metaList) ? metaList[i] : null;
      if (!item || typeof item !== 'object') continue;
      if (meta && meta.origLabel) {
        setOrigLabel(item, meta.origLabel);
      }
      installUpdateItemLabelInterceptor(item);
      wrapUpdateItemClick(item);
      if (item.submenu && Array.isArray(item.submenu.items)) {
        restoreOrigLabelsOnBuiltMenu(item.submenu, meta ? meta.submenu : null);
      }
    }
  }

  function translateMenuContainer(menu) {
    if (!menu || typeof menu !== 'object') return;
    if (Array.isArray(menu.items)) {
      installOrigLabelFindCompat(menu.items);
      menu.items.forEach(translateMenu);
    }
  }

  try {
    registerUpdaterActionAliases();
    const electron = require('electron');
    const Menu = electron && electron.Menu;
    const Tray = electron && electron.Tray;

    if (Menu && Menu.buildFromTemplate && !Menu.__isTranslated) {
      const originalBuildFromTemplate = Menu.buildFromTemplate;
      Menu.buildFromTemplate = function(template) {
        let inputTemplate = template;
        let metaList = null;
        if (Array.isArray(template)) {
          inputTemplate = [];
          metaList = [];
          for (let i = 0; i < template.length; i++) {
            const res = cloneAndTranslateTemplateItem(template[i]);
            inputTemplate.push(res.cloned);
            metaList.push(res.meta);
          }
        }
        const built = originalBuildFromTemplate.call(this, inputTemplate);
        if (metaList) {
          restoreOrigLabelsOnBuiltMenu(built, metaList);
        }
        translateMenuContainer(built);
        return built;
      };
      Menu.__isTranslated = true;
    }

    if (Menu && typeof Menu.getApplicationMenu === 'function' && !Menu.__isGetAppMenuWrapped) {
      const originalGetApplicationMenu = Menu.getApplicationMenu;
      Menu.getApplicationMenu = function() {
        const menu = originalGetApplicationMenu.call(this);
        if (menu && Array.isArray(menu.items)) {
          installOrigLabelFindCompat(menu.items);
        }
        return menu;
      };
      Menu.__isGetAppMenuWrapped = true;
    }

    if (Menu && typeof Menu.setApplicationMenu === 'function' && !Menu.__isSetAppMenuTranslated) {
      const originalSetApplicationMenu = Menu.setApplicationMenu;
      Menu.setApplicationMenu = function(menu) {
        registerUpdaterActionAliases();
        translateMenuContainer(menu);
        return originalSetApplicationMenu.call(this, menu);
      };
      Menu.__isSetAppMenuTranslated = true;
    }

    if (Tray && Tray.prototype && typeof Tray.prototype.setContextMenu === 'function' && !Tray.prototype.__isContextMenuTranslated) {
      const originalSetContextMenu = Tray.prototype.setContextMenu;
      Tray.prototype.setContextMenu = function(menu) {
        translateMenuContainer(menu);
        return originalSetContextMenu.call(this, menu);
      };
      Tray.prototype.__isContextMenuTranslated = true;
    }
  } catch (e) {
    console.error("菜单汉化钩子注入失败:", e);
  }
})();

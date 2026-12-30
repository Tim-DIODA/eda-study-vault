/* 逻辑工坊 · EDA 课程复习站
 * 所有内容都来自 vault/vault.json。解锁之前，页面里没有章节、专题或代码明文。
 */
(() => {
  'use strict';

  const VAULT_URL = './vault/vault.json';
  const LS_PROGRESS = 'eda-review.progress.v1';
  const LS_LAST = 'eda-review.last.v1';
  const IDLE_MS = 30 * 60 * 1000;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const state = {
    key: null,
    vault: null,
    progress: loadProgress(),
    last: loadLast(),
    searchIndex: [],
    searchType: 'all',
    resourceFilter: 'all',
    searchResults: [],
    searchActive: 0,
    searchBuilt: false,
    lockBusy: false,
    lockFailures: 0,
    lastActivity: Date.now(),
    scrollObserver: null,
  };

  const els = {
    lockScreen: document.getElementById('lock-screen'),
    appShell: document.getElementById('app-shell'),
    unlockForm: document.getElementById('unlock-form'),
    passphrase: document.getElementById('passphrase'),
    togglePass: document.getElementById('toggle-pass'),
    unlockBtn: document.getElementById('unlock-btn'),
    unlockError: document.getElementById('unlock-error'),
    lockStatus: document.getElementById('lock-status'),
    main: document.getElementById('main'),
    crumb: document.getElementById('crumb-current'),
    navLinks: Array.from(document.querySelectorAll('.nav-link')),
    sidebar: document.getElementById('sidebar'),
    sidebarBackdrop: document.getElementById('sidebar-backdrop'),
    sidebarClose: document.getElementById('sidebar-close'),
    menuBtn: document.getElementById('menu-btn'),
    lockBtn: document.getElementById('lock-btn'),
    searchOpen: document.getElementById('search-open'),
    searchDialog: document.getElementById('search-dialog'),
    searchInput: document.getElementById('search-input'),
    searchClose: document.getElementById('search-close'),
    searchFilters: document.getElementById('search-filters'),
    searchMeta: document.getElementById('search-meta'),
    searchResults: document.getElementById('search-results'),
    sideCount: document.getElementById('side-progress-count'),
    sideBar: document.getElementById('side-progress-bar'),
    sideNote: document.getElementById('side-progress-note'),
    navCodeCount: document.getElementById('nav-code-count'),
    navResourceCount: document.getElementById('nav-resource-count'),
    navReviewCount: document.getElementById('nav-review-count'),
    toast: document.getElementById('toast'),
  };

  let toastTimer = null;
  let searchTimer = null;

  // ────────────────────────────── Storage & misc ──────────────────────────────
  function loadProgress() {
    try {
      const raw = JSON.parse(localStorage.getItem(LS_PROGRESS) || '{}');
      return raw && typeof raw === 'object' ? raw : {};
    } catch (_) { return {}; }
  }
  function saveProgress() {
    try { localStorage.setItem(LS_PROGRESS, JSON.stringify(state.progress)); } catch (_) { /* ignore */ }
  }
  function loadLast() {
    try {
      const raw = JSON.parse(localStorage.getItem(LS_LAST) || 'null');
      return raw && typeof raw === 'object' ? raw : null;
    } catch (_) { return null; }
  }
  function saveLast(value) {
    state.last = value;
    try { localStorage.setItem(LS_LAST, JSON.stringify(value)); } catch (_) { /* ignore */ }
  }
  function isDone(id) { return Boolean(state.progress[id] && state.progress[id].done); }
  function recordVisit(hash) {
    saveLast({ hash, at: Date.now() });
  }

  function esc(value) {
    return String(value).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
  }
  function escapeRegExp(value) { return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function formatBytes(bytes) {
    if (!Number.isFinite(bytes)) return '—';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  }
  function pad2(n) { return String(n).padStart(2, '0'); }
  function pad3(n) { return String(n).padStart(3, '0'); }
  function sleep(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }
  function iconArrow() { return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>'; }
  function iconChevron() { return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m9 6 6 6-6 6"/></svg>'; }
  function iconCheck() { return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12 4 4L19 6"/></svg>'; }

  function showToast(message, isError = false) {
    els.toast.textContent = message;
    els.toast.classList.toggle('is-error', Boolean(isError));
    els.toast.classList.add('is-show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.remove('is-show'), 3200);
  }

  // ────────────────────────────── Crypto / unlock ──────────────────────────────
  function b64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  async function openVault(passphrase, envelope) {
    const salt = b64ToBytes(envelope.kdf.salt);
    const baseKey = await crypto.subtle.importKey(
      'raw', enc.encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']
    );
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: envelope.kdf.iterations, hash: envelope.kdf.hash },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(envelope.cipher.iv) },
      key,
      b64ToBytes(envelope.payload)
    );
    return { key, bytes: new Uint8Array(plain) };
  }

  async function decryptResource(resource) {
    if (!state.key) throw new Error('locked');
    const response = await fetch(new URL(`./${resource.file}`, document.baseURI), { cache: 'no-store' });
    if (!response.ok) throw new Error('download');
    const cipher = await response.arrayBuffer();
    try {
      return await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(resource.iv) },
        state.key,
        cipher
      );
    } catch (_) {
      throw new Error('decrypt');
    }
  }

  function setLockError(message) {
    if (!message) {
      els.unlockError.hidden = true;
      els.unlockError.textContent = '';
      return;
    }
    els.unlockError.textContent = message;
    els.unlockError.hidden = false;
  }

  function setUnlockBusy(busy, label) {
    state.lockBusy = busy;
    els.unlockBtn.disabled = busy;
    els.unlockBtn.querySelector('.btn-label').textContent = busy ? (label || '正在解密') : '解锁复习站';
    els.passphrase.disabled = busy;
    els.togglePass.disabled = busy;
  }

  async function handleUnlock(event) {
    event.preventDefault();
    if (state.lockBusy) return;
    let unlocked = false;
    const pass = els.passphrase.value.trim();
    setLockError('');
    if (!pass) {
      setLockError('请先输入访问口令。');
      els.passphrase.focus();
      return;
    }
    if (!window.crypto || !window.crypto.subtle) {
      setLockError('当前页面不是安全上下文，浏览器没有提供解密 API。请使用 HTTPS 或 localhost 打开。');
      return;
    }
    setUnlockBusy(true, '正在解密');
    try {
      const response = await fetch(VAULT_URL, { cache: 'no-store' });
      if (!response.ok) throw new Error('network');
      const envelope = await response.json();
      if (!envelope || !envelope.kdf || !envelope.cipher || !envelope.payload) throw new Error('format');
      const opened = await openVault(pass, envelope);
      const payload = JSON.parse(dec.decode(opened.bytes));
      if (!payload || !payload.meta || !Array.isArray(payload.chapters)) throw new Error('payload');
      state.key = opened.key;
      state.vault = payload;
      state.progress = loadProgress();
      state.last = loadLast();
      state.searchIndex = [];
      state.searchBuilt = false;
      state.lockFailures = 0;
      state.lastActivity = Date.now();
      els.passphrase.value = '';
      unlocked = true;
      showApp();
      if (!location.hash || location.hash === '#') history.replaceState(null, '', '#/');
      handleRoute();
      els.main.focus({ preventScroll: true });
    } catch (err) {
      state.lockFailures += 1;
      const isFormat = err && ['network', 'format', 'payload'].includes(err.message);
      setLockError(isFormat
        ? '无法读取加密资料包。请检查网络或文件是否完整后重试。'
        : '口令不正确，或资料包无法通过完整性校验。请再试一次。');
      if (state.lockFailures >= 2) await sleep(Math.min(1800, state.lockFailures * 350));
    } finally {
      setUnlockBusy(false);
      if (!unlocked) els.passphrase.focus();
    }
  }

  function showApp() {
    els.lockScreen.hidden = true;
    els.appShell.hidden = false;
    setLockError('');
    document.title = '学习总览 · 逻辑工坊';
    updateSidebarProgress();
  }

  function lockApp(reason) {
    if (!state.vault) return;
    else if (els.searchDialog.open) els.searchDialog.close();
    closeSidebar();
    if (state.scrollObserver) { state.scrollObserver.disconnect(); state.scrollObserver = null; }
    state.key = null;
    state.vault = null;
    state.searchIndex = [];
    state.searchBuilt = false;
    state.searchResults = [];
    state.searchType = 'all';
    state.lastActivity = Date.now();
    els.main.innerHTML = '';
    els.appShell.hidden = true;
    els.lockScreen.hidden = false;
    els.passphrase.value = '';
    els.lockStatus.lastChild.textContent = ' 已锁定';
    history.replaceState(null, '', '#/');
    document.title = '逻辑工坊 · EDA 课程复习站';
    window.scrollTo(0, 0);
    if (reason === 'idle') showToast('已因 30 分钟无操作自动上锁。');
    if (window.matchMedia('(pointer:fine)').matches) els.passphrase.focus();
  }

  // ────────────────────────────── Markdown + C highlighting ──────────────────────────────
  function inlineMd(text) {
    let s = esc(text);
    const codes = [];
    // 反引号本身出现在代码片段里时，用双反引号包住（CommonMark 行内代码）。
    s = s.replace(/``\s?([\s\S]*?)\s?``/g, (_, code) => {
      codes.push(code.trim());
      return `\u0000${codes.length - 1}\u0000`;
    });
    s = s.replace(/`([^`]+)`/g, (_, code) => {
      codes.push(code);
      return `\u0000${codes.length - 1}\u0000`;
    });
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/(^|[\s（(])\*([^*\n]+)\*(?=$|[\s）),，。；;:])/g, '$1<em>$2</em>');
    s = s.replace(/\u0000(\d+)\u0000/g, (_, n) => `<code>${codes[Number(n)]}</code>`);
    return s;
  }

  function mdToHtml(md) {
    const lines = String(md).replace(/\r\n/g, '\n').split('\n');
    const out = [];
    let para = [];
    let listType = null;
    let listItems = [];
    let inCode = false;
    let codeLines = [];
    function flushPara() {
      if (para.length) { out.push(`<p>${inlineMd(para.join(' '))}</p>`); para = []; }
    }
    function flushList() {
      if (listItems.length) {
        out.push(`<${listType}>${listItems.map((item) => `<li>${inlineMd(item)}</li>`).join('')}</${listType}>`);
        listItems = []; listType = null;
      }
    }
    function isTableRow(line) { return /^\s*\|.*\|\s*$/.test(line); }
    function isTableSep(line) { return /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)+\|?\s*$/.test(line); }
    function cells(line) {
      return line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((cell) => cell.trim());
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();

      if (inCode) {
        if (/^```/.test(trimmed)) {
          out.push(`<pre class="code-block"><code>${esc(codeLines.join('\n'))}</code></pre>`);
          inCode = false; codeLines = [];
        } else {
          codeLines.push(line);
        }
        continue;
      }

      if (/^```/.test(trimmed)) {
        flushPara(); flushList(); inCode = true; codeLines = [];
        continue;
      }
      if (!trimmed) { flushPara(); flushList(); continue; }

      if (isTableRow(line) && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        flushPara(); flushList();
        const header = cells(line);
        i += 1;
        const rows = [];
        while (i + 1 < lines.length && isTableRow(lines[i + 1])) rows.push(cells(lines[++i]));
        out.push(`<div class="table-wrap"><table><thead><tr>${header.map((c) => `<th>${inlineMd(c)}</th>`).join('')}</tr></thead><tbody>${rows.map((row) => `<tr>${row.map((c) => `<td>${inlineMd(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
        continue;
      }

      if (/^>\s?/.test(line)) {
        flushPara(); flushList();
        const quotes = [];
        while (i < lines.length && /^>\s?/.test(lines[i])) {
          quotes.push(lines[i].replace(/^>\s?/, ''));
          i++;
        }
        i--;
        out.push(`<blockquote><p>${inlineMd(quotes.join(' '))}</p></blockquote>`);
        continue;
      }

      const ulMatch = line.match(/^\s*[-*]\s+(.*)$/);
      const olMatch = line.match(/^\s*\d+\.\s+(.*)$/);
      if (ulMatch || olMatch) {
        flushPara();
        const nextType = ulMatch ? 'ul' : 'ol';
        if (listType && listType !== nextType) flushList();
        listType = nextType;
        listItems.push((ulMatch || olMatch)[1]);
        continue;
      }
      if (listType) flushList();
      para.push(line);
    }
    if (inCode) out.push(`<pre class="code-block"><code>${esc(codeLines.join('\n'))}</code></pre>`);
    flushPara(); flushList();
    return out.join('\n');
  }

  function plainMd(md) {
    let text = String(md)
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/``\s?([\s\S]*?)\s?``/g, '$1')
      .replace(/`([^`]*)`/g, '$1');
    text = stripMath(text);
    return text
      .replace(/\*\*([^*]+)\*\*/g, '$1')
      .replace(/^\s*[-*]\s+/gm, ' ')
      .replace(/^\s*\d+\.\s+/gm, ' ')
      .replace(/^\s*>\s?/gm, ' ')
      .replace(/\|/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  // 把简单 LaTeX 压成可检索的纯文字，避免搜索结果里出现原始 $...$ 与反斜杠命令。
  function mathToPlain(text) {
    return String(text)
      .replace(/\\frac\{([^{}]*)\}\{([^{}]*)\}/g, '($1)/($2)')
      .replace(/\\(?:text|mathrm|mathbf|mathtt|operatorname)\{([^{}]*)\}/g, '$1')
      .replace(/\\times\b/g, '×')
      .replace(/\\cdot\b/g, '·')
      .replace(/\\mu\b/g, 'µ')
      .replace(/\\le\b/g, '≤')
      .replace(/\\ge\b/g, '≥')
      .replace(/\\approx\b/g, '≈')
      .replace(/\\rightarrow\b|\\to\b/g, '→')
      .replace(/\\(?:quad|qquad)\b|\\[,;:! ]/g, ' ')
      .replace(/\\(?:left|right)\b/g, '')
      .replace(/\\[a-zA-Z]+/g, ' ')
      .replace(/\\_/g, '_')
      .replace(/\\%/g, '%')
      .replace(/[{}$]/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function stripMath(text) {
    return String(text)
      .replace(/\$\$([\s\S]*?)\$\$/g, (_, tex) => ` ${mathToPlain(tex)} `)
      .replace(/(^|[^\\])\$([^$\n]+?)\$/g, (_, lead, tex) => `${lead}${mathToPlain(tex)}`)
      .replace(/\\\[([\s\S]*?)\\\]/g, (_, tex) => ` ${mathToPlain(tex)} `)
      .replace(/\\\(([\s\S]*?)\\\)/g, (_, tex) => ` ${mathToPlain(tex)} `);
  }

  function renderMath(container) {
    if (!container || typeof window.renderMathInElement !== 'function') return;
    try {
      window.renderMathInElement(container, {
        delimiters: [
          { left: '$$', right: '$$', display: true },
          { left: '\\[', right: '\\]', display: true },
          { left: '\\(', right: '\\)', display: false },
          { left: '$', right: '$', display: false },
        ],
        ignoredClasses: ['no-math'],
        throwOnError: false,
        strict: 'ignore',
        errorColor: '#b23a2a',
        processEscapes: true,
      });
    } catch (err) {
      console.error(err);
    }
  }

  const VERILOG_KEYWORDS = new Set([
    'always', 'assign', 'begin', 'case', 'casex', 'casez', 'default', 'defparam', 'disable',
    'else', 'end', 'endcase', 'endfunction', 'endgenerate', 'endmodule', 'endtask',
    'for', 'forever', 'fork', 'function', 'generate', 'if', 'initial', 'inout', 'input',
    'join', 'module', 'negedge', 'or', 'output', 'parameter', 'posedge', 'repeat', 'return',
    'signed', 'task', 'unsigned', 'while', 'localparam',
  ]);
  const VERILOG_TYPES = new Set([
    'wire', 'reg', 'integer', 'real', 'realtime', 'time', 'tri', 'wor', 'wand',
    'tri0', 'tri1', 'supply0', 'supply1', 'genvar', 'logic', 'bit',
  ]);

  function highlightVerilogLines(source) {
    const lines = String(source).replace(/\r\n/g, '\n').split('\n');
    let inBlock = false;
    const span = (kind, text) => `<span class="tok-${kind}">${esc(text)}</span>`;
    return lines.map((line) => {
      if (!inBlock && /^\s*`/.test(line)) return span('preproc', line);
      let out = '';
      let i = 0;
      while (i < line.length) {
        if (inBlock) {
          const end = line.indexOf('*/', i);
          if (end < 0) { out += span('comment', line.slice(i)); i = line.length; }
          else { out += span('comment', line.slice(i, end + 2)); inBlock = false; i = end + 2; }
          continue;
        }
        if (line.startsWith('//', i)) { out += span('comment', line.slice(i)); break; }
        if (line.startsWith('/*', i)) {
          const end = line.indexOf('*/', i + 2);
          if (end < 0) { out += span('comment', line.slice(i)); inBlock = true; i = line.length; }
          else { out += span('comment', line.slice(i, end + 2)); i = end + 2; }
          continue;
        }
        const ch = line[i];
        if (ch === '"') {
          let j = i + 1;
          while (j < line.length) {
            if (line[j] === '\\') { j += 2; continue; }
            if (line[j] === '"') { j++; break; }
            j++;
          }
          out += span('string', line.slice(i, j));
          i = j; continue;
        }
        // Verilog 的撇号属于数字字面量（如 4'b1010），不能当字符串引号。
        const number = line.slice(i).match(/^(?:\d[\d_]*)?'[sS]?[bBoOdDhH][0-9a-fA-FxXzZ?_]+|^\d[\d_]*(?:[eE][+-]?\d+)?/);
        if (number) {
          out += span('number', number[0]);
          i += number[0].length; continue;
        }
        if (ch === '$' && /[A-Za-z_]/.test(line[i + 1] || '')) {
          let j = i + 2;
          while (j < line.length && /[A-Za-z0-9_]/.test(line[j])) j++;
          out += span('func', line.slice(i, j));
          i = j; continue;
        }
        if (/[A-Za-z_]/.test(ch)) {
          let j = i + 1;
          while (j < line.length && /[A-Za-z0-9_]/.test(line[j])) j++;
          const word = line.slice(i, j);
          const rest = line.slice(j);
          let kind = null;
          if (VERILOG_TYPES.has(word)) kind = 'type';
          else if (VERILOG_KEYWORDS.has(word)) kind = 'keyword';
          else if (/^\s*\(/.test(rest)) kind = 'func';
          out += kind ? span(kind, word) : esc(word);
          i = j; continue;
        }
        out += esc(ch);
        i++;
      }
      return out;
    });
  }

  // ────────────────────────────── Small view helpers ──────────────────────────────
  function boardHtml(className, label) {
    const pattern = state.vault.project.board.pattern;
    const cells = [];
    for (const row of pattern) {
      for (const ch of row) {
        const cls = ch === 'H' ? 'is-head' : ch === 's' ? 'is-snake' : ch === 'F' ? 'is-food' : '';
        cells.push(`<i class="${cls}"></i>`);
      }
    }
    return `<div class="${className}" role="img" aria-label="${esc(label || state.vault.project.board.alt)}">${cells.join('')}</div>`;
  }

  function groupById(id) { return state.vault.meta.groups.find((g) => g.id === id); }
  function chapterByNum(num) { return state.vault.chapters.find((c) => c.num === Number(num)); }
  function resourceById(id) { return state.vault.resources.find((r) => r.id === id); }
  function groupDone(groupId) {
    const group = groupById(groupId);
    const all = state.vault.chapters.filter((c) => c.group === groupId);
    return { done: all.filter((c) => isDone(c.id)).length, total: all.length, group };
  }

  function updateSidebarProgress() {
    const total = state.vault.chapters.length;
    const done = state.vault.chapters.filter((c) => isDone(c.id)).length;
    const pct = total ? Math.round((done / total) * 100) : 0;
    els.sideCount.textContent = `${done} / ${total}`;
    els.sideBar.style.width = `${pct}%`;
    els.sideNote.textContent = done === total ? '全部学完，给自己一点掌声。' : '只保存在当前浏览器';
    els.navCodeCount.textContent = String(state.vault.meta.stats.codeFiles ?? state.vault.code.length);
    els.navResourceCount.textContent = String(state.vault.meta.stats.resources ?? state.vault.resources.length);
    els.navReviewCount.textContent = String(state.vault.meta.stats.reviewSections ?? (state.vault.review ? state.vault.review.sections.length : 0));
  }

  function setActiveNav(name) {
    for (const link of els.navLinks) {
      const active = link.dataset.nav === name;
      link.classList.toggle('is-active', active);
      if (active) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current');
    }
  }

  function setChrome(activeNav, crumb, title) {
    setActiveNav(activeNav);
    els.crumb.textContent = crumb;
    document.title = `${title} · 逻辑工坊`;
  }

  function labelForHash(hash) {
    const match = String(hash).match(/^#\/chapter\/(\d+)/);
    if (match) {
      const ch = chapterByNum(match[1]);
      if (ch) return `第 ${ch.num} 章 · ${ch.title}`;
    }
    if (String(hash).startsWith('#/topics') || String(hash).startsWith('#/project')) {
      return `专题突破 · ${state.vault.project.title}`;
    }
    if (String(hash).startsWith('#/review')) {
      return `复习专栏 · ${state.vault.review ? state.vault.review.title : '期末总复习'}`;
    }
    return '';
  }
  function lastTarget() {
    const last = state.last;
    if (last && typeof last.hash === 'string' && /^#\/(chapter\/\d+|topics|project|review)(\?|$)/.test(last.hash)) {
      const label = labelForHash(last.hash);
      if (label) return { hash: last.hash, label, at: last.at };
    }
    return null;
  }
  function recommendedTarget() {
    const last = lastTarget();
    if (last) return last;
    const first = state.vault.chapters.find((c) => !isDone(c.id)) || state.vault.chapters[0];
    return { hash: `#/chapter/${first.num}`, label: `第 ${first.num} 章 · ${first.title}` };
  }
  function chapterStatus(ch) {
    if (isDone(ch.id)) return '已学完';
    const last = lastTarget();
    if (last && last.hash.startsWith(`#/chapter/${ch.num}`)) return '上次停留';
    return '未开始';
  }

  // ────────────────────────────── Dashboard ──────────────────────────────
  function greeting() {
    const h = new Date().getHours();
    if (h < 5) return '夜深了';
    if (h < 11) return '早上好';
    if (h < 14) return '中午好';
    if (h < 18) return '下午好';
    return '晚上好';
  }

  function pathCardHtml(group) {
    const { done, total } = groupDone(group.id);
    const pct = total ? Math.round((done / total) * 100) : 0;
    return `<a class="path-card" href="#/chapters/${esc(group.id)}">
      <div class="path-card__top"><span class="path-index">${esc(group.index)}</span><span class="path-card__range">${esc(group.range)}</span></div>
      <h3>${esc(group.name)}</h3>
      <p>${esc(group.desc)}</p>
      <div class="path-card__foot">
        <span class="path-progress"><span style="--p:${pct}%"></span>${done} / ${total}</span>
        <span class="path-card__arrow">↗</span>
      </div>
    </a>`;
  }

  function renderDashboard() {
    const meta = state.vault.meta;
    const chapters = state.vault.chapters;
    const total = chapters.length;
    const done = chapters.filter((c) => isDone(c.id)).length;
    const pct = total ? done / total : 0;
    const radius = 66;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference * (1 - pct);
    const last = lastTarget();
    const startLabel = last ? '继续上次学习' : '从第 1 章开始';
    const targetHash = last ? last.hash : '#/chapter/1';
    const targetLabel = last ? last.label : `第 1 章 · ${chapters[0].title}`;
    const dateLabel = new Intl.DateTimeFormat('zh-CN', { month: 'long', day: 'numeric', weekday: 'long' }).format(new Date());
    const project = state.vault.project;
    const essentials = (meta.essentials || []).map((item) => `<a class="essential-card" href="${esc(item.href)}">
      <span class="essential-card__tag">${esc(item.tag || '')}</span>
      <h3>${inlineMd(item.title)}</h3>
      <p>${inlineMd(item.note)}</p>
      <small>${esc(item.hrefLabel || '打开章节')} ${iconArrow()}</small>
    </a>`).join('');

    return `<div class="page">
      <section class="dash-hero">
        <div class="dash-hero__copy">
          <p class="eyebrow eyebrow--light">STUDY DESK <span>/</span> ${esc(dateLabel)}</p>
          <h1>${esc(greeting())}，${esc(meta.owner)}。<br><em>今天从哪一章开始？</em></h1>
          <p class="dash-hero__lede">把「看懂」变成「写对」，再把「写对」变成「能讲清」。10 章笔记、580 页课件索引、12 个代码模板和一份考前速记，都在这里。</p>
          <div class="hero-actions">
            <a class="btn btn--lime" href="${esc(targetHash)}"><span>${esc(startLabel)}</span>${iconArrow()}</a>
            <button type="button" class="btn btn--ghost" data-action="random-chapter">随机翻一章</button>
          </div>
        </div>
        <div class="dash-hero__progress">
          <div class="progress-ring" role="img" aria-label="已学完 ${done} / ${total} 章">
            <svg viewBox="0 0 160 160" aria-hidden="true">
              <circle class="ring-base" cx="80" cy="80" r="${radius}"></circle>
              <circle class="ring-value" cx="80" cy="80" r="${radius}" stroke-dasharray="${circumference} ${circumference}" stroke-dashoffset="${offset}"></circle>
            </svg>
            <div class="progress-ring__center"><strong>${done}</strong><span>/ ${total} CHAPTERS</span></div>
          </div>
          <div class="progress-caption"><strong>${esc(targetLabel)}</strong><span>本机已学完 ${done} 章 · 共 ${total} 章</span></div>
        </div>
      </section>

      ${essentials ? `<section class="essentials-block">
        <div class="section-head">
          <div><span class="section-label">HIGH-YIELD / 先拿这些分</span><h2>六个最值钱的判断</h2></div>
          <span class="chip chip--lime">复习优先级</span>
        </div>
        <div class="essentials-grid">${essentials}</div>
      </section>` : ''}

      <div class="dashboard-grid">
        <div>
          <div class="section-head">
            <div><span class="section-label">LEARNING PATH</span><h2>一条从“看懂”到“做出来”的路</h2></div>
            <a class="text-link" href="#/chapters">全部 ${total} 章 ${iconArrow()}</a>
          </div>
          <div class="path-grid">
            ${meta.groups.map(pathCardHtml).join('')}
          </div>

          <div class="section-head">
            <div><span class="section-label">NEXT UP</span><h2>接着上次，往下读</h2></div>
            <span class="chip chip--green">本机进度</span>
          </div>
          <a class="pager-link" href="${esc(targetHash)}" style="flex-direction:row;align-items:center;justify-content:space-between;">
            <span><small>继续阅读</small><strong>${esc(targetLabel)}</strong></span>
            <span class="text-link">打开 ${iconArrow()}</span>
          </a>
        </div>

        <aside class="dash-side">
          <div class="side-card side-card--project">
            ${boardHtml('mini-board')}
            <span class="chip chip--dark">${esc(project.status)}</span>
            <h3>${esc(project.title)}</h3>
            <p>${inlineMd(project.summary)}</p>
            <a class="text-link" href="#/topics">打开专题突破 ${iconArrow()}</a>
          </div>
          <div class="side-card side-card--plain">
            <h4>快捷入口</h4>
            <div class="quick-links">
              <a href="#/review">复习专栏 <span>${state.vault.meta.stats.reviewSections ?? state.vault.review.sections.length} 节 · ${state.vault.meta.stats.reviewQuestions ?? 0} 题</span></a>
              <a href="#/chapters">课程章节 <span>${chapters.length} 章</span></a>
              <a href="#/code">代码模板 <span>${state.vault.code.length} 个文件</span></a>
              <a href="#/resources">资料匣 <span>${state.vault.resources.length} 份资料</span></a>
            </div>
          </div>
          <div class="side-card side-quote">
            <p>“先跑通，再优化。”</p>
            <small>${esc(project.subtitle)}</small>
          </div>
        </aside>
      </div>
    </div>`;
  }

  // ────────────────────────────── Chapters index ──────────────────────────────
  function chapterCardHtml(ch) {
    const done = isDone(ch.id);
    const status = chapterStatus(ch);
    const stars = ch.importance ? '★'.repeat(ch.importance) + '☆'.repeat(Math.max(0, 5 - ch.importance)) : '';
    return `<a class="chapter-card ${done ? 'is-done' : ''}" href="#/chapter/${ch.num}" data-num="${pad2(ch.num)}">
      <div class="chapter-card__top">
        <span class="chapter-card__no">CHAPTER ${pad2(ch.num)}</span>
        <span class="chapter-card__status"><i></i>${esc(status)}</span>
      </div>
      <h3>${esc(ch.title)}</h3>
      <p>${esc(ch.short)}</p>
      <div class="chapter-card__foot">
        <span>约 ${ch.minutes} 分钟</span><span class="dot"></span><span>${ch.slides.length} 页课件</span><span class="dot"></span><span class="chapter-card__stars" title="复习优先级">${stars}</span>
        <span class="go">↗</span>
      </div>
    </a>`;
  }

  function renderChapters(groupFilter) {
    const groups = state.vault.meta.groups;
    const filter = groups.some((g) => g.id === groupFilter) ? groupFilter : null;
    const chapters = state.vault.chapters;
    const tabs = [
      `<a class="filter-tab ${!filter ? 'is-active' : ''}" href="#/chapters">全部 <span>${chapters.length}</span></a>`,
      ...groups.map((g) => {
        const count = chapters.filter((c) => c.group === g.id).length;
        return `<a class="filter-tab ${filter === g.id ? 'is-active' : ''}" href="#/chapters/${esc(g.id)}">${esc(g.short)} <span>${count}</span></a>`;
      }),
    ].join('');
    const visible = filter ? groups.filter((g) => g.id === filter) : groups;
    return `<div class="page">
      <header class="page-head">
        <div>
          <p class="eyebrow">CURRICULUM <span>/</span> ${chapters.length} CHAPTERS</p>
          <h1><em>${chapters.length}</em> 章，一条从概念到代码的路径</h1>
          <p>每章都有学习目标、关键词卡、重点正文、避坑提示与逐页课件索引。星级表示复习优先级，按自己的节奏推进，进度只留在这个浏览器。</p>
        </div>
        <span class="chip chip--lime">${chapters.filter((c) => isDone(c.id)).length} / ${chapters.length} 已学完</span>
      </header>
      <nav class="filter-tabs" aria-label="按阶段筛选">${tabs}</nav>
      ${visible.map((group) => `<section class="chapter-group" id="group-${esc(group.id)}">
        <div class="group-head">
          <span class="group-head__index">${esc(group.index)}</span>
          <div class="group-head__text"><h2>${esc(group.name)}</h2><p>${esc(group.desc)}</p></div>
          <span class="group-head__range">${esc(group.range)}</span>
        </div>
        <div class="chapter-grid">${chapters.filter((c) => c.group === group.id).map(chapterCardHtml).join('')}</div>
      </section>`).join('')}
      <div class="project-footer-card">
        <div><h3>把零散知识，收进四个专题。</h3><p>${esc(state.vault.project.summary)}</p></div>
        <div class="project-footer-card__actions"><a class="btn btn--lime" href="#/topics">打开专题突破 ${iconArrow()}</a></div>
      </div>
    </div>`;
  }

  // ────────────────────────────── Chapter detail ──────────────────────────────
  function slideTableHtml(rows, headers, caption) {
    const head = headers && headers.length
      ? `<thead><tr>${headers.map((cell) => `<th scope="col">${inlineMd(cell)}</th>`).join('')}</tr></thead>`
      : '';
    const body = rows.map((row) => `<tr>${row.map((cell, index) => {
      const tag = !headers && index === 0 ? 'th' : 'td';
      const scope = tag === 'th' ? ' scope="row"' : '';
      return `<${tag}${scope}>${inlineMd(cell || '')}</${tag}>`;
    }).join('')}</tr>`).join('');
    return `<div class="slide-table-wrap"><table class="slide-table">${caption ? `<caption>${esc(caption)}</caption>` : ''}${head}<tbody>${body}</tbody></table></div>`;
  }

  function renderRichSlide(table) {
    const before = (table.before || []).map((line) => `<p>${inlineMd(line)}</p>`).join('');
    const after = (table.after || []).map((line) => `<p>${inlineMd(line)}</p>`).join('');
    return `<div class="slide-rich">${before}${slideTableHtml(table.rows, table.headers || [], table.caption)}${after}</div>`;
  }

  // 没有人工表格数据的页：如果文字里仍有连续的“a | b | c”行，也还原成表格。
  function formatSlideText(raw) {
    const lines = String(raw).split('\n');
    const out = [];
    let prose = [];
    function flushProse() {
      if (!prose.length) return;
      out.push(`<div class="slide-pre">${esc(prose.join('\n'))}</div>`);
      prose = [];
    }
    let i = 0;
    while (i < lines.length) {
      if (lines[i].includes(' | ')) {
        const rows = [];
        let cols = 0;
        let j = i;
        while (j < lines.length && lines[j].includes(' | ')) {
          const cells = lines[j].split('|').map((cell) => cell.trim());
          if (!cols) cols = cells.length;
          if (cells.length !== cols || cells.length < 2) break;
          rows.push(cells);
          j += 1;
        }
        if (rows.length >= 3) {
          flushProse();
          out.push(slideTableHtml(rows.slice(1), rows[0], ''));
          i = j;
          continue;
        }
      }
      prose.push(lines[i]);
      i += 1;
    }
    flushProse();
    return out.join('');
  }

  function slideSummaryLabel(s) {
    if (s.label) return s.label;
    if (!s.hasText) return `图像页 · 第 ${s.n} 页`;
    const lines = s.text.split('\n').map((line) => line.trim()).filter(Boolean);
    const skip = (line) => /^\d{1,2}\s*\/\s*/.test(line)
      || /^\d+\s*\/\s*\d+$/.test(line)
      || /^数字系统设计与 Verilog HDL/.test(line)
      || /^·?\s*续$/.test(line)
      || /^\d{1,2}$/.test(line);
    const candidate = lines.find((line) => !skip(line) && line.length >= 4);
    return (candidate || lines[0] || `课件第 ${s.n} 页`).slice(0, 110);
  }

  function renderProseSlides(slides) {
    if (!slides.length) return '<p class="chapter-empty">这一章的课件里没有可提取的文字。</p>';
    const decks = [];
    for (const slide of slides) {
      let deck = decks.find((d) => d.slug === slide.deck);
      if (!deck) { deck = { slug: slide.deck, label: slide.deckLabel, slides: [] }; decks.push(deck); }
      deck.slides.push(slide);
    }
    return decks.map((deck) => `<section class="slide-deck">
      <div class="slide-deck__head"><span>${esc(deck.label)}</span><small>${deck.slides.length} 页</small></div>
      <div class="slide-list">${deck.slides.map((s) => {
        const firstLine = slideSummaryLabel(s);
        const body = s.table ? renderRichSlide(s.table) : formatSlideText(s.text);
        return `<details class="slide-item" id="slide-${esc(s.uid)}">
          <summary>
            <span class="slide-chevron">${iconChevron()}</span>
            <span class="slide-index">${pad3(s.n)}</span>
            <span class="slide-title">${esc(firstLine)}</span>
          </summary>
          <div class="slide-body no-math">${body}</div>
        </details>`;
      }).join('')}</div>
    </section>`).join('');
  }

  function renderChapter(num, query) {
    const ch = chapterByNum(num);
    if (!ch) return notFoundView('找不到这一章');
    const group = groupById(ch.group);
    const idx = state.vault.chapters.findIndex((c) => c.num === ch.num);
    const prev = state.vault.chapters[idx - 1];
    const next = state.vault.chapters[idx + 1];
    const done = isDone(ch.id);
    const stars = ch.importance ? '★'.repeat(ch.importance) + '☆'.repeat(Math.max(0, 5 - ch.importance)) : '';
    const deckCount = new Set(ch.slides.map((s) => s.deck)).size;
    const sectionsHtml = ch.sections.map((section, i) => `<section class="note-section" id="sec-${i + 1}" data-sec>
      <div class="note-section__head"><span class="note-section__no">${pad2(i + 1)}</span><h2>${esc(section.title)}</h2></div>
      <div class="md">${mdToHtml(section.md)}</div>
    </section>`).join('');
    const termsHtml = ch.terms.map((t) => `<div class="term-card"><strong>${inlineMd(t.term)}</strong><p>${inlineMd(t.def)}</p></div>`).join('');
    const tocHtml = ch.sections.map((section, i) => `<button type="button" class="toc-link" data-scroll="sec-${i + 1}"><span>${pad2(i + 1)}</span>${esc(section.title)}</button>`).join('')
      + `<button type="button" class="toc-link" data-scroll="slides"><span>▤</span>课件原文</button>`;

    recordVisit(`#/chapter/${ch.num}`);

    const html = `<div class="page">
      <header class="chapter-hero">
        <div class="chapter-hero__number"><strong>${pad2(ch.num)}</strong><span>CHAPTER</span></div>
        <div class="chapter-hero__copy">
          <div class="chapter-hero__meta">
            <span class="chip chip--green">${esc(group ? group.short : '')}</span>
            <span>第 ${ch.num} 章</span><span class="dot"></span><span>约 ${ch.minutes} 分钟</span><span class="dot"></span><span>${ch.slides.length} 页课件</span><span class="dot"></span><span class="priority-stars" title="复习优先级">${stars}</span>
          </div>
          <h1>${esc(ch.title)}</h1>
          <p class="chapter-hero__overview">${inlineMd(ch.overview)}</p>
        </div>
        <div class="chapter-hero__actions">
          <button type="button" class="btn btn--dark btn--small complete-btn ${done ? 'is-done' : ''}" data-action="toggle-complete" data-chapter="${ch.id}">${iconCheck()}<span class="btn-label">${done ? '已学完 · 点击撤销' : '标记为已学完'}</span></button>
          <span class="chip">${esc(ch.kicker)}</span>
        </div>
      </header>

      <div class="chapter-layout">
        <div class="chapter-content">
          <section class="objective-card" aria-label="学习目标">
            <h2>读完这一章，你应该能</h2>
            <ul class="objective-list">${ch.objectives.map((o) => `<li>${esc(o)}</li>`).join('')}</ul>
          </section>

          <section class="terms-block">
            <h2 class="block-eyebrow">KEY TERMS / 关键词</h2>
            <div class="terms-grid">${termsHtml}</div>
          </section>

          <article class="chapter-article">${sectionsHtml}</article>

          <section class="pitfalls-block" style="margin-top:16px;">
            <div class="pitfall-card">
              <h2><span>!</span>顺手记住，这些地方最容易混</h2>
              <ul>${ch.pitfalls.map((p) => `<li>${inlineMd(p)}</li>`).join('')}</ul>
            </div>
          </section>

          <section class="project-link-block">
            <div class="project-link-card">
              <span class="project-link-icon">考</span>
              <div class="project-link-card__text"><small>EXAM LINK / 这一章怎么考</small><p>${inlineMd(ch.projectLink)}</p></div>
              <a class="text-link" href="#/topics">看专题 ${iconArrow()}</a>
            </div>
          </section>

          <section class="slides-block" id="slides">
            <div class="slides-card">
              <div class="slides-card__head">
                <div><h2>课件原文</h2><p>来自 ${deckCount} 份课件的逐页文字索引 · 共 ${ch.slides.length} 页 · 图片页请下载原课件</p></div>
                <div class="slides-tools">
                  <button type="button" class="slides-tool" data-action="slides-toggle" data-mode="open">展开全部</button>
                  <button type="button" class="slides-tool" data-action="slides-toggle" data-mode="close">收起全部</button>
                </div>
              </div>
              ${renderProseSlides(ch.slides)}
            </div>
          </section>

          <nav class="chapter-pager" aria-label="上一章与下一章">
            ${prev ? `<a class="pager-link" href="#/chapter/${prev.num}"><small>← 上一章</small><strong>${esc(prev.title)}</strong></a>` : '<span></span>'}
            ${next ? `<a class="pager-link pager-link--next" href="#/chapter/${next.num}"><small>下一章 →</small><strong>${esc(next.title)}</strong></a>` : '<span></span>'}
          </nav>
        </div>

        <aside class="chapter-toc" aria-label="本页目录">
          <p class="toc-title">ON THIS PAGE</p>
          <p class="toc-sub">${esc(ch.title)}</p>
          <div class="toc-links">${tocHtml}</div>
          <div class="toc-divider"></div>
          <div class="toc-meta"><span>阅读时间 <b>约 ${ch.minutes} 分钟</b></span><span>课件索引 <b>${ch.slides.length} 页</b></span><span>章节进度 <b>${done ? '已学完' : '未完成'}</b></span></div>
        </aside>
      </div>
    </div>`;

    return {
      html,
      activeNav: 'chapters',
      crumb: `第 ${ch.num} 章 · ${ch.title}`,
      title: `第 ${ch.num} 章 ${ch.title}`,
      after: () => {
        initScrollSpy();
        if (query && query.slide) {
          const target = document.getElementById(`slide-${String(query.slide).replace(/[^a-zA-Z0-9_-]/g, '')}`);
          if (target) {
            target.open = true;
            target.classList.add('is-focus');
            setTimeout(() => target.scrollIntoView({ block: 'start', behavior: 'smooth' }), 120);
          }
        } else if (query && query.sec) {
          const target = document.getElementById(String(query.sec).replace(/[^a-zA-Z0-9_-]/g, ''));
          if (target) setTimeout(() => target.scrollIntoView({ block: 'start', behavior: 'smooth' }), 120);
        }
      },
    };
  }

  function initScrollSpy() {
    if (state.scrollObserver) state.scrollObserver.disconnect();
    const links = Array.from(document.querySelectorAll('.toc-link[data-scroll]'));
    const targets = links.map((link) => document.getElementById(link.dataset.scroll)).filter(Boolean);
    if (!targets.length || !('IntersectionObserver' in window)) return;
    const byId = new Map(links.map((link) => [link.dataset.scroll, link]));
    const visible = new Map();
    function activate(id) {
      links.forEach((link) => link.classList.toggle('is-current', link.dataset.scroll === id));
    }
    state.scrollObserver = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.set(entry.target.id, entry.boundingClientRect.top);
        else visible.delete(entry.target.id);
      }
      if (visible.size) {
        const winner = Array.from(visible.entries()).sort((a, b) => Math.abs(a[1] - 110) - Math.abs(b[1] - 110))[0][0];
        activate(winner);
      }
    }, { rootMargin: '-90px 0px -65% 0px', threshold: 0 });
    targets.forEach((target) => state.scrollObserver.observe(target));
    const first = targets[0];
    if (first) activate(first.id);
  }

  // ────────────────────────────── Project page ──────────────────────────────
  function renderProject() {
    const p = state.vault.project;
    recordVisit('#/topics');
    const cheatsheet = resourceById('cheatsheet-pdf');
    const codeZip = resourceById('code-zip');

    const featuresHtml = p.features.map((f) => `<article class="feature-card">
      <div class="feature-card__top"><span class="feature-code">${esc(f.code)}</span><span class="feature-evidence">${esc(f.evidence)}</span></div>
      <h3>${inlineMd(f.name)}</h3><p>${inlineMd(f.desc)}</p>
    </article>`).join('');

    const timelineHtml = p.timeline.map((s) => `<article class="timeline-card">
      <div class="timeline-card__stage"><strong>${esc(s.stage)}</strong><span>STEP ${esc(s.stage)}<br>${esc(s.sub)}</span></div>
      <h3>${inlineMd(s.title)}</h3><p>${inlineMd(s.text)}</p>
      <ul>${s.points.map((pt) => `<li>${inlineMd(pt)}</li>`).join('')}</ul>
    </article>`).join('');

    const featuresSnippet = p.snippets.map((s, index) => `<details class="snippet-card" ${index === 0 ? 'open' : ''}>
      <summary><span class="snippet-arrow">${iconChevron()}</span><span class="snippet-card__title">${inlineMd(s.title)}</span><span class="snippet-card__file">${esc(s.file)}</span></summary>
      <div class="snippet-body"><p>${inlineMd(s.note)}</p><pre class="code-block"><code>${highlightVerilogLines(s.code).join('\n')}</code></pre></div>
    </details>`).join('');

    return {
      html: `<div class="page">
        <section class="project-hero">
          <div class="project-hero__copy">
            <div class="project-hero__status"><i></i>${esc(p.status)}</div>
            <p class="eyebrow eyebrow--light">EXAM LAB <span>/</span> ${esc(p.eyebrow.split('·')[1] || '04 TOPICS').trim()}</p>
            <h1>${esc(p.title)}</h1>
            <p class="project-hero__sub">${inlineMd(p.subtitle)}</p>
            <p class="project-hero__summary">${inlineMd(p.summary)}</p>
            <p class="project-hero__origin">${inlineMd(p.origin)}</p>
            <div class="hero-actions">
              ${cheatsheet ? `<button type="button" class="btn btn--lime" data-download="${esc(cheatsheet.id)}"><span>下载速记清单</span>${iconArrow()}</button>` : ''}
              <a class="btn btn--ghost" href="#/code">进入代码模板 ${iconArrow()}</a>
            </div>
          </div>
          <div class="project-hero__art">
            <div class="board-stage">
              ${boardHtml('project-board', state.vault.project.board.alt)}
              <span class="board-caption">${esc(state.vault.project.board.caption)}</span>
            </div>
          </div>
          <div class="project-metrics">
            ${p.metrics.map((m) => `<div class="metric"><strong>${esc(m.value)}</strong><span>${esc(m.label)}</span><small>${esc(m.sub)}</small></div>`).join('')}
          </div>
        </section>

        <div class="project-body-grid">
          <div>
            <div class="section-head">
              <div><span class="section-label">FOUR CROSSROADS</span><h2>四个最容易混的岔路口</h2></div>
            </div>
            <div class="highlight-grid">${p.highlights.map((h) => `<article class="highlight-card"><span class="highlight-card__num">${esc(h.num)}</span><h3>${inlineMd(h.title)}</h3><p>${inlineMd(h.text)}</p></article>`).join('')}</div>
          </div>
          <aside class="project-side">
            <div class="project-side-card">
              <h3>这一页覆盖</h3>
              <ul>${p.documentation.map((d) => `<li>${inlineMd(d)}</li>`).join('')}</ul>
            </div>
            <div class="project-side-card">
              <h3>判定口诀</h3>
              ${state.vault.project.quickFacts.map((fact) => `<p>${inlineMd(fact)}</p>`).join('')}
            </div>
          </aside>
        </div>

        <div class="section-head">
          <div><span class="section-label">FOUR TOPICS / T01 — T04</span><h2>四个专题</h2><p>每个专题都对应一个判断点、一组对照代码和一场限时自测。</p></div>
        </div>
        <div class="feature-grid">${featuresHtml}</div>

        <div class="section-head">
          <div><span class="section-label">FIVE STEPS</span><h2>解题五步：从读题到验收</h2></div>
        </div>
        <div class="timeline-grid">${timelineHtml}</div>

        <div class="mechanics-block">
          <div class="section-head">
            <div><span class="section-label">UNDER THE HOOD</span><h2>把四个专题讲透</h2></div>
          </div>
          <div class="mechanic-grid">${p.mechanics.map((m) => `<article class="mechanic-card"><span class="mechanic-card__num">${esc(m.num)}</span><h3>${inlineMd(m.title)}</h3><div class="md">${mdToHtml(m.md)}</div></article>`).join('')}</div>
        </div>

        <div class="snippet-block">
          <div class="section-head">
            <div><span class="section-label">CODE NOTES</span><h2>几段值得停下来看的代码</h2></div>
            <a class="text-link" href="#/code">去代码模板看全部 ${iconArrow()}</a>
          </div>
          ${featuresSnippet}
        </div>

        <div class="section-head">
          <div><span class="section-label">QUICK SELF-CHECK</span><h2>限时自测：先判断，再看答案</h2><p>八道题，覆盖本页四个专题和两个易错点。</p></div>
        </div>
        <div class="test-layout">
          <div class="table-wrap">
            <table class="test-table">
              <thead><tr><th>编号</th><th>自测句</th><th>答案 / 判定</th></tr></thead>
              <tbody>${p.tests.map((t) => `<tr><td>${esc(t.item)}</td><td>${inlineMd(t.scope)}</td><td>${inlineMd(t.result)}</td></tr>`).join('')}</tbody>
            </table>
          </div>
          <div>
            <div class="boundary-card"><span class="boundary-tag">SCOPE / 边界</span><h3>自测不是押题</h3><p>${inlineMd(p.boundaryNote)}</p></div>
            <div class="project-side-card next-card">
              <h3>最后 24 小时清单</h3>
              <ol class="next-steps">${p.nextSteps.map((s) => `<li>${inlineMd(s)}</li>`).join('')}</ol>
            </div>
          </div>
        </div>

        <section class="project-footer-card">
          <div><h3>把速记清单和模板带走。</h3><p>考前速记 PDF 与 12 个 Verilog 模板都在资料匣里，下载时会先在本地解密。</p></div>
          <div class="project-footer-card__actions">
            ${cheatsheet ? `<button type="button" class="btn btn--lime" data-download="${esc(cheatsheet.id)}">下载速记清单</button>` : ''}
            ${codeZip ? `<button type="button" class="btn btn--ghost" data-download="${esc(codeZip.id)}">下载模板包</button>` : ''}
          </div>
        </section>
      </div>`,
      activeNav: 'topics',
      crumb: `专题突破 · ${state.vault.project.title}`,
      title: `专题突破 · ${state.vault.project.title}`,
      after: null,
    };
  }

  // ────────────────────────────── Source code page ──────────────────────────────
  // ────────────────────────────── Exam review column ──────────────────────────────
  function reviewTermsHtml(terms) {
    if (!terms || !terms.length) return '';
    return `<div class="review-terms">
      <div class="review-terms__label">TERMS / 本节术语 · 首次出现（英文全称 + 中文释义）</div>
      <div class="review-terms__grid">${terms.map((t) => `<div class="review-term">
        <div class="review-term__top"><strong>${esc(t.term)}</strong><span class="review-term__zh">${esc(t.zh)}</span></div>
        <div class="review-term__en">${esc(t.en)}</div>
        ${t.note ? `<p>${inlineMd(t.note)}</p>` : ''}
      </div>`).join('')}</div>
    </div>`;
  }

  function reviewQuizHtml(quiz, prefix) {
    return (quiz || []).map((item, index) => {
      const opts = item.options.map((opt, oi) => `<button type="button" class="quiz-option" data-quiz-option data-correct="${oi === item.answer ? 'true' : 'false'}"><span class="quiz-letter">${String.fromCharCode(65 + oi)}</span><span>${inlineMd(opt)}</span></button>`).join('');
      return `<details class="quiz-item"><summary><span class="quiz-no">${esc(prefix)}${index + 1}</span><span class="quiz-question">${inlineMd(item.q)}</span><span class="quiz-hint">点击作答</span></summary><div class="quiz-body"><div class="quiz-options">${opts}</div><div class="quiz-explain"><strong>参考答案 ${String.fromCharCode(65 + item.answer)}：</strong>${inlineMd(item.explain || '')}<span class="quiz-result" aria-live="polite"></span></div></div></details>`;
    }).join('');
  }

  function reviewFigureHtml(fig) {
    if (!fig || !fig.svg) return '';
    return `<figure class="review-figure" data-figure="${esc(fig.key || '')}"><div class="review-figure__canvas">${fig.svg}</div><figcaption>${inlineMd(fig.caption || '')}</figcaption></figure>`;
  }

  function renderReview(query) {
    const r = state.vault.review;
    if (!r) return notFoundView('复习专栏尚未生成');
    recordVisit('#/review');
    const origin = new Map((r.originSlides || []).map((x) => [x.n, x.text]));
    const totalQuestions = r.sections.reduce((n, s) => n + s.quiz.length, 0) + r.finalQuiz.length;
    const totalTerms = r.sections.reduce((n, s) => n + s.terms.length, 0);
    const jump = r.sections.map((s) => `<a href="#/review?sec=${esc(s.id)}"><b>${pad2(s.num)}</b>${esc(s.title)}</a>`).join('');
    const howto = r.howto.map((x) => `<li>${inlineMd(x)}</li>`).join('');
    const sectionsHtml = r.sections.map((s) => {
      const cards = s.cards.map((c, i) => `<details class="review-card" ${i === 0 ? 'open' : ''}><summary><span class="review-card__arrow">${iconChevron()}</span><span class="review-card__title">${inlineMd(c.title)}</span><span class="review-card__tag ${String(c.tag || '').startsWith('实例') ? 'is-example' : ''}">${esc(c.tag || '')}</span></summary><div class="review-card__body md">${mdToHtml(c.md)}${reviewFigureHtml(c.figure)}</div></details>`).join('');
      const source = s.slides.map((n) => `<div class="review-source__slide"><span>PPT 第 ${n} 页</span><pre>${esc(origin.get(n) || '')}</pre></div>`).join('');
      return `<section class="review-section" id="${esc(s.id)}">
        <header class="review-section__head">
          <span class="review-section__index">${pad2(s.num)}</span>
          <div>
            <p class="review-section__kicker">${esc(s.kicker)} · PPT 第 ${s.slides.join('、')} 页</p>
            <h2>${inlineMd(s.title)}</h2>
            <p>${inlineMd(s.lead)}</p>
          </div>
        </header>
        ${reviewTermsHtml(s.terms)}
        <div class="review-cards">${cards}</div>
        <div class="review-notes-grid">
          <div class="review-note review-note--pitfalls"><h3>易错点 · 别再踩</h3><ul>${s.pitfalls.map((x) => `<li>${inlineMd(x)}</li>`).join('')}</ul></div>
          <div class="review-note review-note--scenarios"><h3>应用场景 · 怎么用</h3><ul>${s.scenarios.map((x) => `<li>${inlineMd(x)}</li>`).join('')}</ul></div>
        </div>
        <div class="review-quiz">
          <div class="review-quiz__head"><h3>自测 ${pad2(s.num)}</h3><span>${s.quiz.length} 题 · 点选项判对错，点题干预解析</span></div>
          ${reviewQuizHtml(s.quiz, `${s.num}-`)}
        </div>
        <details class="review-source"><summary>原提纲原文 · 第 ${s.slides.join('、')} 页（逐字保留，未改写）</summary>${source}</details>
      </section>`;
    }).join('');
    const finalHtml = `<section class="review-section review-section--final" id="review-final">
      <header class="review-section__head">
        <span class="review-section__index">终</span>
        <div><p class="review-section__kicker">FINAL SELF-TEST · 全部 23 页</p><h2>综合自测：考前 10 分钟</h2><p>${r.finalQuiz.length} 道混合题，覆盖 15 个知识节点。点选项判对错，点题干预解析。</p></div>
      </header>
      <div class="review-quiz review-final-quiz">${reviewQuizHtml(r.finalQuiz, '综')}</div>
    </section>`;
    return {
      html: `<div class="page review-page">
        <header class="review-hero">
          <div class="review-hero__copy">
            <p class="eyebrow eyebrow--light">${esc(r.eyebrow)}</p>
            <h1>${esc(r.title)}</h1>
            <p class="review-hero__sub">${inlineMd(r.subtitle)}</p>
            <p class="review-hero__lead">${inlineMd(r.lead)}</p>
            <p class="review-hero__origin">${inlineMd(r.origin)}</p>
            <div class="review-tools">
              <button type="button" class="btn btn--lime btn--small" data-action="review-toggle" data-mode="open">展开全部卡片</button>
              <button type="button" class="btn btn--ghost btn--small" data-action="review-toggle" data-mode="close">收起全部卡片</button>
            </div>
          </div>
          <div class="review-hero__stats">
            <div class="review-stat"><strong>${r.sections.length}</strong><span>知识节点</span></div>
            <div class="review-stat"><strong>${totalTerms}</strong><span>术语 / 缩写</span></div>
            <div class="review-stat"><strong>${totalQuestions}</strong><span>道自测题</span></div>
            <div class="review-stat"><strong>23</strong><span>页提纲</span></div>
          </div>
        </header>
        <ol class="review-howto">${howto}</ol>
        <nav class="review-jump" aria-label="复习节点目录">${jump}</nav>
        ${sectionsHtml}
        ${finalHtml}
        <div class="review-outro"><strong>最后提醒：</strong>${inlineMd(r.footerNote)}</div>
      </div>`,
      activeNav: 'review',
      crumb: `复习专栏 · ${r.title}`,
      title: `复习专栏 · ${r.title}`,
      after: () => {
        if (query && query.sec) {
          const target = document.getElementById(String(query.sec).replace(/[^a-zA-Z0-9_-]/g, ''));
          if (target) setTimeout(() => target.scrollIntoView({ block: 'start', behavior: 'smooth' }), 120);
        }
      },
    };
  }

  // ────────────────────────────── Source code page ──────────────────────────────
  const CODE_GROUP_ORDER = ['基础', '组合', '时序', '规范'];

  function renderCode(fileName) {
    const files = state.vault.code;
    let current = fileName ? files.find((f) => f.name === fileName) : null;
    if (!current) current = files[0];
    if (!current) {
      return {
        html: `<div class="page"><header class="page-head"><div><p class="eyebrow">VERILOG TEMPLATES</p><h1>代码模板</h1><p>没有可显示的文件。</p></div></header></div>`,
        activeNav: 'code', crumb: '代码模板', title: '代码模板', after: null,
      };
    }
    const groups = CODE_GROUP_ORDER.map((group) => ({ group, files: files.filter((f) => f.group === group) })).filter((g) => g.files.length);
    const navHtml = groups.map((g) => `<div class="code-group"><div class="code-group__label">${esc(g.group)}</div>${g.files.map((f) => `<button type="button" class="code-file-btn ${f.name === current.name ? 'is-active' : ''}" data-href="#/code/${encodeURIComponent(f.name)}" title="${esc(f.role)}">${esc(f.name)}<small>${f.lines}</small></button>`).join('')}</div>`).join('');
    const lines = highlightVerilogLines(current.code);
    const numbered = lines.map((line) => `<span class="code-line">${line || ' '}</span>`).join('\n');
    const ext = current.name.split('.').pop().toUpperCase();
    const missing = fileName && fileName !== current.name;

    return {
      html: `<div class="page">
        <header class="page-head">
          <div>
            <p class="eyebrow">VERILOG TEMPLATES <span>/</span> 12 FILES</p>
            <h1>把模板，写成肌肉记忆</h1>
            <p>12 个可复制、带注释的 Verilog 模板，按“基础—组合—时序—规范”分组。点开任意文件就能看、查关键词或复制。</p>
          </div>
          <button type="button" class="btn btn--outline btn--small" data-download="code-zip">下载完整模板包</button>
        </header>
        <div class="code-layout">
          <aside class="code-nav" aria-label="Verilog 模板文件">
            <div class="code-nav__head"><h2>文件目录</h2><p>${files.length} 个 Verilog 模板 · 点击切换</p></div>
            ${navHtml}
          </aside>
          <section class="code-viewer" aria-label="Verilog 代码内容">
            <div class="code-head">
              <span class="code-head__icon">${ext}</span>
              <div class="code-head__text">
                <h1>${esc(current.role)}</h1>
                <p class="code-head__file">${esc(current.name)} · ${esc(current.desc)}</p>
                <div class="code-meta"><span><i></i>${esc(current.group)}</span><span>${current.lines} 行</span><span>${formatBytes(current.size)} UTF-8</span></div>
              </div>
              <button type="button" class="code-copy" data-action="copy-code" data-file="${esc(current.name)}">
                <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="8" y="8" width="11" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></svg>
                <span>复制代码</span>
              </button>
            </div>
            <div class="code-scroll" tabindex="0" aria-label="${esc(current.name)} 代码">
              <div class="code-pane"><div class="code-lines">${numbered}</div></div>
            </div>
            <div class="code-foot">
              <span>${missing ? `没有找到 ${esc(fileName)}，已显示第一个模板。` : '只读副本 · 代码与下载包中的版本一致'}</span>
              <span><a href="#/resources">完整模板包在资料匣 →</a></span>
            </div>
          </section>
        </div>
      </div>`,
      activeNav: 'code',
      crumb: `代码模板${current.name !== files[0].name ? ' · ' + current.name : ''}`,
      title: '代码模板',
      after: () => { const scroller = document.querySelector('.code-scroll'); if (scroller) scroller.scrollTop = 0; },
    };
  }

  // ────────────────────────────── Resources page ──────────────────────────────
  function resourceCardHtml(r, iconLabel) {
    const isLarge = (r.size || 0) > 50 * 1024 * 1024;
    return `<article class="resource-card ${isLarge ? 'is-large' : ''}" data-kind="${esc(r.kind)}" data-resource-group="${esc(r.group || '')}" data-resource-card>
      <div class="resource-card__top">
        <span class="resource-icon">${esc(iconLabel[r.kind] || 'FILE')}</span>
        <span class="resource-tag">${esc(r.tag)}</span>
      </div>
      <p class="resource-card__eyebrow">${esc(r.eyebrow)}</p>
      <h2>${esc(r.title)}</h2>
      <p>${esc(r.desc)}</p>
      <div class="resource-card__foot"><span class="resource-card__size">${formatBytes(r.size)} · 解锁后本地解密</span><button type="button" class="btn btn--outline btn--small" data-download="${esc(r.id)}">解密下载</button></div>
    </article>`;
  }

  function applyResourceFilter() {
    const filter = state.resourceFilter || 'all';
    for (const btn of document.querySelectorAll('[data-resource-filter]')) {
      const active = btn.dataset.resourceFilter === filter;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-pressed', String(active));
    }
    for (const group of document.querySelectorAll('[data-resource-group]')) {
      group.hidden = filter !== 'all' && group.dataset.resourceGroup !== filter;
    }
  }

  function renderResources() {
    const resources = state.vault.resources;
    const groups = state.vault.meta.resourceGroups || [];
    const iconLabel = { pdf: 'PDF', doc: 'DOC', md: 'MD', zip: 'ZIP', ppt: 'PPT', pptx: 'PPT', xlsx: 'XLS', json: 'JSON' };
    const totalBytes = resources.reduce((sum, r) => sum + (Number(r.size) || 0), 0);
    const filterTabs = [
      `<button type="button" class="filter-tab ${state.resourceFilter === 'all' ? 'is-active' : ''}" data-resource-filter="all" aria-pressed="${state.resourceFilter === 'all'}">全部 <span>${resources.length}</span></button>`,
      ...groups.map((g) => {
        const count = resources.filter((r) => r.group === g.id).length;
        return `<button type="button" class="filter-tab ${state.resourceFilter === g.id ? 'is-active' : ''}" data-resource-filter="${esc(g.id)}" aria-pressed="${state.resourceFilter === g.id}">${esc(g.short)} <span>${count}</span></button>`;
      }),
    ].join('');
    const sections = groups.map((g) => {
      const items = resources
        .filter((r) => r.group === g.id)
        .sort((a, b) => (Number(a.order) || 0) - (Number(b.order) || 0));
      return `<section class="resource-group" data-resource-group="${esc(g.id)}">
        <div class="group-head">
          <span class="group-head__index">${esc(g.index)}</span>
          <div class="group-head__text"><h2>${esc(g.label)}</h2><p>${esc(g.desc)}</p></div>
          <span class="group-head__range">${items.length} FILES</span>
        </div>
        <div class="resource-grid">${items.map((r) => resourceCardHtml(r, iconLabel)).join('')}</div>
      </section>`;
    }).join('');
    const local = state.vault.localOnly.map((item) => `<li><strong>${esc(item.name)}</strong><span>${esc(item.note)}</span></li>`).join('');
    return {
      html: `<div class="page">
        <section class="resources-hero">
          <div>
            <p class="eyebrow eyebrow--light">LIBRARY <span>/</span> DOWNLOADABLE</p>
            <h1>把原始资料，<br>放进<em>资料匣。</em></h1>
            <p>13 份原始课件、一份可打印的期末速记清单、12 个 Verilog 模板、课件逐页文字索引和完整课件压缩包。它们和笔记一起加密，只有解锁之后，才会在浏览器里还原成可下载的文件。</p>
            <span class="resources-hero__note"><i></i>${resources.length} 份资料 · ${formatBytes(totalBytes)} · 先解密后下载</span>
          </div>
          <div class="resource-hero-icon"><span>↓</span></div>
        </section>

        <div class="section-head section-head--tight">
          <div><span class="section-label">COURSE MATERIALS</span><h2>原课件、速记清单与可复制的代码模板</h2></div>
          <span class="chip chip--lime">全部随密文保存</span>
        </div>
        <nav class="filter-tabs resource-filters" aria-label="按资料类型筛选">${filterTabs}</nav>
        <div class="resource-groups">${sections}</div>

        <div class="resource-info">
          <section class="info-card">
            <h2>还留在本地</h2>
            <p>这些内容留在本地，不进入可发布站点。</p>
            <ul class="local-list">${local}</ul>
          </section>
          <section class="info-card privacy-card">
            <h2>为什么可以放心放到网上？</h2>
            <p>站点目录里只有一把“锁”：笔记、课件索引和每一个下载文件都用了 AES-256-GCM 加密。密钥由你输入的口令经 PBKDF2（600,000 次）派生，只在当前标签页的内存里存在。</p>
            <p>没有口令，拿到网址和全部静态文件也读不出正文。刷新或关闭标签页后需要重新解锁。想再加一层“连登录页都看不到”，可以把站点放到 Cloudflare Access 后面。</p>
          </section>
        </div>
      </div>`,
      activeNav: 'resources',
      crumb: '资料匣',
      title: '资料匣',
      after: () => applyResourceFilter(),
    };
  }

  // ────────────────────────────── Not found / errors ──────────────────────────────
  function notFoundView(message) {
    return {
      html: `<div class="page">
        <header class="page-head"><div><p class="eyebrow">404 / NOT FOUND</p><h1>${esc(message || '这里还没有内容')}</h1><p>可能是链接写错了，或者资料包被更新过。回到学习总览再找找看。</p></div></header>
        <div class="chapter-empty"><p>没有找到你要找的页面。</p><a class="btn btn--dark" href="#/">回到学习总览 ${iconArrow()}</a></div>
      </div>`,
      activeNav: '', crumb: '未找到', title: '未找到', after: null,
    };
  }

  function errorView(err) {
    return {
      html: `<div class="page">
        <header class="page-head"><div><p class="eyebrow">ERROR</p><h1>页面没有渲染成功</h1><p>这通常是资料包版本不匹配或浏览器 API 不可用。可以先重新载入页面再试一次。</p></div></header>
        <div class="chapter-empty"><p>${esc(err && err.message ? err.message : '未知错误')}</p><button type="button" class="btn btn--dark" data-action="reload">重新载入</button></div>
      </div>`,
      activeNav: '', crumb: '出错了', title: '出错了', after: null,
    };
  }

  // ────────────────────────────── Router ──────────────────────────────
  function parseHash() {
    const raw = (location.hash || '#/').replace(/^#/, '') || '/';
    const [pathPart, queryPart = ''] = raw.split('?');
    const parts = pathPart.split('/').filter(Boolean).map((part) => {
      try { return decodeURIComponent(part); } catch (_) { return part; }
    });
    const query = {};
    for (const [key, value] of new URLSearchParams(queryPart)) query[key] = value;
    return { parts, query };
  }

  function handleRoute() {
    if (!state.vault) return;
    const { parts, query } = parseHash();
    closeSidebar();
    let view;
    try {
      if (!parts.length) view = renderDashView();
      else if (parts[0] === 'chapters') view = renderChaptersView(parts[1]);
      else if (parts[0] === 'chapter') view = renderChapter(Number(parts[1]), query);
      else if (parts[0] === 'topics' || parts[0] === 'project') view = renderProject();
      else if (parts[0] === 'review') view = renderReview(query);
      else if (parts[0] === 'code') view = renderCode(parts.length > 1 ? parts.slice(1).join('/') : null);
      else if (parts[0] === 'resources') { state.resourceFilter = 'all'; view = renderResources(); }
      else view = notFoundView('找不到这个页面');
    } catch (err) {
      console.error(err);
      view = errorView(err);
    }
    els.main.innerHTML = view.html;
    renderMath(els.main);
    setChrome(view.activeNav, view.crumb, view.title);
    if (view.after) {
      try { view.after(); } catch (err) { console.error(err); }
    }
    window.scrollTo(0, 0);
  }

  function renderDashView() {
    return {
      html: renderDashboard(),
      activeNav: 'dashboard',
      crumb: '学习总览',
      title: '学习总览',
      after: null,
    };
  }
  function renderChaptersView(group) {
    return {
      html: renderChapters(group),
      activeNav: 'chapters',
      crumb: '课程章节',
      title: '课程章节',
      after: null,
    };
  }

  function navigateHash(hash) {
    if (location.hash === hash) handleRoute();
    else location.hash = hash;
  }

  // ────────────────────────────── Progress / copies / downloads ──────────────────────────────
  function toggleChapterDone(chapterId) {
    const ch = state.vault.chapters.find((c) => c.id === chapterId);
    if (!ch) return;
    if (isDone(chapterId)) delete state.progress[chapterId];
    else state.progress[chapterId] = { done: true, at: Date.now() };
    saveProgress();
    updateSidebarProgress();
    const btn = document.querySelector(`[data-action="toggle-complete"][data-chapter="${chapterId}"]`);
    if (btn) {
      const done = isDone(chapterId);
      btn.classList.toggle('is-done', done);
      const label = btn.querySelector('.btn-label');
      if (label) label.textContent = done ? '已学完 · 点击撤销' : '标记为已学完';
    }
    const tocProgress = document.querySelector('.toc-meta span:last-child b');
    if (tocProgress) tocProgress.textContent = isDone(chapterId) ? '已学完' : '未完成';
    showToast(isDone(chapterId) ? `已标记：${ch.title} 学完` : `已取消完成标记：${ch.title}`);
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
      throw new Error('clipboard');
    } catch (_) {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        return ok;
      } catch (_) { return false; }
    }
  }

  async function handleCopyCode(button) {
    const file = state.vault.code.find((f) => f.name === button.dataset.file);
    if (!file) return;
    const ok = await copyText(file.code);
    if (ok) {
      const label = button.querySelector('span');
      if (label) label.textContent = '已复制';
      showToast(`已复制 ${file.name}`);
      setTimeout(() => { if (label) label.textContent = '复制代码'; }, 1600);
    } else {
      showToast('复制失败，请手动选中代码。', true);
    }
  }

  async function downloadResource(buttonOrId) {
    const button = typeof buttonOrId === 'string' ? null : buttonOrId;
    const id = typeof buttonOrId === 'string' ? buttonOrId : buttonOrId.dataset.download;
    const res = resourceById(id);
    if (!res) return;
    if (button) {
      if (button.disabled) return;
      button.disabled = true;
      button.dataset.label = button.textContent;
      button.textContent = '解密中…';
    }
    try {
      const plain = await decryptResource(res);
      const blob = new Blob([plain], { type: res.mime || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = res.filename || 'download.bin';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 4000);
      showToast(`已解密并开始下载：${res.title}`);
    } catch (err) {
      console.error(err);
      showToast('下载失败：资料包无法解密或文件缺失。', true);
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = button.dataset.label || '解密下载';
      }
    }
  }

  // ────────────────────────────── Search ──────────────────────────────
  const SEARCH_TYPES = [
    { id: 'all', label: '全部' },
    { id: 'chapter', label: '章节' },
    { id: 'section', label: '笔记' },
    { id: 'slide', label: '课件' },
    { id: 'project', label: '专题' },
    { id: 'review', label: '复习' },
    { id: 'code', label: '代码' },
    { id: 'resource', label: '资料' },
  ];
  const TYPE_LABEL = Object.fromEntries(SEARCH_TYPES.map((t) => [t.id, t.label]));

  function addIndex(items, item) {
    const haystack = `${item.title} ${item.context || ''} ${item.text || ''}`.normalize('NFKC').toLowerCase();
    items.push({ ...item, haystack });
  }

  function buildSearchIndex() {
    if (state.searchBuilt) return;
    const items = [];
    const v = state.vault;

    for (const ch of v.chapters) {
      const chapterText = [
        ch.overview,
        ch.objectives.join(' '),
        ch.terms.map((t) => `${t.term} ${t.def}`).join(' '),
        ch.pitfalls.join(' '),
        ch.projectLink,
        ch.sections.map((s) => s.md).map(plainMd).join(' '),
      ].join(' ');
      addIndex(items, {
        type: 'chapter', title: `第 ${ch.num} 章 ${ch.title}`, context: ch.short,
        text: plainMd(chapterText), route: `#/chapter/${ch.num}`, weight: 8,
      });
      ch.sections.forEach((section, i) => addIndex(items, {
        type: 'section', title: section.title, context: `第 ${ch.num} 章 · ${ch.title}`,
        text: plainMd(section.md), route: `#/chapter/${ch.num}?sec=sec-${i + 1}`, weight: 6.5,
      }));
      for (const slide of ch.slides) {
        const first = (slide.text.split('\n').find((l) => l.trim()) || `第 ${slide.n} 页`).slice(0, 60);
        addIndex(items, {
          type: 'slide', title: `第 ${ch.num} 章 · ${slide.deckLabel} · 第 ${slide.n} 页`,
          context: first, text: slide.text,
          route: `#/chapter/${ch.num}?slide=${slide.uid}`, weight: 0.6,
        });
      }
    }

    const p = v.project;
    addIndex(items, {
      type: 'project', title: `${p.title} · 专题突破`, context: p.subtitle,
      text: [p.summary, p.lead, p.origin].join(' '), route: '#/topics', weight: 7,
    });
    p.highlights.forEach((h) => addIndex(items, {
      type: 'project', title: h.title, context: '专题 · 易混对照', text: h.text, route: '#/topics', weight: 6,
    }));
    p.features.forEach((f) => addIndex(items, {
      type: 'project', title: `${f.code} · ${f.name}`, context: '专题 · 四个主题',
      text: f.desc, route: '#/topics', weight: 5.5,
    }));
    p.timeline.forEach((s) => addIndex(items, {
      type: 'project', title: `步骤 ${s.stage} · ${s.title}`, context: '专题 · 解题五步',
      text: [s.sub, s.text, s.points.join(' ')].join(' '), route: '#/topics', weight: 5.5,
    }));
    p.mechanics.forEach((m) => addIndex(items, {
      type: 'project', title: m.title, context: '专题 · 关键机制',
      text: plainMd(m.md), route: '#/topics', weight: 5,
    }));
    p.nextSteps.forEach((s, i) => addIndex(items, {
      type: 'project', title: `最后 24 小时 ${i + 1}`, context: '专题 · 考前清单',
      text: s, route: '#/topics', weight: 4,
    }));

    if (v.review) {
      const rv = v.review;
      for (const s of rv.sections) {
        const text = [
          s.kicker, s.lead,
          s.terms.map((t) => `${t.term} ${t.en} ${t.zh} ${t.note || ''}`).join(' '),
          s.cards.map((c) => `${c.title} ${plainMd(c.md)}`).join(' '),
          s.pitfalls.join(' '), s.scenarios.join(' '),
          s.quiz.map((q) => `${q.q} ${q.options.join(' ')} ${q.explain}`).join(' '),
        ].join(' ');
        addIndex(items, {
          type: 'review', title: `复习 ${pad2(s.num)} · ${s.title}`,
          context: `${s.kicker} · PPT 第 ${s.slides.join('、')} 页`,
          text, route: `#/review?sec=${s.id}`, weight: 9,
        });
        s.cards.forEach((c) => addIndex(items, {
          type: 'review', title: c.title, context: `复习专栏 · ${s.title}`,
          text: plainMd(c.md), route: `#/review?sec=${s.id}`, weight: 6.5,
        }));
      }
      addIndex(items, {
        type: 'review', title: `${rv.title} · 综合自测`, context: '期末总复习 · 混合自测',
        text: rv.finalQuiz.map((q) => `${q.q} ${q.options.join(' ')} ${q.explain}`).join(' '),
        route: '#/review?sec=review-final', weight: 7,
      });
    }

    for (const file of v.code) {
      addIndex(items, {
        type: 'code', title: `${file.name} · ${file.role}`, context: `${file.group} · Verilog 模板`,
        text: `${file.desc} ${file.code}`, route: `#/code/${encodeURIComponent(file.name)}`, weight: 4.5,
      });
    }
    const resourceGroupLabels = Object.fromEntries((v.meta.resourceGroups || []).map((group) => [group.id, group.label]));
    for (const r of v.resources) {
      addIndex(items, {
        type: 'resource', title: r.title, context: `资料 · ${resourceGroupLabels[r.group] || r.tag}`,
        text: `${r.desc} ${r.filename}`, route: '#/resources', weight: 3.5,
      });
    }
    state.searchIndex = items;
    state.searchBuilt = true;
    buildSearchFilters();
  }

  function typeCount(type) {
    if (type === 'all') return state.searchIndex.length;
    return state.searchIndex.filter((item) => item.type === type).length;
  }

  function buildSearchFilters() {
    els.searchFilters.innerHTML = SEARCH_TYPES.map((t) => `<button type="button" class="search-filter ${state.searchType === t.id ? 'is-active' : ''}" data-search-type="${t.id}">${t.label}<span>${typeCount(t.id)}</span></button>`).join('');
  }

  function updateSearchFilterActive() {
    Array.from(els.searchFilters.querySelectorAll('[data-search-type]')).forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.searchType === state.searchType);
    });
  }

  function markSnippet(text, tokens) {
    const lower = text.toLowerCase();
    const marks = [];
    for (const token of tokens) {
      let from = 0;
      while (from <= lower.length) {
        const at = lower.indexOf(token, from);
        if (at < 0) break;
        marks.push([at, at + token.length]);
        from = at + Math.max(1, token.length);
        if (marks.length > 80) break;
      }
    }
    if (!marks.length) return esc(text);
    marks.sort((a, b) => a[0] - b[0]);
    const merged = [];
    for (const m of marks) {
      const prev = merged[merged.length - 1];
      if (prev && m[0] <= prev[1]) prev[1] = Math.max(prev[1], m[1]);
      else merged.push([...m]);
    }
    let out = '';
    let pos = 0;
    for (const [s, e] of merged) {
      out += esc(text.slice(pos, s));
      out += `<mark>${esc(text.slice(s, e))}</mark>`;
      pos = e;
    }
    out += esc(text.slice(pos));
    return out;
  }

  function snippetFor(item, tokens) {
    const text = String(item.text || '').replace(/\s+/g, ' ').trim();
    if (!text) return esc(item.context || '');
    const lower = text.toLowerCase();
    let first = -1;
    for (const token of tokens) {
      const at = lower.indexOf(token);
      if (at >= 0 && (first < 0 || at < first)) first = at;
    }
    let start = Math.max(0, first >= 0 ? first - 42 : 0);
    let end = Math.min(text.length, start + 154);
    if (start > 0) start = Math.max(0, start - 8);
    if (end < text.length) end = Math.min(text.length, end + 8);
    let snippet = text.slice(start, end);
    if (start > 0) snippet = `…${snippet}`;
    if (end < text.length) snippet = `${snippet}…`;
    return markSnippet(snippet, tokens);
  }

  function emptySearchHtml() {
    const filterNote = state.searchType === 'all' ? '' : `在“${TYPE_LABEL[state.searchType]}”里没有找到`;
    const suggestions = [0, 3, 5, 6, 7, 8, 9]
      .map((index) => state.vault.chapters[index])
      .filter(Boolean)
      .map((chapter) => chapter.title);
    return `<div class="search-empty">
      <strong>${filterNote ? esc(filterNote) : '从一个关键词开始'}</strong>
      <span>可以搜知识点、课件原句、按钮名、函数名或资料标题。点一下下面的章节名，也能快速开始。</span>
      <div class="search-suggestions">
        ${suggestions.map((word) => `<button type="button" class="search-suggestion" data-search-suggest="${esc(word)}">${esc(word)}</button>`).join('')}
      </div>
    </div>`;
  }

  function runSearch(rawQuery) {
    const q = String(rawQuery || '').trim().normalize('NFKC').toLowerCase();
    if (!q) {
      state.searchResults = [];
      state.searchActive = 0;
      els.searchMeta.textContent = state.searchType === 'all' ? '输入关键词开始搜索' : `当前筛选：${TYPE_LABEL[state.searchType]}`;
      els.searchResults.innerHTML = emptySearchHtml();
      return;
    }
    const tokens = q.split(/\s+/).filter(Boolean);
    const scored = [];
    for (const item of state.searchIndex) {
      if (state.searchType !== 'all' && item.type !== state.searchType) continue;
      if (!tokens.every((token) => item.haystack.includes(token))) continue;
      const title = item.title.normalize('NFKC').toLowerCase();
      let score = item.weight || 1;
      if (title === q) score += 70;
      else if (title.startsWith(q)) score += 42;
      else if (title.includes(q)) score += 28;
      for (const token of tokens) {
        if (title.includes(token)) score += 15;
        let count = 0;
        let at = 0;
        while ((at = item.haystack.indexOf(token, at)) >= 0 && count < 12) { count++; at += token.length || 1; }
        score += count * 2.2;
      }
      scored.push({ item, score });
    }
    scored.sort((a, b) => b.score - a.score || (b.item.weight || 0) - (a.item.weight || 0) || a.item.title.length - b.item.title.length);
    const total = scored.length;
    state.searchResults = scored.slice(0, 36).map((entry) => entry.item);
    state.searchActive = 0;
    if (!total) {
      els.searchMeta.textContent = `没有找到与“${rawQuery.trim()}”相符的内容`;
      els.searchResults.innerHTML = emptySearchHtml();
      return;
    }
    const scope = state.searchType === 'all' ? '' : `（${TYPE_LABEL[state.searchType]}）`;
    els.searchMeta.textContent = `找到 ${total} 条相关内容${scope} · 显示前 ${state.searchResults.length} 条`;
    els.searchResults.innerHTML = state.searchResults.map((item, index) => `<button type="button" class="search-result ${index === 0 ? 'is-active' : ''}" data-index="${index}" role="option" aria-selected="${index === 0}">
      <span class="result-tag" data-type="${item.type}">${TYPE_LABEL[item.type] || '内容'}</span>
      <span class="result-body"><span class="result-title">${esc(item.title)}</span><span class="result-context">${esc(item.context || '')}</span><span class="result-snippet">${snippetFor(item, tokens)}</span></span>
    </button>`).join('');
    els.searchResults.scrollTop = 0;
  }

  function setSearchActive(index) {
    if (!state.searchResults.length) return;
    const n = state.searchResults.length;
    state.searchActive = ((index % n) + n) % n;
    const nodes = Array.from(els.searchResults.querySelectorAll('.search-result'));
    nodes.forEach((node, i) => {
      node.classList.toggle('is-active', i === state.searchActive);
      node.setAttribute('aria-selected', String(i === state.searchActive));
    });
    const active = nodes[state.searchActive];
    if (active) active.scrollIntoView({ block: 'nearest' });
  }

  function openSearchResult(index) {
    const item = state.searchResults[index];
    if (!item) return;
    els.searchDialog.close();
    navigateHash(item.route);
  }

  function openSearch() {
    if (!state.vault) return;
    if (!state.searchBuilt) buildSearchIndex();
    els.searchDialog.showModal();
    els.searchInput.value = '';
    state.searchType = 'all';
    updateSearchFilterActive();
    runSearch('');
    setTimeout(() => els.searchInput.focus(), 60);
  }

  function closeSearch() {
    if (els.searchDialog.open) els.searchDialog.close();
  }

  // ────────────────────────────── Sidebar mobile ──────────────────────────────
  function openSidebar() {
    els.sidebar.classList.add('is-open');
    els.sidebarBackdrop.classList.add('is-open');
    els.menuBtn.setAttribute('aria-expanded', 'true');
  }
  function closeSidebar() {
    els.sidebar.classList.remove('is-open');
    els.sidebarBackdrop.classList.remove('is-open');
    els.menuBtn.setAttribute('aria-expanded', 'false');
  }

  // ────────────────────────────── Events ──────────────────────────────
  function bindEvents() {
    els.unlockForm.addEventListener('submit', handleUnlock);
    els.passphrase.addEventListener('input', () => { if (!els.unlockError.hidden) setLockError(''); });
    els.togglePass.addEventListener('click', () => {
      const show = els.passphrase.type === 'password';
      els.passphrase.type = show ? 'text' : 'password';
      els.togglePass.textContent = show ? '隐藏' : '显示';
      els.togglePass.setAttribute('aria-label', show ? '隐藏口令' : '显示口令');
      els.passphrase.focus();
    });
    els.lockBtn.addEventListener('click', () => lockApp('manual'));
    els.menuBtn.addEventListener('click', openSidebar);
    els.sidebarClose.addEventListener('click', closeSidebar);
    els.sidebarBackdrop.addEventListener('click', closeSidebar);
    els.searchOpen.addEventListener('click', openSearch);
    els.searchClose.addEventListener('click', closeSearch);

    window.addEventListener('hashchange', () => { if (state.vault) handleRoute(); });

    // top-level activity resets the idle timer
    for (const name of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
      window.addEventListener(name, () => { state.lastActivity = Date.now(); }, { passive: true, capture: true });
    }
    window.addEventListener('scroll', () => { state.lastActivity = Date.now(); }, { passive: true, capture: true });

    // slide scrollspy links and other main actions
    els.main.addEventListener('click', (event) => {
      const resourceTab = event.target.closest('[data-resource-filter]');
      if (resourceTab) {
        state.resourceFilter = resourceTab.dataset.resourceFilter;
        applyResourceFilter();
        return;
      }
      const scrollBtn = event.target.closest('[data-scroll]');
      if (scrollBtn) {
        event.preventDefault();
        const target = document.getElementById(scrollBtn.dataset.scroll);
        if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return;
      }
      const quizOption = event.target.closest('[data-quiz-option]');
      if (quizOption) {
        const item = quizOption.closest('.quiz-item');
        if (item) {
          const correct = quizOption.dataset.correct === 'true';
          item.classList.add('is-answered');
          item.querySelectorAll('.quiz-option').forEach((btn) => {
            btn.classList.toggle('is-correct', btn.dataset.correct === 'true');
            btn.classList.toggle('is-wrong', btn === quizOption && !correct);
          });
          const result = item.querySelector('.quiz-result');
          if (result) {
            result.textContent = correct ? '✓ 答对了' : '✗ 再想想，看解析';
            result.dataset.state = correct ? 'good' : 'bad';
          }
        }
        return;
      }
      const actionEl = event.target.closest('[data-action]');
      if (actionEl) {
        const action = actionEl.dataset.action;
        if (action === 'random-chapter') {
          const n = Math.floor(Math.random() * state.vault.chapters.length) + 1;
          navigateHash(`#/chapter/${n}`);
        } else if (action === 'toggle-complete') {
          toggleChapterDone(actionEl.dataset.chapter);
        } else if (action === 'copy-code') {
          handleCopyCode(actionEl);
        } else if (action === 'slides-toggle') {
          const open = actionEl.dataset.mode === 'open';
          document.querySelectorAll('.slide-item').forEach((detail) => { detail.open = open; });
        } else if (action === 'review-toggle') {
          const open = actionEl.dataset.mode === 'open';
          document.querySelectorAll('.review-card').forEach((detail) => { detail.open = open; });
        } else if (action === 'reload') {
          location.reload();
        }
        return;
      }
      const fileBtn = event.target.closest('[data-href]');
      if (fileBtn && fileBtn.classList.contains('code-file-btn')) {
        navigateHash(fileBtn.dataset.href);
        return;
      }
    });

    // Use a dedicated capture listener for all download buttons (source, project, resources).
    els.main.addEventListener('click', (event) => {
      const downloadBtn = event.target.closest('[data-download]');
      if (downloadBtn) downloadResource(downloadBtn);
    });

    // search interactions
    els.searchInput.addEventListener('input', () => {
      clearTimeout(searchTimer);
      const value = els.searchInput.value;
      searchTimer = setTimeout(() => runSearch(value), 90);
    });
    els.searchDialog.addEventListener('click', (event) => {
      if (event.target === els.searchDialog) closeSearch();
      const typeBtn = event.target.closest('[data-search-type]');
      if (typeBtn) {
        state.searchType = typeBtn.dataset.searchType;
        updateSearchFilterActive();
        runSearch(els.searchInput.value);
        els.searchInput.focus();
        return;
      }
      const suggestion = event.target.closest('[data-search-suggest]');
      if (suggestion) {
        els.searchInput.value = suggestion.dataset.searchSuggest;
        runSearch(els.searchInput.value);
        els.searchInput.focus();
        return;
      }
      const result = event.target.closest('.search-result');
      if (result) openSearchResult(Number(result.dataset.index));
    });
    els.searchResults.addEventListener('mousemove', (event) => {
      const result = event.target.closest('.search-result');
      if (!result) return;
      const index = Number(result.dataset.index);
      if (index !== state.searchActive) setSearchActive(index);
    });
    els.searchDialog.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') { event.preventDefault(); closeSearch(); }
      else if (event.key === 'ArrowDown') { event.preventDefault(); setSearchActive(state.searchActive + 1); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); setSearchActive(state.searchActive - 1); }
      else if (event.key === 'Enter') {
        if (state.searchResults.length && document.activeElement === els.searchInput) {
          event.preventDefault();
          openSearchResult(state.searchActive);
        }
      }
    });

    document.addEventListener('keydown', (event) => {
      const target = event.target;
      const editing = target instanceof HTMLElement && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable);
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        if (!state.vault) return;
        event.preventDefault();
        if (els.searchDialog.open) els.searchInput.focus();
        else openSearch();
        return;
      }
      if (event.key === '/' && !editing && state.vault && !els.searchDialog.open) {
        event.preventDefault();
        openSearch();
        return;
      }
      if (event.key === 'Escape' && els.sidebar.classList.contains('is-open')) closeSidebar();
    });
  }

  function startIdleWatch() {
    setInterval(() => {
      if (state.vault && Date.now() - state.lastActivity > IDLE_MS) lockApp('idle');
    }, 15000);
  }

  function init() {
    if (!els.lockScreen || !els.appShell) return;
    bindEvents();
    startIdleWatch();
    if (window.matchMedia('(pointer:fine)').matches) els.passphrase.focus();
    if (!window.crypto || !window.crypto.subtle) {
      setLockError('当前页面不是安全上下文，浏览器没有提供解密 API。请使用 HTTPS 或 localhost 打开。');
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

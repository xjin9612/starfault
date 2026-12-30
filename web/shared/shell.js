/* 共用外殼工具（StrataUI）：跳脫與圖示、語言色票、靜態文案、資料快取、主題切換、搜尋（切分、比對、高亮、下拉）、捲回清單開頭與複製。 */
(() => {
  'use strict';

  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const ICON = {
    search: '<svg class="icon" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="7" cy="7" r="4.8"/><path d="M10.7 10.7 14 14" stroke-linecap="round"/></svg>',
    sun: '<svg class="icon" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><circle cx="8" cy="8" r="3"/><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M12.6 3.4l-1.1 1.1M4.5 11.5l-1.1 1.1"/></svg>',
    moon: '<svg class="icon" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" aria-hidden="true"><path d="M12.8 9.8A5.2 5.2 0 1 1 6.2 3.2a4.3 4.3 0 0 0 6.6 6.6Z"/></svg>',
    auto: '<svg class="icon" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="8" cy="8" r="5.5"/><path d="M8 2.5a5.5 5.5 0 0 1 0 11Z" fill="currentColor" stroke="none"/></svg>',
    back: '<svg class="icon" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 3.5 5.5 8 10 12.5"/></svg>',
    ext: '<svg class="icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6.5 3.5H3.5v9h9v-3M9.5 3.5h3v3M8 8l4.5-4.5"/></svg>',
    x: '<svg class="icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M4.5 4.5 11.5 11.5M11.5 4.5 4.5 11.5"/></svg>',
    copy: '<svg class="icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M10.5 5.5v-2A1.5 1.5 0 0 0 9 2H3.5A1.5 1.5 0 0 0 2 3.5V9a1.5 1.5 0 0 0 1.5 1.5h2"/></svg>',
    check: '<svg class="icon" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.2 8.5 6.5 11.8 12.8 4.6"/></svg>',
  };

  // GitHub 常用語言色票（供各站顯示語言圓點）
  const LANG_COLORS = {
    python: '#3572a5',
    typescript: '#3178c6',
    javascript: '#f1e05a',
    java: '#b07219',
    go: '#00add8',
    rust: '#dea584',
    shell: '#89e051',
    bash: '#89e051',
    c: '#555555',
    'c++': '#f34b7d',
    'c#': '#178600',
    html: '#e34c26',
    css: '#563d7c',
    swift: '#f05138',
    kotlin: '#a97bff',
    ruby: '#701516',
    php: '#4f5d95',
    vue: '#41b883',
    svelte: '#ff3e00',
    zig: '#ec915c',
    dart: '#00b4ab',
    scala: '#c22d40',
    elixir: '#6e4a7e',
    lua: '#000080',
    r: '#198ce7',
    'jupyter notebook': '#da5b0b',
    dockerfile: '#384d54',
    hcl: '#844fba',
    nix: '#7e7eff',
    powershell: '#012456',
  };
  const langColor = name => LANG_COLORS[String(name || '').toLowerCase()] || 'var(--muted)';

  function applyStaticText(t, root = document) {
    root.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
    root.querySelectorAll('[data-i18n-placeholder]').forEach(el => { el.placeholder = t(el.dataset.i18nPlaceholder); });
    root.querySelectorAll('[data-i18n-aria]').forEach(el => { el.setAttribute('aria-label', t(el.dataset.i18nAria)); });
    root.querySelectorAll('[data-i18n-title]').forEach(el => { el.title = t(el.dataset.i18nTitle); });
  }

  /* 資料快取：支援 TTL 與跨日恢復前景時自動失效，讀取失敗立即移除失敗項目以利重試。 */
  function createDataCache({ base, ttlMs = 15 * 60 * 1000, NotFound = null, onInvalidate = null }) {
    const map = new Map();
    const dayKey = () => new Date().toISOString().slice(0, 10);
    let lastDay = dayKey();

    function get(name) {
      const hit = map.get(name);
      if (hit && Date.now() - hit.at < ttlMs) return hit.promise;
      // data/*.json 的網址沒有版本參數，要向伺服器確認，不能直接用 HTTP 快取裡的舊版
      const promise = fetch(`${base}${name}.json`, { cache: 'no-cache' }).then(r => {
        if (NotFound && r.status === 404) throw new NotFound(name);
        if (!r.ok) throw new Error(`${name}: ${r.status}`);
        return r.json();
      }).catch(e => {
        if (map.get(name)?.promise === promise) map.delete(name);
        throw e;
      });
      map.set(name, { promise, at: Date.now() });
      return promise;
    }

    function invalidate() {
      map.clear();
      if (onInvalidate) onInvalidate();
    }

    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState !== 'visible') return;
      const today = dayKey();
      if (today !== lastDay) {
        lastDay = today;
        invalidate();
      }
    });

    return {
      get,
      invalidate,
      delete: name => map.delete(name),
      has: name => map.has(name),
    };
  }

  /* 主題切換：auto -> light -> dark */
  function initTheme({ storageKey, btn, t, liveEl, icons = ICON, themes = ['auto', 'light', 'dark'] }) {
    let theme = 'auto';
    try {
      const saved = localStorage.getItem(storageKey);
      if (themes.includes(saved)) theme = saved;
    } catch (e) {}

    function apply() {
      if (theme === 'auto') document.documentElement.removeAttribute('data-theme');
      else document.documentElement.setAttribute('data-theme', theme);
      const name = t('theme.' + theme);
      btn.innerHTML = (icons[theme] || ICON[theme]) + `<span class="sr">${esc(t('theme.label', { name }))}</span>`;
      btn.title = t('theme.title', { name });
    }

    btn.addEventListener('click', () => {
      document.documentElement.classList.add('no-transition');
      requestAnimationFrame(() => requestAnimationFrame(() => document.documentElement.classList.remove('no-transition')));
      theme = themes[(themes.indexOf(theme) + 1) % themes.length];
      try {
        if (theme === 'auto') localStorage.removeItem(storageKey);
        else localStorage.setItem(storageKey, theme);
      } catch (e) {}
      apply();
      if (liveEl) liveEl.textContent = t('theme.label', { name: t('theme.' + theme) });
    });

    apply();
    return { apply, get: () => theme };
  }

  function splitTerms(raw) {
    const seen = new Set();
    const out = [];
    for (const part of String(raw || '').trim().toLowerCase().split(/\s+/)) {
      const cleaned = part.replace(/^#/, '');
      if (cleaned && !seen.has(cleaned)) {
        seen.add(cleaned);
        out.push(cleaned);
      }
    }
    return out;
  }

  const isCjk = s => /[\u3400-\u9fff\uf900-\ufaff]/u.test(String(s || ''));

  function escapeRe(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function findTerm(text, term) {
    const terms = Array.isArray(term) ? term.filter(Boolean) : (term ? [term] : []);
    if (!terms.length) return null;
    const pat = terms.map(escapeRe).join('|');
    return new RegExp(pat, 'iu').exec(String(text || ''));
  }

  /* 在原字串上用正規表示式比對；不拿 toLowerCase 後的位置切原字串，轉小寫會改變部分字元的長度 */
  function markText(text, term) {
    const src = String(text || '');
    const terms = Array.isArray(term) ? term.filter(Boolean) : (term ? [term] : []);
    if (!terms.length) return esc(src);
    // 長詞優先比對，避免短前綴先吃掉長詞
    const sorted = [...terms].sort((a, b) => b.length - a.length);
    const re = new RegExp(sorted.map(escapeRe).join('|'), 'giu');
    let out = '', last = 0, m;
    while ((m = re.exec(src))) {
      if (!m[0]) break;
      out += esc(src.slice(last, m.index)) + '<mark>' + esc(m[0]) + '</mark>';
      last = m.index + m[0].length;
    }
    return out + esc(src.slice(last));
  }

  /* i 落在代理對中間時退到前一格：emoji 是兩個 UTF-16 單位，切開會顯示成 �。 */
  function charStart(text, i) {
    const code = text.charCodeAt(i);
    return i > 0 && code >= 0xDC00 && code <= 0xDFFF ? i - 1 : i;
  }

  function snippet(text, term, radius = 24, length = 90) {
    const src = String(text || '');
    const m = findTerm(src, term);
    const start = charStart(src, Math.max(0, (m?.index ?? 0) - radius));
    return (start > 0 ? '…' : '') + markText(src.slice(start, charStart(src, start + length)), term);
  }

  /* 輸入法組字中的按鍵：Enter 是確認選字，不是送出。
   * compositionend 可能先於 keydown 觸發，這時 isComposing 是 false，keyCode 仍是 229。
   * https://developer.mozilla.org/en-US/docs/Web/API/Element/keydown_event#keydown_events_with_ime */
  function isImeKey(e) {
    return e.isComposing || e.keyCode === 229;
  }

  /* 搜尋下拉控制器：共用焦點管理、手動重試、清除按鈕、鍵盤導覽與新分頁連結 */
  function createSearch({
    root,
    input,
    panel,
    listEl,
    footEl,
    clearBtn = null,
    kbdEl = null,
    loadIndex,
    getState,
    resetIndex,
    search,
    renderItem,
    renderFooter,
    openHref,
    t,
    liveEl = null,
    maxResults = 10,
  }) {
    let results = [];
    let active = -1;
    let dismissed = false;

    function syncClear() {
      const hasVal = !!input.value;
      if (clearBtn) clearBtn.hidden = !hasVal;
      if (kbdEl) kbdEl.hidden = hasVal;
    }

    function openPanel() {
      panel.hidden = false;
      input.setAttribute('aria-expanded', 'true');
    }

    function close() {
      panel.hidden = true;
      input.setAttribute('aria-expanded', 'false');
      input.removeAttribute('aria-activedescendant');
      results = [];
      active = -1;
    }

    function syncActive() {
      const items = listEl.querySelectorAll('.dd-item');
      items.forEach((li, i) => li.setAttribute('aria-selected', String(i === active)));
      if (active >= 0 && items[active]) {
        const id = items[active].id;
        if (id) input.setAttribute('aria-activedescendant', id);
        items[active].scrollIntoView({ block: 'nearest' });
      } else {
        input.removeAttribute('aria-activedescendant');
      }
    }

    function selectHref(href) {
      close();
      input.value = '';
      syncClear();
      input.blur();
      openHref(href);
    }

    function update() {
      syncClear();
      const raw = input.value.trim();
      const terms = splitTerms(raw);
      if (!terms.length) { close(); return; }
      results = [];
      active = -1;
      const state = getState();
      if (state !== 'ready') {
        listEl.innerHTML = '';
        footEl.innerHTML = state === 'error'
          ? `<div class="dd-empty"><span>${esc(t('search.failed'))}</span><button type="button" class="btn" id="qRetry">${esc(t('error.retry'))}</button></div>`
          : `<div class="dd-empty">${esc(t('search.loading'))}</div>`;
        if (state === 'idle') loadIndex();
        openPanel();
        syncActive();
        return;
      }
      const matched = search(terms, raw);
      results = matched.slice(0, maxResults);
      active = results.length ? 0 : -1;
      listEl.innerHTML = results.map((item, i) => renderItem(item, i, i === active, terms)).join('');
      footEl.innerHTML = renderFooter
        ? renderFooter({ total: matched.length, shown: results.length, raw, maxResults })
        : (!results.length
          ? `<div class="dd-empty">${esc(t('search.none', { q: raw }))}</div>`
          : `<div class="dd-foot">${t(matched.length === 1 ? 'search.countOne' : 'search.count', { n: matched.length })}${matched.length > maxResults ? t('search.first', { m: maxResults }) : ''}${t('search.hint')}</div>`);
      openPanel();
      syncActive();
      if (liveEl) liveEl.textContent = results.length ? t(matched.length === 1 ? 'search.liveOne' : 'search.live', { n: matched.length }) : t('search.liveNone');
    }

    function notifyLoaded() {
      if (document.activeElement === input && !dismissed && input.value.trim()) update();
    }

    input.addEventListener('focus', () => {
      dismissed = false;
      if (getState() === 'error') resetIndex();
      if (getState() === 'idle') loadIndex();
      if (input.value.trim()) update();
    });
    input.addEventListener('input', () => { dismissed = false; update(); });
    input.addEventListener('keydown', e => {
      if (isImeKey(e)) return;
      if (e.key === 'ArrowDown' && results.length) {
        active = (active + 1) % results.length;
        syncActive();
        e.preventDefault();
      } else if (e.key === 'ArrowUp' && results.length) {
        active = (active - 1 + results.length) % results.length;
        syncActive();
        e.preventDefault();
      } else if (e.key === 'Enter' && active >= 0) {
        const li = listEl.children[active];
        const href = li?.querySelector('.dd-link')?.getAttribute('href') || li?.dataset.href;
        if (href) { selectHref(href); e.preventDefault(); }
      } else if (e.key === 'Escape') {
        dismissed = true;
        if (!panel.hidden) close();
        else { input.value = ''; syncClear(); input.blur(); }
      }
    });

    if (clearBtn) {
      clearBtn.addEventListener('mousedown', e => e.preventDefault());
      clearBtn.addEventListener('click', () => {
        input.value = '';
        syncClear();
        close();
        input.focus();
      });
    }

    // 保留 Ctrl/Cmd/Shift/中鍵點擊 .dd-link 開新分頁；左鍵直接切換路由並關閉選單
    panel.addEventListener('mousedown', e => {
      if (e.target.closest('#qRetry')) { e.preventDefault(); return; }
      const li = e.target.closest('.dd-item');
      if (li && e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey) {
        e.preventDefault();
      }
    });
    panel.addEventListener('click', e => {
      if (e.target.closest('#qRetry')) {
        resetIndex();
        loadIndex();
        update();
        input.focus();
        return;
      }
      const li = e.target.closest('.dd-item');
      if (!li) return;
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      const href = li.querySelector('.dd-link')?.getAttribute('href') || li.dataset.href;
      if (href) { e.preventDefault(); selectHref(href); }
    });
    listEl.addEventListener('mousemove', e => {
      const li = e.target.closest('.dd-item');
      if (li) {
        const next = [...listEl.children].indexOf(li);
        if (next >= 0 && next !== active) { active = next; syncActive(); }
      }
    });
    document.addEventListener('mousedown', e => { if (!root.contains(e.target)) close(); });
    root.addEventListener('focusout', e => { if (!root.contains(e.relatedTarget)) close(); });
    document.addEventListener('keydown', e => {
      if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) && !document.activeElement.isContentEditable) {
        e.preventDefault();
        input.focus();
      }
    });

    syncClear();
    return { update, close, notifyLoaded, syncClear };
  }

  /* 捲回清單開頭：吸頂中暫時切回 static 量取原始版面位置，還沒捲過就不動 */
  function scrollToListTop(selector = '#filters') {
    const f = document.querySelector(selector);
    if (!f) return;
    f.style.position = 'static';
    const tabsH = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--tabs-h')) || 0;
    const y = f.getBoundingClientRect().top + window.scrollY - tabsH;
    f.style.position = '';
    if (window.scrollY > y) window.scrollTo(0, y);
  }

  /* 回傳是否複製成功；Clipboard API 不可用或被拒時改用 execCommand */
  async function copyText(text) {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (e) {}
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
    } catch (e) {
      return false;
    }
  }

  window.StrataUI = {
    esc,
    ICON,
    LANG_COLORS,
    langColor,
    applyStaticText,
    createDataCache,
    initTheme,
    splitTerms,
    isCjk,
    findTerm,
    markText,
    snippet,
    createSearch,
    isImeKey,
    scrollToListTop,
    copyText,
  };
})();

/* starfault dashboard。純 HTML/CSS/JS，不需要建置。
 * 資料格式見 docs/DEVELOPMENT.md「網站資料」；介面文字在 i18n.js，共用外殼在 shared/shell.js。 */
'use strict';

const UI = window.StrataUI;
const DATA_BASE = 'data/';
const SKELETON_DELAY = 150;
const RECENT_DAYS = 7;
const SECTION_MAX = 5;
const MAX_RESULTS = 8;
const PAGE_SIZE = 100;
const AUTO_LOAD_MAX = PAGE_SIZE * 4;
const DETAIL_ROWS_SHOWN = 10;
// 資料超過幾小時算停更。GitHub 會丟棄多數排程，正常的更新間隔可達 10 小時。
const STALE = { cve: 12, kev: 12 };
const EPSS_STALE_DAYS = 2;

// 語言由產生器依 site.locale 寫入的 <html lang> 決定
const LOCALE = document.documentElement.lang.toLowerCase().startsWith('en') ? 'en' : 'zh-TW';
const DICT = window.I18N[LOCALE];
const t = (key, vars = {}) => (DICT[key] ?? key).replace(/\{(\w+)\}/g, (_, n) => (vars[n] ?? ''));
document.documentElement.lang = t('html.lang');

class NotFound extends Error {}
const CACHE_MS = 10 * 60000;
const dataCache = UI.createDataCache({
  base: DATA_BASE,
  ttlMs: CACHE_MS,
  NotFound,
  onInvalidate: () => {
    resetIndex();
    // 過期請求的回應會被忽略，開著的搜尋面板要主動重查。
    if (!$('#qPanel').hidden) searchCtrl?.notifyLoaded();
    if (currentRoute?.name === 'today') {
      // UTC 換日會先觸發共用快取失效，同時跨過網站午夜時只更新一次。
      if (META) TODAY = siteDay(META.timezone);
      render('update');
    }
  },
});
function getData(path) {
  return dataCache.get(path.split('/').map(encodeURIComponent).join('/'));
}
const optionalData = name => getData(name).catch(() => null);
// 搜尋索引沿用清單的快取期限，即使第一次搜尋距離載入已有一段時間。
const loadedAt = new WeakMap();
function loadBase(read = getData) {
  const started = Date.now();
  const list = async name => {
    const data = await read(name);
    if (data && !loadedAt.has(data)) loadedAt.set(data, started);
    return data;
  };
  return Promise.all([getData('meta'), list('cves'), list('kev')]);
}

const $ = (s, r = document) => r.querySelector(s);
// 載入期間使用者改去搜尋時，不移動焦點，也不把搜尋框捲出畫面。
const searching = () => $('.search').contains(document.activeElement);
const focusView = el => { if (!searching()) el?.focus({ preventScroll: true }); };
const inView = el => { const r = el.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight; };
const restoreScroll = y => { if (!searching()) window.scrollTo(0, y); };
const fmt = n => Number(n).toLocaleString('en-US');
const esc = UI.esc;
const DAY = 86400000;
const toMs = d => Date.UTC(+d.slice(0, 4), +d.slice(5, 7) - 1, +d.slice(8, 10));
const addDays = (d, n) => new Date(toMs(d) + n * DAY).toISOString().slice(0, 10);
const daysFrom = (a, b) => Math.round((toMs(b) - toMs(a)) / DAY);
const cveHref = id => '#/cve/' + encodeURIComponent(id);
const sep = () => t('summary.sep');
function tzParts(ms, tz) {
  return Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
    .formatToParts(new Date(ms)).map(x => [x.type, x.value]));
}
const fmtTime = (iso, tz) => { const p = tzParts(Date.parse(iso), tz); return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}`; };
// 來源從未成功讀取時沒有時間
const fmtAt = (iso, tz) => iso ? fmtTime(iso, tz) : '—';
// TODAY 依瀏覽器時鐘換算成網站時區的日期，跨過午夜後不必等網站重新產生
let TODAY = null;
const siteDay = tz => { const p = tzParts(Date.now(), tz); return `${p.year}-${p.month}-${p.day}`; };
const pctText = s => s == null ? '' : s < 0.001 ? '<0.1%' : (s * 100).toFixed(s >= 0.1 ? 1 : 2).replace(/\.?0+$/, '') + '%';
const short = d => d.slice(5);
// 百分位無條件捨去到小數一位，0.99999 才不會顯示成 100.0
const pctile = p => (Math.floor(p * 1000) / 10).toFixed(1);

const ICON = {
  back: '<svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 12H5M12 19l-7-7 7-7"/></svg>',
  warn: '<svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 2 20h20z"/><path d="M12 10v4M12 17.5v.01"/></svg>',
  auto: '<svg class="icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor" stroke="none"/></svg>',
  light: '<svg class="icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
  gear: '<svg class="icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/></svg>',
  ext: '<svg class="icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
  dark: '<svg class="icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><path d="M20.5 14.5A8.5 8.5 0 1 1 9.5 3.5a7 7 0 0 0 11 11z"/></svg>'
};

let META = null;
const TR = () => !!META?.translation;
const titleOf = r => (TR() && r.title_tr) || r.title;
// 顯示原文（英文）時標上 lang，螢幕閱讀器才會用正確的發音
const titleHtml = r => (TR() && r.title_tr) ? esc(r.title_tr) : `<span lang="en">${esc(r.title)}</span>`;

const SEVS = ['critical', 'high', 'medium', 'low', 'none'];
function sevHtml(cvss, withScore = true) {
  const sev = cvss?.sev || 'none';
  if (sev === 'none') return `<span class="sev none" title="${esc(t('sev.noneTitle'))}">${t('sev.none')}</span>`;
  return `<span class="sev ${esc(sev)}" title="${esc(t('sev.title', { v: cvss.version, src: t('src.' + (cvss.source || 'vendor')) }))}">${withScore ? `<b>${cvss.score.toFixed(1)}</b>` : ''}${t('sev.' + sev)}<span class="sr">${esc(t('sev.sr', { score: cvss.score.toFixed(1), sev: t('sev.' + sev) }))}</span></span>`;
}
function epssHtml(e) {
  if (!e) return `<span class="epss none">${t('epss.none')}</span>`;
  const w = Math.max(2, Math.round(e.s * 100));
  return `<span class="epss" title="${esc(t('epss.title', { p: pctile(e.p), date: e.date }))}"><span aria-hidden="true">EPSS</span><span class="meter" aria-hidden="true"><i style="width:${w}%"></i></span><b aria-hidden="true">${esc(pctText(e.s))}</b><span class="sr">${esc(t('epss.sr', { s: pctText(e.s), p: pctile(e.p) }))}</span></span>`;
}
function flagsHtml(r) {
  const k = r.kev;
  if (!k) return '';
  return [`<span class="flag kev" title="${esc(t('flag.kevTitle', { date: k.added }))}">KEV</span>`,
    k.ransomware ? `<span class="flag ransom" title="${esc(t('flag.ransomTitle'))}">${t('flag.ransom')}</span>` : '',
    k.triage ? `<span class="flag triage" title="${esc(t('flag.triageTitle'))}">${t('flag.triage')}</span>` : ''].join('');
}
function dueHtml(due) {
  const n = daysFrom(TODAY, due);
  if (n < 0) return `<span class="${n < -30 ? 'past-old' : 'past'}">${esc(t('due.past', { date: due }))}</span>`;
  if (n === 0) return `<span class="due-soon">${esc(t('due.today', { date: due }))}</span>`;
  return `<span class="${n <= 3 ? 'due-soon' : ''}">${esc(t(n === 1 ? 'due.leftOne' : 'due.left', { date: due, n }))}</span>`;
}

// KEV 清單的項目攤平成和 cves.json 一樣的形狀
const fromKev = k => ({ id: k.id, title: k.title, title_tr: k.title_tr, vendor: k.vendor, product: k.product, products: k.products, cvss: k.cvss, epss: k.epss,
  kev: { added: k.added, due: k.due, ransomware: k.ransomware, triage: k.triage } });
const lastEvent = r => [r.published, r.kev?.added, r.epss_event, r.epss_cross, r.cvss_cross].filter(Boolean).sort().pop() || '';
const recentEpss = (r, since) => !r.epss_observed && r.epss_cross && r.epss_cross >= since;
// Critical 規則的起算日：發布日與 cvss_cross 較晚的一天。
const criticalSince = r => [r.published, r.cvss_cross].filter(Boolean).sort().pop() || '';

/* ===== 我的技術棧 =====
 * 清單與開關只存在這個瀏覽器的 localStorage，不寫進網址、不送出。
 * 比對規則同 src/starfault/watchlist.py；測試案例在 tests/fixtures/stack_match.json。 */
const STACK_KEY = 'starfault-stack', STACK_ONLY_KEY = 'starfault-stack-only', STACK_DRAFT_KEY = 'starfault-stack-draft';
const words = s => String(s ?? '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim().split(' ').filter(Boolean);
const hasWords = (ws, term) => ws.some((_, i) => term.every((w, j) => ws[i + j] === w));
function parseStack(text) {
  return String(text).split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#')).map(label => {
    const m = label.match(/^([^:：]*)[:：](.*)$/);
    const term = words(m ? m[2] : label), vendor = m ? words(m[1]) : [];
    return { label, term, vendor, bad: !term.length };
  });
}
const pairWords = new WeakMap();
function stackMatch(rule, r) {
  let pw = pairWords.get(r);
  if (!pw) pairWords.set(r, pw = [[r.vendor, r.product], ...(r.products || [])].map(([v, p]) => [words(v), words(p)]));
  return pw.some(([v, p]) => hasWords(p, rule.term) && (!rule.vendor.length || hasWords(v, rule.vendor)));
}
let stackText = '', stackOnly = false;
try { stackText = localStorage.getItem(STACK_KEY) || ''; stackOnly = localStorage.getItem(STACK_ONLY_KEY) === '1'; } catch (e) {}
let stackRules = parseStack(stackText).filter(x => !x.bad);
const stackOn = () => stackOnly && stackRules.length > 0;
const stackHits = r => stackRules.filter(rule => stackMatch(rule, r)).map(rule => rule.label);
// 未指定的欄位沿用其他分頁最後儲存的值。首次儲存有效清單時開啟篩選。
function saveStack({ text, only, restore }) {
  const setScope = on => on ? localStorage.setItem(STACK_ONLY_KEY, '1') : localStorage.removeItem(STACK_ONLY_KEY);
  let previous, rules, mine, changedScope = false;
  try {
    previous = {
      saved: localStorage.getItem(STACK_KEY) || '',
      only: localStorage.getItem(STACK_ONLY_KEY) === '1',
    };
    if (restore) {
      const source = previous.saved ? previous : restore;
      text = source.saved;
      only = source.only;
    }
    text ??= previous.saved;
    only ??= previous.only || !parseStack(previous.saved).some(rule => !rule.bad);
    rules = parseStack(text).filter(x => !x.bad);
    mine = only && rules.length > 0;
    if (mine !== previous.only) {
      setScope(mine);
      changedScope = true;
    }
    if (text !== previous.saved) {
      text.trim() ? localStorage.setItem(STACK_KEY, text) : localStorage.removeItem(STACK_KEY);
    }
  } catch {
    if (changedScope) { try { setScope(previous.only); } catch {} }
    let status = $('#stackStatus') || $('#stackScopeStatus');
    if (!status) {
      status = document.createElement('div');
      status.id = 'stackScopeStatus';
      status.className = 'stack-banner';
      status.setAttribute('role', 'status');
      $('#subnav').append(status);
    }
    status.textContent = t('stack.saveFailed');
    measureSticky();
    return false;
  }
  stackText = text;
  stackRules = rules;
  stackOnly = mine;
  if (currentRoute) { setCounts(myItems()); renderTabs(currentRoute, META); }
  return previous;
}
function stackChipHtml(r) {
  const hits = stackRules.length ? stackHits(r) : [];
  return hits.length ? `<span class="flag stack"><span class="sr">${esc(t('stack.hit'))}</span>${esc(hits.join(sep()))}</span>` : '';
}
function renderStackTools(route) {
  $('#stackScopeStatus')?.remove();
  const scope = stackRules.length && ['today', 'cves', 'kev'].includes(route.name)
    ? `<div class="seg" role="group" aria-label="${t('stack.scope')}">${['all', 'mine'].map(v =>
      `<button type="button" data-stack-scope="${v}" aria-pressed="${(v === 'mine') === stackOn()}">${t('stack.scope.' + v)}</button>`).join('')}</div>`
    : '';
  const cur = route.name === 'stack' ? ' aria-current="page"' : '';
  $('#stackTools').innerHTML = `${scope}<a class="btn stack-edit" href="#/stack"${cur}>${ICON.gear}<span>${t(stackRules.length ? 'stack.editBtn' : 'stack.setupBtn')}</span></a>`;
}
const stackEmptyHtml = () => emptyHtml('filter', t('stack.emptyTitle'), t('stack.emptyText'), `<button type="button" class="btn" data-stack-off>${t('stack.showAll')}</button>`);

function rowHtml(r, focus = 'all', heading = 'h2') {
  const meta = [], chip = stackChipHtml(r);
  if (r.published && focus !== 'kev') meta.push(esc(t('row.published', { date: r.published })));
  if (r.kev) { meta.push(esc(t('row.kevAdded', { date: r.kev.added }))); meta.push(dueHtml(r.kev.due)); }
  if (r.epss_cross && focus !== 'kev') meta.push(esc(t(r.epss_observed ? 'row.epssObserved' : 'row.epssCross', { date: r.epss_cross, th: pctText(META.thresholds.epss) })));
  if (r.cvss_cross && focus !== 'kev') meta.push(esc(t('row.cvssCross', { date: r.cvss_cross, th: META.thresholds.cvss.toFixed(1) })));
  return `<li><article class="row">
    <div class="r-top">${sevHtml(r.cvss)}${epssHtml(r.epss)}${r.kev || chip ? `<span class="r-flags">${flagsHtml(r)}${chip}</span>` : ''}</div>
    <${heading} class="r-title"><a href="${cveHref(r.id)}">${titleHtml(r)}</a></${heading}>
    <div class="r-sub"><span class="cve-id">${esc(r.id)}</span> · ${esc(r.vendor)} · ${esc(r.product)}</div>
    ${meta.length ? `<div class="r-meta">${meta.map(m => `<span>${m}</span>`).join('')}</div>` : ''}
  </article></li>`;
}

function emptyHtml(kind, title, text, action = '', pageTitle = false) {
  const G = ['#fed7aa', '#fb923c', '#ea580c', '#9a3412'];
  // 插圖：error 是錯開的地層（斷層）；其他是平整的地層，上方一顆星
  const layers = (dx, dy) => G.map((c, i) => `<path d="M${dx} ${50 + i * 8 + dy} L${dx + 58} ${48 + i * 8 + dy} L${dx + 58} ${56 + i * 8 + dy} L${dx} ${58 + i * 8 + dy} Z" fill="${c}"/>`).join('');
  const art = kind === 'error'
    ? layers(0, 0) + layers(62, -10) + '<path d="M60 30 L57 52 L63 60 L59 80" stroke="#fef3c7" stroke-width="2" fill="none"/>'
    : `<path d="M0 54 L120 50 L120 80 L0 80 Z" fill="${G[1]}"/><path d="M0 62 L120 58 L120 80 L0 80 Z" fill="${G[2]}"/><path d="M0 70 L120 67 L120 80 L0 80 Z" fill="${G[3]}"/>`
      + '<polygon points="96,10 98.6,17 106,17.4 100.2,22 102.2,29.2 96,25 89.8,29.2 91.8,22 86,17.4 93.4,17" fill="#fdba74"/>';
  return `<div class="empty" role="status">
    <svg width="120" height="80" viewBox="0 0 120 80" aria-hidden="true"><rect width="120" height="80" rx="10" fill="#0f172a"/>${art}</svg>
    ${pageTitle ? `<h1 tabindex="-1">${title}</h1>` : `<h2>${title}</h2>`}<p>${text}</p>${action}</div>`;
}
const blockHeadHtml = (hid, title, desc = '') => `<div class="block-head"><div><h2${hid ? ` id="${hid}"` : ''}>${title}</h2>${desc ? `<p>${desc}</p>` : ''}</div></div>`;
const errorHtml = () => emptyHtml('error', t('error.title'), t('error.text'), `<button type="button" class="btn" data-retry>${t('error.retry')}</button>`, true);
const retryHtml = () => `<div class="block-head"><p data-retry-message>${t('error.partial')}</p><button type="button" class="btn" data-retry>${t('error.retry')}</button></div>`;
const unavailable = title => `<section class="block sec">${blockHeadHtml('', esc(title))}${retryHtml()}</section>`;

const skRows = n => `<ol class="rows" aria-hidden="true">${Array.from({ length: n }, () => `<li><div class="row sk-card">
  <span class="sk w50 h24"></span><span class="sk w70"></span><span class="sk w30"></span></div></li>`).join('')}</ol>`;
const skKpis = `<div class="kpis" aria-hidden="true">${'<div class="kpi"><span class="sk w50"></span><span class="sk h24 w30"></span></div>'.repeat(4)}</div>`;
function skeletonHtml(route) {
  if (route.name === 'cve') return `<div class="head sk-article" aria-hidden="true"><span class="sk h28 w50"></span><span class="sk w70"></span><span class="sk w90"></span><span class="sk w90"></span></div>`;
  if (route.name === 'today') return `<div class="today-top" aria-hidden="true"><div class="head"><span class="sk h28 w30"></span></div>${skKpis}</div>${skRows(5)}`;
  return `${skKpis}<div class="sk-gap"></div>${skRows(5)}`;
}

if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
// history.state 存 { id, from }；捲動位置與點過的連結存在 entryStore[id]，並寫進 sessionStorage
const STORE_KEY = 'starfault-entries';
let entryStore = {};
try { entryStore = JSON.parse(sessionStorage.getItem(STORE_KEY) || '{}'); } catch (e) {}
const saveStore = () => { try { sessionStorage.setItem(STORE_KEY, JSON.stringify(entryStore)); } catch (e) {} };
const newId = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const entry = () => (entryStore[history.state?.id] ||= {});
let lastScrollY = 0, currentRoute = null, prevEntryId = null;

// 每個列表的篩選，依按鈕順序排列。預設值是第一個，FILTER_DEFAULTS 另外指定的除外；預設值不寫進網址
const FILTERS = {
  cves: { reason: ['all', 'kev', 'epss', 'critical'], range: ['90', '7'], sev: ['all', ...SEVS], sort: ['new', 'epss', 'cvss'] },
  kev: { range: ['7', '30', '90', 'all'], flag: ['all', 'ransomware', 'triage'], sort: ['added', 'due'] }
};
const FILTER_DEFAULTS = { kev: { range: '30' } };
const filterDefault = (name, k) => FILTER_DEFAULTS[name]?.[k] ?? FILTERS[name][k][0];
function parseRoute(hash = location.hash) {
  const raw = hash.replace(/^#\/?/, '');
  const qi = raw.indexOf('?');
  const path = qi < 0 ? raw : raw.slice(0, qi);
  const q = new URLSearchParams(qi < 0 ? '' : raw.slice(qi + 1));
  if (path.startsWith('cve/')) {
    let id; try { id = decodeURIComponent(path.slice(4)); } catch (e) { id = path.slice(4); }
    return { name: 'cve', id, hash };
  }
  if (path === 'about' || path === 'stack') return { name: path, hash };
  if (FILTERS[path]) {
    const r = { name: path, hash };
    for (const [k, vals] of Object.entries(FILTERS[path])) r[k] = vals.includes(q.get(k)) ? q.get(k) : filterDefault(path, k);
    return r;
  }
  return { name: 'today', hash };
}
function listHash(r) {
  const q = new URLSearchParams();
  for (const k of Object.keys(FILTERS[r.name])) if (r[k] !== filterDefault(r.name, k)) q.set(k, r[k]);
  const s = q.toString();
  return `#/${r.name}` + (s ? '?' + s : '');
}
function listConditions(r) {
  if (!FILTERS[r.name]) return [];
  return Object.keys(FILTERS[r.name]).filter(k => k !== 'sort' && r[k] !== filterDefault(r.name, k)).map(k => t(`f.${r.name}.${k}.${r[k]}`));
}
function routeLabel(r) {
  if (r.name === 'cve') return r.id.toUpperCase();
  const parts = listConditions(r);
  if (parts.length) return LOCALE === 'en' ? `${t('route.' + r.name)} (${parts.join(' · ')})` : `${t('route.' + r.name)}（${parts.join('・')}）`;
  return t('route.' + r.name);
}

function renderHeader(meta) {
  const p = tzParts(Date.parse(meta.generated_at), meta.timezone);
  const timeHtml = `<time datetime="${esc(meta.generated_at)}"><span class="hdr-yr">${esc(p.year)}-</span>${esc(`${p.month}-${p.day} ${p.hour}:${p.minute}`)}</time>`;
  const label = esc(t('hdr.info', { time: '\u0000' }));
  const parts = label.split('\u0000');
  $('#hdrInfo').innerHTML = `<a href="#/about"><span class="hdr-lbl">${parts[0]}</span>${timeHtml}${parts[1] ? `<span class="hdr-lbl">${parts[1]}</span>` : ''}</a>`;
}
// 詳細頁標出返回按鈕要回去的分頁，只加底色、不加 aria-current；直接開啟時返回今日
function parentTab(route) {
  if (route.name !== 'cve') return null;
  const from = history.state?.from;
  return from ? parseRoute(from.hash).name : 'today';
}
function renderTabs(route, meta) {
  renderStackTools(route);
  const cur = route.name === 'cve' ? null : route.name, parent = parentTab(route);
  const badge = { cves: meta ? META_COUNTS.cves : 0, kev: meta ? META_COUNTS.kev : 0 };
  $('#tabs').innerHTML = ['today', 'cves', 'kev'].map(k => {
    const b = badge[k] ? `<span class="badge${k === 'kev' ? ' warn' : ''}" aria-hidden="true">${fmt(badge[k])}</span><span class="sr">${esc(t('tab.badge.' + k, { n: badge[k] }))}</span>` : '';
    return `<a class="tab${k === parent ? ' is-on' : ''}" href="${k === 'today' ? '#/' : '#/' + k}"${k === cur ? ' aria-current="page"' : ''}>${t('route.' + k)}${b}</a>`;
  }).join('');
}
const META_COUNTS = { cves: 0, kev: 0 };
let baseItems = { cves: [], kev: [] };
function myItems() {
  const { cves, kev } = baseItems;
  return stackOn() ? { cves: cves?.filter(r => stackHits(r).length), kev: kev?.filter(k => stackHits(k).length) } : { cves, kev };
}
function setCounts(mine) {
  META_COUNTS.cves = mine.cves?.length;
  META_COUNTS.kev = countsFor([], mine.kev, null).kev_7d;
}

// CVE 看資料涵蓋到的時間：上游停止發檔時，讀取照樣成功。部署期間可能讀到沒有 data_at 的 meta.json
const sourceAt = (meta, k) => {
  const s = meta.sources[k];
  return s.data_at === undefined ? s.at : s.data_at;
};
function staleSources(meta) {
  const out = [];
  const hours = iso => (Date.now() - Date.parse(iso)) / 3600000;
  for (const k of ['cve', 'kev']) {
    const at = sourceAt(meta, k);
    if (!meta.sources[k].ok || !at || hours(at) > STALE[k]) out.push({ key: k, at: fmtAt(at, meta.timezone), never: !at });
  }
  const e = meta.sources.epss;
  if (!e.ok || !e.date || daysFrom(e.date, TODAY) > EPSS_STALE_DAYS) out.push({ key: 'epss', at: e.date || '—', never: !e.date });
  return out;
}
function staleHtml(meta) {
  const s = staleSources(meta);
  if (!s.length) return '';
  const line = x => esc(t('stale.' + x.key + (x.never ? 'Never' : ''), { at: '\u0000' })).replace('\u0000', `<span class="mono">${esc(x.at)}</span>`);
  return `<div class="notice" role="note">${ICON.warn}<p><b>${esc(t('stale.title'))}</b>${s.map(line).join(esc(t('stale.sep')))}${esc(t('stale.end'))}<a href="#/about">${esc(t('stale.more'))}</a></p></div>`;
}

function countsFor(cves, kev, daily) {
  const since = addDays(TODAY, -(RECENT_DAYS - 1));
  return {
    kev_7d: kev?.filter(k => k.added >= since).length,
    epss_7d: cves?.filter(r => recentEpss(r, since)).length,
    critical_7d: cves?.filter(r => r.reasons.includes('critical') && criticalSince(r) >= since).length,
    new_today: daily ? daily.days.find(d => d.date === TODAY)?.total ?? 0 : null
  };
}
function kpisHtml(meta, c) {
  const value = n => n == null ? '—' : fmt(n);
  const link = (n, href, sr) => n ? `<a class="kpi-link" href="${href}">${fmt(n)}<span class="sr">${esc(sr)}</span></a>` : value(n);
  const today = c.new_today ? `<button type="button" class="kpi-link" data-chart-today aria-describedby="kpiHint">${fmt(c.new_today)}</button>` : value(c.new_today);
  const range = `<span class="kpi-range">${esc(t('kpi.range'))}</span>`;
  return `<dl class="kpis" aria-label="${t('kpis.label')}">
    <div class="kpi"><dt>${t('kpi.kev')}${range}</dt><dd class="${c.kev_7d ? 'warn' : ''}">${link(c.kev_7d, '#/kev?range=7', t('kpi.kevLink'))}</dd></div>
    <div class="kpi"><dt>${esc(t('kpi.epss', { th: pctText(meta.thresholds.epss) }))}${range}</dt><dd class="${c.epss_7d ? 'acc' : ''}">${link(c.epss_7d, '#/cves?reason=epss&range=7', t('kpi.epssLink'))}</dd></div>
    <div class="kpi"><dt>${esc(t('kpi.critical', { th: meta.thresholds.cvss.toFixed(1) }))}${range}</dt><dd>${link(c.critical_7d, '#/cves?reason=critical&range=7', t('kpi.criticalLink'))}</dd></div>
    <div class="kpi"><dt>${t('kpi.today')}</dt><dd>${today}${c.new_today ? `<span class="kpi-hint" id="kpiHint">${esc(t('kpi.todayHint'))}</span>` : ''}</dd></div>
  </dl>`;
}
function sectionHtml(key, items, more, focus) {
  const th = { th: pctText(META.thresholds.epss), cvss: META.thresholds.cvss.toFixed(1) };
  if (!items) return unavailable(t('sec.' + key, th));
  const list = items.length
    ? `<ol class="rows">${items.slice(0, SECTION_MAX).map(r => rowHtml(r, focus, 'h3')).join('')}</ol>`
    : `<p class="inset sec-empty">${esc(t(`sec.${key}.empty`, th))}</p>`;
  const link = items.length ? `<a class="head-link" href="${more}">${esc(t('sec.more', { n: fmt(items.length) }))}</a>` : '';
  return `<section class="block clip sec" aria-labelledby="sec-${key}"><div class="block-head sec-head"><div><h2 id="sec-${key}">${esc(t(`sec.${key}`, th))}</h2><p>${esc(t(`sec.${key}.desc`, th))}</p></div>${link}</div>
    ${list}</section>`;
}
async function viewToday(route, meta, cves, kevAll) {
  const since = addDays(TODAY, -(RECENT_DAYS - 1));
  const kev = kevAll?.filter(k => k.added >= since).map(fromKev).sort((a, b) => b.kev.added.localeCompare(a.kev.added) || a.id.localeCompare(b.id));
  const epss = cves?.filter(r => recentEpss(r, since)).sort((a, b) => b.epss_cross.localeCompare(a.epss_cross) || (b.epss?.s ?? -1) - (a.epss?.s ?? -1));
  const crit = cves?.filter(r => r.reasons.includes('critical') && criticalSince(r) >= since).sort((a, b) => criticalSince(b).localeCompare(criticalSince(a)) || b.cvss.score - a.cvss.score);
  const daily = await optionalData('daily');
  const top = `<div class="today-top"><div class="head head-row"><div><h1 tabindex="-1">${t('today.title')}</h1><p class="head-desc">${esc(t('today.desc'))}</p></div><time class="head-date" datetime="${TODAY}">${TODAY}</time></div>${kpisHtml(meta, countsFor(cves, kevAll, daily))}</div>`;
  if (cves?.length === 0 && kev?.length === 0 && daily?.days.length === 0 && !stackOn()) return staleHtml(meta) + top + emptyHtml('quiet', t('empty.zero'), t('empty.zeroText'));
  const stackBanner = stackOn() && kev?.length === 0 && epss?.length === 0 && crit?.length === 0
    ? `<div class="stack-banner" role="status"><p>${esc(t('stack.todayEmpty'))}</p><button type="button" class="btn btn-sm" data-stack-off>${t('stack.showAll')}</button></div>`
    : '';
  return staleHtml(meta) + top + stackBanner + `<div class="sections">
      ${sectionHtml('kev', kev, '#/kev?range=7', 'kev')}
      ${sectionHtml('epss', epss, '#/cves?reason=epss&range=7', 'all')}
      ${sectionHtml('critical', crit, '#/cves?reason=critical&range=7', 'all')}
    </div>` + (daily ? chartPanelHtml(daily.days) : unavailable(t('chart.title')));
}

const STACK = ['critical', 'high', 'medium', 'low', 'none'];
let CHART_DAYS = [];
function chartPanelHtml(days) {
  CHART_DAYS = days;
  if (!days.length) return '';
  const legend = STACK.map(k => `<li><i class="sw c-${k}" aria-hidden="true"></i>${t('sev.' + k)}</li>`).join('');
  const total = days.reduce((s, d) => s + d.total, 0);
  const rows = [...days].reverse().map(d => `<tr><td class="mono">${d.date}</td>${STACK.map(k => `<td>${fmt(d.sev[k])}</td>`).join('')}<td>${fmt(d.total)}</td></tr>`).join('');
  const open = chartOpen();
  return `<section class="block chart-panel${open ? '' : ' closed'}" id="chartPanel" aria-labelledby="chartT">
    <div class="block-head"><div><h2 id="chartT">${t('chart.title')}</h2><p>${esc(t(stackOn() ? 'chart.descAll' : 'chart.desc', { n: fmt(total), avg: fmt(Math.round(total / days.length)) }))}</p></div>
      <div class="chart-tools"><button type="button" class="btn" id="chartTblBtn" aria-expanded="false" aria-controls="chartTable"${open ? '' : ' hidden'}>${t('chart.table')}</button><button type="button" class="btn" id="chartBtn" aria-expanded="${open}" aria-controls="chartBody">${t(open ? 'chart.collapse' : 'chart.expand')}</button></div></div>
    <div class="block-body" id="chartBody"${open ? '' : ' hidden'}>
      <div class="chart-wrap" id="chartWrap"><div class="tip" id="chartTip" role="status" hidden></div></div>
      <ul class="legend" aria-label="${t('chart.legend')}">${legend}</ul>
      <p class="chart-note">${esc(t('chart.note'))}</p>
      <div class="tbl-wrap chart-table" id="chartTable" hidden><table class="tbl">
        <thead><tr><th scope="col">${t('chart.date')}</th>${STACK.map(k => `<th scope="col">${t('sev.' + k)}</th>`).join('')}<th scope="col">${t('chart.total')}</th></tr></thead>
        <tbody>${rows}</tbody></table></div>
    </div>
  </section>`;
}
const CHART_KEY = 'starfault-chart';
function chartOpen() { try { return localStorage.getItem(CHART_KEY) === 'open'; } catch (e) { return false; } }
const chartShown = () => $('#chartBody') && !$('#chartBody').hidden;
function setChartOpen(open) {
  $('#chartBody').hidden = !open;
  $('#chartPanel').classList.toggle('closed', !open);
  const btn = $('#chartBtn');
  btn.setAttribute('aria-expanded', open);
  btn.textContent = t(open ? 'chart.collapse' : 'chart.expand');
  $('#chartTblBtn').hidden = !open;
  try { open ? localStorage.setItem(CHART_KEY, 'open') : localStorage.removeItem(CHART_KEY); } catch (err) {}
  if (open && !$('#chart')) drawChart();
}
function toggleChartTable() {
  const btn = $('#chartTblBtn'), open = btn.getAttribute('aria-expanded') !== 'true';
  $('#chartTable').hidden = !open;
  btn.setAttribute('aria-expanded', open);
  btn.textContent = t(open ? 'chart.tableHide' : 'chart.table');
}
// 刻度間距取 1、2、5 乘以 10 的次方，最多 5 條刻度
function niceStep(max) {
  const raw = Math.max(1, max) / 4, mag = 10 ** Math.floor(Math.log10(raw));
  return [1, 2, 5, 10].map(m => m * mag).find(v => v >= raw);
}
let chartSel = -1;
function drawChart() {
  const wrap = $('#chartWrap');
  if (!wrap || !CHART_DAYS.length || !chartShown()) return;
  const days = CHART_DAYS;
  const W = wrap.clientWidth, H = matchMedia('(max-width: 720px)').matches ? 140 : 160;
  const max = Math.max(...days.map(d => d.total));
  const step = Math.max(10, niceStep(max));
  const top = Math.max(step, Math.ceil(max / step) * step);
  const padL = 12 + 8 * fmt(top).length, padB = 22, padT = 6;
  const cw = (W - padL) / days.length;
  const bw = Math.max(3, Math.min(22, cw - 3));
  const y = v => padT + (H - padT - padB) * (1 - v / top);
  let g = '';
  for (let v = 0; v <= top; v += step) g += `<line class="grid-line" x1="${padL}" x2="${W}" y1="${y(v)}" y2="${y(v)}"/><text class="axis" x="${padL - 6}" y="${y(v) + 4}" text-anchor="end">${fmt(v)}</text>`;
  const narrow = W < 480, mid = Math.floor((days.length - 1) / 2);
  const labelEvery = cw < 18 ? 7 : cw < 30 ? 3 : 1;
  const labeled = i => narrow ? i === 0 || i === mid || i === days.length - 1 : (days.length - 1 - i) % labelEvery === 0;
  const bars = days.map((d, i) => {
    const x = padL + i * cw + (cw - bw) / 2;
    let acc = 0, segs = '';
    STACK.forEach((k, si) => {
      const v = d.sev[k];
      if (!v) return;
      const y0 = y(acc), y1 = y(acc + v);
      // 只有最上面一段加 2px 圓角
      segs += `<rect class="c-${k}" x="${x}" y="${y1}" width="${bw}" height="${Math.max(0, y0 - y1)}"${si === STACK.length - 1 || STACK.slice(si + 1).every(n => !d.sev[n]) ? ' rx="2"' : ''}/>`;
      acc += v;
    });
    const lab = labeled(i) ? `<text class="axis" x="${x + bw / 2}" y="${H - 6}" text-anchor="middle">${short(d.date)}</text>` : '';
    return `<g class="bar${i === chartSel ? ' on' : ''}" data-i="${i}">${segs}<rect class="hit" x="${padL + i * cw}" y="${padT}" width="${cw}" height="${H - padT - padB}"/>${lab}</g>`;
  }).join('');
  const svg = `<svg class="chart" id="chart" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" tabindex="0" role="img" aria-label="${esc(t('chart.aria', { n: days.length }))}" aria-describedby="chartTip">
    <defs><pattern id="hatch" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="4" height="4" fill="var(--surface)"/><rect width="2" height="4" fill="var(--chart-none)"/></pattern></defs>
    ${g}${bars}</svg>`;
  const tip = $('#chartTip');
  wrap.innerHTML = svg;
  wrap.appendChild(tip);
  wrap.onpointermove = e => { const b = e.target.closest?.('.bar'); if (b) showTip(+b.dataset.i); };
  wrap.onpointerdown = e => { const b = e.target.closest?.('.bar'); if (b) showTip(+b.dataset.i); };
  // 觸控點按後瀏覽器緊接著送出 pointerleave；觸控的提示留到圖表失去焦點才收起
  wrap.onpointerleave = e => {
    if (e.pointerType === 'touch' || document.activeElement?.id === 'chart') return;
    tip.hidden = true;
    chartSel = -1;
    wrap.querySelectorAll('.bar.on').forEach(b => b.classList.remove('on'));
  };
}
function showTip(i) {
  const wrap = $('#chartWrap'), tip = $('#chartTip');
  if (!wrap || i < 0) { if (tip) tip.hidden = true; return; }
  chartSel = i;
  wrap.querySelectorAll('.bar').forEach(b => b.classList.toggle('on', +b.dataset.i === i));
  const d = CHART_DAYS[i];
  tip.innerHTML = `<b>${d.date}${d.date === TODAY ? esc(t('chart.partial')) : ''}</b><dl>${STACK.map(k => `<dt>${t('sev.' + k)}</dt><dd>${fmt(d.sev[k])}</dd>`).join('')}<dt>${t('chart.total')}</dt><dd>${fmt(d.total)}</dd></dl>`;
  tip.hidden = false;
  const bar = wrap.querySelector(`.bar[data-i="${i}"] .hit`).getBBox();
  const left = bar.x + bar.width / 2 + 12;
  tip.style.left = Math.min(left, wrap.clientWidth - tip.offsetWidth - 4) + 'px';
  if (left + tip.offsetWidth > wrap.clientWidth) tip.style.left = Math.max(0, bar.x - tip.offsetWidth - 12) + 'px';
  tip.style.top = '8px';
}
document.addEventListener('keydown', e => {
  if (document.activeElement?.id !== 'chart') return;
  const n = CHART_DAYS.length;
  if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') { showTip(chartSel < 0 ? n - 1 : Math.max(0, Math.min(n - 1, chartSel + (e.key === 'ArrowRight' ? 1 : -1)))); e.preventDefault(); }
  else if (e.key === 'Home') { showTip(0); e.preventDefault(); }
  else if (e.key === 'End') { showTip(n - 1); e.preventDefault(); }
  else if (e.key === 'Escape') { $('#chartTip').hidden = true; }
});
document.addEventListener('focusin', e => { if (e.target.id === 'chart') showTip(chartSel < 0 ? CHART_DAYS.length - 1 : chartSel); });
document.addEventListener('focusout', e => {
  if (e.target.id !== 'chart') return;
  $('#chartTip').hidden = true;
  e.target.querySelectorAll('.bar.on').forEach(b => b.classList.remove('on'));
});

function segHtml(route, key) {
  const vals = FILTERS[route.name][key];
  const id = `f-${key}`;
  return `<div class="f-group"><span class="f-label" id="${id}">${t(`f.${route.name}.${key}`)}</span><div class="seg" role="group" aria-labelledby="${id}">${vals.map(v =>
    `<button type="button" data-f="${key}" data-v="${v}" aria-pressed="${route[key] === v}">${t(`f.${route.name}.${key}.${v}`)}</button>`).join('')}</div></div>`;
}
function filtersHtml(route, keys) {
  const cond = listConditions(route).length ? `<button type="button" class="btn btn-clear" data-clear>${t('filter.clear')}</button>` : '';
  return `<div class="f-row">${keys.map(k => segHtml(route, k)).join('')}${cond}<div class="f-right">${segHtml(route, 'sort')}</div></div>`;
}
function countHtml(route, n) {
  // 時間範圍即使是預設值也寫出來，筆數才不會被當成全部
  const conds = Object.keys(FILTERS[route.name]).filter(k => k !== 'sort' && (k === 'range' || route[k] !== filterDefault(route.name, k))).map(k => t(`f.${route.name}.${k}.${route[k]}`));
  const cond = stackOn() ? [t('stack.cond'), ...conds] : conds;
  const text = esc(t(n === 1 ? 'summaryOne' : 'summary', { cond: cond.length ? cond.join(sep()) + sep() : '', n: '\u0000' })).replace('\u0000', `<b>${fmt(n)}</b>`);
  return text + esc(sep() + t(`sort.${route.name}.${route.sort}`));
}
// 篩選列與筆數在獨立的 #filters 區塊，和上方畫成同一張卡；桌面寬度時這一塊吸頂，不能包在標題的容器裡
function headHtml({ title, desc = '', rule = '', filters = '', count = '' }) {
  const foot = filters || count;
  return `<div class="head${foot ? ' has-foot' : ''}"><h1 tabindex="-1">${title}</h1>${desc ? `<p class="head-desc">${desc}</p>` : ''}${rule}</div>`
    + (foot ? `<div class="head-foot${filters ? ' filters' : ''}"${filters ? ' id="filters"' : ''}>${filters}${count ? `<p class="head-count">${count}</p>` : ''}</div>` : '');
}
function moreListHtml(route, items, focus, label) {
  const shown = items.slice(0, entry().shown || PAGE_SIZE);
  route.more = { items, focus };
  return `<ol class="rows" aria-label="${label}">${shown.map(r => rowHtml(r, focus)).join('')}</ol>
    <div class="list-more" id="listMore">${listMoreHtml(shown.length, items.length)}</div>`;
}
const listMoreHtml = (shown, total) => shown < total
  ? `<p class="list-status">${esc(t('list.progress', { shown: fmt(shown), n: fmt(total) }))}</p><button type="button" class="btn" id="moreBtn">${esc(t('list.more', { n: fmt(total - shown) }))}</button>`
  : total > PAGE_SIZE ? `<p class="list-status">${esc(t('list.allShown', { n: fmt(total) }))}</p>` : '';

let moreIO = null;
let loadMore = null;
// 新的列接在清單後面，不重繪已顯示的列。按鈕給鍵盤與螢幕閱讀器使用：
// 瀏覽模式移動閱讀位置時不一定捲動頁面，自動載入不一定會觸發。
function watchMore(more) {
  moreIO?.disconnect();
  moreIO = null;
  const list = $('#view ol.rows'), box = $('#listMore');
  if (!list || !box) return;
  loadMore = () => {
    const from = list.children.length;
    if (from >= more.items.length) return false;
    const batch = more.items.slice(from, from + PAGE_SIZE);
    list.insertAdjacentHTML('beforeend', batch.map(r => rowHtml(r, more.focus)).join(''));
    const shown = from + batch.length;
    entry().shown = shown;
    box.innerHTML = listMoreHtml(shown, more.items.length);
    $('#live').textContent = box.querySelector('.list-status')?.textContent || '';
    return true;
  };
  if (!('IntersectionObserver' in window)) return;
  moreIO = new IntersectionObserver(records => {
    // 焦點在按鈕上時不自動載入：重建按鈕會讓焦點掉回 body
    if (!records.some(r => r.isIntersecting) || document.activeElement?.id === 'moreBtn') return;
    if (list.children.length >= AUTO_LOAD_MAX || !loadMore()) { moreIO.disconnect(); return; }
    // 接上後按鈕仍在範圍內時不會再觸發，重新觀察以取得新的初始判定
    moreIO.unobserve(box);
    moreIO.observe(box);
  }, { rootMargin: '0px 0px 400px 0px' });
  moreIO.observe(box);
}

async function viewCves(route, meta, cves) {
  if (!cves) return errorHtml();
  if (location.hash === route.hash && listHash(route) !== route.hash) history.replaceState(history.state, '', listHash(route));
  const desc = esc(t('cves.desc', { th: pctText(meta.thresholds.epss), cvss: meta.thresholds.cvss.toFixed(1) }));
  if (!cves.length) return headHtml({ title: t('cves.title'), desc }) + (stackOn() ? stackEmptyHtml() : emptyHtml('quiet', t('empty.zero'), t('empty.zeroText')));
  const since = route.range === '7' ? addDays(TODAY, -(RECENT_DAYS - 1)) : '';
  // 近 7 天依篩選的原因看對應的日期：今日頁的清單與這裡的筆數一致
  const inRange = r => {
    if (!since) return true;
    if (route.reason === 'epss') return recentEpss(r, since);
    if (route.reason === 'kev') return r.kev?.added >= since;
    if (route.reason === 'critical') return criticalSince(r) >= since;
    return lastEvent(r) >= since;
  };
  let list = cves.filter(r => (route.reason === 'all' || r.reasons.includes(route.reason)) && (route.sev === 'all' || (r.cvss?.sev || 'none') === route.sev) && inRange(r));
  const byNew = (a, b) => lastEvent(b).localeCompare(lastEvent(a)) || a.id.localeCompare(b.id);
  if (route.sort === 'epss') list.sort((a, b) => (b.epss?.s ?? -1) - (a.epss?.s ?? -1) || byNew(a, b));
  else if (route.sort === 'cvss') list.sort((a, b) => (b.cvss?.score ?? -1) - (a.cvss?.score ?? -1) || byNew(a, b));
  else list.sort(byNew);
  const body = list.length ? moreListHtml(route, list, 'all', t('cves.label'))
    : emptyHtml('filter', t('empty.none'), t('empty.noneText'), `<button type="button" class="btn" data-clear>${t('filter.clear')}</button>`);
  return headHtml({ title: t('cves.title'), desc, filters: filtersHtml(route, ['reason', 'range', 'sev']), count: countHtml(route, list.length) }) + body;
}
async function viewKev(route, meta, cves, kev) {
  if (!kev) return errorHtml();
  if (location.hash === route.hash && listHash(route) !== route.hash) history.replaceState(history.state, '', listHash(route));
  const head = { title: t('kev.title'), desc: esc(t(meta.sources.kev.version ? 'kev.desc' : 'kev.descNoVersion', { n: fmt(meta.sources.kev.count), v: meta.sources.kev.version })),
    rule: `<div class="inset rule"><b>${t('kev.dueLabel')}</b><span>${esc(t('kev.dueNote'))}</span></div>` };
  if (!kev.length) return headHtml(head) + (stackOn() ? stackEmptyHtml() : emptyHtml('quiet', t('empty.zero'), t('empty.zeroText')));
  const since = route.range === 'all' ? '' : addDays(TODAY, -(+route.range - 1));
  let list = kev.filter(k => k.added >= since && (route.flag === 'all' || (route.flag === 'ransomware' ? k.ransomware : k.triage))).map(fromKev);
  if (route.sort === 'due') {
    // 還沒到期的依期限由近到遠，過期的排在最後
    const pastLast = r => r.kev.due < TODAY ? 1 : 0;
    list.sort((a, b) => pastLast(a) - pastLast(b) || (pastLast(a) ? b.kev.due.localeCompare(a.kev.due) : a.kev.due.localeCompare(b.kev.due)) || a.id.localeCompare(b.id));
  } else list.sort((a, b) => b.kev.added.localeCompare(a.kev.added) || a.id.localeCompare(b.id));
  const body = list.length ? moreListHtml(route, list, 'kev', t('kev.label'))
    : emptyHtml('filter', t('empty.none'), t('empty.noneText'), `<button type="button" class="btn" data-clear>${t('filter.clear')}</button>`);
  return headHtml({ ...head, filters: filtersHtml(route, ['range', 'flag']), count: countHtml(route, list.length) }) + body;
}

/* ===== 頁面：CVE 詳細 ===== */
// cls：頁面上的返回按鈕用 back；固定列裡的那一份用 d-mini-back，兩者行為相同
function backHtml(cls = 'back') {
  const from = history.state?.from;
  if (from) {
    const s = LOCALE === 'en' || /^[A-Za-z0-9]/.test(from.label) ? ' ' : '';
    return `<button type="button" class="btn ${cls}" data-back>${ICON.back}<span>${esc(t('detail.back', { sep: s, label: from.label }))}</span></button>`;
  }
  return `<a class="btn ${cls}" href="#/">${ICON.back}<span>${t('detail.toToday')}</span></a>`;
}

function parseCvssChips(vector) {
  if (!vector) return '';
  const map = new Map();
  for (const part of String(vector).split('/')) {
    const [k, v] = part.split(':');
    if (k && v) map.set(k.toUpperCase(), v.toUpperCase());
  }
  const chips = [];
  for (const [metric, prefix] of [['AV', 'cvss.av.'], ['AC', 'cvss.ac.'], ['PR', 'cvss.pr.'], ['UI', 'cvss.ui.']]) {
    const val = map.get(metric);
    const key = prefix + val;
    if (val && DICT[key]) chips.push(`<li class="cvss-chip">${esc(DICT[key])}</li>`);
  }
  return chips.length ? `<ul class="cvss-chips">${chips.join('')}</ul>` : '';
}

let EPSS_HIST = null;
function sparkHtml(hist, th) {
  EPSS_HIST = hist && hist.length >= 2 ? hist : null;
  if (!EPSS_HIST) return '';
  const W = 280, H = 104, padX = 10, padT = 16, padB = 22;
  const top = Math.max(th * 1.6, ...hist.map(h => h.s)) * 1.05;
  const x = i => padX + (W - padX * 2) * i / (hist.length - 1);
  const y = v => padT + (H - padT - padB) * (1 - v / top);
  const pts = hist.map((h, i) => `${x(i).toFixed(1)},${y(h.s).toFixed(1)}`).join(' ');
  const last = hist[hist.length - 1];
  const yThr = y(th);
  const thrTextY = yThr < padT + 14 ? yThr + 13 : yThr - 5;
  return `<div class="spark-wrap" id="epssSparkWrap"><svg class="spark" id="epssSpark" viewBox="0 0 ${W} ${H}" tabindex="0" role="img" aria-label="${esc(t('detail.sparkAria', { from: hist[0].d, to: last.d, a: pctText(hist[0].s), b: pctText(last.s) }))}">
    <line class="thr" x1="${padX}" x2="${W - padX}" y1="${yThr.toFixed(1)}" y2="${yThr.toFixed(1)}"/><text class="thr-label" x="${padX + 2}" y="${thrTextY.toFixed(1)}">${esc(t('detail.sparkThr', { th: pctText(th) }))}</text>
    <polyline class="line" points="${pts}"/><circle class="end" cx="${x(hist.length - 1).toFixed(1)}" cy="${y(last.s).toFixed(1)}" r="4"/>
    <circle class="hover-dot" id="epssDot" r="4.5" hidden/>
    <text class="x-label" x="${padX}" y="${H - 4}">${short(hist[0].d)} (${esc(pctText(hist[0].s))})</text><text class="x-label" x="${W - padX}" y="${H - 4}" text-anchor="end">${short(last.d)} (${esc(pctText(last.s))})</text></svg>
    <div class="spark-tip" id="epssTip" hidden></div></div>`;
}
function bindEpssSpark() {
  const svg = $('#epssSpark'), tip = $('#epssTip'), dot = $('#epssDot');
  if (!svg || !tip || !dot || !EPSS_HIST) return;
  const hist = EPSS_HIST, n = hist.length;
  const W = 280, H = 104, padX = 10, padT = 16, padB = 22;
  const th = META?.thresholds?.epss || 0.1;
  const top = Math.max(th * 1.6, ...hist.map(h => h.s)) * 1.05;
  const x = i => padX + (W - padX * 2) * i / (n - 1);
  const y = v => padT + (H - padT - padB) * (1 - v / top);
  let cur = -1;
  const show = i => {
    cur = Math.max(0, Math.min(n - 1, i));
    const h = hist[cur];
    dot.setAttribute('cx', x(cur).toFixed(1));
    dot.setAttribute('cy', y(h.s).toFixed(1));
    dot.removeAttribute('hidden');
    tip.textContent = `${h.d} · ${pctText(h.s)}`;
    tip.hidden = false;
  };
  const hide = () => { cur = -1; dot.setAttribute('hidden', ''); tip.hidden = true; };
  const idxAt = e => {
    const r = svg.getBoundingClientRect();
    const rel = (e.clientX - r.left) / (r.width || 1);
    return Math.round(((rel * W) - padX) / (W - padX * 2) * (n - 1));
  };
  svg.onpointermove = e => show(idxAt(e));
  svg.onpointerdown = e => show(idxAt(e));
  // 觸控點按後瀏覽器緊接著送出 pointerleave；觸控的提示留到走勢圖失去焦點才收起
  svg.onpointerleave = e => { if (e.pointerType !== 'touch') hide(); };
  svg.onblur = hide;
  svg.onkeydown = e => {
    if (e.key === 'ArrowRight') show(cur < 0 ? n - 1 : cur + 1);
    else if (e.key === 'ArrowLeft') show(cur < 0 ? n - 1 : cur - 1);
    else if (e.key === 'Home') show(0);
    else if (e.key === 'End') show(n - 1);
    else if (e.key === 'Escape') hide();
    else return;
    e.preventDefault();
  };
}

const REF_PRIORITY = { patch: 0, 'vendor-advisory': 1, kev: 2, mitigation: 3 };
function refRank(tags) {
  let best = 9;
  for (const tg of tags || []) if (Object.hasOwn(REF_PRIORITY, tg) && REF_PRIORITY[tg] < best) best = REF_PRIORITY[tg];
  return best;
}

async function viewCve(route, meta, cves, kev) {
  EPSS_HIST = null;
  const id = route.id.toUpperCase();
  const listed = kev?.find(k => k.id === id);
  const base = cves?.find(r => r.id === id) || (listed && fromKev(listed));
  if (!base && (!cves || !kev)) return errorHtml();
  let d = null;
  if (base) {
    try { d = await getData('cve/' + id); }
    catch (e) {
      if (!(e instanceof NotFound)) return backHtml() + headHtml({ title: titleHtml(base), desc: esc(id) }) + unavailable(t('detail.desc'));
    }
  }
  if (!base || !d) return `<div class="d-page">` + backHtml() + emptyHtml('quiet', t('detail.notFound'), t('detail.notFoundText', { id: `<b class="mono">${esc(route.id)}</b>` }), `<a class="btn" href="#/cves">${t('detail.toCves')}</a>`, true) + '</div>';
  route.id = id;
  const r = base, k = d.kev, th = meta.thresholds.epss;
  const ext = (href, text, cls = '') => `<a${cls ? ` class="${cls}"` : ''} href="${esc(href)}" target="_blank" rel="noopener noreferrer">${text}<span class="sr">${t('newTab')}</span></a>`;
  const trDesc = TR() && d.desc_tr;
  const desc = trDesc
    ? `<p class="desc">${esc(d.desc_tr)}</p><details class="inset orig"><summary>${esc(t('detail.machine'))}</summary><p lang="en">${esc(d.desc)}</p></details>`
    : `<p class="desc" lang="en">${esc(d.desc)}</p>`;
  const kevBox = k ? `<div class="kev-box" role="note"><h2>${ICON.warn}${esc(t('detail.kevHead', { date: k.added }))}</h2>
      <p>${dueHtml(k.due)}${k.triage ? esc(t('detail.triage')) : ''}${k.ransomware ? esc(t('detail.ransom')) : ''}</p>
      <p class="note">${esc(t('detail.dueNote'))}</p>
      <details><summary>${t('detail.action')}</summary><p lang="en">${esc(k.action)}</p></details></div>` : '';
  const affected = d.affected.length ? `<section class="block clip" aria-labelledby="dAff">${blockHeadHtml('dAff', t('detail.affected'))}<div class="tbl-wrap"><table class="tbl">
      <thead><tr><th scope="col">${t('detail.vendor')}</th><th scope="col">${t('detail.product')}</th><th scope="col">${t('detail.versions')}</th><th scope="col">${t('detail.fixed')}</th></tr></thead>
      <tbody>${d.affected.map((a, i) => `<tr${i >= DETAIL_ROWS_SHOWN ? ' hidden' : ''}><td>${esc(a.vendor)}</td><td>${esc(a.product)}</td><td class="mono">${esc(a.versions)}</td><td class="mono">${a.fixed ? esc(a.fixed) : `<span class="unk">${t('detail.unknown')}</span>`}</td></tr>`).join('')}</tbody></table></div>
      ${d.affected.length > DETAIL_ROWS_SHOWN ? `<div class="block-foot"><button type="button" class="link-btn" data-expand-rows="tbody tr[hidden]">${esc(t('detail.affectedMore', { n: fmt(d.affected.length) }))}</button></div>` : ''}</section>` : '';
  const cwe = d.cwe.length ? `<section aria-labelledby="dCwe"><h2 id="dCwe">${t('detail.cwe')}</h2><ul class="cwe-list">${d.cwe.map(c => `<li>${ext(`https://cwe.mitre.org/data/definitions/${c.id.replace('CWE-', '')}.html`, esc(c.id))}<span lang="en">${esc(c.name)}</span></li>`).join('')}</ul></section>` : '';
  const tl = `<section aria-labelledby="dTl"><h2 id="dTl">${t('detail.timeline')}</h2><ol class="timeline">${d.timeline.map(e => `<li class="${esc(e.type)}"><time datetime="${esc(e.date)}">${esc(e.date)}</time><span>${esc(t('tl.' + e.type, { th: pctText(th) }))}</span></li>`).join('')}</ol></section>`;
  // 參考連結的標籤只顯示認得的；x_ 開頭等自訂標籤不顯示
  const refTags = tags => [...new Set(tags.map(tg => DICT['ref.' + tg]).filter(Boolean))].map(x => `<span class="rt">${esc(x)}</span>`).join('');
  const sortedRefs = d.references.map((x, idx) => ({ x, idx, rk: refRank(x.tags) })).sort((a, b) => a.rk - b.rk || a.idx - b.idx).map(o => o.x);
  const refs = sortedRefs.length ? `<section class="block clip" aria-labelledby="dRef">${blockHeadHtml('dRef', t('detail.refs'), esc(t('detail.refsDesc')))}<ul class="refs">${sortedRefs.map((x, i) => {
    const tags = refTags(x.tags);
    return `<li${i >= DETAIL_ROWS_SHOWN ? ' hidden' : ''}>${ext(x.url, `<span class="ref-url">${esc(x.url.replace(/^https:\/\//, ''))}</span>${tags ? `<span class="ref-tags">${tags}</span>` : ''}`)}</li>`;
  }).join('')}</ul>${sortedRefs.length > DETAIL_ROWS_SHOWN ? `<div class="block-foot"><button type="button" class="link-btn" data-expand-rows=".refs li[hidden]">${esc(t('detail.refsMore', { n: fmt(sortedRefs.length) }))}</button></div>` : ''}</section>` : '';
  const c = d.cvss;
  const kv = (dt, dd, cls = '') => `<div${cls ? ` class="${cls}"` : ''}><dt>${dt}</dt><dd>${dd}</dd></div>`;
  const cvssPanel = `<section class="panel" aria-labelledby="pCvss"><h2 id="pCvss">CVSS</h2>${c
    ? `<div class="score-big"><span class="num">${c.score.toFixed(1)}</span>${sevHtml(c, false)}</div>${parseCvssChips(c.vector)}<dl class="kv">${kv(t('detail.version'), esc(c.version))}${kv(t('detail.scoredBy'), t('src.' + c.source))}<div class="vec"><dt class="vec-head"><span>${t('detail.vector')}</span><button type="button" class="link-btn" data-copy="${esc(c.vector)}">${t('detail.copyVector')}</button></dt><dd>${esc(c.vector)}</dd></div></dl>`
    : `<p class="muted">${t('detail.noCvss')}</p>`}</section>`;
  const e = r.epss;
  const epssPanel = `<section class="panel" aria-labelledby="pEpss"><h2 id="pEpss">EPSS</h2>${e
    ? `<div class="score-big"><span class="num">${esc(pctText(e.s))}</span><span class="muted">${esc(t('detail.pct', { p: pctile(e.p) }))}</span></div>${sparkHtml(d.epss_hist, th)}<dl class="kv">${kv(t('detail.epssDate'), `<span class="mono">${esc(e.date)}</span>`)}${r.epss_cross ? kv(esc(t(r.epss_observed ? 'detail.observed' : 'detail.crossed', { th: pctText(th) })), `<span class="mono">${esc(r.epss_cross)}</span>`) : ''}</dl>`
    : `<p class="muted">${t('detail.noEpss')}</p>`}</section>`;
  const link = (href, text) => `<li>${ext(href, text + ICON.ext, 'btn')}</li>`;
  const links = `<nav class="panel" aria-labelledby="pLinks"><h2 id="pLinks">${t('detail.links')}</h2><ul class="links">
      ${link(`https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}`, 'CVE.org')}
      ${link(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`, 'NVD')}
      ${k ? link('https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'CISA KEV') : ''}</ul></nav>`;
  return `<div class="d-page">${backHtml()}
    <div class="d-mini" hidden><div class="d-mini-in">${backHtml('d-mini-back')}<span class="d-mini-id mono">${esc(id)}</span><span class="d-mini-title">${titleHtml(r)}</span></div></div>
    <div class="d-layout">
      <header class="d-head">
        <div class="d-id-row"><p class="cve-id">${esc(id)}</p><button type="button" class="btn btn-sm" data-copy="${esc(id)}">${UI.ICON.copy}<span>${t('detail.copyId')}</span></button></div>
        <h1 tabindex="-1">${titleHtml(r)}</h1>
        <p class="d-sub">${esc(r.vendor)} · ${esc(r.product)}${r.published ? sep() + esc(t('row.published', { date: r.published })) : ''}</p>
        <div class="d-badges">${sevHtml(r.cvss)}${flagsHtml(r)}${stackChipHtml(r)}</div>
        ${kevBox}
      </header>
      <aside class="d-side">${cvssPanel}${epssPanel}${links}</aside>
      <div class="d-body">
        <section class="block" aria-labelledby="dDesc">${blockHeadHtml('dDesc', t('detail.desc'))}<div class="block-body">${desc}</div></section>
        ${affected}
        <div class="block clip d-split">${cwe}${tl}</div>
        ${refs}
      </div>
    </div></div>`;
}

/* ===== 頁面：我的技術棧 ===== */
const STACK_PICKS = 12;
let stackPool = [];
async function viewStack(route, meta, cves, kev) {
  const seen = new Map();
  for (const r of [...(cves || []), ...(kev || [])]) if (!seen.has(r.id)) seen.set(r.id, r);
  stackPool = cves && kev ? [...seen.values()] : null;
  stackProducts = null;
  const draft = stackDraft(), text = draft ?? stackText;
  const canUndo = lastClearedStack && !text;
  const status = canUndo ? t('stack.cleared') : draft == null ? '' : t(draftStored ? 'stack.unsaved' : 'stack.draftFailed');
  return headHtml({ title: t('stack.title'), desc: esc(t('stack.desc')) }) + `
    <section class="block" aria-labelledby="stackT">${blockHeadHtml('stackT', t('stack.editTitle'), esc(t('stack.privacy')))}
    <div class="block-body stack-form">
      <label class="f-label" for="stackFind">${t('stack.pick')}</label>
      <div class="stack-find">
        <input id="stackFind"${stackPool ? '' : ' disabled'} type="search" autocomplete="off" spellcheck="false" placeholder="${esc(t('stack.pickPlaceholder'))}" aria-describedby="stackPickHint"
          role="combobox" aria-expanded="false" aria-controls="stackList" aria-autocomplete="list">
        <div class="dropdown" id="stackPanel" hidden><ul class="dd-list" id="stackList" role="listbox" aria-label="${esc(t('stack.pick'))}"></ul><div id="stackFoot"></div></div>
      </div>
      <p class="muted" id="stackPickHint">${esc(t(stackPool ? 'stack.pickHint' : 'error.partial'))}</p>
      <label class="f-label" for="stackText">${t('stack.label')}</label>
      <textarea id="stackText" rows="8" spellcheck="false" autocomplete="off" placeholder="${esc(t('stack.placeholder'))}" aria-describedby="stackHelp">${esc(text)}</textarea>
      <p class="muted" id="stackHelp">${esc(t('stack.help'))}</p>
      <div class="stack-actions"><button type="button" class="btn primary" data-stack-save>${t('stack.save')}</button><button type="button" class="btn" data-stack-copy>${t('stack.copy')}</button><button type="button" class="btn" data-stack-clear>${t('stack.clear')}</button><span class="muted" id="stackStatus" role="status">${status}</span><a class="link-btn" id="stackViewHits" href="#/" hidden>${t('stack.viewHits')}</a><button type="button" class="link-btn" id="stackUndo" data-stack-undo${canUndo ? '' : ' hidden'}>${t('stack.undo')}</button></div>
    </div></section>
    <section class="block clip stack-preview" aria-labelledby="stackPrevT">${blockHeadHtml('stackPrevT', t('stack.preview'), esc(t('stack.coverage')))}<div id="stackPreview">${stackPreviewHtml(text)}</div></section>`;
}
let stackProducts = null;
// 網站資料裡的 (廠商, 產品) 與各有幾筆 CVE，給挑選清單用
function stackProductList() {
  if (stackProducts) return stackProducts;
  const m = new Map();
  for (const r of stackPool) {
    for (const [v, p] of [[r.vendor, r.product], ...(r.products || [])]) {
      if (!words(p).length || /^n\/?a$/i.test(p.trim())) continue;
      const key = words(v).join(' ') + '\u0000' + words(p).join(' ');
      const e = m.get(key) || m.set(key, { v, p, ids: new Set() }).get(key);
      e.ids.add(r.id);
    }
  }
  return (stackProducts = [...m.values()].map(e => ({ v: e.v, p: e.p, n: e.ids.size, line: e.v ? `${e.v}: ${e.p}` : e.p }))
    .sort((a, b) => b.n - a.n || a.p.localeCompare(b.p)));
}
let stackPicks = [], stackActive = -1;
function openStackPicks() {
  const q = words($('#stackFind').value);
  const have = new Set(parseStack($('#stackText').value).map(x => x.label.toLowerCase()));
  stackPicks = stackProductList().filter(e => !q.length || q.every(w => words(e.v + ' ' + e.p).some(x => x.startsWith(w)))).slice(0, STACK_PICKS)
    .map(e => ({ ...e, added: have.has(e.line.toLowerCase()) }));
  const raw = $('#stackFind').value.trim();
  const rule = raw && parseStack(raw)[0];
  // 第一列是輸入的關鍵字本身：比對名稱含這些詞的所有產品，不限廠商
  if (rule && !rule.bad) stackPicks.unshift({ line: raw, free: true, n: stackPool.filter(r => stackMatch(rule, r)).length, added: have.has(raw.toLowerCase()) });
  if (!(stackPicks[stackActive] && !stackPicks[stackActive].added)) stackActive = stackPicks.findIndex(e => !e.added);
  $('#stackList').innerHTML = stackPicks.map((e, i) => `<li class="dd-item" role="option" id="sopt${i}" aria-selected="${i === stackActive}"${e.added ? ' aria-disabled="true"' : ''}>
      <span class="dd-name">${e.free ? esc(t('stack.pickFree', { q: e.line })) : `${e.v ? `<span class="muted">${esc(e.v)} · </span>` : ''}${esc(e.p)}`}</span><span class="muted">${esc(e.added ? t('stack.picked') : t('stack.hits', { n: fmt(e.n) }))}</span>
      ${e.free ? `<span class="dd-repo">${esc(t('stack.pickFreeHint'))}</span>` : ''}</li>`).join('');
  $('#stackFoot').innerHTML = stackPicks.some(e => !e.free) ? '' : `<div class="dd-empty">${esc(t('stack.pickNone'))}</div>`;
  $('#stackPanel').hidden = false;
  $('#stackFind').setAttribute('aria-expanded', 'true');
  syncStackActive();
}
function closeStackPicks() {
  const panel = $('#stackPanel');
  if (!panel) return;
  panel.hidden = true; stackActive = -1;
  $('#stackFind').setAttribute('aria-expanded', 'false');
  $('#stackFind').removeAttribute('aria-activedescendant');
}
function syncStackActive() {
  $('#stackList').querySelectorAll('.dd-item').forEach((li, i) => li.setAttribute('aria-selected', i === stackActive));
  if (stackActive >= 0) { $('#stackFind').setAttribute('aria-activedescendant', 'sopt' + stackActive); $('#sopt' + stackActive).scrollIntoView({ block: 'nearest' }); }
  else $('#stackFind').removeAttribute('aria-activedescendant');
}
function moveStackActive(d) {
  const n = stackPicks.length;
  for (let i = 1; i <= n; i++) {
    const j = ((stackActive < 0 ? (d > 0 ? -1 : 0) : stackActive) + d * i + n) % n;
    if (!stackPicks[j].added) { stackActive = j; break; }
  }
  syncStackActive();
}
function addStackPick(i) {
  const e = stackPicks[i];
  if (!e || e.added) return;
  const ta = $('#stackText');
  ta.value = ta.value.replace(/\s*$/, '') + (ta.value.trim() ? '\n' : '') + e.line + '\n';
  $('#stackFind').value = '';
  updateStackEditor();
  openStackPicks();
  $('#live').textContent = t('stack.addedLive', { line: e.line });
}
document.addEventListener('keydown', e => {
  if (e.target.id !== 'stackFind' || UI.isImeKey(e)) return;
  const open = !$('#stackPanel').hidden;
  if (e.key === 'ArrowDown') { open ? moveStackActive(1) : openStackPicks(); e.preventDefault(); }
  else if (e.key === 'ArrowUp' && open) { moveStackActive(-1); e.preventDefault(); }
  else if (e.key === 'Enter' && open && stackActive >= 0) { addStackPick(stackActive); e.preventDefault(); }
  else if (e.key === 'Escape' && open) { closeStackPicks(); e.preventDefault(); }
});
document.addEventListener('focusin', e => { if (e.target.id === 'stackFind') openStackPicks(); });
document.addEventListener('focusout', e => {
  if (e.target.id === 'stackFind' && !e.target.closest('.stack-find')?.contains(e.relatedTarget)) closeStackPicks();
});
document.addEventListener('mousemove', e => {
  const li = e.target.closest('#stackList .dd-item');
  if (!li || li.getAttribute('aria-disabled') === 'true') return;
  const i = [...li.parentNode.children].indexOf(li);
  if (i !== stackActive) { stackActive = i; syncStackActive(); }
});
document.addEventListener('mousedown', e => {
  const li = e.target.closest('#stackList .dd-item');
  if (li) { e.preventDefault(); addStackPick([...li.parentNode.children].indexOf(li)); return; }
  if (e.target.closest('#stackPanel')) { e.preventDefault(); return; }
  if (!e.target.closest('.stack-find')) closeStackPicks();
});
function stackPreviewHtml(text) {
  if (!stackPool) return retryHtml();
  const rules = parseStack(text);
  if (!rules.length) return `<p class="muted">${t('stack.previewEmpty')}</p>`;
  return `<div class="tbl-wrap"><table class="tbl left"><thead><tr><th scope="col">${t('stack.colLine')}</th><th scope="col">${t('stack.colHits')}</th></tr></thead><tbody>${rules.map(rule => {
    if (rule.bad) return `<tr><td>${esc(rule.label)}</td><td><span class="st-bad">${t('stack.bad')}</span></td></tr>`;
    const matched = stackPool.filter(r => stackMatch(rule, r));
    if (!matched.length) return `<tr><td>${esc(rule.label)}</td><td>${esc(t('stack.hits', { n: fmt(0) }))}</td></tr>`;
    const links = matched.slice(0, 12).map(r => `<li><a href="${cveHref(r.id)}" title="${esc(titleOf(r))}">${esc(r.id)}</a></li>`).join('');
    return `<tr><td>${esc(rule.label)}</td><td><details class="stack-hits-details"><summary>${esc(t('stack.hits', { n: fmt(matched.length) }))}<span class="sr">${esc(sep() + t('stack.previewExpand'))}</span></summary><ul class="stack-hits-list">${links}${matched.length > 12 ? `<li class="muted">+${fmt(matched.length - 12)}</li>` : ''}</ul></details></td></tr>`;
  }).join('')}</tbody></table></div>`;
}
// 未儲存的編輯存在 sessionStorage，站內換頁後回到技術棧頁時還原；與清單一樣不送出、不寫進網址
let draftText = null, draftStored = true, lastClearedStack = null;
try { draftText = sessionStorage.getItem(STACK_DRAFT_KEY); } catch {}
const stackDraft = () => draftText === stackText ? null : draftText;
function saveStackDraft(text) {
  if (text) lastClearedStack = null;
  const undo = $('#stackUndo');
  if (undo) undo.hidden = !lastClearedStack;
  draftText = text === stackText ? null : text;
  try {
    if (draftText === null) sessionStorage.removeItem(STACK_DRAFT_KEY);
    else sessionStorage.setItem(STACK_DRAFT_KEY, text);
    draftStored = true;
  } catch {
    draftStored = false;
  }
  return draftStored;
}
let stackInputTimer = 0;
function updateStackEditor() {
  clearTimeout(stackInputTimer);
  const ta = $('#stackText');
  if (!ta) return;
  const text = ta.value;
  const stored = saveStackDraft(text);
  $('#stackPreview').innerHTML = stackPreviewHtml(text);
  $('#stackStatus').textContent = text === stackText ? '' : t(stored ? 'stack.unsaved' : 'stack.draftFailed');
  const viewHits = $('#stackViewHits');
  if (viewHits) viewHits.hidden = true;
}
window.addEventListener('beforeunload', e => {
  if (stackDraft() !== null && (currentRoute?.name === 'stack' || !draftStored)) e.preventDefault();
});
document.addEventListener('input', e => {
  if (e.target.id === 'stackFind') { stackActive = -1; openStackPicks(); return; }
  if (e.target.id !== 'stackText') return;
  saveStackDraft(e.target.value);
  clearTimeout(stackInputTimer);
  stackInputTimer = setTimeout(updateStackEditor, 150);
});

async function viewAbout(route, meta) {
  const stats = await optionalData('stats');
  const th = meta.thresholds;
  const stale = new Set(staleSources(meta).map(s => s.key));
  const src = meta.sources;
  const srcRow = (k, at) => `<tr><td>${t('srcname.' + k)}</td><td>${t('freq.' + k)}</td><td class="mono">${esc(at)}</td><td class="${stale.has(k) ? 'st-bad' : 'st-ok'}">${stale.has(k) ? t('status.stale') : t('status.ok')}</td></tr>`;
  return headHtml({ title: t('about.title'), desc: esc(t('about.desc')) }) + `
    <section class="block clip" aria-labelledby="srcT">${blockHeadHtml('srcT', t('src.title'), t('src.desc'))}
      <div class="tbl-wrap"><table class="tbl left"><thead><tr><th scope="col">${t('src.name')}</th><th scope="col">${t('src.freq')}</th><th scope="col">${t('src.last')}</th><th scope="col">${t('src.status')}</th></tr></thead>
      <tbody>${srcRow('cve', fmtAt(sourceAt(meta, 'cve'), meta.timezone))}${srcRow('kev', fmtAt(src.kev.at, meta.timezone) + (src.kev.version ? ' · ' + src.kev.version : ''))}${srcRow('epss', src.epss.date || '—')}</tbody></table></div></section>
    <section class="block" aria-labelledby="scopeT">${blockHeadHtml('scopeT', t('about.scope'))}
      <div class="block-body"><p>${esc(t('about.scopeText', { th: pctText(th.epss), cvss: th.cvss.toFixed(1) }))}</p></div></section>
    <section class="block" aria-labelledby="crT">${blockHeadHtml('crT', t('credit.title'))}<div class="block-body"><ul class="credits">
      <li>${t('credit.cve')}</li><li>${t('credit.kev')}</li><li>${t('credit.epss')}</li></ul></div></section>
    ${stats ? calibrationHtml(stats, th) : unavailable(t('cal.title'))}`;
}
function calibrationHtml(stats, th) {
  const calibrating = !!th.calibrating_until && TODAY <= th.calibrating_until;
  const epssRows = stats.epss.map(x => `<tr class="${x.t === th.epss ? 'cur' : ''}"><td>EPSS ≥ ${esc(pctText(x.t))}${x.t === th.epss ? esc(t('cal.current')) : ''}</td><td>${x.per_day.toFixed(1)}</td></tr>`).join('');
  const cvssRows = stats.cvss.map(x => `<tr class="${x.t === th.cvss ? 'cur' : ''}"><td>CVSS ≥ ${x.t.toFixed(1)}${x.t === th.cvss ? esc(t('cal.current')) : ''}</td><td>${x.per_day.toFixed(1)}</td></tr>`).join('');
  return `<details class="block clip cal" id="cal"><summary class="block-head"><div><h2>${t('cal.title')}</h2><p>${esc(t(calibrating ? 'cal.descOn' : 'cal.descOff', { from: stats.window.from, to: stats.window.to, n: fmt(stats.window.new_cves), until: th.calibrating_until }))}</p></div></summary>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th scope="col">${t('cal.rule')}</th><th scope="col">${t('cal.perDay')}</th></tr></thead>
      <tbody>${epssRows}${cvssRows}<tr><td>${t('cal.kev')}</td><td>${stats.kev_per_day.toFixed(1)}</td></tr></tbody></table></div></details>`;
}

let renderToken = 0, waitTimer;
function showElapsed(view, route, started, retry) {
  const elapsed = retry?.parentElement?.querySelector('[data-retry-message]') || document.createElement('p');
  elapsed.setAttribute('aria-hidden', 'true');
  elapsed.classList.add('wait-elapsed');
  if (!elapsed.isConnected) {
    elapsed.classList.add('muted');
    view.prepend(elapsed);
  }
  const update = () => {
    elapsed.textContent = t('live.waiting', { page: routeLabel(route), seconds: Math.floor((performance.now() - started) / 1000) });
  };
  update();
  waitTimer = setInterval(update, 1000);
}
// mode：'new' 新頁面｜'restore' 返回｜'update' 同一頁更新｜'init' 第一次載入
async function render(mode = 'update', retry = null) {
  clearInterval(waitTimer);
  const token = ++renderToken, started = performance.now(), gen = idxGen;
  const route = parseRoute();
  currentRoute = route;
  $('#subnav').classList.toggle('scrolls', route.name === 'cve');
  const view = $('#view');
  renderTabs(route, META);
  let skeletonShown = false;
  waitTimer = setTimeout(() => showElapsed(view, route, started, retry), 2000);
  const skTimer = setTimeout(() => {
    if (token !== renderToken || retry) return;
    skeletonShown = true;
    view.innerHTML = skeletonHtml(route);
    view.setAttribute('aria-busy', 'true');
    $('#live').textContent = t('live.loadingPage', { page: routeLabel(route) });
    afterPaint(mode, true);
  }, SKELETON_DELAY);
  try {
    const [meta, cves, kev] = await loadBase(optionalData);
    if (token !== renderToken) return;
    META = meta;
    TODAY = siteDay(meta.timezone);
    // 範圍是我的技術棧時，今日、清單與分頁徽章只算命中的項目；詳細頁與設定頁用全部資料
    baseItems = { cves: cves?.items, kev: kev?.items };
    // 讀取期間索引已重設時，索引比這份資料新。
    if (gen === idxGen && idxSources && (idxSources.cves !== cves || idxSources.kev !== kev)) resetIndex();
    const mine = myItems();
    setCounts(mine);
    const fn = { today: viewToday, cves: viewCves, kev: viewKev, cve: viewCve, about: viewAbout, stack: viewStack }[route.name];
    const all = route.name === 'cve' || route.name === 'stack';
    const items = all ? baseItems : mine;
    const html = await fn(route, meta, items.cves, items.kev);
    if (token !== renderToken) return;
    clearTimeout(skTimer);
    renderHeader(meta);
    renderTabs(route, meta);
    view.innerHTML = html;
    view.removeAttribute('aria-busy');
    const failed = view.querySelector('[data-retry]');
    if (failed) $('#live').textContent = t(failed.closest('.empty') ? 'live.failed' : 'error.partial');
    else if (skeletonShown || retry) $('#live').textContent = t('live.loaded');
  } catch (e) {
    if (token !== renderToken) return;
    clearTimeout(skTimer);
    console.error(e);
    renderTabs(route, null);
    view.innerHTML = errorHtml();
    view.removeAttribute('aria-busy');
    $('#live').textContent = t('live.failed');
  }
  clearInterval(waitTimer);
  document.title = routeLabel(route) + t('title.suffix');
  // 繪製完成的網址；瀏覽器測試用它等待換頁完成
  view.dataset.hash = location.hash;
  measureSticky();
  drawChart();
  bindEpssSpark();
  afterPaint(mode, false);
  if (route.more) watchMore(route.more);
  else { moreIO?.disconnect(); moreIO = null; }
}
function afterPaint(mode, isSkeleton) {
  const view = $('#view');
  if (mode === 'restore' || mode === 'init') {
    if (isSkeleton) return;
    const st = entry();
    if (mode === 'init' && !st.scrollY && !st.focusHref) return;
    restoreScroll(st.scrollY || 0);
    const same = st.focusHref ? [...view.querySelectorAll('a[href]')].filter(a => a.getAttribute('href') === st.focusHref) : [];
    const target = same[st.focusIdx] || same[0];
    // 按下連結後已捲到別處時不還原焦點，否則按 Tab 會突然跳回連結。
    const stayed = Math.abs((st.scrollY || 0) - st.focusY) <= 1;
    if (target && (stayed || inView(target))) focusView(target);
    requestAnimationFrame(() => restoreScroll(st.scrollY || 0));
  } else if (mode === 'new') {
    window.scrollTo(0, 0);
    if (!isSkeleton) focusView(view.querySelector('h1, h2'));
  }
}

function measureSticky() {
  // 手機上分頁列不吸頂，捲動定位不必讓出它的高度
  const subH = getComputedStyle($('#subnav')).position === 'sticky' ? $('#subnav').offsetHeight : 0;
  const filters = $('#filters');
  const desktop = matchMedia('(min-width: 721px)').matches;
  const root = document.documentElement;
  // 詳細頁的固定列是 fixed，不佔版面；捲動定位仍要讓出它的高度
  const miniH = $('.d-mini') && desktop ? parseFloat(getComputedStyle(root).getPropertyValue('--mini-h')) : 0;
  root.style.setProperty('--tabs-h', subH + 'px');
  root.style.setProperty('--sticky-h', (subH + (filters && desktop ? filters.offsetHeight : 0) + miniH + 8) + 'px');
  updateStuck();
}
function updateStuck() {
  const mini = $('.d-mini');
  const head = $('.d-head > h1');
  // 詳細頁：桌面寬度且標題捲出視窗後才顯示固定列
  if (mini && head) mini.hidden = !(matchMedia('(min-width: 721px)').matches && head.getBoundingClientRect().bottom <= 0);
  const f = $('#filters');
  if (!f) return;
  const top = parseFloat(getComputedStyle(f).top) || 0;
  f.classList.toggle('is-stuck', getComputedStyle(f).position === 'sticky' && f.getBoundingClientRect().top <= top + 0.5 && window.scrollY > 0);
}
let resizeTimer = 0;
window.addEventListener('resize', () => { measureSticky(); clearTimeout(resizeTimer); resizeTimer = setTimeout(drawChart, 100); });

document.addEventListener('click', e => {
  const a = e.target.closest('a[href^="#/"]');
  if (!a || e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
  const href = a.getAttribute('href');
  entry().focusHref = href;
  // scroll 事件晚於點擊才送達，先記下目前位置，返回時才回得到原處。
  entry().focusY = lastScrollY = window.scrollY;
  // 同一頁可能有多個連到同一網址的連結（例如數字與「查看全部」），記下是第幾個
  entry().focusIdx = Math.max(0, [...$('#view').querySelectorAll('a[href]')].filter(x => x.getAttribute('href') === href).indexOf(a));
}, true);
let scrollTick = false;
window.addEventListener('scroll', () => {
  lastScrollY = window.scrollY;
  if (!scrollTick) { scrollTick = true; requestAnimationFrame(() => { scrollTick = false; updateStuck(); }); }
}, { passive: true });
// 跳到主要內容：不改網址，否則 hash 路由會把 #main 當成今日頁
document.querySelector('.skip').addEventListener('click', e => { e.preventDefault(); $('#main').focus(); });
window.addEventListener('hashchange', e => {
  if (prevEntryId) (entryStore[prevEntryId] ||= {}).scrollY = lastScrollY;
  const prevRoute = parseRoute(new URL(e.oldURL).hash);
  if (!history.state?.id) {
    history.replaceState({ id: newId(), from: { hash: prevRoute.hash, label: routeLabel(prevRoute) } }, '');
    prevEntryId = history.state.id;
    saveStore();
    render('new');
  } else {
    prevEntryId = history.state.id;
    render('restore');
  }
});
window.addEventListener('pagehide', () => { entry().scrollY = window.scrollY; saveStore(); });
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    entry().scrollY = window.scrollY;
    saveStore();
  } else if (META && currentRoute?.name === 'today' && TODAY !== siteDay(META.timezone)) {
    dataCache.invalidate();
  }
});

function updateList(change, focusSel) {
  const r = { ...currentRoute };
  change(r);
  delete entry().shown;
  UI.scrollToListTop();
  // 篩選寫進網址但不新增歷史紀錄
  history.replaceState(history.state, '', listHash(r));
  render('update').then(() => { if (focusSel) focusView($(focusSel)); });
}
document.addEventListener('click', e => {
  // 「只看我的技術棧」只存在 localStorage，網址沒有對應的參數；點連結時直接打開
  if (e.target.closest('#stackViewHits')) {
    if (!saveStack({ only: true })) e.preventDefault();
    return;
  }
  const b = e.target.closest('button');
  if (!b || b.disabled) return;
  if (b.dataset.copy) {
    UI.copyText(b.dataset.copy).then(ok => {
      if (!b.isConnected) return;
      clearTimeout(b._copyTimer);
      const orig = b._origHtml || (b._origHtml = b.innerHTML);
      const label = t(ok ? 'detail.copied' : 'detail.copyFailed');
      b.style.width = b.getBoundingClientRect().width + 'px';
      b.innerHTML = ok && b.classList.contains('btn') ? `${UI.ICON.check}<span>${esc(label)}</span>` : esc(label);
      $('#live').textContent = label;
      b._copyTimer = setTimeout(() => { b.innerHTML = orig; b.style.width = ''; }, 1800);
    });
  } else if (b.dataset.expandRows) {
    const hidden = [...b.closest('.block').querySelectorAll(b.dataset.expandRows)];
    hidden.forEach(x => { x.hidden = false; });
    const first = hidden[0], link = first?.querySelector('a');
    if (link) link.focus();
    else if (first) { first.setAttribute('tabindex', '-1'); first.focus(); }
    b.parentElement.remove();
  } else if (b.dataset.f) {
    updateList(r => { r[b.dataset.f] = b.dataset.v; }, `[data-f="${b.dataset.f}"][data-v="${CSS.escape(b.dataset.v)}"]`);
  } else if (b.hasAttribute('data-clear')) {
    const first = Object.keys(FILTERS[currentRoute.name])[0];
    updateList(r => { for (const k of Object.keys(FILTERS[r.name])) if (k !== 'sort') r[k] = filterDefault(r.name, k); }, `[data-f="${first}"][data-v="${filterDefault(currentRoute.name, first)}"]`);
  } else if (b.hasAttribute('data-back')) {
    history.back();
  } else if (b.id === 'moreBtn') {
    const first = $('#view ol.rows').children.length;
    loadMore?.();
    $('#view ol.rows').children[first]?.querySelector('.r-title a')?.focus();
  } else if (b.hasAttribute('data-chart-today')) {
    chartSel = CHART_DAYS.findIndex(d => d.date === TODAY);
    if ($('#chartBody') && !chartShown()) setChartOpen(true);
    $('#chart')?.focus();
  } else if (b.id === 'chartBtn') {
    setChartOpen(!chartShown());
  } else if (b.id === 'chartTblBtn') {
    toggleChartTable();
  } else if (b.hasAttribute('data-retry')) {
    b.disabled = true;
    b.textContent = t('live.loading');
    $('#live').textContent = t('live.loadingPage', { page: routeLabel(currentRoute) });
    render('update', b);
  } else if (b.dataset.stackScope || b.hasAttribute('data-stack-off')) {
    const v = b.dataset.stackScope || 'all';
    if (!saveStack({ only: v === 'mine' })) return;
    delete entry().shown;
    $('#live').textContent = t(stackOn() ? 'stack.liveOn' : 'stack.liveOff');
    render('update').then(() => focusView($(b.dataset.stackScope ? `[data-stack-scope="${v}"]` : '#view h1, #view h2')));
  } else if (b.hasAttribute('data-stack-save')) {
    updateStackEditor();
    if (!saveStack({ text: $('#stackText').value })) return;
    lastClearedStack = null;
    saveStackDraft(stackText);
    $('#stackStatus').textContent = t('stack.saved');
    if ($('#stackViewHits')) $('#stackViewHits').hidden = !stackRules.length;
  } else if (b.hasAttribute('data-stack-copy')) {
    if (stackDraft() !== null) updateStackEditor();
    UI.copyText($('#stackText').value).then(ok => {
      if (!b.isConnected) return;
      const label = t(ok ? 'detail.copied' : 'detail.copyFailed');
      $('#stackStatus').textContent = stackDraft() === null ? label : label + sep() + t('stack.unsaved');
    });
  } else if (b.hasAttribute('data-stack-clear')) {
    const prevText = $('#stackText').value;
    if (!prevText && !stackText) return;
    clearTimeout(stackInputTimer);
    const previous = saveStack({ text: '', only: false });
    if (!previous) return;
    lastClearedStack = { text: prevText, ...previous };
    $('#stackText').value = '';
    updateStackEditor();
    $('#stackStatus').textContent = t('stack.cleared');
    if ($('#stackViewHits')) $('#stackViewHits').hidden = true;
  } else if (b.hasAttribute('data-stack-undo') && lastClearedStack) {
    const prev = lastClearedStack;
    const current = saveStack({ restore: prev });
    if (!current) return;
    lastClearedStack = null;
    $('#stackText').value = prev.text;
    updateStackEditor();
    if (prev.text === stackText) $('#stackStatus').textContent = t('stack.restored');
    else if (draftStored) $('#stackStatus').textContent = t(current.saved ? 'stack.restoreConflict' : 'stack.restoredUnsaved');
  }
});

/* ===== 搜尋 =====
 * 比對 CVE 編號、廠商、產品、標題（原文與翻譯）；範圍是 cves.json 與 kev.json，不含其他 CVE。 */
let idxState = 'idle', idxRows = null, idxGen = 0, idxSources = null;
function indexState() {
  if (idxSources && Date.now() - idxSources.at >= CACHE_MS) resetIndex();
  return idxState;
}
let searchCtrl = null;
function resetIndex() {
  idxState = 'idle';
  idxRows = null;
  idxSources = null;
  idxGen++;
}
function loadIndex() {
  if (idxState === 'loading' || idxState === 'ready') return;
  idxState = 'loading';
  const gen = idxGen;
  loadBase().then(([meta, cves, kev]) => {
    if (gen !== idxGen) return;
    META ||= meta;
    idxSources = { cves, kev, at: Math.min(loadedAt.get(cves), loadedAt.get(kev)) };
    const seen = new Map();
    for (const r of [...cves.items, ...kev.items.map(fromKev)]) if (!seen.has(r.id)) seen.set(r.id, r);
    idxRows = [...seen.values()].map(r => ({ r, id: r.id.toLowerCase(), vp: `${r.vendor} ${r.product}`.toLowerCase(), title: `${r.title} ${r.title_tr || ''}`.toLowerCase() }));
    idxState = 'ready';
  }, () => { if (gen === idxGen) idxState = 'error'; }).then(() => { if (gen === idxGen) searchCtrl?.notifyLoaded(); });
}

// 選單開著時索引到期，不讓鍵盤操作選到過期的項目。
$('#q').addEventListener('keydown', e => {
  if (UI.isImeKey(e) || !['ArrowUp', 'ArrowDown', 'Enter'].includes(e.key)) return;
  if (!$('#qPanel').hidden && indexState() !== 'ready') {
    e.stopImmediatePropagation();
    if (idxState === 'idle') searchCtrl.update();
  }
});

searchCtrl = UI.createSearch({
  root: $('.search'),
  input: $('#q'),
  panel: $('#qPanel'),
  listEl: $('#qList'),
  footEl: $('#qFoot'),
  clearBtn: $('#qClear'),
  kbdEl: $('.search .kbd'),
  loadIndex,
  getState: indexState,
  resetIndex,
  maxResults: MAX_RESULTS,
  openHref: href => { location.hash = href; },
  t,
  liveEl: $('#live'),
  search: terms => {
    const scored = [];
    for (const x of idxRows) {
      let worst = -1, ok = true;
      for (const term of terms) {
        const bare = term.replace(/^cve-?/, '');
        let s = -1;
        if (x.id.startsWith(term) || (x.id.slice(4).startsWith(bare) && bare)) s = 0;
        else if (bare.length >= 3 && x.id.includes(bare)) s = 1;
        else if (x.vp.includes(term)) s = 2;
        else if ((term.length >= 2 || UI.isCjk(term)) && x.title.includes(term)) s = 3;
        if (s < 0) { ok = false; break; }
        if (s > worst) worst = s;
      }
      if (ok) scored.push({ x, score: worst });
    }
    // 排序：編號開頭 > 編號包含 > 廠商或產品包含 > 標題包含；同級依最新事件日
    scored.sort((a, b) => a.score - b.score || lastEvent(b.x.r).localeCompare(lastEvent(a.x.r)) || a.x.id.localeCompare(b.x.id));
    return scored;
  },
  renderItem: ({ x }, i, isActive, terms) => {
    const idTerms = terms.map(w => { const bare = w.replace(/^cve-?/, ''); return bare && x.id.includes(bare) ? bare : w; });
    return `<li class="dd-item" role="option" id="opt${i}" aria-selected="${isActive}" data-id="${esc(x.r.id)}">
      <a class="dd-link" href="${cveHref(x.r.id)}" tabindex="-1">
        <span class="dd-name mono">${UI.markText(x.r.id, idTerms)}</span>${sevHtml(x.r.cvss)}
        <span class="dd-repo">${UI.markText(titleOf(x.r), terms)}</span><span class="dd-snip">${UI.markText(`${x.r.vendor} · ${x.r.product}`, terms)}</span>
      </a></li>`;
  },
  renderFooter: ({ total, shown, raw, maxResults }) => (!shown
    ? `<div class="dd-empty">${esc(t('search.none', { q: raw }))}</div>`
    : `<div class="dd-foot">${t(total === 1 ? 'search.countOne' : 'search.count', { n: fmt(total) })}${total > maxResults ? t('search.first', { m: maxResults }) : ''}${t('search.hint')}</div>`),
});

UI.applyStaticText(t);
UI.initTheme({ storageKey: 'starfault-theme', btn: $('#themeBtn'), t, liveEl: $('#live'), icons: ICON });
if (!history.state?.id) history.replaceState({ id: newId(), from: null }, '');
prevEntryId = history.state.id;
render('init');

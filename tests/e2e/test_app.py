"""網站（web/）的瀏覽器測試。資料見 fixture_data.py。

資料以外的狀態（空資料、載入中、讀取失敗、停更、特殊內容）由攔截 data/*.json 呈現。
"""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from playwright.sync_api import Page, Route, expect

from tests.builders import FIXTURES
from tests.e2e.conftest import (
    GITHUB_REPO,
    STARCORE_URL,
    STARSTRATA_URL,
    OpenPage,
    PageErrors,
    patch_json,
)
from tests.e2e.fixture_data import FOCUS, NOW

pytestmark = pytest.mark.e2e

STACK_CASES = json.loads((FIXTURES / "stack_match.json").read_text(encoding="utf-8"))
# 虛構的產品：fixture_data 裡每 7 筆有一筆是 Sorell Hypervisor。
STACK = "Sorell Hypervisor"

# 關注 CVE：近 90 天的 KEV 17 筆、EPSS 10 筆、Critical 9 筆。
CVES = 36
KEV_CVES = 17
KEV_TOTAL = 26
KEV_30D = 10
CJK = re.compile(r"[㐀-鿿＀-￯　-〿]")
# 英文介面：畫面文字、aria-label、title、placeholder 與頁面標題都不能有中文。
UI_TEXT_JS = """() => {
  const names = ['aria-label', 'title', 'placeholder'];
  const attrs = [...document.querySelectorAll('[aria-label],[title],[placeholder]')]
    .map(e => names.map(n => e.getAttribute(n)).join(' '));
  return document.body.innerText + ' ' + attrs.join(' ') + ' ' + document.title;
}"""
ROUTES = ["", "#/cves", "#/kev", f"#/cve/{FOCUS}", "#/about", "#/stack"]


def _ready(pg: Page) -> None:
    """等目前網址的頁面繪製完成：app.js 繪製後把網址寫在 #view 的 data-hash。"""
    pg.wait_for_function(
        "() => { const v = document.querySelector('#view');"
        " return v.dataset.hash === location.hash && !v.hasAttribute('aria-busy'); }"
    )


def _go(pg: Page, url: str) -> None:
    pg.goto(url)
    _ready(pg)


def _rows(pg: Page) -> int:
    return pg.locator("#view .rows > li").count()


def _kpis(pg: Page) -> list[str]:
    """數字列的數字，不含連結裡給螢幕閱讀器的說明。"""
    values: list[str] = pg.evaluate(
        "[...document.querySelectorAll('.kpi dd')].map(dd =>"
        " (dd.querySelector('.kpi-link')?.firstChild ?? dd).textContent.trim())"
    )
    return values


def _open_chart(pg: Page) -> None:
    """展開圖表，等圖表畫好再檢查。"""
    pg.click("#chartBtn")
    pg.wait_for_selector("#chart")


def _load_more(pg: Page) -> None:
    """按「顯示更多」但不捲動頁面。

    pg.click 與 pg.focus 會先把按鈕捲進畫面，可能觸發自動載入而多載入一批。
    """
    pg.dispatch_event("#moreBtn", "click")


def _click(pg: Page, selector: str, url: str) -> None:
    pg.click(selector)
    expect(pg).to_have_url(re.compile(re.escape(url) + "$"))
    _ready(pg)


# ===== 語言檔 =====


def test_i18n_keys_match(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    diff = pg.evaluate(
        "(() => { const a=Object.keys(I18N['zh-TW']), b=Object.keys(I18N.en);"
        " return [a.filter(k=>!b.includes(k)), b.filter(k=>!a.includes(k))]; })()"
    )
    assert diff == [[], []]


# ===== 今日 =====


def test_today(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    # KEV 近 7 天、EPSS 近 7 天、Critical、今天新增。
    assert _kpis(pg) == ["4", "5", "9", "61"]
    assert "2026-11-25 11:20" in pg.inner_text("#hdrInfo")
    assert "2026-11-25" in pg.inner_text(".head")
    assert pg.locator(".sec").count() == 3
    assert [pg.locator(f".sec:nth-child({i}) .rows > li").count() for i in (1, 2, 3)] == [4, 5, 5]
    heads = [pg.inner_text(f".sec:nth-child({i}) .sec-head") for i in (1, 2, 3)]
    assert (
        "查看全部 4 筆" in heads[0] and "查看全部 5 筆" in heads[1] and "查看全部 9 筆" in heads[2]
    )
    # 來源正常時沒有停更提醒；清單卡頭有一句說明。
    assert pg.locator(".notice").count() == 0
    assert "依列入日期" in heads[0] and "首次跨過 10%" in heads[1] and "CVSS ≥ 9.0" in heads[2]
    # 清單緊接在數字列之後，圖表在最後。
    order = pg.evaluate(
        "[...document.querySelectorAll('.kpis, .chart-panel, .sections')]"
        ".map(e => ['kpis', 'chart-panel', 'sections'].find(c => e.classList.contains(c)))"
    )
    assert order == ["kpis", "sections", "chart-panel"]
    due = pg.inner_text(".sec:nth-child(1)")
    assert "剩 3 天" in due and "（今天）" in due


@pytest.mark.parametrize(
    ("section", "url", "rows"),
    [
        (1, "#/kev?range=7", 4),
        (2, "#/cves?reason=epss&range=7", 5),
        (3, "#/cves?reason=critical&range=7", 9),
    ],
)
def test_today_links_match_the_lists(
    open_page: OpenPage, base_url: str, section: int, url: str, rows: int
) -> None:
    pg = open_page()
    _go(pg, base_url)
    _click(pg, f".sec:nth-child({section}) .sec-head a", url)
    assert _rows(pg) == rows


@pytest.mark.parametrize(
    ("kpi", "url", "rows"),
    [
        (1, "#/kev?range=7", 4),
        (2, "#/cves?reason=epss&range=7", 5),
        (3, "#/cves?reason=critical&range=7", 9),
    ],
)
def test_kpi_numbers_open_their_lists(
    open_page: OpenPage, base_url: str, kpi: int, url: str, rows: int
) -> None:
    pg = open_page()
    _go(pg, base_url)
    # 整張卡片可點：在標籤的位置按下也會開啟清單。
    box = pg.locator(f".kpi:nth-child({kpi}) dt").bounding_box()
    assert box is not None
    pg.mouse.click(box["x"] + 4, box["y"] + box["height"] / 2)
    expect(pg).to_have_url(re.compile(re.escape(url) + "$"))
    _ready(pg)
    assert _rows(pg) == rows


@pytest.mark.parametrize(
    ("path", "selector"),
    [
        ("", ".kpi:nth-child(1) .kpi-link"),
        ("", ".sec:nth-child(1) .sec-head a"),
        ("#/cves", ".rows > li:nth-child(3) .r-title a"),
    ],
    ids=["kpi", "see-all", "list"],
)
def test_back_and_reload_focus_the_link_that_was_clicked(
    open_page: OpenPage, base_url: str, path: str, selector: str
) -> None:
    """數字與「查看全部」連到同一個網址，焦點回到按下的那一個。"""
    pg = open_page()
    _go(pg, base_url + path)
    link = pg.locator(selector)
    _click(pg, selector, link.get_attribute("href") or "")
    pg.go_back()
    _ready(pg)
    expect(link).to_be_focused()
    pg.reload()
    _ready(pg)
    expect(link).to_be_focused()


@pytest.mark.parametrize(
    ("site", "width", "height"),
    [("zh/", 390, 844), ("en/", 390, 844), ("zh/", 360, 800), ("zh/", 1440, 900)],
)
def test_today_shows_a_cve_on_the_first_screen(
    open_page: OpenPage, server_url: str, site: str, width: int, height: int
) -> None:
    pg = open_page(width, height)
    _go(pg, server_url + site)
    expect(pg.locator(".sec:nth-child(1) .row").first).to_be_in_viewport(ratio=1)


def test_phone_header_search_uses_the_full_width(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(390, 844)
    _go(pg, base_url)
    right = "(s => Math.round(document.querySelector(s).getBoundingClientRect().right))"
    assert pg.evaluate(f"{right}('.search')") == pg.evaluate(f"{right}('#themeBtn')")


@pytest.mark.parametrize("path", ["", "#/cves", "#/stack", "#/about", "#/cve/CVE-2026-90037"])
def test_touch_targets_are_at_least_44px(open_page: OpenPage, base_url: str, path: str) -> None:
    """從控制項中心往上下各量到點不到為止。分段按鈕會被外框裁切，不在此列。"""
    pg = open_page(390, 844, touch=True)
    _go(pg, base_url + path)
    small = pg.evaluate(
        """() => [...document.querySelectorAll('.brand, .hdr-date a, .theme-btn, .tab, .btn,'
            + ' .link-btn, .head-link, a.fam-btn, .cwe-list a, summary')]
          .filter(e => e.checkVisibility()).map(e => {
            e.scrollIntoView({ block: 'center' });
            const r = e.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
            const hit = d => e.contains(document.elementFromPoint(x, y + d));
            let up = 0, down = 0;
            while (up < 44 && hit(-up - 1)) up++;
            while (down < 44 && hit(down + 1)) down++;
            return [e.textContent.trim().slice(0, 20), up + down + 1];
          }).filter(([, h]) => h < 43)"""
    )
    assert small == []


def test_epss_chart_labels_are_at_least_12px(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cve/CVE-2026-90074")
    sizes = pg.evaluate(
        "[...document.querySelectorAll('.spark text')]"
        ".map(e => parseFloat(getComputedStyle(e).fontSize))"
    )
    assert sizes and min(sizes) >= 12


def test_today_heading_comes_first(open_page: OpenPage, base_url: str) -> None:
    """換頁後焦點在 h1，往下 Tab 依序經過數字列、清單與圖表。"""
    pg = open_page()
    _go(pg, base_url + "#/kev")
    _click(pg, '.tab[href="#/"]', "#/")
    assert pg.evaluate("document.activeElement.tagName") == "H1"
    assert pg.evaluate("document.querySelector('#view h1, #view h2').tagName") == "H1"
    pg.keyboard.press("Tab")
    assert pg.evaluate("!!document.activeElement.closest('.kpi')")


def test_chart_says_it_covers_the_whole_site_with_a_stack(
    open_page: OpenPage, base_url: str
) -> None:
    pg = open_page()
    _go(pg, base_url)
    _set_stack(pg, STACK)
    expect(pg.locator("#chartPanel .block-head p")).to_contain_text("全站共")
    _set_stack(pg, STACK, only=False)
    expect(pg.locator("#chartPanel .block-head p")).not_to_contain_text("全站")


def test_new_today_shows_today_in_the_chart(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    # 圖表預設收合；按下數字時展開。
    expect(pg.locator("#chartBody")).to_be_hidden()
    pg.click(".kpi:nth-child(4) .kpi-link")
    assert pg.evaluate("document.activeElement.id") == "chart"
    expect(pg.locator("#chart")).to_be_in_viewport(ratio=1)
    expect(pg.locator("#chartTip")).to_contain_text("2026-11-25")
    assert "尚未結束" in pg.inner_text("#chartTip")
    assert pg.url.endswith("/zh/")


def test_today_follows_the_site_timezone(open_page: OpenPage, base_url: str) -> None:
    """UTC 還是 11-25、台灣已經是 11-26：今天與近 7 天依台灣日期，不等網站重新產生。"""
    pg = open_page()
    pg.clock.set_fixed_time(NOW.replace(hour=16, minute=30))
    _go(pg, base_url)
    assert "2026-11-26" in pg.inner_text(".head")
    # Critical 少了 7 天前發布的那筆；今天還沒有每日紀錄。
    assert _kpis(pg) == ["4", "5", "8", "0"]
    # 0 不做成連結。
    assert pg.locator(".kpi:nth-child(4) .kpi-link").count() == 0
    assert "期限已過" in pg.inner_text(".sec:nth-child(1)")


def test_today_chart(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    expect(pg.locator("#chartTblBtn")).to_be_hidden()
    # 收合時只有總數與日均，圖例的說明展開後才顯示。
    expect(pg.locator("#chartPanel .block-head p")).to_have_text(
        re.compile(r"^共 [\d,]+ 筆，平均每天 [\d,]+ 筆。$")
    )
    expect(pg.locator(".chart-note")).to_be_hidden()
    _open_chart(pg)
    expect(pg.locator(".chart-note")).to_contain_text("「未評分」是")
    expect(pg.locator("#chartBtn")).to_have_text("收合圖表")
    assert pg.locator("#chart .bar").count() == 30
    pg.focus("#chart")
    expect(pg.locator("#chartTip")).to_be_visible()
    tip = pg.inner_text("#chartTip")
    assert "2026-11-25" in tip and "尚未結束" in tip
    pg.keyboard.press("ArrowLeft")
    expect(pg.locator("#chartTip")).to_contain_text("2026-11-24")
    pg.keyboard.press("Home")
    expect(pg.locator("#chartTip")).to_contain_text("2026-10-27")
    pg.hover('#chart .bar[data-i="10"] .hit')
    expect(pg.locator("#chartTip")).to_contain_text("2026-11-06")
    pg.click("#chartTblBtn")
    expect(pg.locator("#chartTblBtn")).to_have_attribute("aria-expanded", "true")
    assert pg.locator("#chartTable tbody tr").count() == 30
    sums = pg.evaluate(
        "[...document.querySelectorAll('#chartTable tbody tr')].every(tr => {"
        " const n=[...tr.cells].slice(1).map(c=>+c.textContent.replace(/,/g,''));"
        " return n.slice(0,5).reduce((a,b)=>a+b,0)===n[5]; })"
    )
    assert sums
    pg.click("#chartBtn")
    expect(pg.locator("#chartBody")).to_be_hidden()
    expect(pg.locator("#chartTblBtn")).to_be_hidden()
    expect(pg.locator("#chartBtn")).to_have_attribute("aria-expanded", "false")


def test_chart_stays_open_after_reload(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    _open_chart(pg)
    expect(pg.locator("#chart .bar")).to_have_count(30)
    pg.reload()
    _ready(pg)
    expect(pg.locator("#chartBody")).to_be_visible()
    expect(pg.locator("#chart .bar")).to_have_count(30)


def test_chart_axis_with_a_large_day(open_page: OpenPage, base_url: str) -> None:
    """有一天特別多時，刻度間距跟著放大，最多 5 條、標籤不重疊。"""
    pg = open_page()

    def spike(d: Any) -> Any:
        d["days"][5]["total"] = 2087
        d["days"][5]["sev"]["medium"] += 2000
        return d

    patch_json(pg, "daily", spike)
    _go(pg, base_url)
    _open_chart(pg)
    labels = "#chart text.axis[text-anchor=end]"
    ys = pg.evaluate(f"[...document.querySelectorAll('{labels}')].map(t => t.getBBox().y)")
    assert 2 <= len(ys) <= 6
    assert all(a - b >= 12 for a, b in itertools.pairwise(ys)), ys


def test_chart_with_no_new_cves(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    zero = {k: 0 for k in ("critical", "high", "medium", "low", "none")}
    patch_json(pg, "daily", lambda d: {"days": [x | {"total": 0, "sev": zero} for x in d["days"]]})
    _go(pg, base_url)
    _open_chart(pg)
    assert pg.locator("#chart .grid-line").count() > 0


# ===== 關注 CVE =====


def test_cves_filters(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cves")
    assert _rows(pg) == CVES
    _click(pg, '[data-f="reason"][data-v="kev"]', "#/cves?reason=kev")
    n_kev = _rows(pg)
    assert n_kev == KEV_CVES and pg.locator("#view .row .flag.kev").count() == n_kev
    # 時間範圍即使是預設值也寫出來。
    assert pg.inner_text(".head-count").startswith("KEV・近 90 天・共")
    assert pg.inner_text(".head-count").endswith("・依最新事件日由新到舊")
    # 清除全部條件和其他按鈕同樣是 36px 的外框按鈕。
    clear = pg.locator("#filters [data-clear]")
    expect(clear).to_have_class(re.compile(r"\bbtn\b"))
    box = clear.bounding_box()
    assert box and box["height"] == 36
    _click(pg, '[data-f="sev"][data-v="critical"]', "#/cves?reason=kev&sev=critical")
    sev = pg.evaluate(
        "[...document.querySelectorAll('#view .row .r-top .sev')].map(e=>e.className)"
    )
    assert sev and all("critical" in s for s in sev) and "reason=kev&sev=critical" in pg.url
    assert pg.evaluate("document.activeElement.dataset.v") == "critical"
    _click(pg, "[data-clear]", "#/cves")
    assert _rows(pg) == CVES


def test_cves_sorting_and_empty(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cves")
    _click(pg, '[data-f="sort"][data-v="epss"]', "#/cves?sort=epss")
    ep = pg.evaluate(
        "[...document.querySelectorAll('#view .row')].map(r => {"
        " const b=r.querySelector('.epss b');"
        " return b ? parseFloat(b.textContent.replace('<','')) : -1; })"
    )
    assert ep == sorted(ep, reverse=True), ep[:4]
    _click(pg, '[data-f="sort"][data-v="cvss"]', "#/cves?sort=cvss")
    cv = pg.evaluate(
        "[...document.querySelectorAll('#view .row .r-top .sev')].map(e => {"
        " const b=e.querySelector('b'); return b ? +b.textContent : -1; })"
    )
    assert cv == sorted(cv, reverse=True), cv[:4]
    _go(pg, base_url + "#/cves?reason=epss&sev=low")
    assert _rows(pg) == 0 and pg.locator(".empty").count() == 1
    _click(pg, ".empty [data-clear]", "#/cves")
    assert _rows(pg) == CVES
    _go(pg, base_url + "#/cves?reason=bad&sev=nope&sort=x")
    assert _rows(pg) == CVES


def test_cves_range_uses_the_date_of_the_reason(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cves?reason=epss")
    assert _rows(pg) == 10
    _click(pg, '[data-f="range"][data-v="7"]', "#/cves?reason=epss&range=7")
    assert _rows(pg) == 5 and "近 7 天" in pg.inner_text(".head-count")
    _go(pg, base_url + "#/cves?reason=kev&range=7")
    assert _rows(pg) == 4


def test_critical_counts_from_the_day_cvss_reached_the_threshold(
    open_page: OpenPage, base_url: str
) -> None:
    pg = open_page()

    def late(d: dict[str, Any]) -> dict[str, Any]:
        base = next(i for i in d["items"] if i["reasons"] == ["critical"])
        late = {"id": "CVE-2026-80001", "published": "2026-11-05", "cvss_cross": "2026-11-24"}
        d["items"].append(base | late)
        return d

    patch_json(pg, "cves", late)
    _go(pg, base_url)
    assert _kpis(pg)[2] == "10"
    _go(pg, base_url + "#/cves?reason=critical&range=7")
    assert _rows(pg) == 10
    assert "CVSS 達到 9.0：2026-11-24" in pg.inner_text("#view")


def test_epss_section_without_a_current_score(open_page: OpenPage, base_url: str) -> None:
    """跨過門檻的 CVE 不在最新一天的 EPSS 檔時，epss 為 null。"""
    pg = open_page()

    def drop(d: dict[str, Any]) -> dict[str, Any]:
        crossed = sorted((i for i in d["items"] if i["epss_cross"]), key=lambda i: i["epss_cross"])
        crossed[-1]["epss"] = None
        return d

    patch_json(pg, "cves", drop)
    _go(pg, base_url)
    assert pg.locator(".sec:nth-child(2) .rows > li").count() == 5


def test_epss_observation_is_not_a_new_crossing(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()

    def mark(d: dict[str, Any]) -> dict[str, Any]:
        recent = max(d["items"], key=lambda r: r["epss_cross"] or "")
        recent["epss_observed"] = True
        return d

    patch_json(pg, "cves", mark)
    _go(pg, base_url)
    assert _kpis(pg)[1] == "4"
    _click(pg, ".sec:nth-child(2) .sec-head a", "#/cves?reason=epss&range=7")
    assert _rows(pg) == 4
    _click(pg, '[data-f="range"][data-v="90"]', "#/cves?reason=epss")
    assert _rows(pg) == 10
    expect(pg.locator("#view")).to_contain_text("已達 10%")


# ===== KEV =====


def test_kev(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/kev")
    assert _rows(pg) == KEV_30D
    # 按鈕依時間長短排列，預設是近 30 天。
    ranges = pg.locator('[data-f="range"]')
    expect(ranges).to_have_text(["近 7 天", "近 30 天", "近 90 天", "全部"])
    expect(pg.locator('[data-f="range"][aria-pressed="true"]')).to_have_text("近 30 天")
    assert pg.inner_text(".head-count").startswith("近 30 天・共")
    _click(pg, '[data-f="range"][data-v="7"]', "#/kev?range=7")
    _click(pg, '[data-f="range"][data-v="30"]', "#/kev")
    _click(pg, '[data-f="range"][data-v="all"]', "#/kev?range=all")
    assert _rows(pg) == KEV_TOTAL and "range=all" in pg.url
    _click(pg, '[data-f="flag"][data-v="ransomware"]', "#/kev?range=all&flag=ransomware")
    n = _rows(pg)
    assert n > 0 and pg.locator("#view .row .flag.ransom").count() == n
    _click(pg, '[data-f="flag"][data-v="all"]', "#/kev?range=all")
    _click(pg, '[data-f="sort"][data-v="due"]', "#/kev?range=all&sort=due")
    meta = pg.evaluate("[...document.querySelectorAll('#view .r-meta')].map(m=>m.innerText)")
    first_past = next((i for i, m in enumerate(meta) if "期限已過" in m), len(meta))
    assert all("期限已過" in m for m in meta[first_past:]) and 0 < first_past < len(meta)
    # 還沒到期的由近到遠，過期的由近到遠（日期由新到舊）。
    due = [re.findall(r"\d{4}-\d{2}-\d{2}", m)[-1] for m in meta]
    assert due[:first_past] == sorted(due[:first_past]) and "今天" in meta[0]
    assert due[first_past:] == sorted(due[first_past:], reverse=True)
    assert pg.inner_text(".head-count").endswith("依修補期限由近到遠，過期的排最後")
    assert "美國聯邦機關" in pg.inner_text(".head .rule")


def test_kev_before_the_first_read(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()

    def unread(m: dict[str, Any]) -> dict[str, Any]:
        m["sources"]["kev"] |= {"version": None, "count": 0, "at": None}
        return m

    patch_json(pg, "meta", unread)
    patch_json(pg, "kev", lambda d: {"items": []})
    _go(pg, base_url + "#/kev")
    head = pg.inner_text(".head")
    assert "還沒有讀取成功" in head and "版本" not in head


# ===== 詳細頁與返回還原 =====


def test_detail_and_back(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(1440, 700)
    _go(pg, base_url + "#/cves")
    target = pg.locator("#view .row .r-title a").nth(10)
    target.scroll_into_view_if_needed()
    pg.wait_for_function("window.scrollY > 0")
    y0 = pg.evaluate("window.scrollY")
    href = target.get_attribute("href")
    assert href
    target.click()
    expect(pg).to_have_url(re.compile(re.escape(href) + "$"))
    _ready(pg)
    assert pg.url.endswith(href) and pg.locator(".d-head h1").count() == 1
    assert pg.evaluate("document.activeElement.tagName") == "H1"
    assert "返回關注 CVE" in pg.inner_text(".back")
    # 詳細頁標出返回的目的地分頁，但不是這一頁本身。
    expect(pg.locator(".tab.is-on")).to_have_attribute("href", "#/cves")
    expect(pg.locator(".tab[aria-current]")).to_have_count(0)
    pg.click(".back")
    expect(pg).to_have_url(re.compile(r"#/cves$"))
    _ready(pg)
    pg.wait_for_function(f"Math.abs(window.scrollY - {y0}) < 5")
    y = pg.evaluate("window.scrollY")
    assert y0 > 0 and abs(y - y0) < 5, (y0, y)
    assert pg.evaluate("document.activeElement.getAttribute('href')") == href


def test_detail_content(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cve/" + FOCUS.lower())
    # 直接開啟時返回今日，標出今日。
    expect(pg.locator(".tab.is-on")).to_have_attribute("href", "#/")
    expect(pg.locator(".spark .thr-label")).to_have_text("門檻 10%")
    expect(pg.locator(".spark .x-label")).to_have_count(2)
    assert pg.inner_text(".d-head .cve-id") == FOCUS
    body = pg.inner_text("#view")
    assert "列入 CISA KEV" in body and "修補前先確認" in body and "機器翻譯" in body
    assert "前往今日" in pg.inner_text(".back")
    assert "100.0" not in pg.inner_text(".d-side")
    assert pg.locator(".spark").count() == 1 and pg.locator(".timeline li").count() >= 2
    ext = pg.evaluate(
        "[...document.querySelectorAll('#view a[href^=\"http\"]')]"
        ".every(a => a.target==='_blank' && a.rel.includes('noopener'))"
    )
    assert ext
    expect(pg.locator(".orig summary")).to_have_text("機器翻譯，以原文為準・顯示原文")
    pg.click(".orig summary")
    assert pg.locator('.orig p[lang="en"]').is_visible()
    no_epss = pg.evaluate(
        "fetch('data/cves.json').then(r=>r.json()).then(d=>d.items.find(x=>!x.epss).id)"
    )
    _go(pg, base_url + "#/cve/" + no_epss)
    assert "還沒有 EPSS" in pg.inner_text(".d-side")
    _go(pg, base_url + "#/cve/CVE-1999-0001")
    assert pg.locator(".empty").count() == 1 and "找不到" in pg.inner_text(".empty")


def test_reference_tags_show_only_known_labels(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()

    def tags(d: dict[str, Any]) -> dict[str, Any]:
        d["references"] = [
            {"url": "https://example.com/a", "tags": ["government-resource", "x_refsource_MISC"]},
            {"url": "https://example.com/b", "tags": ["x_transferred"]},
            {"url": "https://example.com/c", "tags": ["patch", "patch"]},
        ]
        return d

    patch_json(pg, f"cve/{FOCUS}", tags)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    labels = pg.evaluate(
        "[...document.querySelectorAll('.refs li')].map(li =>"
        " [...li.querySelectorAll('.rt')].map(x => x.textContent))"
    )
    # 修補連結排最前，未知與重複標籤濾掉。
    assert labels == [["修補"], ["政府資源"], []]


def _gaps(pg: Page, parent: str) -> list[float]:
    """parent 相鄰子元素之間的垂直間距。"""
    gaps: list[float] = pg.evaluate(
        "sel => { const kids = [...document.querySelector(sel).children]"
        ".filter(e => e.offsetParent !== null).map(e => e.getBoundingClientRect());"
        " return kids.slice(1).map((r, i) => Math.round(r.top - kids[i].bottom)); }",
        parent,
    )
    return gaps


def test_page_sections_are_16px_apart(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + f"#/cve/{FOCUS}")
    detail = _gaps(pg, ".d-body")
    assert len(detail) >= 3 and set(detail) == {16}, detail
    _go(pg, base_url + "#/cves")
    # 篩選列接在頁首卡下方，不留間距。
    assert _gaps(pg, "#view") == [0, 16]
    _go(pg, base_url)
    assert set(_gaps(pg, "#view")) == {16}


# ===== 長清單 =====


def _many_kev(n: int) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """KEV 清單複製到 n 筆，編號依序遞增，列入日期都在近 30 天內。"""

    def change(d: dict[str, Any]) -> dict[str, Any]:
        base = d["items"][0]
        d["items"] = [base | {"id": f"CVE-2026-{80000 + i}"} for i in range(n)]
        return d

    return change


def test_long_list_loads_in_batches(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    patch_json(pg, "kev", _many_kev(450))
    _go(pg, base_url + "#/kev?range=all")
    assert _rows(pg) == 100
    assert "已顯示 100 / 450 筆" in pg.inner_text("#listMore")
    _load_more(pg)
    assert _rows(pg) == 200
    # 焦點移到第一個新項目，新載入的筆數由 aria-live 念出。
    assert pg.evaluate(
        "document.activeElement.closest('li')"
        " === document.querySelectorAll('#view ol.rows > li')[100]"
    )
    assert pg.inner_text("#live") == "已顯示 200 / 450 筆"
    # 捲到底自動載入，到 400 筆為止，之後只用按鈕。
    for expected in (300, 400):
        pg.evaluate("window.scrollTo(0, document.documentElement.scrollHeight)")
        pg.wait_for_function(
            f"document.querySelectorAll('#view ol.rows > li').length === {expected}"
        )
    pg.evaluate("window.scrollTo(0, document.documentElement.scrollHeight)")
    pg.wait_for_timeout(300)
    assert _rows(pg) == 400
    pg.click("#moreBtn")
    assert _rows(pg) == 450 and "已顯示全部 450 筆" in pg.inner_text("#listMore")
    assert pg.locator("#moreBtn").count() == 0


def test_focusing_the_more_button_does_not_load(open_page: OpenPage, base_url: str) -> None:
    """螢幕閱讀器跳到按鈕時，頁面捲到按鈕；不自動載入，按鈕與焦點留在原處。"""
    pg = open_page()
    patch_json(pg, "kev", _many_kev(450))
    _go(pg, base_url + "#/kev?range=all")
    pg.focus("#moreBtn")
    pg.evaluate("new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
    assert _rows(pg) == 100
    assert pg.evaluate("document.activeElement.id") == "moreBtn"
    pg.keyboard.press("Enter")
    assert _rows(pg) == 200


def test_long_cve_list_loads_in_batches(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()

    def many(d: dict[str, Any]) -> dict[str, Any]:
        base = d["items"][0]
        d["items"] = [base | {"id": f"CVE-2026-{80000 + i}"} for i in range(150)]
        return d

    patch_json(pg, "cves", many)
    _go(pg, base_url + "#/cves")
    assert _rows(pg) == 100
    _load_more(pg)
    assert _rows(pg) == 150 and "已顯示全部 150 筆" in pg.inner_text("#listMore")
    # 重新整理後保留已載入的筆數。
    pg.reload()
    _ready(pg)
    assert _rows(pg) == 150


def test_long_list_restores_loaded_rows_on_back(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    patch_json(pg, "kev", _many_kev(250))

    def focus_detail(route: Route) -> None:
        url = route.request.url.rsplit("/", 1)[0] + f"/{FOCUS}.json"
        route.fulfill(response=route.fetch(url=url))

    # 複製出來的編號沒有詳細頁，借用 FOCUS 的內容。
    pg.route("**/data/cve/CVE-2026-8*.json", focus_detail)
    _go(pg, base_url + "#/kev?range=all")
    _load_more(pg)
    target = pg.locator("#view ol.rows > li").nth(150).locator(".r-title a")
    target.scroll_into_view_if_needed()
    y0 = pg.evaluate("window.scrollY")
    href = target.get_attribute("href")
    assert href
    target.click()
    expect(pg).to_have_url(re.compile(re.escape(href) + "$"))
    _ready(pg)
    pg.go_back()
    _ready(pg)
    assert _rows(pg) == 200
    pg.wait_for_function(f"Math.abs(window.scrollY - {y0}) < 5")
    # 換篩選條件時回到第一批。
    pg.evaluate("window.scrollTo(0, 0)")
    _click(pg, '[data-f="sort"][data-v="due"]', "#/kev?range=all&sort=due")
    assert _rows(pg) == 100


def test_short_list_has_no_more_button(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cves")
    assert _rows(pg) == CVES and pg.locator("#moreBtn").count() == 0
    assert pg.inner_text("#listMore").strip() == ""


# ===== 版面 =====


@pytest.mark.parametrize("route", ["", "#/cves", f"#/cve/{FOCUS}"])
def test_content_width_is_capped_and_centered(
    open_page: OpenPage, base_url: str, route: str
) -> None:
    pg = open_page(2560, 900)
    _go(pg, base_url + route)
    view = pg.evaluate("document.documentElement.clientWidth")
    for sel in (".hdr-in", ".wrap", ".foot-in"):
        box = pg.locator(sel).bounding_box()
        assert box is not None and box["width"] == 1680, f"{sel} 最寬 1680px"
        assert abs(box["x"] - (view - box["x"] - box["width"])) <= 1, f"{sel} 置中"


@pytest.mark.parametrize("width", [1440, 2560])
def test_detail_page_fills_the_content_width(
    open_page: OpenPage, base_url: str, width: int
) -> None:
    pg = open_page(width, 800)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    page, tabs = pg.locator(".d-page").bounding_box(), pg.locator(".tabbar").bounding_box()
    back, side = pg.locator(".d-page .back").bounding_box(), pg.locator(".d-side").bounding_box()
    assert page and tabs and back and side
    assert page["x"] == tabs["x"] and page["width"] == tabs["width"], "詳細頁和分頁列同寬"
    assert back["x"] == tabs["x"], "返回按鈕和分頁列左緣對齊"
    assert side["x"] + side["width"] == tabs["x"] + tabs["width"], "右欄貼齊右緣"
    assert 260 <= side["width"] <= 320


def test_mini_bar_appears_after_the_title_scrolls_away(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(1440, 700)

    # 內文比右欄長時右欄才會吸頂；虛構資料的內文太短，補上參考連結。
    def long(d: dict[str, Any]) -> dict[str, Any]:
        d["references"] += [{"url": f"https://example.com/{i}", "tags": []} for i in range(20)]
        return d

    patch_json(pg, f"cve/{FOCUS}", long)
    _go(pg, base_url + "#/cves")
    _click(pg, f'#view a[href="#/cve/{FOCUS}"]', f"#/cve/{FOCUS}")
    mini = pg.locator(".d-mini")
    expect(mini).to_be_hidden()
    pg.evaluate("window.scrollTo(0, 400)")
    expect(mini).to_be_visible()
    expect(mini.locator(".d-mini-id")).to_have_text(FOCUS)
    expect(mini.locator(".d-mini-title")).to_have_text(pg.inner_text(".d-head h1"))
    tabs = pg.locator("#subnav").bounding_box()
    bar = mini.bounding_box()
    side = pg.locator(".d-side").bounding_box()
    assert tabs and bar and side
    assert tabs["y"] + tabs["height"] <= 0, "詳細頁的分頁列跟著捲走"
    assert bar["y"] == 0, "固定列貼齊視窗頂端"
    assert bar["height"] <= 60, "固定列只佔一行"
    assert side["y"] >= bar["y"] + bar["height"], "右欄不被固定列蓋住"
    pg.evaluate("window.scrollTo(0, 0)")
    expect(mini).to_be_hidden()
    pg.evaluate("window.scrollTo(0, 400)")
    expect(mini).to_be_visible()
    mini.locator(".d-mini-back").click()
    expect(pg).to_have_url(re.compile(r"#/cves$"))
    _ready(pg)


def test_mini_bar_is_not_used_on_narrow_screens(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(390, 800)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    pg.evaluate("window.scrollTo(0, 600)")
    pg.wait_for_function("window.scrollY === 600")
    expect(pg.locator(".d-mini")).to_be_hidden()


@pytest.mark.parametrize(("width", "title"), [(390, "22px"), (1280, "28px")])
def test_kev_box_heading_keeps_its_size_under_detail_title(
    open_page: OpenPage, base_url: str, width: int, title: str
) -> None:
    pg = open_page(width, 800)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    expect(pg.locator(".d-head > h1")).to_have_css("font-size", title)
    expect(pg.locator(".kev-box h2")).to_have_css("font-size", "14px")


# ===== 搜尋 =====


def test_search(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    pg.keyboard.press("/")
    assert pg.evaluate("document.activeElement.id") == "q"
    pg.keyboard.type("94440")
    expect(pg.locator("#qList .dd-item").first).to_be_visible()
    assert FOCUS in pg.inner_text("#qList .dd-item >> nth=0")
    pg.keyboard.press("Enter")
    expect(pg).to_have_url(re.compile(re.escape(f"#/cve/{FOCUS}") + "$"))
    assert pg.url.endswith(f"#/cve/{FOCUS}")
    _ready(pg)
    pg.fill("#q", "sorell")
    expect(pg.locator("#qFoot")).to_contain_text("共")
    n = pg.locator("#qList .dd-item").count()
    assert n > 0 and "共" in pg.inner_text("#qFoot")
    pg.keyboard.press("ArrowDown")
    assert pg.get_attribute("#q", "aria-activedescendant") == "opt1"
    pg.keyboard.press("Escape")
    expect(pg.locator("#qPanel")).to_be_hidden()
    assert pg.locator("#qPanel").is_hidden()
    pg.fill("#q", "zzzz")
    expect(pg.locator("#qFoot")).to_contain_text("找不到")
    assert "找不到" in pg.inner_text("#qFoot")
    # Tab 離開搜尋框時關閉下拉選單。
    pg.keyboard.press("Tab")
    expect(pg.locator("#qPanel")).to_be_hidden()


@pytest.mark.parametrize("action", ["open", "back", "filter"])
def test_search_keeps_focus_when_the_page_finishes_loading(
    open_page: OpenPage, base_url: str, action: str
) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cves")
    if action == "back":
        pg.locator("#view .r-title a").first.click()
        _ready(pg)
    # 搜尋索引也讀 meta.json，先載入索引再延遲頁面的請求。
    q, items = pg.locator("#q"), pg.locator("#qList .dd-item")
    q.fill("cve")
    expect(items.first).to_be_visible()
    pg.click("#qClear")
    pg.evaluate("dataCache.delete('meta')")
    held: list[Route] = []
    pg.route("**/data/meta.json", held.append, times=1)
    with pg.expect_request("**/data/meta.json"):
        if action == "open":
            pg.click('.tab[href="#/kev"]')
        elif action == "back":
            pg.go_back()
        else:
            pg.locator('#filters button[aria-pressed="false"]').first.click()
    q.fill("cve")
    expect(items.first).to_be_visible()
    pg.evaluate("delete document.querySelector('#view').dataset.hash")
    held[0].continue_()
    _ready(pg)
    pg.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    expect(q).to_be_focused()
    expect(items.first).to_be_visible()


def test_back_focuses_the_link_when_the_viewport_shrinks(
    open_page: OpenPage, base_url: str
) -> None:
    pg = open_page(390, 500)
    _go(pg, base_url + "#/cves")
    link = pg.locator("#view .r-title a").last
    link.click()
    _ready(pg)
    pg.set_viewport_size({"width": 390, "height": 150})
    pg.go_back()
    expect(link).to_be_focused()
    expect(link).not_to_be_in_viewport()


@pytest.mark.parametrize("action", ["reload", "forward_back"])
def test_link_scrolled_out_of_view_is_not_focused_again(
    open_page: OpenPage, base_url: str, action: str
) -> None:
    pg = open_page(390, 500)
    _go(pg, base_url + "#/cves")
    link = pg.locator("#view .r-title a").last
    link.click()
    _ready(pg)
    pg.go_back()
    expect(link).to_be_focused()
    expect(link).to_be_in_viewport()
    pg.evaluate("window.scrollTo(0, 0)")
    pg.click("#themeBtn")
    pg.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    if action == "reload":
        pg.reload()
    else:
        pg.go_forward()
        _ready(pg)
        pg.go_back()
    expect(link).to_be_attached()
    _ready(pg)
    pg.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    expect(link).not_to_be_focused()
    pg.keyboard.press("Tab")
    pg.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    assert pg.evaluate("scrollY") == 0


@pytest.mark.parametrize("searching", [True, False])
@pytest.mark.parametrize("action", ["back", "reload"])
def test_scroll_is_restored_unless_searching(
    open_page: OpenPage, base_url: str, action: str, searching: bool
) -> None:
    pg = open_page(390, 500)
    _go(pg, base_url + "#/cves")
    links = pg.locator("#view .r-title a")
    links.last.scroll_into_view_if_needed()
    pg.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    y = pg.evaluate("scrollY")
    assert y > 200
    if action == "back":
        links.last.click()
        _ready(pg)
        pg.evaluate("dataCache.delete('meta')")
    held: list[Route] = []
    pg.route("**/data/meta.json", held.append, times=1)
    with pg.expect_request("**/data/meta.json"):
        pg.go_back() if action == "back" else pg.reload()
    view, q = pg.locator("#view"), pg.locator("#q")
    expect(view).to_have_attribute("aria-busy", "true")
    if searching:
        pg.keyboard.press("/")
        pg.keyboard.type("e")
    held[0].continue_()
    expect(view).not_to_have_attribute("aria-busy", "true")
    pg.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    if searching:
        expect(q).to_be_focused()
        expect(q).to_be_in_viewport()
    else:
        assert pg.evaluate("scrollY") == pytest.approx(y, abs=2)


def test_search_ignores_keys_while_composing(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    url = pg.url
    pg.fill("#q", "sorell")
    expect(pg.locator("#qList .dd-item").first).to_be_visible()
    # 結束組字的按鍵可能只帶 keyCode 229，isComposing 是 false。
    for init in ({"isComposing": True}, {"keyCode": 229}):
        for key in ("Enter", "Escape"):
            pg.locator("#q").dispatch_event("keydown", {"key": key} | init)
    expect(pg.locator("#q")).to_have_value("sorell")
    expect(pg.locator("#qPanel")).to_be_visible()
    expect(pg).to_have_url(url)


def test_search_error_stops_retrying_and_allows_manual_retry(
    open_page: OpenPage, base_url: str, errors: PageErrors
) -> None:
    """索引讀取失敗時不重試迴圈，按重試按鈕才重新讀取。"""
    pg = open_page()
    _go(pg, base_url)
    # 讓 cache 過期後，只攔截下一次請求使其回 500。
    pg.clock.set_fixed_time(NOW + timedelta(hours=1))
    hits = {"n": 0, "fail": True}

    def fail_cves(route: Route) -> None:
        hits["n"] += 1
        if hits["fail"]:
            route.fulfill(status=500, body="error")
        else:
            route.fallback()

    pg.route("**/data/cves.json", fail_cves)
    pg.fill("#q", "sorell")
    expect(pg.locator("#qRetry")).to_be_visible()
    pg.wait_for_timeout(200)
    assert hits["n"] == 1
    errors.failed.clear()
    hits["fail"] = False
    pg.click("#qRetry")
    expect(pg.locator("#qList .dd-item").first).to_be_visible()


def test_search_error_retries_when_the_box_is_focused_again(
    open_page: OpenPage, base_url: str, errors: PageErrors
) -> None:
    pg = open_page()
    _go(pg, base_url)
    pg.clock.set_fixed_time(NOW + timedelta(hours=1))
    failing = {"on": True}

    def fail_cves(route: Route) -> None:
        if failing["on"]:
            route.fulfill(status=500, body="error")
        else:
            route.fallback()

    pg.route("**/data/cves.json", fail_cves)
    q = pg.locator("#q")
    q.fill("sorell")
    expect(pg.locator("#qRetry")).to_be_visible()
    errors.failed.clear()
    failing["on"] = False
    q.blur()
    q.focus()
    expect(pg.locator("#qList .dd-item").first).to_be_visible()


def _next_day(pg: Page) -> None:
    """瀏覽器時鐘跨過 UTC 日期後，分頁回到前景。"""
    pg.clock.set_fixed_time(NOW + timedelta(days=1))
    pg.evaluate("document.dispatchEvent(new Event('visibilitychange'))")


def test_search_after_the_day_changes(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    q, title = pg.locator("#q"), pg.locator("#qList .dd-item .dd-repo").first
    q.fill("sorell")
    expect(title).to_have_text(CJK)
    requests: list[str] = []
    pg.on("request", lambda r: requests.append(r.url))
    _next_day(pg)
    q.fill("sorell hyper")
    expect(title).to_have_text(CJK)
    assert any(u.endswith("/data/cves.json") for u in requests), requests


@pytest.mark.parametrize("failed", [False, True])
def test_search_ignores_the_index_requested_before_the_day_changed(
    open_page: OpenPage, base_url: str, failed: bool
) -> None:
    pg = open_page()
    _go(pg, base_url)
    pg.clock.set_fixed_time(NOW + timedelta(minutes=10))
    held: list[Route] = []
    pg.route("**/data/cves.json", held.append, times=1)
    q, items = pg.locator("#q"), pg.locator("#qList .dd-item")
    with pg.expect_request("**/data/cves.json"):
        q.fill("cve")
    _next_day(pg)
    # 不再輸入也要看到重新載入的結果。
    expect(items.nth(1)).to_be_visible()
    q.press("ArrowDown")
    with pg.expect_event("requestfailed" if failed else "requestfinished"):
        held[0].abort() if failed else held[0].continue_()
    pg.evaluate("new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done)))")
    expect(items.nth(1)).to_have_attribute("aria-selected", "true")


@pytest.mark.parametrize("path", ["#/cves", "#/kev", "#/about", "#/stack"])
def test_search_opens_selection_when_a_page_requested_before_the_day_changed_loads(
    open_page: OpenPage, base_url: str, path: str
) -> None:
    pg = open_page()
    held: list[Route] = []
    pg.route("**/data/cves.json", held.append, times=1)
    with pg.expect_request("**/data/cves.json"):
        pg.goto(base_url + path)
    _next_day(pg)
    q, items = pg.locator("#q"), pg.locator("#qList .dd-item")
    q.fill("cve")
    expect(items.nth(1)).to_be_visible()
    q.press("ArrowDown")
    href = items.nth(1).locator("a").get_attribute("href")
    held[0].continue_()
    _ready(pg)
    q.press("Enter")
    expect(pg).to_have_url(f"{base_url}{href}")


def test_loading_more_after_the_day_changes(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()

    def many(d: dict[str, Any]) -> dict[str, Any]:
        base = d["items"][0] | {"epss_cross": "2026-11-20"}
        d["items"] = [base | {"id": f"CVE-2026-{80000 + i}"} for i in range(150)]
        return d

    patch_json(pg, "cves", many)
    _go(pg, base_url + "#/cves")
    _next_day(pg)
    _load_more(pg)
    expect(pg.locator("#view .rows > li")).to_have_count(150)


def test_data_requests_revalidate_with_the_server(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    pg.add_init_script("""
      window.__fetches = [];
      const orig = window.fetch;
      window.fetch = (url, init) => {
        window.__fetches.push({ url: String(url), cache: init?.cache ?? null });
        return orig(url, init);
      };
    """)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    fetches: list[dict[str, Any]] = pg.evaluate("window.__fetches")
    data = [f for f in fetches if "data/" in f["url"]]
    assert data
    assert all(f["cache"] == "no-cache" for f in data), data


def _outline(pg: Page, selector: str) -> str:
    style: str = pg.locator(selector).evaluate("e => getComputedStyle(e).outlineStyle")
    return style


def test_focus_moved_by_keyboard_shows_outline_except_page_title(
    open_page: OpenPage, base_url: str
) -> None:
    pg = open_page()

    def many_affected(d: dict[str, Any]) -> dict[str, Any]:
        row = {"vendor": "Sorell", "product": STACK, "versions": "< 1.0", "fixed": "1.0"}
        d["affected"] = [row] * 12
        return d

    patch_json(pg, f"cve/{FOCUS}", many_affected)
    _go(pg, base_url + "#/cves")
    pg.locator(f'#view a[href="#/cve/{FOCUS}"]').focus()
    pg.keyboard.press("Enter")
    _ready(pg)
    expect(pg.locator("#view h1")).to_be_focused()
    assert _outline(pg, "#view h1") == "none"
    pg.locator("[data-expand-rows]").first.focus()
    pg.keyboard.press("Enter")
    rows = pg.locator(".d-body .tbl tbody tr")
    expect(rows.nth(10)).to_be_focused()
    assert _outline(pg, ".d-body .tbl tbody tr:focus") == "solid"


def test_filter_scrolls_back_to_list_top(open_page: OpenPage, base_url: str) -> None:
    """在長清單中段切換篩選時捲回清單開頭，不留在頁尾。"""
    pg = open_page(1440, 700)
    patch_json(pg, "kev", _many_kev(250))
    _go(pg, base_url + "#/kev?range=all")
    _load_more(pg)
    pg.evaluate("window.scrollTo(0, document.documentElement.scrollHeight)")
    pg.wait_for_function("window.scrollY > 500")
    _click(pg, '[data-f="sort"][data-v="due"]', "#/kev?range=all&sort=due")
    assert pg.evaluate("window.scrollY") < 300
    assert _rows(pg) == 100


def test_mobile_severity_filters_wrap_without_clipping(open_page: OpenPage, base_url: str) -> None:
    """360px 寬度下，所有嚴重度篩選按鈕都在容器內可見，不被右側裁切。"""
    pg = open_page(360, 800)
    _go(pg, base_url + "#/cves")
    seg = pg.locator("#filters .f-group:nth-child(3) .seg")
    assert pg.evaluate("el => el.scrollWidth <= el.clientWidth", seg.element_handle())
    expect(pg.locator('[data-f="sev"][data-v="none"]')).to_be_visible()
    # 360px 寬度下，每個分頁按鈕背景完整包住文字與徽章，文字不超出按鈕外緣。
    tabs_fit = pg.evaluate(
        "[...document.querySelectorAll('#tabs .tab')].every(el => el.scrollWidth <= el.clientWidth)"
    )
    assert tabs_fit


def _touch_tap(pg: Page, selector: str) -> None:
    """以觸控事件點按元素中心；瀏覽器會依序送出 pointer、相容的 mouse 事件與 focus。"""
    box = pg.locator(selector).bounding_box()
    assert box is not None
    point = {"x": box["x"] + box["width"] / 2, "y": box["y"] + box["height"] / 2}
    cdp = pg.context.new_cdp_session(pg)
    cdp.send("Emulation.setTouchEmulationEnabled", {"enabled": True, "maxTouchPoints": 1})
    cdp.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [point]})
    cdp.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})


TWO_FRAMES = "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))"


def test_chart_touch_tap_shows_the_tapped_day(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    _open_chart(pg)
    _touch_tap(pg, '#chart .bar[data-i="5"] .hit')
    expect(pg.locator("#chart")).to_be_focused()
    pg.evaluate(TWO_FRAMES)
    tip = pg.locator("#chartTip")
    expect(tip).to_be_visible()
    expect(tip).to_contain_text("2026-11-01")
    _touch_tap(pg, "#view h1")
    expect(tip).to_be_hidden()
    expect(pg.locator("#chart .bar.on")).to_have_count(0)


def test_epss_trend_touch_tap_keeps_the_tip(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(390, 800)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    pg.locator("#epssSpark").scroll_into_view_if_needed()
    _touch_tap(pg, "#epssSpark")
    expect(pg.locator("#epssSpark")).to_be_focused()
    pg.evaluate(TWO_FRAMES)
    tip = pg.locator("#epssTip")
    expect(tip).to_be_visible()
    _touch_tap(pg, "#view h1")
    expect(tip).to_be_hidden()


def test_epss_trend_marks_the_hovered_day(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + f"#/cve/{FOCUS}")
    dot = pg.locator("#epssDot")
    expect(dot).to_be_hidden()
    pg.hover("#epssSpark")
    expect(pg.locator("#epssTip")).to_be_visible()
    expect(dot).to_be_visible()
    pg.mouse.move(0, 0)
    expect(dot).to_be_hidden()


def test_detail_sidebar_fits_in_laptop_viewport(open_page: OpenPage, base_url: str) -> None:
    """768px 高度下右欄不超出視窗底緣，可捲動看到外部連結。"""
    pg = open_page(1440, 768)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    overflow_y = pg.evaluate("getComputedStyle(document.querySelector('.d-side')).overflowY")
    max_h = pg.evaluate("parseFloat(getComputedStyle(document.querySelector('.d-side')).maxHeight)")
    assert overflow_y == "auto" and max_h < 768


# ===== 狀態 =====


def _empty(pg: Page) -> None:
    patch_json(pg, "cves", lambda d: {"items": []})
    patch_json(pg, "kev", lambda d: {"items": []})
    patch_json(pg, "daily", lambda d: {"days": []})


def _stale(meta: dict[str, Any]) -> dict[str, Any]:
    """KEV 連續 5 小時讀取失敗；EPSS 停在 3 天前。"""
    meta["sources"]["kev"] |= {"at": "2026-11-24T23:02:00Z", "ok": False}
    meta["sources"]["epss"] |= {"date": "2026-11-22"}
    return meta


def test_empty_state(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _empty(pg)
    _go(pg, base_url)
    assert "還沒有資料" in pg.inner_text(".empty")
    _go(pg, base_url + "#/kev")
    assert pg.locator(".empty").count() == 1


def test_loading_skeleton(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    pg.route("**/data/*.json", lambda route: None)
    pg.goto(base_url)
    expect(pg.locator(".sk").first).to_be_attached()
    assert pg.locator(".sk").count() > 0 and pg.get_attribute("#view", "aria-busy") == "true"
    elapsed = pg.locator("#view .wait-elapsed")
    expect(elapsed).to_contain_text(re.compile("正在讀取「今日」的資料，已等候 [2-9] 秒"))
    expect(elapsed).to_have_attribute("aria-hidden", "true")
    expect(pg.locator("#live")).to_have_text("正在讀取「今日」的資料。")
    expect(elapsed).not_to_have_text(elapsed.inner_text())
    expect(pg.locator("#live")).to_have_text("正在讀取「今日」的資料。")
    expect(pg.locator("#view [role=status]")).to_have_count(0)


def test_error_and_retry(open_page: OpenPage, base_url: str, errors: PageErrors) -> None:
    pg = open_page()
    failing = {"on": True}

    def handler(route: Route) -> None:
        if failing["on"]:
            route.abort()
        else:
            route.fallback()

    pg.route("**/data/*.json", handler)
    pg.goto(base_url)
    expect(pg.locator(".empty")).to_be_visible()
    assert "讀取資料失敗" in pg.inner_text(".empty") and pg.locator("[data-retry]").count() == 1
    # 讀取失敗時 app.js 以 console.error 記下原因，這是預期的錯誤。
    assert errors.errors and all("Failed to fetch" in e for e in errors.errors)
    errors.errors.clear()
    failing["on"] = False
    pg.click("[data-retry]")
    _ready(pg)
    expect(pg.locator(".kpis")).to_be_visible()


def test_error_title_uses_the_empty_state_size(
    open_page: OpenPage, base_url: str, errors: PageErrors
) -> None:
    pg = open_page()
    pg.route("**/data/*.json", lambda route: route.abort())
    pg.goto(base_url)
    title = pg.locator(".empty h1")
    expect(title).to_be_visible()
    assert title.evaluate("e => getComputedStyle(e).fontSize") == "20px"
    errors.errors.clear()


def test_stale_sources(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    patch_json(pg, "meta", _stale)
    _go(pg, base_url)
    note = pg.inner_text(".notice")
    assert note.strip() == (
        "資料停更：KEV 停在 2026-11-25 07:02、EPSS 停在 2026-11-22。查看資料來源"
    )
    _click(pg, '.notice a[href="#/about"]', "#/about")
    assert pg.locator(".st-bad").count() == 2


def _at(delta: timedelta) -> str:
    return (NOW - delta).isoformat().replace("+00:00", "Z")


@pytest.mark.parametrize(
    ("change", "stale"),
    [
        ({"cve": {"data_at": _at(timedelta(hours=11, minutes=59)), "ok": True}}, None),
        ({"cve": {"data_at": _at(timedelta(hours=12, minutes=1)), "ok": True}}, "CVE 停在"),
        ({"cve": {"data_at": None, "ok": True}}, "CVE 還沒有讀取成功"),
        ({"kev": {"at": None, "ok": True}}, "KEV 還沒有讀取成功"),
        ({"epss": {"date": "2026-11-23"}}, None),
        ({"epss": {"date": "2026-11-22"}}, "EPSS 停在 2026-11-22"),
        ({"epss": {"date": None}}, "EPSS 還沒有讀取成功"),
    ],
    ids=[
        "cve-11h59m",
        "cve-12h01m",
        "cve-never",
        "kev-never",
        "epss-2-days",
        "epss-3-days",
        "epss-never",
    ],
)
def test_stale_boundaries(
    open_page: OpenPage, base_url: str, change: dict[str, dict[str, Any]], stale: str | None
) -> None:
    pg = open_page()

    def patch(m: dict[str, Any]) -> dict[str, Any]:
        for k, v in change.items():
            m["sources"][k] |= v
        return m

    patch_json(pg, "meta", patch)
    _go(pg, base_url)
    if stale is None:
        assert pg.locator(".notice").count() == 0
    else:
        assert stale in pg.inner_text(".notice")


def test_meta_without_the_data_time_uses_the_read_time(open_page: OpenPage, base_url: str) -> None:
    """部署期間新的 app.js 可能讀到沒有 data_at 的 meta.json。"""
    pg = open_page()

    def old(m: dict[str, Any]) -> dict[str, Any]:
        del m["sources"]["cve"]["data_at"]
        return m

    patch_json(pg, "meta", old)
    _go(pg, base_url + "#/about")
    assert pg.locator(".st-bad").count() == 0
    assert "2026-11-25 11:05" in pg.inner_text("#view table >> nth=0")


def test_long_open_tab_reloads_data(open_page: OpenPage, base_url: str) -> None:
    """分頁開了幾個小時後換頁，用新的 meta.json 判定停更。"""
    pg = open_page()
    later = NOW + timedelta(hours=4)
    fetched: list[str] = []

    def refreshed(m: dict[str, Any]) -> dict[str, Any]:
        fetched.append(m["generated_at"])
        if len(fetched) > 1:
            for k in ("cve", "kev"):
                at = (later - timedelta(minutes=30)).isoformat()
                m["sources"][k] |= {"at": at} | ({"data_at": at} if k == "cve" else {})
        return m

    patch_json(pg, "meta", refreshed)
    _go(pg, base_url)
    pg.clock.set_fixed_time(later)
    _click(pg, "#hdrInfo a", "#/about")
    assert len(fetched) == 2 and pg.locator(".st-bad").count() == 0


# ===== 特殊內容 =====


XSS = '<img src=x onerror="window.pwned=1">'


def test_cve_text_is_not_html(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()

    def item(d: dict[str, Any]) -> dict[str, Any]:
        for i in d["items"]:
            if i["id"] == FOCUS:
                i |= {"title": f"Flaw {XSS} & co", "vendor": XSS, "product": '"Q" & <b>'}
                i.pop("title_tr", None)
        return d

    def detail(d: dict[str, Any]) -> dict[str, Any]:
        d.pop("desc_tr", None)
        d["desc"] = f"Desc {XSS}"
        d["affected"][0] |= {"product": XSS, "versions": "< 2 & <3"}
        d["references"][0]["url"] = 'https://example.com/a"onmouseover="window.pwned=1'
        return d

    patch_json(pg, "cves", item)
    patch_json(pg, "kev", item)
    patch_json(pg, f"cve/{FOCUS}", detail)
    _go(pg, base_url + "#/cves")
    assert f"Flaw {XSS} & co" in pg.inner_text("#view")
    _go(pg, base_url + f"#/cve/{FOCUS}")
    body = pg.inner_text("#view")
    assert f"Desc {XSS}" in body and "< 2 & <3" in body
    pg.fill("#q", "flaw <img")
    expect(pg.locator("#qList .dd-item").first).to_be_visible()
    assert pg.locator("#view img, #qList img, #view b:text('Q')").count() == 0
    assert pg.evaluate("window.pwned") is None


# ===== 關於資料 =====


def test_about(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    # 不在分頁列，入口是頁首的更新時間。
    assert pg.locator(".tab").count() == 3
    _click(pg, "#hdrInfo a", "#/about")
    assert pg.locator("section:has(#srcT) tbody tr").count() == 3
    expect(pg.locator("section:has(#scopeT) .block-body")).to_contain_text("CVSS ≥ 9.0")
    # 門檻校準預設收合。
    cal = pg.locator("details.cal")
    assert cal.get_attribute("open") is None
    cal.locator("summary").click()
    assert pg.locator(".cal tr.cur").count() == 2
    expect(pg.locator(".cal summary p")).to_contain_text("下表是")
    expect(pg.locator(".cal summary p")).not_to_contain_text("暫定值")


def test_about_marks_thresholds_provisional_while_calibrating(
    open_page: OpenPage, base_url: str
) -> None:
    pg = open_page()

    def calibrating(meta: Any) -> Any:
        meta["thresholds"]["calibrating_until"] = "2099-12-31"
        return meta

    patch_json(pg, "meta", calibrating)
    _go(pg, base_url + "#/about")
    expect(pg.locator(".cal summary p")).to_contain_text("門檻在 2099-12-31 之前是暫定值")


def test_old_rules_url_opens_today(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/rules")
    expect(pg.locator("#view h1")).to_have_text("今日")


# ===== 無障礙 =====


def test_skip_link_keeps_the_page(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cves?reason=kev")
    pg.focus(".skip")
    pg.keyboard.press("Enter")
    assert pg.url.endswith("#/cves?reason=kev")
    assert pg.evaluate("document.activeElement.id") == "main"
    assert _rows(pg) == KEV_CVES


# ===== 主題 =====


def test_theme(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    pg.click("#themeBtn")
    assert pg.get_attribute("html", "data-theme") == "light"
    pg.click("#themeBtn")
    pg.reload()
    _ready(pg)
    assert pg.get_attribute("html", "data-theme") == "dark"


# ===== 英文介面 =====


@pytest.mark.parametrize("route", [*ROUTES[:3], *ROUTES[4:], ROUTES[3], "#/cve/CVE-1999-0001"])
def test_english_has_no_chinese(open_page: OpenPage, base_url_en: str, route: str) -> None:
    pg = open_page()
    _go(pg, base_url_en + route)
    text = pg.evaluate(UI_TEXT_JS)
    assert not CJK.search(text), CJK.findall(text)[:5]


def test_english_stale_and_translation_note(open_page: OpenPage, base_url_en: str) -> None:
    pg = open_page()
    patch_json(pg, "meta", _stale)
    _go(pg, base_url_en)
    assert not CJK.search(pg.evaluate(UI_TEXT_JS))
    pg.unroute("**/data/meta.json")
    _go(pg, base_url_en + f"#/cve/{FOCUS}")
    assert pg.locator(".orig").count() == 0


# ===== 寬度 =====


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize("width", [360, 390, 768, 1100, 1440, 2560])
def test_no_horizontal_scroll(open_page: OpenPage, base_url: str, width: int, scheme: str) -> None:
    pg = open_page(width, 900, scheme)
    overflow = {}
    for route in ROUTES:
        _go(pg, base_url + route)
        overflow[route or "#/"] = pg.evaluate(
            "document.documentElement.scrollWidth - document.documentElement.clientWidth"
        )
    for route, over in overflow.items():
        assert over <= 0, f"{width}px {scheme} {route}：{over}"


# ===== 頁尾 =====


@pytest.mark.parametrize(
    ("lang", "texts"),
    [
        (
            "zh",
            [
                "starstrata 每日趨勢（另開分頁）",
                "starcore 項目收藏（另開分頁）",
                "starfault CVE 警示",
            ],
        ),
        (
            "en",
            [
                "starstrata daily trends (opens in a new tab)",
                "starcore project picks (opens in a new tab)",
                "starfault CVE alerts",
            ],
        ),
    ],
)
def test_footer_lists_the_family_and_the_source(
    open_page: OpenPage, server_url: str, lang: str, texts: list[str]
) -> None:
    pg = open_page()
    _go(pg, f"{server_url}{lang}/")
    expect(pg.locator(".fam-links li")).to_have_text(texts)
    current = pg.locator(".fam-links [aria-current='page']")
    expect(current).to_have_count(1)
    expect(current).to_contain_text("starfault")
    links = pg.locator(".fam-links a")
    expect(links).to_have_count(2)
    assert [links.nth(i).get_attribute("href") for i in range(2)] == [STARSTRATA_URL, STARCORE_URL]
    assert [links.nth(i).get_attribute("target") for i in range(2)] == ["_blank", "_blank"]
    expect(pg.locator(".foot-src")).to_contain_text(GITHUB_REPO)
    expect(pg.locator(".foot")).not_to_contain_text("CISA KEV")


# ===== 我的技術棧 =====


def _set_stack(pg: Page, text: str, only: bool = True) -> None:
    pg.evaluate(
        "([text, only]) => { localStorage.setItem('starfault-stack', text);"
        " only ? localStorage.setItem('starfault-stack-only', '1')"
        " : localStorage.removeItem('starfault-stack-only'); }",
        [text, only],
    )
    pg.reload()
    _ready(pg)


def _stack_ids(pg: Page, name: str) -> list[str]:
    """data/<name>.json 裡廠商、產品是 STACK 的 CVE。"""
    ids: list[str] = pg.evaluate(
        "async ([name, product]) => (await (await fetch('data/' + name + '.json')).json())"
        ".items.filter(r => r.product === product).map(r => r.id)",
        [name, STACK],
    )
    return ids


def test_stack_cases_match_like_python(open_page: OpenPage, base_url: str) -> None:
    """與 tests/test_watchlist.py 共用案例，網站與 Telegram 推播的比對結果一致。"""
    pg = open_page()
    _go(pg, base_url)
    got = pg.evaluate(
        "cases => cases.map(c => { const rule = parseStack(c.line)[0];"
        " return [stackMatch(rule, { vendor: c.vendor, product: c.product }),"
        " stackMatch(rule, { vendor: 'X', product: 'Y', products: [[c.vendor, c.product]] })]; })",
        STACK_CASES,
    )
    assert got == [[c["hit"], c["hit"]] for c in STACK_CASES]


def test_stack_page_saves_and_previews(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    expect(pg.locator(".stack-edit")).to_have_text("設定我的技術棧")
    _click(pg, ".stack-edit", "#/stack")
    expect(pg.locator(".stack-edit")).to_have_attribute("aria-current", "page")
    total = len(set(_stack_ids(pg, "cves")) | set(_stack_ids(pg, "kev")))
    assert total > 0
    pg.fill("#stackText", f"{STACK}\ntessel: {STACK}\n:")
    rows = pg.locator("#stackPreview tbody tr")
    expect(rows).to_have_count(3)
    expect(rows.nth(0)).to_contain_text(f"{total} 筆")
    expect(rows.nth(1)).to_contain_text("0 筆")
    expect(rows.nth(2)).to_contain_text("無法辨識")
    expect(pg.locator("#stackStatus")).to_have_text("還沒儲存")
    pg.click("[data-stack-save]")
    expect(pg.locator("#stackStatus")).to_have_text("已儲存")
    expect(pg.locator(".stack-edit")).to_have_text("編輯我的技術棧")
    # 清單只存在 localStorage：不寫進網址，第一次儲存時打開「只看我的技術棧」。
    assert pg.evaluate("localStorage.getItem('starfault-stack-only')") == "1"
    assert "sorell" not in pg.url.lower()
    pg.reload()
    _ready(pg)
    assert pg.input_value("#stackText").startswith(STACK)
    pg.click("[data-stack-clear]")
    expect(pg.locator("#stackStatus")).to_have_text("已清除")
    expect(pg.locator(".stack-edit")).to_have_text("設定我的技術棧")
    expect(pg.locator("#stackUndo")).to_be_visible()
    keys = ["starfault-stack", "starfault-stack-only"]
    stored = pg.evaluate("keys => keys.map(k => localStorage.getItem(k))", keys)
    assert stored == [None, None]
    pg.click("#stackUndo")
    expect(pg.locator("#stackStatus")).to_have_text("已復原")
    expect(pg.locator(".stack-edit")).to_have_text("編輯我的技術棧")
    assert pg.input_value("#stackText").startswith(STACK)
    pg.click("[data-stack-clear]")
    expect(pg.locator("#stackStatus")).to_have_text("已清除")


def _saved_stack(pg: Page) -> str | None:
    saved: str | None = pg.evaluate("localStorage.getItem('starfault-stack')")
    return saved


def test_stack_undo_returns_to_the_state_before_clearing(
    open_page: OpenPage, base_url: str
) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    # 從沒儲存過的輸入：復原後仍是未儲存。
    pg.fill("#stackText", "Zeta Router")
    pg.click("[data-stack-clear]")
    pg.click("#stackUndo")
    expect(pg.locator("#stackText")).to_have_value("Zeta Router")
    expect(pg.locator("#stackStatus")).to_have_text("已復原，還沒儲存")
    assert _saved_stack(pg) is None
    # 已儲存的清單加上未儲存的修改：復原已儲存的清單，修改仍是未儲存。
    _set_stack(pg, STACK, only=False)
    pg.fill("#stackText", f"{STACK}\nZeta Router")
    pg.click("[data-stack-clear]")
    assert _saved_stack(pg) is None
    pg.click("#stackUndo")
    expect(pg.locator("#stackText")).to_have_value(f"{STACK}\nZeta Router")
    expect(pg.locator("#stackStatus")).to_have_text("已復原，還沒儲存")
    assert _saved_stack(pg) == STACK
    # 沒有修改的已儲存清單：復原後是已儲存。
    pg.fill("#stackText", STACK)
    pg.click("[data-stack-clear]")
    pg.click("#stackUndo")
    expect(pg.locator("#stackStatus")).to_have_text("已復原")
    assert _saved_stack(pg) == STACK


def test_stack_saved_status_stays_after_the_preview_delay(
    open_page: OpenPage, base_url: str
) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    pg.evaluate(
        "() => { const ta = document.querySelector('#stackText'); ta.value = 'Zeta Router';"
        " ta.dispatchEvent(new Event('input', { bubbles: true }));"
        " document.querySelector('[data-stack-save]').click(); }"
    )
    pg.evaluate("new Promise(r => setTimeout(r, 200))")
    expect(pg.locator("#stackStatus")).to_have_text("已儲存")


def test_stack_view_hits_shows_only_my_stack(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    _set_stack(pg, STACK, only=False)
    pg.click("[data-stack-save]")
    _click(pg, "#stackViewHits", "#/")
    expect(pg.locator('[data-stack-scope="mine"]')).to_have_attribute("aria-pressed", "true")
    assert pg.evaluate("localStorage.getItem('starfault-stack-only')") == "1"


def test_tab_badges_follow_stack_save_and_clear(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    badge = pg.locator('.tab[href="#/cves"] .badge')
    expect(badge).to_have_text(str(CVES))
    pg.fill("#stackText", STACK)
    pg.click("[data-stack-save]")
    expect(badge).to_have_text(str(len(_stack_ids(pg, "cves"))))
    pg.click("[data-stack-clear]")
    expect(badge).to_have_text(str(CVES))


def test_leaving_the_stack_page_right_after_typing(
    open_page: OpenPage, base_url: str, errors: PageErrors
) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    pg.evaluate(
        "() => { const ta = document.querySelector('#stackText'); ta.value = 'Zeta Router';"
        " ta.dispatchEvent(new Event('input', { bubbles: true })); location.hash = '#/cves'; }"
    )
    _ready(pg)
    # 預覽在輸入後 150ms 才更新；等這個計時器跑過。
    pg.evaluate("new Promise(r => setTimeout(r, 200))")
    assert errors.errors == []


def _stack_storage(pg: Page) -> list[str | None]:
    """localStorage 的清單與 sessionStorage 的草稿。"""
    stored: list[str | None] = pg.evaluate(
        "[localStorage.getItem('starfault-stack'), sessionStorage.getItem('starfault-stack-draft')]"
    )
    return stored


def test_stack_keeps_unsaved_edits_across_pages(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    _set_stack(pg, STACK)
    pg.fill("#stackText", f"{STACK}\nZeta Router")
    _click(pg, '.tab[href="#/cves"]', "#/cves")
    _click(pg, ".stack-edit", "#/stack")
    expect(pg.locator("#stackText")).to_have_value(f"{STACK}\nZeta Router")
    expect(pg.locator("#stackStatus")).to_have_text("還沒儲存")
    expect(pg.locator("#stackPreview tbody tr")).to_have_count(2)
    # 草稿只在這個分頁的 sessionStorage，儲存前不改 localStorage 的清單。
    assert _stack_storage(pg) == [STACK, f"{STACK}\nZeta Router"]
    pg.click("[data-stack-save]")
    assert _stack_storage(pg) == [f"{STACK}\nZeta Router", None]
    _click(pg, '.tab[href="#/cves"]', "#/cves")
    _click(pg, ".stack-edit", "#/stack")
    expect(pg.locator("#stackStatus")).to_have_text("")


def test_stack_picker_adds_products_from_the_site(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    find, items = pg.locator("#stackFind"), pg.locator("#stackList .dd-item")
    # 點進輸入框就列出 CVE 最多的產品，最多 12 項。
    find.click()
    expect(find).to_have_attribute("aria-expanded", "true")
    assert 0 < items.count() <= 12
    # 第一列加入輸入的關鍵字本身，之後是網站上的產品。
    find.fill("hypervisor")
    expect(items.first).to_contain_text("加入「hypervisor」")
    find.fill("sorell hyper")
    expect(items).to_have_count(2)
    expect(items.nth(1)).to_contain_text(STACK)
    # 輸入法選字的按鍵不加入產品，也不關閉選單。
    for key in ("Enter", "Escape"):
        find.dispatch_event("keydown", {"key": key, "isComposing": True, "bubbles": True})
    expect(pg.locator("#stackText")).to_have_value("")
    expect(find).to_have_attribute("aria-expanded", "true")
    find.press("ArrowDown")
    find.press("Enter")
    expect(pg.locator("#stackText")).to_have_value(f"Sorell: {STACK}\n")
    expect(find).to_have_value("")
    assert pg.evaluate("document.activeElement.id") == "stackFind"
    # 已加入的項目不能再選，版面不變。
    added = items.filter(has_text=STACK)
    expect(added).to_have_attribute("aria-disabled", "true")
    expect(added).to_contain_text("已加入")
    expect(pg.locator("#stackPreview tbody tr")).to_have_count(1)
    expect(pg.locator("#stackStatus")).to_have_text("還沒儲存")
    # 清除後可以再選。
    find.press("Escape")
    expect(find).to_have_attribute("aria-expanded", "false")
    pg.click("[data-stack-clear]")
    find.click()
    expect(items.filter(has_text=STACK)).not_to_have_attribute("aria-disabled", "true")
    # 網站上沒有的產品也能加入關鍵字，之後出現的 CVE 會命中。
    find.fill("zzzz")
    expect(pg.locator("#stackFoot")).to_contain_text("網站上沒有符合的產品")
    expect(items).to_have_count(1)
    expect(items.first).to_contain_text("0 筆")


def test_only_my_stack_filters_and_marks(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/cves")
    _set_stack(pg, STACK)
    ids = _stack_ids(pg, "cves")
    assert 0 < len(ids) < CVES
    expect(pg.locator(".stack-edit")).to_have_text("編輯我的技術棧")
    mine = pg.locator('[data-stack-scope="mine"]')
    everything = pg.locator('[data-stack-scope="all"]')
    expect(mine).to_have_attribute("aria-pressed", "true")
    expect(pg.locator("#stackTools [role=group]")).to_have_attribute("aria-label", "顯示範圍")
    assert _rows(pg) == len(ids)
    assert pg.locator("#view .rows > li .flag.stack").count() == len(ids)
    expect(pg.locator(".head-count")).to_contain_text("我的技術棧")
    expect(pg.locator('.tab[href="#/cves"] .badge')).to_have_text(str(len(ids)))
    # 切到全部後，命中的照樣標出；焦點留在按下的按鈕上。
    everything.click()
    expect(mine).to_have_attribute("aria-pressed", "false")
    expect(pg.locator("#view .rows > li")).to_have_count(CVES)
    assert pg.locator("#view .rows > li .flag.stack").count() == len(ids)
    assert pg.evaluate("document.activeElement.dataset.stackScope") == "all"
    # 詳細頁標出命中的產品。
    _go(pg, base_url + f"#/cve/{ids[0]}")
    # 範圍切換只在今日與清單頁出現。
    expect(pg.locator("[data-stack-scope]")).to_have_count(0)
    expect(pg.locator(".d-badges .flag.stack")).to_have_text("命中你的技術棧：" + STACK)


def test_only_my_stack_on_today_and_kev(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    _set_stack(pg, STACK)
    for i in (1, 2, 3):
        sec = pg.locator(f".sec:nth-child({i})")
        n = sec.locator(".rows > li").count()
        assert sec.locator(".rows > li .flag.stack").count() == n
    _go(pg, base_url + "#/kev?range=all")
    kev = _stack_ids(pg, "kev")
    assert 0 < len(kev) < KEV_TOTAL
    assert _rows(pg) == len(kev)


def test_only_my_stack_without_hits(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/kev")
    _set_stack(pg, "Nothing Like This")
    expect(pg.locator(".empty")).to_contain_text("沒有命中你技術棧的項目")
    pg.click("[data-stack-off]")
    expect(pg.locator('[data-stack-scope="all"]')).to_have_attribute("aria-pressed", "true")
    assert _rows(pg) == KEV_30D


def test_clear_button_keeps_its_width_on_phones(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(390, 800)
    _go(pg, base_url + "#/kev?flag=triage")
    row, clear = (
        pg.locator("#filters .f-row").bounding_box(),
        pg.locator("#filters [data-clear]").bounding_box(),
    )
    assert row and clear and clear["x"] == row["x"] and clear["width"] < row["width"] / 2


@pytest.mark.parametrize("width", [360, 390])
def test_stack_tools_fit_on_phones(open_page: OpenPage, base_url: str, width: int) -> None:
    """分頁列右側的範圍切換與按鈕在手機上換到分頁下方，分頁不必橫向捲動。"""
    pg = open_page(width, 800)
    _go(pg, base_url)
    _set_stack(pg, STACK)
    tabs, tools = pg.locator("#tabs").bounding_box(), pg.locator("#stackTools").bounding_box()
    assert tabs and tools and tools["y"] >= tabs["y"] + tabs["height"] - 1
    assert pg.evaluate("(t => t.scrollWidth <= t.clientWidth)(document.querySelector('#tabs'))")
    assert pg.evaluate("document.documentElement.scrollWidth <= innerWidth")


def test_english_stack_has_no_chinese(open_page: OpenPage, base_url_en: str) -> None:
    pg = open_page()
    _go(pg, base_url_en + "#/cves")
    _set_stack(pg, STACK)
    assert not CJK.search(pg.evaluate(UI_TEXT_JS))


def test_header_time_link_keeps_its_label_on_phones(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(390, 800)
    _go(pg, base_url)
    link = pg.locator("#hdrInfo a")
    expect(link).to_have_accessible_name(re.compile(r"^資料更新\s*2026-\s*11-25 11:20$"))
    # 畫面上只顯示 MM-DD HH:MM。
    expect(link).to_have_text(re.compile(r"11-25 11:20"))
    widths: list[float] = pg.evaluate(
        "[...document.querySelectorAll('#hdrInfo .hdr-lbl, #hdrInfo .hdr-yr')]"
        ".map(e => e.getBoundingClientRect().width)"
    )
    assert widths and all(w <= 1 for w in widths), widths


def test_footer_stacks_on_phones(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(390, 800)
    _go(pg, base_url)
    ys = []
    for i in range(3):
        box = pg.locator(".fam-links li").nth(i).bounding_box()
        assert box is not None
        ys.append(box["y"])
    assert ys[0] < ys[1] < ys[2], "家族連結一行一站"
    fam, src = pg.locator(".family").bounding_box(), pg.locator(".foot-src").bounding_box()
    assert fam and src and src["y"] > fam["y"] + fam["height"] - 1, "原始碼連結在家族導覽下方"
    assert pg.evaluate("document.documentElement.scrollWidth <= innerWidth"), "沒有橫向捲動"


def test_detail_copy_cvss_chips_and_collapsed_refs(open_page: OpenPage, base_url: str) -> None:
    """詳情頁提供編號與向量複製按鈕、CVSS 可讀標籤、超過 10 筆的參考連結收合與修補優先排序。"""
    pg = open_page(1440, 900)
    pg.add_init_script(
        "Object.defineProperty(navigator, 'clipboard', "
        "{ value: { writeText: t => { window.__copied = t; return Promise.resolve(); } } });"
    )

    def many_refs(d: dict[str, Any]) -> dict[str, Any]:
        d["references"] = [
            {"url": f"https://example.com/ref-{i}", "tags": []} for i in range(12)
        ] + [{"url": "https://example.com/fix", "tags": ["patch"]}]
        return d

    patch_json(pg, f"cve/{FOCUS}", many_refs)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    expect(pg.locator(".cvss-chip").first).to_be_visible()
    # 修補連結排在第一位
    expect(pg.locator(".refs li").first).to_contain_text("example.com/fix")
    # 超過 10 筆時預設收合，點展開後全數顯示
    assert pg.locator(".refs li:visible").count() == 10
    pg.click('[data-expand-rows=".refs li[hidden]"]')
    assert pg.locator(".refs li:visible").count() == 13
    # 一鍵複製 CVE 編號
    pg.locator(f'.d-head [data-copy="{FOCUS}"]').click()
    assert pg.evaluate("window.__copied") == FOCUS
    # 一鍵複製 CVSS 向量
    vector = pg.locator(".vec dd").inner_text()
    pg.locator(".vec [data-copy]").click()
    assert pg.evaluate("window.__copied") == vector


def test_expanded_reference_link_stays_in_tab_order(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()

    def many_refs(d: dict[str, Any]) -> dict[str, Any]:
        d["references"] = [{"url": f"https://example.com/ref-{i}", "tags": []} for i in range(13)]
        return d

    patch_json(pg, f"cve/{FOCUS}", many_refs)
    _go(pg, base_url + f"#/cve/{FOCUS}")
    pg.locator('[data-expand-rows=".refs li[hidden]"]').focus()
    pg.keyboard.press("Enter")
    links = pg.locator(".refs a")
    expect(links.nth(10)).to_be_focused()
    expect(links.nth(10)).not_to_have_attribute("tabindex", "-1")
    links.nth(9).focus()
    pg.keyboard.press("Tab")
    expect(links.nth(10)).to_be_focused()


def test_search_clear_and_multiword(open_page: OpenPage, base_url: str) -> None:
    """搜尋欄支援清除按鈕、多詞交集與原生連結開新分頁。"""
    pg = open_page()
    _go(pg, base_url)
    q = pg.locator("#q")
    clear = pg.locator("#qClear")
    expect(clear).to_be_hidden()
    q.fill("CVE 2026")
    expect(clear).to_be_visible()
    expect(pg.locator("#qList .dd-item a.dd-link").first).to_have_attribute(
        "href", re.compile(r"^#/cve/CVE-2026-")
    )
    clear.click()
    expect(q).to_have_value("")
    expect(clear).to_be_hidden()
    expect(pg.locator("#qPanel")).to_be_hidden()


def test_stack_today_empty_banner_and_preview_expand(open_page: OpenPage, base_url: str) -> None:
    """技術棧頁預覽可展開命中 CVE，儲存後提供查看連結；今日頁無命中時顯示提示條。"""
    pg = open_page()
    _go(pg, base_url + "#/stack")
    pg.fill("#stackText", "Sorell Hypervisor")
    pg.click("[data-stack-save]")
    expect(pg.locator("#stackViewHits")).to_be_visible()
    expect(pg.locator("#stackViewHits")).to_have_attribute("href", "#/")
    details = pg.locator("#stackPreview details.stack-hits-details").first
    expect(details).to_be_visible()
    # 可及名稱以畫面上的筆數開頭，再補上展開的說明。
    total = len(set(_stack_ids(pg, "cves")) | set(_stack_ids(pg, "kev")))
    expect(details.locator("summary")).to_have_accessible_name(
        re.compile(rf"^{total} 筆\s*・查看命中清單$")
    )
    details.locator("summary").click()
    expect(details.locator(".stack-hits-list a").first).to_be_visible()
    # 換成沒有命中的產品後，今日頁顯示無命中提示條與顯示全部按鈕
    pg.fill("#stackText", "Unmatched Example Appliance")
    pg.click("[data-stack-save]")
    _go(pg, base_url)
    expect(pg.locator(".stack-banner")).to_be_visible()
    pg.click(".stack-banner [data-stack-off]")
    expect(pg.locator(".stack-banner")).to_have_count(0)


@pytest.mark.parametrize("route", ["#/", "#/cves", "#/kev", f"#/cve/{FOCUS}", "#/about", "#/stack"])
def test_every_route_has_single_h1_and_unbroken_headings(
    open_page: OpenPage, base_url: str, route: str
) -> None:
    """每個頁面只有一個 h1，且可見標題不跳級。"""
    pg = open_page()
    _go(pg, base_url + route)
    levels: list[int] = pg.evaluate(
        "[...document.querySelectorAll('#view h1, #view h2, #view h3, #view h4')]"
        ".filter(e => e.offsetParent !== null || e.classList.contains('sr'))"
        ".map(e => Number(e.tagName[1]))"
    )
    assert levels.count(1) == 1
    assert levels[0] == 1
    for i in range(len(levels) - 1):
        assert levels[i + 1] <= levels[i] + 1, f"{route} skipped heading level: {levels}"


def test_stack_save_failure_keeps_the_draft_and_scope(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    pg.evaluate("""() => {
        const write = Storage.prototype.setItem;
        Storage.prototype.setItem = function(key, value) {
            if (key === 'starfault-stack') throw new DOMException('QuotaExceededError');
            write.call(this, key, value);
        };
    }""")
    pg.fill("#stackText", STACK)
    pg.click("[data-stack-save]")
    expect(pg.locator("#stackStatus")).to_contain_text("無法儲存")
    assert _stack_storage(pg) == [None, STACK]
    assert pg.evaluate("localStorage.getItem('starfault-stack-only')") is None
    _click(pg, '.tab[href="#/cves"]', "#/cves")
    _click(pg, ".stack-edit", "#/stack")
    expect(pg.locator("#stackText")).to_have_value(STACK)
    expect(pg.locator("#stackStatus")).to_have_text("還沒儲存")


def test_stack_without_session_storage_keeps_edits(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    pg.add_init_script("Object.defineProperty(window, 'sessionStorage', {value: null})")
    _go(pg, base_url + "#/stack")
    pg.fill("#stackText", STACK)
    expect(pg.locator("#stackStatus")).to_contain_text("無法保存草稿")
    _click(pg, '.tab[href="#/cves"]', "#/cves")
    _click(pg, ".stack-edit", "#/stack")
    expect(pg.locator("#stackText")).to_have_value(STACK)
    expect(pg.locator("#stackStatus")).to_contain_text("無法保存草稿")


@pytest.mark.parametrize("blocked", [False, True])
def test_stack_unload_guard_depends_on_route_and_draft_storage(
    open_page: OpenPage, base_url: str, blocked: bool
) -> None:
    pg = open_page()
    if blocked:
        pg.add_init_script("Object.defineProperty(window, 'sessionStorage', {value: null})")
    _go(pg, base_url + "#/stack")
    unload = "window.dispatchEvent(new Event('beforeunload', {cancelable: true}))"
    assert pg.evaluate(unload)
    pg.fill("#stackText", STACK)
    assert not pg.evaluate(unload)
    _click(pg, '.tab[href="#/cves"]', "#/cves")
    assert pg.evaluate(unload) is not blocked
    _click(pg, ".stack-edit", "#/stack")
    pg.click("[data-stack-save]")
    assert pg.evaluate(unload)


@pytest.mark.parametrize("only", [False, True])
def test_stack_scope_failure_is_visible(open_page: OpenPage, base_url: str, only: bool) -> None:
    pg = open_page(390, 844, touch=True)
    _go(pg, base_url)
    _set_stack(pg, STACK, only)
    before = _kpis(pg)
    method = "removeItem" if only else "setItem"
    pg.evaluate(
        """method => {
        const write = Storage.prototype[method];
        Storage.prototype[method] = function(...args) {
            if (args[0] === 'starfault-stack-only') throw new DOMException('denied');
            return write.apply(this, args);
        };
        window.restoreWrite = () => { Storage.prototype[method] = write; };
    }""",
        method,
    )
    button = pg.locator('[data-stack-scope="all"]' if only else '[data-stack-scope="mine"]')
    button.click()
    status = pg.locator("#stackScopeStatus")
    expect(status).to_be_in_viewport()
    expect(status).to_contain_text("無法儲存")
    expect(status).to_have_attribute("role", "status")
    expect(button).to_have_attribute("aria-pressed", "false")
    assert _kpis(pg) == before
    pg.evaluate("restoreWrite()")
    button.click()
    expect(button).to_have_attribute("aria-pressed", "true")
    expect(status).to_have_count(0)


@pytest.mark.parametrize("file", ["daily", "cves", "kev", "stats"])
def test_partial_failure_and_retry(
    open_page: OpenPage, base_url: str, errors: PageErrors, file: str
) -> None:
    pg = open_page()
    pg.route(f"**/data/{file}.json", lambda route: route.fulfill(status=503), times=1)
    _go(pg, base_url + ("#/about" if file == "stats" else ""))
    expect(pg.locator("[data-retry]").first).to_be_visible()
    assert len(errors.failed) == 1
    errors.failed.clear()
    if file == "stats":
        expect(pg.locator("#srcT")).to_be_visible()
    else:
        assert (
            _kpis(pg)
            == {
                "daily": ["4", "5", "9", "—"],
                "cves": ["4", "—", "—", "61"],
                "kev": ["—", "5", "9", "61"],
            }[file]
        )
        expect(pg.locator(".sections .row").first).to_be_visible()
        if file != "daily":
            expect(pg.locator(f'.tab[href="#/{file}"] .badge')).to_have_count(0)
    pg.locator("[data-retry]").first.click()
    expect(pg.locator("[data-retry]")).to_have_count(0)
    if file == "stats":
        expect(pg.locator("#cal")).to_be_visible()
    else:
        assert _kpis(pg) == ["4", "5", "9", "61"]


def test_hidden_search_does_not_follow_old_results(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(390, 844, touch=True)
    _go(pg, base_url)
    pg.fill("#q", "sorell")
    expect(pg.locator("#qList .dd-item").first).to_be_visible()
    assert pg.locator("#qClear").evaluate("""button => {
        const r = button.getBoundingClientRect();
        return [-21, 21].every(x => [-21, 21].every(y => button.contains(
            document.elementFromPoint(r.x + r.width / 2 + x, r.y + r.height / 2 + y))));
    }""")
    pg.click("#qClear")
    pg.keyboard.press("ArrowDown")
    expect(pg.locator("#q")).not_to_have_attribute("aria-activedescendant", re.compile(".+"))
    pg.keyboard.press("Enter")
    expect(pg).to_have_url(base_url)


@pytest.mark.parametrize("navigate", [False, True])
def test_search_expires_with_the_data(open_page: OpenPage, base_url: str, navigate: bool) -> None:
    pg = open_page()
    _go(pg, base_url)
    pg.clock.set_fixed_time(NOW + timedelta(minutes=9))
    pg.fill("#q", "sorell")
    expect(pg.locator("#qList .dd-item").first).to_be_visible()
    pg.click("#qClear")
    pg.clock.set_fixed_time(NOW + timedelta(minutes=10))
    patch_json(pg, "cves", lambda d: {"items": []})
    patch_json(pg, "kev", lambda d: {"items": []})
    if navigate:
        _click(pg, '.tab[href="#/cves"]', "#/cves")
    pg.fill("#q", "sorell")
    expect(pg.locator("#qFoot .dd-empty")).to_contain_text("sorell")
    expect(pg.locator("#qList .dd-item")).to_have_count(0)


@pytest.mark.parametrize("success", [True, False])
def test_copy_feedback_keeps_button_width(
    open_page: OpenPage, base_url: str, success: bool
) -> None:
    pg = open_page()
    _go(pg, base_url + f"#/cve/{FOCUS}")
    pg.evaluate("ok => { StrataUI.copyText = async () => ok; }", success)
    button = pg.locator(".d-head [data-copy]")
    width = button.evaluate("b => b.getBoundingClientRect().width")
    button.click()
    expect(button).to_have_text("已複製" if success else "複製失敗")
    assert button.evaluate("b => b.getBoundingClientRect().width") == width


@pytest.mark.parametrize("failed", [False, True])
def test_today_refreshes_when_returning_after_local_midnight(
    open_page: OpenPage, base_url: str, errors: PageErrors, failed: bool
) -> None:
    pg = open_page()
    if failed:
        pg.route("**/data/daily.json", lambda route: route.fulfill(status=503), times=1)
    _go(pg, base_url)
    if failed:
        assert len(errors.failed) == 1
        errors.failed.clear()
        assert _kpis(pg)[3] == "—"
    pg.clock.set_fixed_time(NOW.replace(hour=16, minute=30))
    pg.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    expect(pg.locator(".head-date")).to_have_text("2026-11-26")
    assert _kpis(pg) == ["4", "5", "8", "0"]


def test_today_refreshes_once_across_both_midnights(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    requests: list[str] = []
    pg.on("request", lambda r: requests.append(r.url))
    _next_day(pg)
    expect(pg.locator(".head-date")).to_have_text("2026-11-26")
    assert sum(url.endswith("/data/meta.json") for url in requests) == 1


def test_retry_keeps_available_sections_visible(
    open_page: OpenPage, base_url: str, errors: PageErrors
) -> None:
    pg = open_page()
    pg.route("**/data/daily.json", lambda route: route.fulfill(status=503), times=1)
    _go(pg, base_url)
    assert len(errors.failed) == 1
    errors.failed.clear()
    pending: list[Route] = []
    pg.route("**/data/daily.json", pending.append)
    pg.click("[data-retry]")
    expect(pg.locator("[data-retry]")).to_be_disabled()
    elapsed = pg.locator(".block-head .wait-elapsed")
    expect(elapsed).to_contain_text("已等候")
    expect(elapsed).to_have_attribute("aria-hidden", "true")
    expect(elapsed).not_to_have_attribute("role", "status")
    expect(pg.locator("#live")).to_have_text("正在讀取「今日」的資料。")
    expect(pg.locator(".sections .row").first).to_be_visible()
    pending[0].continue_()
    expect(pg.locator("[data-retry]")).to_have_count(0)
    assert _kpis(pg) == ["4", "5", "9", "61"]


def test_stack_retry_keeps_edits(open_page: OpenPage, base_url: str, errors: PageErrors) -> None:
    pg = open_page()
    pg.route("**/data/cves.json", lambda route: route.fulfill(status=503), times=1)
    _go(pg, base_url + "#/stack")
    assert len(errors.failed) == 1
    errors.failed.clear()
    expect(pg.locator("#stackFind")).to_be_disabled()
    pg.fill("#stackText", STACK)
    pg.click("[data-retry]")
    expect(pg.locator("#stackFind")).to_be_enabled()
    expect(pg.locator("#stackText")).to_have_value(STACK)
    expect(pg.locator("#stackPreview summary")).to_be_visible()
    assert _stack_storage(pg) == [None, STACK]


def test_stack_tap_near_link_bottom_opens_that_cve(open_page: OpenPage, base_url: str) -> None:
    pg = open_page(390, 844, touch=True)
    _go(pg, base_url + "#/stack")
    pg.fill("#stackText", STACK)
    pg.click("#stackPreview summary")
    links = pg.locator(".stack-hits-list a")
    first = links.first
    first.evaluate("a => a.scrollIntoView({block: 'center'})")
    box = first.bounding_box()
    below = links.nth(1).bounding_box()
    assert box and below
    href = first.get_attribute("href")
    assert href
    pg.touchscreen.tap(box["x"] + box["width"] / 2, box["y"] + box["height"] - 2)
    expect(pg).to_have_url(base_url + href)
    assert below["y"] - box["y"] >= 44


def test_stack_save_after_another_tab_clears(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    _set_stack(pg, STACK)
    other = pg.context.new_page()
    _go(other, base_url + "#/stack")
    other.click("[data-stack-clear]")
    assert _saved_stack(pg) is None
    pg.click("[data-stack-save]")
    expect(pg.locator("#stackStatus")).to_have_text("已儲存")
    assert _saved_stack(pg) == STACK
    assert pg.evaluate("localStorage.getItem('starfault-stack-only')") == "1"
    pg.reload()
    expect(pg.locator("#stackText")).to_have_value(STACK)


@pytest.mark.parametrize("scope", ["all", "mine"])
def test_stack_save_keeps_latest_scope(open_page: OpenPage, base_url: str, scope: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    _set_stack(pg, STACK, only=scope == "all")
    other = pg.context.new_page()
    _go(other, base_url)
    button = other.locator(f'[data-stack-scope="{scope}"]')
    button.click()
    expect(button).to_have_attribute("aria-pressed", "true")
    pg.fill("#stackText", "Zeta Router")
    pg.click("[data-stack-save]")
    assert _saved_stack(pg) == "Zeta Router"
    _click(pg, '.tab[href="#/cves"]', "#/cves")
    expect(pg.locator(f'[data-stack-scope="{scope}"]')).to_have_attribute("aria-pressed", "true")
    assert pg.evaluate("localStorage.getItem('starfault-stack-only')") == (
        "1" if scope == "mine" else None
    )


def test_stack_undo_keeps_another_tabs_save(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    _set_stack(pg, STACK, only=False)
    pg.click("[data-stack-clear]")
    _click(pg, '.tab[href="#/cves"]', "#/cves")
    other = pg.context.new_page()
    _go(other, base_url + "#/stack")
    other.fill("#stackText", "Zeta Router")
    other.click("[data-stack-save]")
    _click(pg, ".stack-edit", "#/stack")
    pg.click("#stackUndo")
    assert _stack_storage(pg) == ["Zeta Router", STACK]
    assert pg.evaluate("localStorage.getItem('starfault-stack-only')") == "1"
    expect(pg.locator("#stackText")).to_have_value(STACK)
    expect(pg.locator("#stackStatus")).to_contain_text("其他分頁")
    expect(pg.locator("#stackUndo")).to_be_hidden()
    other.reload()
    expect(other.locator("#stackText")).to_have_value("Zeta Router")


def test_stack_edit_cancels_undo_before_preview(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    _set_stack(pg, STACK)
    pg.click("[data-stack-clear]")
    expect(pg.locator("#stackUndo")).to_be_visible()
    pg.locator("#stackText").evaluate(
        """ta => {
            for (const text of ['Z', '']) {
                ta.value = text;
                ta.dispatchEvent(new Event('input', { bubbles: true }));
            }
        }"""
    )
    expect(pg.locator("#stackStatus")).to_have_text("")
    expect(pg.locator("#stackUndo")).to_be_hidden()
    assert _stack_storage(pg) == [None, None]


def test_stack_scope_uses_latest_list(open_page: OpenPage, base_url: str) -> None:
    pg = open_page()
    _go(pg, base_url)
    _set_stack(pg, STACK, only=False)
    other = pg.context.new_page()
    _go(other, base_url + "#/stack")
    other.fill("#stackText", "Zeta Router")
    other.click("[data-stack-save]")
    pg.click('[data-stack-scope="mine"]')
    expect(pg.locator('[data-stack-scope="mine"]')).to_have_attribute("aria-pressed", "true")
    expect(pg.locator("[data-stack-off]")).to_be_visible()
    assert _saved_stack(pg) == "Zeta Router"


def test_stack_retry_keeps_undo(open_page: OpenPage, base_url: str, errors: PageErrors) -> None:
    pg = open_page()
    _go(pg, base_url + "#/stack")
    pg.route("**/data/cves.json", lambda route: route.fulfill(status=503), times=1)
    _set_stack(pg, STACK)
    assert len(errors.failed) == 1
    errors.failed.clear()
    pg.fill("#stackText", "Zeta Router")
    pg.click("[data-stack-clear]")
    expect(pg.locator("#stackUndo")).to_be_visible()
    pg.click("[data-retry]")
    expect(pg.locator("#stackFind")).to_be_enabled()
    expect(pg.locator("#stackUndo")).to_be_visible()
    pg.click("#stackUndo")
    expect(pg.locator("#stackText")).to_have_value("Zeta Router")
    assert _stack_storage(pg) == [STACK, "Zeta Router"]


@pytest.mark.parametrize("partial", [True, False])
def test_retry_announces_the_actual_result(
    open_page: OpenPage, base_url: str, errors: PageErrors, partial: bool
) -> None:
    pg = open_page()
    file = "daily" if partial else "cves"
    pg.route(f"**/data/{file}.json", lambda route: route.fulfill(status=503), times=2)
    _go(pg, base_url if partial else base_url + "#/cves")
    with pg.expect_response(f"**/data/{file}.json"):
        pg.click("[data-retry]")
    expect(pg.locator("#live")).to_contain_text("請重試" if partial else "載入失敗")
    assert len(errors.failed) == 2
    errors.failed.clear()
    pg.click("[data-retry]")
    expect(pg.locator("[data-retry]")).to_have_count(0)
    expect(pg.locator("#live")).to_have_text("載入完成")

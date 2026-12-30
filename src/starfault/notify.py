"""Telegram 推播：KEV 新增的即時推播與每日摘要。

技術棧的比對結果只出現在訊息裡：不寫進 log、狀態檔或網站。
已通知清單（notified.json）只記公開規則的原因；每日摘要的技術棧段落靠每日紀錄各列的
matched 避免漏發與重發，公開規則的段落靠 digest.json 的 last_day 一天只發一次。

訂閱模式（watchlist.subscribe 且有清單）只發命中清單的項目。狀態檔、log 與結束碼必須和全發時
一樣：沒發的項目照樣標記為已處理，只發給自己的訊息發送失敗時也不丟出。
"""

from __future__ import annotations

import html
import logging
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import quote

from starfault.config import Config
from starfault.http import FetchError
from starfault.kev import CATALOG_URL, KevEntry
from starfault.messages import Messages
from starfault.records import CveRecord, merge_versions, parse_time
from starfault.state import DIGEST_MAX_DAYS, UNSCORED, Row, State, iso_now
from starfault.telegram import Button
from starfault.track import CRITICAL_DAYS, local_date
from starfault.translate import lookup
from starfault.view import Entry, SiteView, build_view, pct_text
from starfault.watchlist import (
    Product,
    Watchlist,
    kev_pairs,
    pair_key,
    pair_keys,
    record_pairs,
)

log = logging.getLogger(__name__)

_OLDEST = datetime.min.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Message:
    text: str
    silent: bool
    buttons: tuple[Button, ...] = ()


# 發送失敗時丟出 TelegramError。
Send = Callable[[Message], None]


def detail_url(site_url: str, cve_id: str) -> str:
    """與 web/app.js 的 cveHref 一致。"""
    return f"{site_url}#/cve/{quote(cve_id, safe='')}"


def cve_org_url(cve_id: str) -> str:
    return f"https://www.cve.org/CVERecord?id={quote(cve_id, safe='')}"


def nvd_url(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{quote(cve_id, safe='')}"


def _e(text: str) -> str:
    return html.escape(text, quote=False)


def _a(url: str, text: str) -> str:
    return f'<a href="{html.escape(url)}">{_e(text)}</a>'


@dataclass
class Context:
    cfg: Config
    messages: Messages
    view: SiteView
    translations: Mapping[str, str]
    watchlist: Watchlist

    def title(self, text: str) -> str:
        """有譯文時用譯文。"""
        if self.cfg.translation.target:
            return lookup(self.translations, text) or text
        return text

    def cve_link(self, cve_id: str) -> str:
        """網站有收錄就連詳細頁；沒有時連 CVE.org 與 NVD。"""
        url = self.cfg.site.url
        if cve_id in self.view.ids():
            return _a(detail_url(url, cve_id), cve_id) if url else _e(cve_id)
        sep = self.messages.sep
        return f"{_e(cve_id)} {_a(cve_org_url(cve_id), 'CVE.org')}{sep}{_a(nvd_url(cve_id), 'NVD')}"


def kev_message(
    ctx: Context, entry: Entry, kev: KevEntry, hits: Sequence[Product], *, epss_read: bool = True
) -> Message:
    """epss_read 為 False 表示還沒成功讀過這筆的 EPSS：沒有分數時不寫「尚無 EPSS」。"""
    m = ctx.messages
    cvss = entry.cvss
    score = m.cvss.format(score=f"{cvss.score:.1f}", sev=cvss.sev.capitalize()) if cvss else None
    scores = [score or m.cvss_none]
    if entry.epss:
        scores.append(m.epss.format(pct=pct_text(entry.epss.s)))
    elif epss_read:
        scores.append(m.epss_none)
    lines = [
        f"<b>{_e(m.kev_head.format(id=entry.id))}</b>",
        _e(ctx.title(entry.title)),
        _e(m.sep.join(scores)),
    ]
    due = [m.due.format(date=kev.due.isoformat(), days=(kev.due - kev.added).days)]
    if kev.triage:
        due.append(m.triage)
    if kev.ransomware:
        due.append(m.ransomware)
    lines.append(_e(m.sep.join(due)))
    if hits:
        labels = (m.note.format(text=p.name, note=p.note) if p.note else p.name for p in hits)
        lines.append(_e(m.stack_hit.format(labels=m.list_sep.join(labels))))
    buttons = []
    if ctx.cfg.site.url:
        buttons.append(Button(m.btn_detail, detail_url(ctx.cfg.site.url, entry.id)))
    buttons.append(Button(m.btn_kev, CATALOG_URL))
    return Message("\n".join(lines), silent=False, buttons=tuple(buttons))


@dataclass
class KevPushResult:
    # 處理完、移出待推播清單的筆數；訂閱模式下包含沒有發送的項目。
    done: int = 0
    # 未設定 Telegram 而略過的筆數。
    skipped: int = 0


def push_kev(
    state: State,
    cfg: Config,
    messages: Messages,
    translations: Mapping[str, str],
    watchlist: Watchlist,
    send: Send | None,
    *,
    now: datetime,
) -> KevPushResult:
    """推播待推播清單裡的 KEV 新增，一則一個 CVE。

    處理時還沒有 CVE 紀錄的記進 record_due。有紀錄後再比對一次技術棧，命中 KEV 的欄位沒有命中的
    產品時再發一則，兩種模式都一樣；這一則只在命中時才發送，發送失敗照樣移出、不丟出。
    發送成功後才寫入 notified.json；發送失敗時丟出 TelegramError，該筆留在待推播清單。
    訂閱模式例外：發送失敗照樣寫入、移出清單，不丟出，公開的狀態才不會透露有沒有命中。
    發送途中被中斷時也一樣，清單裡其餘的項目不發送、照樣寫入，全部寫完再丟出中斷。
    send 為 None（未設定 Telegram）時不發送，待推播清單保留。
    """
    today = local_date(now, cfg.site.timezone)
    subscribe = cfg.watchlist.subscribe and bool(watchlist)
    kev_state = state.load_kev()
    result = KevPushResult()
    if kev_state is None or not (kev_state.pending or kev_state.record_due):
        return result
    view = build_view(state, cfg, today)
    ctx = Context(cfg, messages, view, translations, watchlist)
    notified = state.load_notified()
    order = sorted(kev_state.pending, key=lambda i: (kev_state.entries[i].added, i))
    # 只在命中時發送的訊息被中斷：之後的項目不發送，照樣寫完再丟出。
    stopped: BaseException | None = None

    def matched(cve_id: str) -> tuple[Entry, KevEntry, list[Product], bool]:
        """最後一項是有沒有命中 KEV 的欄位沒有命中的產品。"""
        entry, kev = view.get(cve_id), kev_state.entries[cve_id]
        assert entry is not None
        listed = kev_pairs(kev)
        hits = watchlist.match_pairs(listed + (record_pairs(entry.record) if entry.record else []))
        return entry, kev, hits, len(hits) > len(watchlist.match_pairs(listed))

    for cve_id in order:
        entry, kev, hits, _ = matched(cve_id)
        if notified.get(cve_id, {}).get("kev"):
            del kev_state.pending[cve_id]
            state.save_kev(kev_state)
            continue
        if send is None:
            result.skipped += 1
            continue
        if (hits or not subscribe) and stopped is None:
            epss_read = cve_id not in kev_state.epss_due
            message = kev_message(ctx, entry, kev, hits, epss_read=epss_read)
            if subscribe:
                stopped = _send_quietly(send, message)
            else:
                send(message)
        # 先於 notified.json 寫入：在兩者之間停止時，下一次不會再走到這裡。
        if entry.record is None:
            kev_state.record_due.add(cve_id)
            state.save_kev(kev_state)
        else:
            kev_state.record_due.discard(cve_id)
        notified.setdefault(cve_id, {})["kev"] = iso_now(now)
        state.save_notified(notified)
        del kev_state.pending[cve_id]
        state.save_kev(kev_state)
        result.done += 1
    for cve_id in sorted(kev_state.record_due):
        entry, kev, hits, more = matched(cve_id)
        if entry.record is None or send is None:
            continue
        if more and stopped is None:
            epss_read = cve_id not in kev_state.epss_due
            stopped = _send_quietly(send, kev_message(ctx, entry, kev, hits, epss_read=epss_read))
        kev_state.record_due.remove(cve_id)
        state.save_kev(kev_state)
    if stopped:
        raise stopped
    return result


def _send_quietly(send: Send, message: Message) -> BaseException | None:
    """發送失敗時不丟出。被中斷時回傳那個例外：呼叫端照常寫完狀態再丟出。

    只在命中時才發送的訊息用：狀態沒有寫入會透露有命中。
    """
    try:
        send(message)
    except Exception:
        return None
    except BaseException as e:
        return e
    return None


# UTC 日 → 該日新增或更新的紀錄。digest 用它取得技術棧比對所需的完整紀錄。
LoadRecords = Callable[[list[date]], Mapping[str, CveRecord]]


def utc_days(days: Sequence[date], cfg: Config) -> list[date]:
    """涵蓋 site.timezone 的 days 所需的 UTC 日。"""
    tz = cfg.site.timezone
    out: set[date] = set()
    for day in days:
        start = datetime.combine(day, time.min, tz)
        end = start + timedelta(days=1) - timedelta(microseconds=1)
        d = start.astimezone(UTC).date()
        while d <= end.astimezone(UTC).date():
            out.add(d)
            d += timedelta(days=1)
    return sorted(out)


def date_range(first: date, last: date) -> list[date]:
    return [first + timedelta(days=i) for i in range((last - first).days + 1)]


def digest_days(state: State, today: date) -> list[date]:
    """每日摘要這次要處理的日子：digest.last_day 之後到昨天，最多 DIGEST_MAX_DAYS 天。

    沒有 last_day 時只有昨天；空的時候摘要不發公開規則的段落。
    """
    yesterday = today - timedelta(days=1)
    last = state.load_digest_day() or yesterday - timedelta(days=1)
    first = max(last + timedelta(days=1), yesterday - timedelta(days=DIGEST_MAX_DAYS - 1))
    return date_range(first, yesterday)


@dataclass(frozen=True)
class Compared:
    """一列比對之後要記下的內容。"""

    matched: float
    # 沒有讀紀錄時為 None，列原有的 products 不變。
    products: frozenset[str] | None = None


@dataclass
class Digest:
    message: Message | None
    # (CVE, 原因)：發送成功後寫入 notified.json。
    marks: list[tuple[str, str]] = field(default_factory=list)
    # 這次摘要處理到的日子；技術棧段落讀取 CVE 紀錄失敗時為 None，下次重新處理。
    last_day: date | None = None
    # 這次的公開規則筆數算進了到這個時間為止推播過的 KEV 新增；沒有要處理的日子時為 None。
    kev_counted: datetime | None = None
    # 列所在的日子 → CVE → 要記下的內容。
    compared: dict[date, dict[str, Compared]] = field(default_factory=dict)
    # 統計，寫進 log；不含技術棧。
    epss: int = 0
    critical: int = 0
    # 技術棧段落讀取 CVE 紀錄失敗；其他段落照常發送。
    stack_error: FetchError | None = None
    # 訂閱模式：發送失敗時不丟出。
    subscribe: bool = False


@dataclass(frozen=True)
class Turn:
    """技術棧段落輪到比對的一列。"""

    # 列所在的日子。
    day: date
    row: Row
    # 套用的版本的日期，不早於回溯範圍的第一天：比對用的紀錄從這天的 delta 讀起。
    since: date


def _first_day(state: State, today: date) -> date:
    """技術棧段落回溯範圍的第一天：今天往前 DIGEST_MAX_DAYS 天，還沒發過摘要時是昨天。"""
    if state.load_digest_day() is None:
        return today - timedelta(days=1)
    return today - timedelta(days=DIGEST_MAX_DAYS)


def _raised(row: Row, score: float | None, floor: float) -> bool:
    """比對過的列，分數從低於門檻或沒有分數升到門檻。"""
    return score is not None and row.matched is not None and row.matched < floor <= score


def _grown(row: Row, score: float | None, floor: float) -> bool:
    """比對過的列多了產品，而分數是會列出的。"""
    return row.more and (score is None or score >= floor)


def stack_turns(
    state: State, cfg: Config, today: date
) -> tuple[dict[str, Turn], dict[date, dict[str, Compared]]]:
    """回傳 (CVE → 輪到比對的列, 列所在的日子 → CVE → 不比對而直接記下的內容)。

    只看每一列現在的內容：
    - 還沒比對過（matched 是 None）：昨天以前的列輪到，今天的列等明天。
    - 比對過：分數達到 watchlist.cvss 而 matched 低於門檻時，或多了沒比對過的產品時再輪到。
    列的日子與套用的版本的日期都早於回溯範圍的不比對，記下目前的分數，之後升到門檻才會輪到。
    """
    tz, floor = cfg.site.timezone, cfg.watchlist.cvss
    yesterday = today - timedelta(days=1)
    first = _first_day(state, today)
    dailies = state.load_dailies()
    scored_on = {i: day for day, daily in dailies.items() for i in daily.rescored}
    turns: dict[str, Turn] = {}
    passed: dict[date, dict[str, Compared]] = {}
    for day, daily in dailies.items():
        for cve_id, row in daily.new.items():
            if row.matched is None:
                if day > yesterday:
                    continue
            elif not (_raised(row, row.score, floor) or _grown(row, row.score, floor)):
                continue
            # 版本不明的列用補上分數的日子。
            since = local_date(row.updated, tz) if row.updated else scored_on.get(cve_id, day)
            if max(day, since) < first:
                passed.setdefault(day, {})[cve_id] = _compared(row, row.score, floor)
            else:
                turns[cve_id] = Turn(day, row, max(since, first))
    return turns, passed


def _compared(
    row: Row, score: float | None, floor: float, pairs: Sequence[tuple[str, str]] | None = None
) -> Compared:
    """以 score 比對過 row 之後要記下的內容；pairs 是和清單比對過的 (廠商, 產品)。"""
    matched = UNSCORED if score is None else score
    if row.matched is not None and not _raised(row, score, floor):
        # 只因為多了產品而輪到：列出過門檻以上的分數之後，降分再升回來不再列。
        matched = max(matched, row.matched)
    if pairs is None:
        return Compared(matched)
    return Compared(matched, pair_keys(pairs) | (row.products or frozenset()))


def _older(record: CveRecord, row: Row) -> bool:
    """record 是否比每日紀錄舊。版本不明的列以分數判斷。"""
    if record.updated is None:
        return False
    if row.updated is None:
        return record.rejected or row.score != (record.cvss.score if record.cvss else None)
    return record.updated < row.updated


def _stack_section(
    ctx: Context, state: State, today: date, load_records: LoadRecords
) -> tuple[list[str], dict[date, dict[str, Compared]]]:
    """比對 stack_turns 輪到的列，回傳 (段落, Digest.compared)。

    比對用的完整紀錄從輪到的列裡最早的版本那天讀到今天。版本的日期不一定是它所在的 delta 的
    日子（例如沒有 dateUpdated 的紀錄），還有列讀不到紀錄時，補讀回溯範圍裡更早的日子。
    沒有技術棧清單時不讀取。
    """
    cfg, m = ctx.cfg, ctx.messages
    turns, compared = stack_turns(state, cfg, today)
    records: dict[str, CveRecord] = {}
    read: set[date] = set()

    def load(first: date) -> bool:
        """讀取 first 到今天還沒讀過的日子；沒有要讀的日子時回傳 False。"""
        days = [d for d in utc_days(date_range(first, today), cfg) if d not in read]
        read.update(days)
        for cve_id, record in load_records(days).items() if days else ():
            known = records.get(cve_id)
            # 補讀的日子比較早：版本一樣新時留先讀到的，也就是日子較晚的 delta 裡的。
            if known is None or (record.updated or _OLDEST) > (known.updated or _OLDEST):
                records[cve_id] = record
        return bool(days)

    lines: list[tuple[float, str, str]] = []
    done: dict[date, dict[str, Compared]] = {}
    if turns:
        if ctx.watchlist:
            load(min(turn.since for turn in turns.values()))
        lines, done, waiting = _match_turns(ctx, turns, records)
        if waiting and load(_first_day(state, today)):
            lines, done, _ = _match_turns(ctx, turns, records)
    for day, rows in done.items():
        compared.setdefault(day, {}).update(rows)
    lines.sort(key=lambda x: (-x[0], x[1]))
    if not lines:
        return [], compared
    head = f"<b>{_e(m.stack_section.format(n=len(lines)))}</b>"
    return [head, *(line for _, _, line in lines)], compared


def _match_turns(
    ctx: Context, turns: Mapping[str, Turn], records: Mapping[str, CveRecord]
) -> tuple[list[tuple[float, str, str]], dict[date, dict[str, Compared]], bool]:
    """回傳 (命中的 (分數, CVE, 訊息行), 列所在的日子 → CVE → 要記下的內容, 是否有列讀不到紀錄)。

    以比對用的紀錄的分數判斷與顯示：還沒有分數或達到 watchlist.cvss 的才比對清單。比對過的列
    從門檻以下升到門檻以上時，列出全部命中的產品；只是多了產品時，只列比對過的產品沒有命中的。
    讀不到紀錄、只讀到比列舊的版本，或讀到撤回的版本時，這一列不變，下一次再輪到。
    沒有技術棧清單時照樣記下 matched。
    """
    floor = ctx.cfg.watchlist.cvss
    kev = ctx.view.kev_state.entries if ctx.view.kev_state else {}
    lines: list[tuple[float, str, str]] = []
    compared: dict[date, dict[str, Compared]] = {}
    waiting = False
    for cve_id, turn in sorted(turns.items()):
        row = turn.row
        entry = ctx.view.get(cve_id)
        # delta 只讀得到較舊的備援檔時，改用關注清單的紀錄；只有網站收錄的 CVE 找得到。
        found = [r for r in (records.get(cve_id), entry.record if entry else None) if r]
        record = max(found, key=lambda r: r.updated or _OLDEST, default=None)
        if record is not None and _older(record, row):
            # 不顯示舊的分數與修補版本。
            record = None
        if record is not None and record.rejected:
            continue
        score = row.score if record is None else record.cvss.score if record.cvss else None
        full = row.matched is None or _raised(row, score, floor)
        if not full and not _grown(row, score, floor):
            continue
        pairs: list[tuple[str, str]] | None = None
        if score is None or score >= floor:
            if ctx.watchlist and record is None:
                waiting = True
                continue
            if record is not None and ctx.watchlist:
                pairs = record_pairs(record) + (kev_pairs(kev[cve_id]) if cve_id in kev else [])
                hits = ctx.watchlist.match_pairs(pairs)
                if not full:
                    known = [p for p in pairs if pair_key(*p) in (row.products or ())]
                    listed = ctx.watchlist.match_pairs(known)
                    hits = [p for p in hits if p not in listed]
                if hits:
                    order = UNSCORED if score is None else score
                    lines.append((order, cve_id, _stack_line(ctx, record, hits)))
        compared.setdefault(turn.day, {})[cve_id] = _compared(row, score, floor, pairs)
    return lines, compared, waiting


def _stack_line(ctx: Context, record: CveRecord, hits: Sequence[Product]) -> str:
    m = ctx.messages
    kev = ctx.view.kev_state.entries.get(record.id) if ctx.view.kev_state else None
    title = ctx.title(record.display_title(kev.name if kev else None))
    score = f"{record.cvss.score:.1f}" if record.cvss else m.unscored
    names = m.list_sep.join(p.name for p in hits)
    affected = [
        a
        for a in (*record.affected, *record.adp_affected)
        if any(p.matches(a.vendor, a.product) or any(p.matches(*c) for c in a.cpes) for p in hits)
    ]
    # 命中的受影響產品很多時，這一行不能長到超過一則訊息的上限。
    versions = merge_versions((a.versions, a.version_items) for a in affected if a.versions)
    fixed = merge_versions((a.fixed, a.fixed_items) for a in affected if a.fixed)
    detail = m.sep.join(
        [
            m.affected.format(v=versions) if versions else m.affected_unknown,
            m.fixed.format(v=fixed) if fixed else m.fixed_unknown,
        ]
    )
    notes = m.list_sep.join(p.note for p in hits if p.note)
    if notes:
        detail = m.note.format(text=detail, note=notes)
    head = f"{ctx.cve_link(record.id)}  {_e(names + m.title_sep + title)}  {_e(score)}"
    return f"{head}\n  {_e(detail)}"


def _epss_section(
    ctx: Context, notified: Mapping[str, Mapping[str, str]], *, only_hits: bool = False
) -> tuple[list[str], list[str]]:
    """回傳段落與要標記的 CVE。only_hits 時段落只列命中技術棧的項目，標記仍包含全部。"""
    m, th = ctx.messages, ctx.cfg.thresholds.epss
    items = [e for e in ctx.view.cves if e.epss_cross and not notified.get(e.id, {}).get("epss")]
    items.sort(key=lambda e: (-(e.epss.s if e.epss else 0), e.id))
    lines = []
    kev = ctx.view.kev_state.entries if ctx.view.kev_state else {}
    for e in items:
        pct = pct_text(e.epss.s) if e.epss else ""
        line = f"{ctx.cve_link(e.id)}  {_e(ctx.title(e.title))}  {_e(pct)}"
        pairs = (record_pairs(e.record) if e.record else []) + (
            kev_pairs(kev[e.id]) if e.id in kev else []
        )
        hits = ctx.watchlist.match_pairs(pairs)
        if hits:
            line += _e(m.sep + m.epss_hit.format(names=m.list_sep.join(p.name for p in hits)))
        elif only_hits:
            continue
        lines.append(line)
    ids = [e.id for e in items]
    if not lines:
        return [], ids
    section = m.epss_stack_section if only_hits else m.epss_section
    head = f"<b>{_e(section.format(th=pct_text(th), n=len(lines)))}</b>"
    return [head, *lines], ids


def _critical_pending(e: Entry, notified: Mapping[str, str]) -> bool:
    """還沒有 EPSS 的才推播。發布 CRITICAL_DAYS 天後才達到門檻的不看 EPSS，因 EPSS 推播過的除外。

    記下 no_epss 的，推播成功前都算還沒有：摘要晚發時不會因為這時有了分數而漏掉。
    """
    if notified.get("critical"):
        return False
    if e.cvss_cross and e.published and (e.cvss_cross - e.published).days >= CRITICAL_DAYS:
        return not notified.get("epss")
    return e.epss is None or bool(e.watch and e.watch.no_epss)


def _critical_items(
    view: SiteView, cfg: Config, notified: Mapping[str, Mapping[str, str]], today: date
) -> list[Entry]:
    """摘要這次要以 Critical 規則推播的 CVE。"""
    since = today - timedelta(days=CRITICAL_DAYS - 1)
    return [
        e
        for e in view.cves
        if "critical" in e.reasons(cfg)
        and (start := e.critical_since) is not None
        and start >= since
        and _critical_pending(e, notified.get(e.id, {}))
    ]


def hold_critical(state: State, cfg: Config, epss_date: date, *, now: datetime) -> None:
    """這次執行的摘要要推播的 Critical 裡還沒有 EPSS 的，記下 no_epss。

    epss 比對完分數後，或這次沒有比對時呼叫。
    摘要沒有發成功時，下一次照樣推播。這次的摘要不發公開規則時不記：之後才輪到的 CVE，
    推播時再看有沒有 EPSS。
    """
    today = local_date(now, cfg.site.timezone)
    if not digest_days(state, today):
        return
    view = build_view(state, cfg, today)
    for e in _critical_items(view, cfg, state.load_notified(), today):
        if e.epss is None and e.watch and e.watch.no_epss is None:
            e.watch.no_epss = epss_date
            state.save_watch(e.watch)


def _critical_section(
    ctx: Context, notified: Mapping[str, Mapping[str, str]], today: date
) -> tuple[list[str], list[str]]:
    m, th = ctx.messages, ctx.cfg.thresholds.cvss
    items = _critical_items(ctx.view, ctx.cfg, notified, today)
    items.sort(key=lambda e: (-(e.cvss.score if e.cvss else 0), e.id))
    lines = [
        f"{ctx.cve_link(e.id)}  {_e(ctx.title(e.title))}  {e.cvss.score:.1f}"
        for e in items
        if e.cvss
    ]
    if not lines:
        return [], []
    head = f"<b>{_e(m.critical_section.format(th=f'{th:.1f}', n=len(lines)))}</b>"
    return [head, *lines], [e.id for e in items]


def _kev_added(
    notified: Mapping[str, Mapping[str, str]],
    kev: Iterable[KevEntry],
    days: Sequence[date],
    counted: datetime | None,
    now: datetime,
) -> int:
    """上一次算過之後推播過的 KEV 新增筆數；days 是空的時不算。

    依推播的時間計算：列入日那天的摘要發出之後才偵測到的項目，算進下一次；重新處理同樣的
    日子時不再算一次。counted 是上一次算到的時間，沒有時算 days 裡列入的。
    """
    if not days:
        return 0
    if counted is None:
        return sum(1 for k in kev if k.added in days)
    pushed = (parse_time(reasons.get("kev")) for reasons in notified.values())
    return sum(1 for at in pushed if at and counted < at <= now)


def build_digest(
    state: State,
    cfg: Config,
    messages: Messages,
    translations: Mapping[str, str],
    watchlist: Watchlist,
    load_records: LoadRecords,
    *,
    now: datetime,
) -> Digest:
    """組出每日摘要。三類都沒有時 message 為 None，但 last_day 照常前進。

    公開規則的段落一天只發一次：last_day 已經是昨天時只輸出技術棧段落。
    技術棧段落每次都比對 stack_turns 輪到的列。
    """
    today = local_date(now, cfg.site.timezone)
    yesterday = today - timedelta(days=1)
    days = digest_days(state, today)
    view = build_view(state, cfg, today)
    ctx = Context(cfg, messages, view, translations, watchlist)
    notified = state.load_notified()
    subscribe = cfg.watchlist.subscribe and bool(watchlist)
    epss_lines: list[str] = []
    critical_lines: list[str] = []
    epss_ids: list[str] = []
    critical_ids: list[str] = []
    if days:
        epss_lines, epss_ids = _epss_section(ctx, notified, only_hits=subscribe)
        critical_lines, critical_ids = _critical_section(ctx, notified, today)
    marks = [(i, "epss") for i in epss_ids] + [(i, "critical") for i in critical_ids]
    digest = Digest(
        None,
        marks,
        yesterday,
        now if days else None,
        epss=len(epss_ids),
        critical=len(critical_ids),
        subscribe=subscribe,
    )
    stack: list[str] = []
    try:
        stack, digest.compared = _stack_section(ctx, state, today, load_records)
    except FetchError as e:
        digest.stack_error = e
        digest.last_day = None
    if subscribe:
        kev = ctx.view.kev_state.entries.values() if ctx.view.kev_state else []
        counts = {
            "kev": _kev_added(notified, kev, days, state.load_kev_counted(), now),
            "epss": len(epss_ids),
            "critical": len(critical_ids),
        }
        th = cfg.thresholds
        others = messages.others.format(th=pct_text(th.epss), cvss=f"{th.cvss:.1f}", **counts)
        tail = [_e(others)] if any(counts.values()) else []
        sections = [s for s in (stack, epss_lines, tail) if s]
        loud = bool(stack or epss_lines)
    else:
        sections = [s for s in (stack, epss_lines, critical_lines) if s]
        loud = bool(stack)
    if not sections:
        return digest
    body = [f"<b>{_e(messages.digest_head.format(date=today.isoformat()))}</b>"]
    for section in sections:
        body += ["", *section]
    meta = state.load_epss_meta()
    if meta and (today - meta.date).days > 1:
        body += ["", _e(messages.epss_date.format(date=meta.date.isoformat()))]
    buttons = (Button(messages.btn_today, cfg.site.url),) if cfg.site.url else ()
    digest.message = Message("\n".join(body), silent=not loud, buttons=buttons)
    return digest


def send_digest(state: State, digest: Digest, send: Send, *, now: datetime) -> None:
    """發送成功後寫入已通知、各列的比對結果與 last_day；發送失敗時不寫入並丟出 TelegramError。

    只有技術棧段落時，或在訂閱模式下，發送失敗照樣寫入且不丟出：不寫入與失敗的結束碼會透露有命中。
    這兩種情況被中斷時也先寫入，再丟出中斷。
    """
    stopped = None
    if digest.message is not None:
        if digest.marks and not digest.subscribe:
            send(digest.message)
        else:
            stopped = _send_quietly(send, digest.message)
    notified = state.load_notified()
    stamp = iso_now(now)
    for cve_id, reason in digest.marks:
        notified.setdefault(cve_id, {})[reason] = stamp
    state.save_notified(notified)
    for day, rows in sorted(digest.compared.items()):
        daily = state.load_daily(day)
        for cve_id, compared in rows.items():
            row = daily.new[cve_id]
            row.matched = compared.matched
            row.products = compared.products if compared.products is not None else row.products
            row.more = False
        state.save_daily(daily)
    state.save_digest(digest.last_day, digest.kev_counted)
    if stopped:
        raise stopped

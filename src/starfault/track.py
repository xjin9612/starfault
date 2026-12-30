"""把 CVE、KEV、EPSS 的新資料套用到狀態檔：每日新 CVE、關注清單、KEV 快照。"""

from __future__ import annotations

import logging
from collections.abc import Container, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from types import MappingProxyType
from zoneinfo import ZoneInfo

from starfault import cvelist
from starfault.config import Config
from starfault.cvelist import MAX_CONSECUTIVE_FAILURES
from starfault.epss import EpssData
from starfault.http import FetchError, Http, UnavailableError
from starfault.kev import Catalog
from starfault.records import CveRecord, RecordError, severity
from starfault.state import (
    DAILY_KEEP_DAYS,
    WATCH_KEEP_DAYS,
    Daily,
    EpssMeta,
    KevState,
    Row,
    State,
    Unconfirmed,
    Watch,
    drop_stale_rows,
    level_key,
)
from starfault.watchlist import pair_keys, record_pairs

log = logging.getLogger(__name__)

# Critical 規則只看發布或 CVSS 達到門檻後幾天內的 CVE（含當天）。
CRITICAL_DAYS = 7
# 推播失敗或未設定 Telegram 而累積的 KEV 新增，超過這個天數不再嘗試推播。
KEV_PENDING_DAYS = 7
# 門檻校準表列出的 EPSS 門檻；設定的門檻不在其中時另外加入。
EPSS_LEVELS = (0.01, 0.05, 0.10, 0.20, 0.50)


def local_date(value: datetime, tz: ZoneInfo) -> date:
    return value.astimezone(tz).date()


def epss_levels(cfg: Config) -> tuple[float, ...]:
    return tuple(sorted({*EPSS_LEVELS, cfg.thresholds.epss}))


def qualifies_critical(
    record: CveRecord, cfg: Config, today: date, cvss_cross: date | None = None
) -> bool:
    """cvss_cross 是 CVSS 在發布後才達到門檻的日期，從它與發布日較晚的一天起算。"""
    if record.cvss is None or record.published is None:
        return False
    start = max(d for d in (cvss_cross, local_date(record.published, cfg.site.timezone)) if d)
    age = (today - start).days
    return record.cvss.score >= cfg.thresholds.cvss and 0 <= age < CRITICAL_DAYS


def newer(version: datetime | None, than: datetime | None) -> bool:
    return version is not None and than is not None and version > than


@dataclass
class CveResult:
    records: int = 0
    new: int = 0
    rescored: int = 0
    rejected: int = 0
    # 比讀過的版本舊而略過的紀錄數。
    outdated: int = 0
    # 可能不是最新版本而沒有套用的紀錄。
    held: list[CveRecord] = field(default_factory=list)
    watch_added: int = 0
    watch_updated: int = 0

    def add(self, other: CveResult) -> None:
        """加上其中幾筆確認後再套用的結果；records 與 held 不變。"""
        for name in ("new", "rescored", "rejected", "outdated", "watch_added", "watch_updated"):
            setattr(self, name, getattr(self, name) + getattr(other, name))


class _Dailies:
    """保留期間內的每日紀錄，只寫回有變動的日子。"""

    def __init__(self, state: State, today: date) -> None:
        self.state = state
        self.first = today - timedelta(days=DAILY_KEEP_DAYS - 1)
        self.today = today
        self.days = {d: state.load_daily(d) for d in state.daily_days() if d >= self.first}
        self.changed = drop_stale_rows(self.days)
        # 原來的日子 → 這次搬走的列 → (搬動前的內容, 是否在 baseline)。
        self.moved: dict[date, dict[str, tuple[Row, bool]]] = {}
        self.where = {i: d for d, daily in self.days.items() for i in daily.new}
        self.rescored = {i for daily in self.days.values() for i in daily.rescored}

    def get(self, day: date) -> Daily:
        if day not in self.days:
            self.days[day] = Daily(day)
        return self.days[day]

    def row(self, cve_id: str) -> Row | None:
        day = self.where.get(cve_id)
        return self.days[day].new[cve_id] if day else None

    def remove(self, cve_id: str) -> None:
        """從 new 與 rescored 移除。"""
        day = self.where.pop(cve_id, None)
        if day is not None:
            self.days[day].new.pop(cve_id, None)
            self.days[day].baseline.discard(cve_id)
            self.changed.add(day)
        for d, daily in self.days.items():
            if daily.rescored.pop(cve_id, None) is not None:
                self.changed.add(d)
        self.rescored.discard(cve_id)

    def move(self, cve_id: str, old: date, new: date | None) -> None:
        """datePublished 改變時把列搬到新的日子；new 為 None 時只移除。"""
        row = self.days[old].new.pop(cve_id)
        base = cve_id in self.days[old].baseline
        self.days[old].baseline.discard(cve_id)
        self.changed.add(old)
        del self.where[cve_id]
        if new is None:
            return
        self.moved.setdefault(old, {})[cve_id] = (replace(row, cross=dict(row.cross)), base)
        self.get(new).new[cve_id] = row
        if base:
            self.days[new].baseline.add(cve_id)
        self.where[cve_id] = new
        self.changed.add(new)

    def save(self) -> None:
        """在任何一次寫入之前停止，下一次讀到同樣的紀錄時，結果和沒有停止相同。

        由晚到早寫入：rescored 所在的日子不早於列的日子，先寫入，重做時才不會因為列已經有
        分數而漏記。搬走的列先留在原來的日子，全部寫完再刪除：不會兩邊都沒有。
        """
        for day in sorted(self.changed, reverse=True):
            daily = self.days[day]
            if kept := self.moved.get(day):
                daily = replace(
                    daily,
                    new=daily.new | {i: row for i, (row, _) in kept.items()},
                    baseline=daily.baseline | {i for i, (_, base) in kept.items() if base},
                )
            self.state.save_daily(daily)
        for day in sorted(self.moved, reverse=True):
            self.state.save_daily(self.days[day])


def apply_records(
    state: State,
    records: Iterable[CveRecord],
    cfg: Config,
    today: date,
    kev_ids: set[str],
    since: date,
    seen: Mapping[str, datetime] = MappingProxyType({}),
    exposed: Container[str] = frozenset(),
) -> CveResult:
    """更新每日新 CVE 紀錄與關注清單，略過比讀過的版本舊的紀錄。

    規則見 docs/DEVELOPMENT.md「狀態檔」。

    since 是開始讀 delta 後第一個完整的日子，更早的日子不寫入 new。同一次讀到的多個版本
    只看最後一個，所以只有前一次執行記下的未評分紀錄才會成為 rescored。
    seen 是 CVE → 先前讀過的版本，沒有留下每日列或關注紀錄的也在內。
    exposed 是可能還有更新版本沒讀到的 CVE：會加入關注清單或標記 Critical 的不套用，
    列入 held。
    """
    tz = cfg.site.timezone
    dailies = _Dailies(state, today)
    watch = state.load_watch()
    result = CveResult()
    for r in records:
        result.records += 1
        w = watch.get(r.id)
        known = dailies.row(r.id)
        older = w is not None and newer(w.record.updated, r.updated)
        if w and older:
            r = w.record
        if newer(seen.get(r.id), r.updated) or (known and newer(known.updated, r.updated)):
            result.outdated += 1
            continue
        result.outdated += older
        if r.rejected:
            result.rejected += 1
            dailies.remove(r.id)
            if r.id in kev_ids:
                # 只留撤回的紀錄：之後讀到的舊版本不會把撤回前的內容加回來。
                watch[r.id] = Watch(r)
                state.save_watch(watch[r.id])
            elif r.id in watch:
                del watch[r.id]
                state.delete_watch(r.id)
            continue
        assert r.published is not None
        pub = local_date(r.published, tz)
        score = r.cvss.score if r.cvss else None
        sev = severity(score)
        in_range = max(dailies.first, since) <= pub <= today
        updated = min(max(local_date(r.updated or r.published, tz), pub), today)
        th = cfg.thresholds.cvss
        crossed: date | None = None
        if w is not None and w.critical is not None:
            crossed = None
        elif w is not None and w.cvss_cross is not None:
            crossed = w.cvss_cross
        elif known and score is not None:
            below = known.score is None or known.score < th
            crossed = updated if score >= th and below else None
        critical = qualifies_critical(r, cfg, today, crossed)
        # 會加入關注清單，或讓清單裡的項目算進 Critical：第一次符合，或分數從門檻以下回到門檻以上。
        if w is None:
            alerts = critical or r.id in kev_ids
        elif w.critical is None:
            alerts = critical
        else:
            was = w.record.cvss.score if w.record.cvss else None
            alerts = score is not None and score >= th and (was is None or was < th)
        if alerts and r.id in exposed:
            result.held.append(r)
            continue
        old = dailies.where.get(r.id)
        if old is not None and old != pub:
            dailies.move(r.id, old, pub if in_range else None)
        if in_range:
            row = dailies.get(pub).new.get(r.id)
            if row is None:
                row = dailies.days[pub].new[r.id] = Row(score, sev)
                # 晚於隔天才寫入的列（backfill 或停跑後補讀）沒有之前的 EPSS 可比。
                if pub < today - timedelta(days=1):
                    dailies.days[pub].baseline.add(r.id)
                dailies.where[r.id] = pub
                result.new += 1
                dailies.changed.add(pub)
            elif (row.score, row.sev) != (score, sev):
                if row.score is None and score is not None and r.id not in dailies.rescored:
                    dailies.get(updated).rescored[r.id] = (score, sev)
                    dailies.rescored.add(r.id)
                    dailies.changed.add(updated)
                    result.rescored += 1
                row.score, row.sev = score, sev
                dailies.changed.add(pub)
            if row.updated != r.updated:
                row.updated = r.updated
                dailies.changed.add(pub)
            keys = pair_keys(record_pairs(r))
            more = row.products is not None and not keys <= row.products
            if row.more != more:
                row.more = more
                dailies.changed.add(pub)
        if w is not None:
            w.record = r
            if crossed is not None:
                w.cvss_cross = crossed
            if critical and w.critical is None:
                w.critical = today
            state.save_watch(w)
            result.watch_updated += 1
        elif critical or r.id in kev_ids:
            w = Watch(r, cvss_cross=crossed, critical=today if critical else None)
            watch[r.id] = w
            state.save_watch(w)
            result.watch_added += 1
    dailies.save()
    return result


def confirm(
    http: Http, held: Iterable[Unconfirmed], budget: int, at: datetime
) -> tuple[list[CveRecord], list[Unconfirmed], dict[str, datetime]]:
    """向 cvelistV5 的 main 分支確認 held 是不是最新版本，最多請求 budget 筆。at 是讀取的時間。

    回傳 (可以套用的紀錄, 還沒確認的項目, CVE → 改用 main 的紀錄時它的版本)。main 沒有這筆，
    或 main 的版本比較舊時，套用原本的；其他情況套用 main 的。讀取失敗、格式錯誤、內容不是
    這筆 CVE 時還沒確認，tried 加一；沒有輪到的 tried 不變。服務連續無法使用時停止。
    """

    def order(u: Unconfirmed) -> tuple[int, float, str]:
        # 查過而沒有結果的排在後面，才輪得到其他筆；次數相同時分數高的優先。
        return u.tried, -(u.record.cvss.score if u.record.cvss else 0), u.record.id

    ready: list[CveRecord] = []
    waiting: list[Unconfirmed] = []
    ahead: dict[str, datetime] = {}
    consecutive = 0
    for n, u in enumerate(sorted(held, key=order)):
        if n >= budget or consecutive >= MAX_CONSECUTIVE_FAILURES:
            waiting.append(u)
            continue
        try:
            current = cvelist.fetch_record(http, u.record.id, at)
        except (FetchError, RecordError) as e:
            log.warning("無法確認 %s：%s", u.record.id, e)
            consecutive = consecutive + 1 if isinstance(e, UnavailableError) else 0
            waiting.append(replace(u, tried=u.tried + 1))
            continue
        consecutive = 0
        if current is None or newer(u.record.updated, current.updated):
            ready.append(u.record)
            continue
        ready.append(current)
        if current.updated:
            ahead[current.id] = current.updated
    return ready, waiting, ahead


def last_event(w: Watch, tz: ZoneInfo) -> date:
    events = [d for d in (w.epss_cross, w.critical) if d]
    events.extend(date.fromisoformat(d) for d in (w.epss_dates or {}).values() if d)
    if w.record.published:
        events.append(local_date(w.record.published, tz))
    return max(events)


def prune(state: State, cfg: Config, today: date, kev_ids: set[str]) -> int:
    """刪除過期的每日紀錄，以及不在 KEV 的關注清單裡已撤回或最後事件超過保留期間的。

    回傳刪除的 CVE 數。
    """
    watch = state.load_watch_with_epss(persist=True)
    state.prune_daily(today)
    removed = 0
    for cve_id, w in watch.items():
        if cve_id in kev_ids:
            continue
        if w.record.rejected or (today - last_event(w, cfg.site.timezone)).days > WATCH_KEEP_DAYS:
            state.delete_watch(cve_id)
            removed += 1
    return removed


@dataclass
class KevUpdate:
    kev: KevState
    new: list[str] = field(default_factory=list)
    # 第一次執行：建立快照，不推播。
    baseline: bool = False
    # 快照或待推播清單有變動。
    changed: bool = False
    # 超過 KEV_PENDING_DAYS 而放棄推播的筆數。
    expired: int = 0


def update_kev(state: State, catalog: Catalog, today: date) -> KevUpdate:
    """比對前一次快照，把新增的 CVE 加入待推播清單並寫回快照。"""
    prev = state.load_kev()
    if prev is None:
        kev = KevState(catalog.version, catalog.released, catalog.entries)
        state.save_kev(kev)
        return KevUpdate(kev, baseline=True, changed=True)
    new = sorted(
        (i for i in catalog.entries if i not in prev.entries),
        key=lambda i: (catalog.entries[i].added, i),
    )
    pending = {
        i: d for i, d in (prev.pending | dict.fromkeys(new, today)).items() if i in catalog.entries
    }
    fresh = {i: d for i, d in pending.items() if (today - d).days < KEV_PENDING_DAYS}
    epss_due = (prev.epss_due | set(new)) & catalog.entries.keys()
    record_due = prev.record_due & catalog.entries.keys()
    kev = KevState(catalog.version, catalog.released, catalog.entries, fresh, epss_due, record_due)
    changed = kev.to_json() != prev.to_json()
    if changed:
        state.save_kev(kev)
    return KevUpdate(kev, new, changed=changed, expired=len(pending) - len(fresh))


def fill_records(
    state: State,
    http: Http,
    ids: Iterable[str],
    cfg: Config,
    now: datetime,
    budget: int,
    *,
    kev: bool = False,
) -> tuple[int, int]:
    """為還沒有紀錄的 KEV 或關注 CVE 抓取單筆紀錄，最多請求 budget 筆。

    回傳 (取得筆數, 失敗筆數)。cvelistV5 沒有或 REJECTED 的 CVE 不算取得也不算失敗，但計入
    budget。kev 表示 ids 是 KEV 項目：REJECTED 的留下撤回的紀錄，之後不再請求。
    """
    today = local_date(now, cfg.site.timezone)
    watch = state.load_watch()
    requested = fetched = failed = consecutive = 0
    for cve_id in ids:
        if requested >= budget or consecutive >= MAX_CONSECUTIVE_FAILURES:
            break
        if cve_id in watch:
            continue
        requested += 1
        try:
            record = cvelist.fetch_record(http, cve_id, now)
        except FetchError as e:
            failed += 1
            consecutive = consecutive + 1 if isinstance(e, UnavailableError) else 0
            log.warning("無法取得 %s：%s", cve_id, e)
            continue
        except RecordError as e:
            failed += 1
            consecutive = 0
            log.warning("無法解析 %s：%s", cve_id, e)
            continue
        consecutive = 0
        if record is None or (record.rejected and not kev):
            continue
        w = Watch(record, critical=today if qualifies_critical(record, cfg, today) else None)
        watch[cve_id] = w
        state.save_watch(w)
        fetched += not record.rejected
    return fetched, failed


@dataclass
class EpssResult:
    meta: EpssMeta
    # 這次記下首次跨過 thresholds.epss 的 CVE。
    crossed: list[str]
    # 跨過門檻但取不到紀錄、下次再試的 CVE 數。
    deferred: int


def epss_dailies(
    dailies: Mapping[date, Daily], cfg: Config, epss_date: date, *, extra_days: int = 0
) -> list[Daily]:
    """EPSS 規則要看的每日紀錄：以 EPSS 資料日期為準，發布 epss_window_days 天內，含當天。"""
    first = epss_date - timedelta(days=cfg.thresholds.epss_window_days - 1 + extra_days)
    return [daily for day, daily in dailies.items() if first <= day <= epss_date]


def apply_epss(
    state: State, http: Http, data: EpssData, cfg: Config, now: datetime, kev_ids: set[str]
) -> EpssResult:
    """記錄當天分數、各校準門檻的首次跨過日，並把首次跨過 thresholds.epss 的 CVE 加入關注清單。

    跨過門檻而取不到紀錄的 CVE 之後每次再試，分數跌回門檻以下也一樣。
    """
    epss_date = data.date
    day_key = epss_date.isoformat()
    levels = epss_levels(cfg)
    alert_key = level_key(cfg.thresholds.epss)
    dailies = state.load_dailies()
    watch = state.load_watch_with_epss(dailies=dailies)
    threshold = cfg.thresholds.epss
    waiting = state.load_epss_pending(threshold)
    first_cross: dict[str, Row] = {}
    changed_dailies: list[Daily] = []
    for daily in epss_dailies(dailies, cfg, epss_date):
        baseline = daily.baseline
        daily.baseline = set()
        changed = bool(baseline)
        for cve_id, row in daily.new.items():
            existing = watch.get(cve_id)
            pending = waiting.get(cve_id)
            # 中斷後每日列可先於關注紀錄達標。待補項目只看收錄事件是否已寫入。
            if pending:
                changed |= pending.restore(row)
                added = existing is not None and existing.epss_threshold == threshold
            else:
                added = existing is not None and existing.epss_evidence(threshold)[0] is not None
            initial = cve_id in baseline and not row.cross
            score, _ = data.scores.get(cve_id, (0.0, 0.0))
            for t in levels:
                key = level_key(t)
                if score >= t and key not in row.cross:
                    # 第一次比對的列不知道何時跨過，日期留空，不算進門檻校準。
                    row.cross[key] = "" if initial else day_key
                    if initial:
                        row.epss_baseline = epss_date
                    changed = True
            # cross 包含調低門檻前的紀錄，分數低於門檻時只收待補項目。
            if alert_key in row.cross and (score >= threshold or pending) and not added:
                first_cross[cve_id] = row
        if changed:
            changed_dailies.append(daily)

    crossing = sorted(first_cross)
    state.save_epss_waiting(first_cross.keys(), threshold, rows=first_cross)
    for daily in changed_dailies:
        state.save_daily(daily)
    missing = [i for i in crossing if i not in watch]
    fill_records(state, http, missing, cfg, now, budget=len(missing))
    watch = state.load_watch_with_epss(persist=True, dailies=dailies)
    crossed: list[str] = []
    notified = state.load_notified()
    for cve_id in crossing:
        w = watch.get(cve_id)
        if w is None:
            continue
        row = first_cross[cve_id]
        when = row.cross[alert_key]
        if not when:
            notified.setdefault(cve_id, {})["epss"] = f"{day_key}T00:00:00Z"
            state.save_notified(notified)
        # 跨越日不明時，保留期從收錄日算，網站另用首次確認日。
        w.epss_cross = date.fromisoformat(when) if when else epss_date
        w.epss_threshold = threshold
        w.remember_epss(row)
        state.save_watch(w)
        crossed.append(cve_id)
    state.save_epss_waiting(first_cross.keys() - set(crossed), threshold, rows=first_cross)
    keep = set(watch) | kev_ids
    state.save_epss_day(epss_date, {i: v for i, v in data.scores.items() if i in keep})
    state.prune_epss(epss_date)
    meta = EpssMeta(epss_date, data.model, data.score_date)
    state.save_epss_meta(meta)
    return EpssResult(meta, crossed, len(crossing) - len(crossed))


def wanted_for_epss(state: State, cfg: Config, today: date, kev_ids: set[str]) -> set[str]:
    """解析 EPSS CSV 時要保留的 CVE。EPSS 日期最晚是 today，用 today 估算候選範圍。"""
    # EPSS 停更時檔案日期比 today 早，多保留 7 天的候選。
    window = {
        i for d in epss_dailies(state.load_dailies(), cfg, today, extra_days=7) for i in d.new
    }
    return window | set(state.load_watch()) | kev_ids

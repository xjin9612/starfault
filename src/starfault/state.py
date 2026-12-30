"""state/ 底下的狀態檔。格式見 docs/DEVELOPMENT.md「狀態檔」。

狀態檔會 commit 進公開的 repo，不得寫入任何技術棧清單的內容或比對結果。
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping, Set
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any

from starfault.jsonio import read_json, write_json
from starfault.kev import KevEntry
from starfault.records import (
    CveRecord,
    iso_utc,
    parse_time,
    record_from_json,
    record_to_json,
)
from starfault.watchlist import PAIR_KEY_CHARS

log = logging.getLogger(__name__)

# 每日新 CVE 紀錄保留天數。
DAILY_KEEP_DAYS = 90
# 每日摘要的技術棧段落最多回溯的天數（到昨天為止）；更早的日子不再補發。
DIGEST_MAX_DAYS = 7
# EPSS 每日分數保留天數，詳細頁的走勢圖用。
EPSS_KEEP_DAYS = 30
# 關注清單在最後一個事件後保留的天數；KEV 項目不受限。
WATCH_KEEP_DAYS = 90
SOURCES = ("cve", "kev", "epss")
# Row.matched：比對時還沒有分數。比任何門檻都低，之後達到門檻時會再比對一次。
UNSCORED = -1.0
# digest.json 的 daily_format：daily/ 的列以 matched 記錄技術棧段落比對過的分數。
DAILY_FORMAT = 2


@dataclass
class Row:
    """一筆新 CVE 的精簡紀錄。"""

    score: float | None
    sev: str
    # 校準門檻（見 level_key）→ EPSS 首次達到該門檻的日期。
    cross: dict[str, str] = field(default_factory=dict)
    # 套用的版本的 dateUpdated；版本不明時為 None。
    updated: datetime | None = None
    # 每日摘要上一次拿它比對技術棧時的分數，那時還沒有分數是 UNSCORED；還沒比對過時為 None。
    # 有沒有命中都記，不透露比對結果。超出回溯範圍而不比對的列也記下：之後升到門檻才輪到。
    matched: float | None = None
    # 比對過的受影響產品（見 watchlist.pair_key）；沒有讀過紀錄就記下 matched 的列是 None。
    products: frozenset[str] | None = None
    # 套用的版本有 products 以外的產品。
    more: bool = False
    # cross 中空字串所代表的首次比對日，實際跨過的日期仍未知。
    epss_baseline: date | None = None


@dataclass
class Daily:
    """某一天（site.timezone）發布的新 CVE，以及當天第一次有 CVSS 的 CVE。"""

    day: date
    new: dict[str, Row] = field(default_factory=dict)
    # CVE → (分數, 嚴重度)
    rescored: dict[str, tuple[float, str]] = field(default_factory=dict)
    # 還沒和 EPSS 比對過、不知道何時跨過門檻的列：下一次 EPSS 只記錄，不算首次跨過。
    baseline: set[str] = field(default_factory=set)

    def to_json(self) -> dict[str, Any]:
        return {
            "date": self.day.isoformat(),
            "new": [_row_to_json(i, r) for i, r in sorted(self.new.items())],
            "rescored": [[i, s, sev] for i, (s, sev) in sorted(self.rescored.items())],
            "baseline": sorted(self.baseline),
        }

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> Daily:
        return cls(
            day=date.fromisoformat(d["date"]),
            new={
                i: Row(
                    s,
                    sev,
                    dict(x or {}),
                    parse_time(updated),
                    matched,
                    _split(products),
                    bool(more),
                    date.fromisoformat(baseline) if baseline else None,
                )
                for i, s, sev, x, updated, matched, products, more, baseline in map(_pad, d["new"])
            },
            rescored={i: (s, sev) for i, s, sev in d["rescored"]},
            baseline=set(d["baseline"]),
        )


def row_days(dailies: Mapping[date, Daily]) -> dict[str, date]:
    """CVE → 它的列所在的日子。

    cve 把列搬到另一天的途中停止時，同一筆 CVE 在兩天都有列：取版本較新的，版本不明的
    當成最舊，一樣新時取較晚的日子。
    """
    where: dict[str, date] = {}
    for day in sorted(dailies):
        for cve_id, row in dailies[day].new.items():
            other = where.get(cve_id)
            if other is None or not _after(dailies[other].new[cve_id].updated, row.updated):
                where[cve_id] = day
    return where


def _after(version: datetime | None, than: datetime | None) -> bool:
    return version is not None and (than is None or version > than)


def drop_stale_rows(dailies: Mapping[date, Daily]) -> set[date]:
    """同一筆 CVE 在兩天都有列時，只留 row_days 選的那一列；回傳刪掉列的日子。"""
    where = row_days(dailies)
    changed: set[date] = set()
    for day, daily in dailies.items():
        for cve_id in [i for i in daily.new if where[i] != day]:
            del daily.new[cve_id]
            daily.baseline.discard(cve_id)
            changed.add(day)
    return changed


def _row_to_json(cve_id: str, row: Row) -> list[Any]:
    """`[id, cvss, sev, cross, updated, matched, products, more, epss_baseline]`；省略末尾空欄。"""
    out = [
        cve_id,
        row.score,
        row.sev,
        row.cross or None,
        iso_utc(row.updated) if row.updated else None,
        row.matched,
        None if row.products is None else "".join(sorted(row.products)),
        1 if row.more else None,
        row.epss_baseline.isoformat() if row.epss_baseline else None,
    ]
    while len(out) > 4 and out[-1] is None:
        out.pop()
    return out


def _pad(row: list[Any]) -> list[Any]:
    return [*row, *[None] * 5][:9]


def _split(products: str | None) -> frozenset[str] | None:
    if products is None:
        return None
    n = PAIR_KEY_CHARS
    return frozenset(products[i : i + n] for i in range(0, len(products), n))


@dataclass
class Watch:
    """關注清單的一筆 CVE。"""

    record: CveRecord
    # EPSS 首次跨過 thresholds.epss 的 EPSS 資料日期。
    epss_cross: date | None = None
    # CVSS 在發布後才第一次 ≥ thresholds.cvss 的日期，Critical 規則從這天起算。
    # 只在還沒符合 Critical 時記錄；發布時已達門檻的沒有。
    cvss_cross: date | None = None
    # 第一次符合 Critical 規則的日期；「還沒有 EPSS」由推播時判斷。
    critical: date | None = None
    # 摘要要以 Critical 規則推播它、而它還沒有 EPSS 時的 EPSS 資料日期：推播成功前都算還沒有 EPSS。
    no_epss: date | None = None
    epss_threshold: float | None = None
    # 每日列依發布日到期，早於依跨越日到期的關注紀錄。
    epss_dates: dict[str, str] | None = None
    # 首次比對已達標的門檻共用確認日，調高門檻後仍保留。
    epss_baseline: date | None = None

    def remember_epss(self, row: Row) -> bool:
        if not self.epss_cross:
            return False
        before = self.epss_threshold, self.epss_dates, self.epss_baseline
        if self.epss_threshold is None:
            # 只採用收錄當天已達到的門檻。空字串表示第一次比對已達標。
            day = self.epss_cross.isoformat()
            self.epss_threshold = max(
                (float(k) for k, d in row.cross.items() if d in ("", day)), default=None
            )
        self.epss_dates = row.cross | (self.epss_dates or {})
        if self.epss_baseline is None and "" in self.epss_dates.values():
            self.epss_baseline = row.epss_baseline or self.epss_cross
        return before != (self.epss_threshold, self.epss_dates, self.epss_baseline)

    def epss_evidence(self, threshold: float) -> tuple[date | None, bool]:
        """回傳首次達標日。只有較高門檻或基準資料時，回傳確認日並標記日期不確定。"""
        if not self.epss_cross:
            return None, False
        dates = self.epss_dates or {}
        key = level_key(threshold)
        first = dates.get(key)
        if first is None and self.epss_threshold == threshold:
            first = self.epss_cross.isoformat()
        baseline = self.epss_baseline or self.epss_cross
        confirmed = [
            date.fromisoformat(day) if day else baseline
            for level, day in dates.items()
            if float(level) >= threshold
        ]
        if self.epss_threshold is not None and self.epss_threshold >= threshold:
            confirmed.append(self.epss_cross)
        if not confirmed:
            return None, False
        earliest = min(confirmed)
        return earliest, first != earliest.isoformat()

    @property
    def id(self) -> str:
        return self.record.id

    def to_json(self) -> dict[str, Any]:
        out = record_to_json(self.record) | {
            "epss_cross": self.epss_cross.isoformat() if self.epss_cross else None,
            "critical": self.critical.isoformat() if self.critical else None,
        }
        if self.cvss_cross:
            out["cvss_cross"] = self.cvss_cross.isoformat()
        if self.no_epss:
            out["no_epss"] = self.no_epss.isoformat()
        if self.epss_threshold is not None:
            out["epss_threshold"] = self.epss_threshold
        if self.epss_dates is not None:
            out["epss_dates"] = self.epss_dates
        if self.epss_baseline is not None:
            out["epss_baseline"] = self.epss_baseline.isoformat()
        return out

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> Watch:
        return cls(
            record=record_from_json(d),
            epss_cross=date.fromisoformat(d["epss_cross"]) if d["epss_cross"] else None,
            cvss_cross=date.fromisoformat(d["cvss_cross"]) if d.get("cvss_cross") else None,
            critical=date.fromisoformat(d["critical"]) if d["critical"] else None,
            no_epss=date.fromisoformat(d["no_epss"]) if d.get("no_epss") else None,
            epss_threshold=d.get("epss_threshold"),
            epss_dates=d.get("epss_dates"),
            epss_baseline=date.fromisoformat(d["epss_baseline"])
            if d.get("epss_baseline")
            else None,
        )


@dataclass(frozen=True)
class Unconfirmed:
    """可能不是最新版本、還沒套用的紀錄。"""

    record: CveRecord
    # 讀到這筆紀錄的 delta 所屬的 UTC 日。
    day: date
    # 向 main 分支確認而沒有結果的次數。
    tried: int = 0

    def to_json(self) -> dict[str, Any]:
        return {
            "day": self.day.isoformat(),
            "tried": self.tried,
            "record": record_to_json(self.record),
        }

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> Unconfirmed:
        """day 缺少或不是日期時，以紀錄版本的 UTC 日計算：不晚於讀到它的檔案那一天。"""
        record = record_from_json(d["record"])
        try:
            day = date.fromisoformat(d["day"])
        except KeyError, TypeError, ValueError:
            version = record.updated or record.published
            if version is None:
                raise ValueError("沒有 day，紀錄也沒有版本") from None
            day = version.astimezone(UTC).date()
        return cls(record, day, int(d.get("tried", 0)))


@dataclass
class KevState:
    version: str
    released: str
    entries: dict[str, KevEntry]
    # 偵測到新增、還沒推播成功的 CVE → 偵測日期。
    pending: dict[str, date] = field(default_factory=dict)
    # 偵測到新增、還沒成功讀過 EPSS 的 CVE：不知道它有沒有分數。
    epss_due: set[str] = field(default_factory=set)
    # 推播處理時還沒有 CVE 紀錄的：只用 KEV 的欄位比對過技術棧，有紀錄後再比對一次。
    record_due: set[str] = field(default_factory=set)

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "catalogVersion": self.version,
            "dateReleased": self.released,
            "count": len(self.entries),
            "items": {i: e.to_json() for i, e in self.entries.items()},
            "pending": {i: d.isoformat() for i, d in self.pending.items()},
        }
        if self.epss_due:
            out["epss_due"] = sorted(self.epss_due)
        if self.record_due:
            out["record_due"] = sorted(self.record_due)
        return out

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> KevState:
        return cls(
            version=d["catalogVersion"],
            released=d["dateReleased"],
            entries={i: KevEntry.from_json(i, e) for i, e in d["items"].items()},
            pending={i: date.fromisoformat(v) for i, v in d["pending"].items()},
            epss_due=set(d.get("epss_due", [])),
            record_due=set(d.get("record_due", [])),
        )


@dataclass(frozen=True)
class PendingEpss:
    cross: dict[str, str]
    baseline: date | None

    def restore(self, row: Row) -> bool:
        """補齊中斷前尚未寫入的達標紀錄，回傳每日列是否有變動。"""
        before = row.cross, row.epss_baseline
        row.cross = self.cross | row.cross
        row.epss_baseline = row.epss_baseline or self.baseline
        return before != (row.cross, row.epss_baseline)


@dataclass(frozen=True)
class EpssMeta:
    date: date
    model: str
    score_date: str


def level_key(threshold: float) -> str:
    """校準門檻的鍵，例如 0.1 → "0.1"。"""
    return f"{threshold:g}"


def iso_now(now: datetime) -> str:
    return now.isoformat(timespec="seconds").replace("+00:00", "Z")


class State:
    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def _kev_path(self) -> Path:
        return self.root / "kev.json"

    def load_kev(self) -> KevState | None:
        return KevState.from_json(read_json(self._kev_path)) if self._kev_path.is_file() else None

    def save_kev(self, kev: KevState) -> None:
        write_json(self._kev_path, kev.to_json())

    def load_notified(self) -> dict[str, dict[str, str]]:
        path = self.root / "notified.json"
        loaded: dict[str, dict[str, str]] = read_json(path) if path.is_file() else {}
        return loaded

    def save_notified(self, notified: dict[str, dict[str, str]]) -> None:
        write_json(self.root / "notified.json", notified)

    def _digest(self) -> dict[str, Any]:
        path = self.root / "digest.json"
        loaded: dict[str, Any] = read_json(path) if path.is_file() else {}
        return loaded

    def load_digest_day(self) -> date | None:
        day = self._digest().get("last_day")
        return date.fromisoformat(day) if day else None

    def load_kev_counted(self) -> datetime | None:
        """摘要的公開規則筆數算過到什麼時間為止推播的 KEV 新增；沒有記錄時為 None。"""
        return parse_time(self._digest().get("kev_counted"))

    def save_digest(self, last_day: date | None, kev_counted: datetime | None = None) -> None:
        """一次寫入；None 的欄位不變。"""
        changed = {}
        if last_day:
            changed["last_day"] = last_day.isoformat()
        if kev_counted:
            changed["kev_counted"] = iso_now(kev_counted)
        if changed:
            write_json(self.root / "digest.json", self._digest() | changed)

    def load_sources(self) -> dict[str, dict[str, Any]]:
        path = self.root / "sources.json"
        loaded: dict[str, dict[str, Any]] = read_json(path) if path.is_file() else {}
        return {k: loaded.get(k, {"at": None, "ok": False}) for k in SOURCES}

    def mark_source(self, name: str, ok: bool, now: datetime, **extra: str | None) -> None:
        """記錄一次讀取結果；失敗時保留上次成功的時間。extra 是該來源另外要存的欄位。"""
        sources = self.load_sources()
        previous = sources[name]
        sources[name] = {"at": iso_now(now) if ok else previous["at"], "ok": ok, **extra}
        write_json(self.root / "sources.json", sources)

    def begin_cve(self) -> None:
        """在 cve 開始套用紀錄之前呼叫；之後停止時，標記留到下一次 cve 執行完。"""
        write_json(self.root / "cve_running.json", {})

    def end_cve(self) -> None:
        (self.root / "cve_running.json").unlink(missing_ok=True)

    def cve_unfinished(self) -> bool:
        return (self.root / "cve_running.json").is_file()

    def mark_cve(self, ok: bool, now: datetime, covered: datetime | None) -> None:
        """同 mark_source，另外記錄資料涵蓋到的時間 data_at。

        covered 是這次讀到的 delta 涵蓋到的時間。None 或不比之前新時，data_at 不變。
        """
        previous = self.load_sources()["cve"]
        # 沒有 data_at 的狀態檔用上次成功的時間代替。
        data_at = previous.get("data_at", previous["at"])
        if covered and (data_at is None or covered > datetime.fromisoformat(data_at)):
            data_at = iso_now(covered)
        self.mark_source("cve", ok, now, data_at=data_at)

    def load_cvelist(self) -> tuple[date | None, date | None]:
        """(已讀過 end_of_day delta 的最後一個 UTC 日, 每日紀錄完整的第一天)。"""
        path = self.root / "cvelist.json"
        if not path.is_file():
            return None, None
        d = read_json(path)
        return date.fromisoformat(d["eod_through"]), date.fromisoformat(d["since"])

    def load_missing_eod(self) -> set[date]:
        """eod_through 之前還沒讀到 end_of_day 的 UTC 日。"""
        path = self.root / "cvelist.json"
        days = read_json(path).get("missing", []) if path.is_file() else []
        return {date.fromisoformat(d) for d in days}

    def load_hours(self) -> dict[date, int] | None:
        """還沒讀到 end_of_day 的 UTC 日與今天 → 讀過的 hourly 涵蓋到幾時；沒有記錄時為 None。"""
        path = self.root / "cvelist.json"
        hours = read_json(path).get("hours") if path.is_file() else None
        return None if hours is None else {date.fromisoformat(d): h for d, h in hours.items()}

    def load_start(self) -> date | None:
        """開始連續讀取的 UTC 日；沒有記錄時為 None。"""
        path = self.root / "cvelist.json"
        start = read_json(path).get("start") if path.is_file() else None
        return date.fromisoformat(start) if start else None

    def save_cvelist(
        self,
        eod_through: date,
        since: date,
        missing: Iterable[date] = (),
        hours: Mapping[date, int] = MappingProxyType({}),
        start: date | None = None,
    ) -> None:
        out: dict[str, Any] = {
            "eod_through": eod_through.isoformat(),
            "since": since.isoformat(),
            "hours": {d.isoformat(): h for d, h in hours.items()},
        }
        if days := [d.isoformat() for d in sorted(missing)]:
            out["missing"] = days
        if start:
            out["start"] = start.isoformat()
        write_json(self.root / "cvelist.json", out)

    def cve_read_until(self) -> datetime | None:
        """讀過的 delta 最晚涵蓋到的 UTC 時間；沒有讀過時為 None。"""
        through, _ = self.load_cvelist()
        cve = self.load_sources()["cve"]
        # 沒有 data_at 的狀態檔用上次成功的時間代替，同 mark_cve。
        data_at = cve.get("data_at", cve["at"])
        ends = [datetime.fromisoformat(data_at)] if data_at else []
        if through:
            ends.append(datetime.combine(through + timedelta(days=1), time(), UTC))
        return max(ends, default=None)

    def load_unconfirmed(self) -> dict[str, Unconfirmed]:
        """CVE → 還沒套用的紀錄。讀不出紀錄的項目略過。"""
        path = self.root / "unconfirmed.json"
        loaded: dict[str, Any] = read_json(path) if path.is_file() else {}
        out: dict[str, Unconfirmed] = {}
        for cve_id, item in loaded.items():
            try:
                out[cve_id] = Unconfirmed.from_json(item)
            except KeyError, TypeError, ValueError:
                log.warning("unconfirmed.json：略過格式不符的 %s", cve_id)
        return out

    def save_unconfirmed(self, items: Mapping[str, Unconfirmed]) -> None:
        path = self.root / "unconfirmed.json"
        if items:
            write_json(path, {i: u.to_json() for i, u in items.items()})
        else:
            path.unlink(missing_ok=True)

    def load_confirmed(self) -> dict[str, datetime]:
        """CVE → 向 main 分支確認到、還沒從 delta 讀到的版本。無法解析的項目略過。"""
        path = self.root / "confirmed.json"
        loaded: dict[str, Any] = read_json(path) if path.is_file() else {}
        versions = {i: parse_time(v) for i, v in loaded.items()}
        return {i: v for i, v in versions.items() if v}

    def save_confirmed(self, versions: Mapping[str, datetime]) -> None:
        path = self.root / "confirmed.json"
        if versions:
            write_json(path, {i: iso_utc(v) for i, v in sorted(versions.items())})
        else:
            path.unlink(missing_ok=True)

    @property
    def _seen_dir(self) -> Path:
        return self.root / "seen"

    def load_seen(self) -> dict[date, dict[str, datetime | None]]:
        """UTC 日 → 讀過的 CVE → 版本（dateUpdated）；無法解析的版本為 None。"""
        if not self._seen_dir.is_dir():
            return {}
        return {
            date.fromisoformat(path.stem): {i: parse_time(v) for i, v in read_json(path).items()}
            for path in sorted(self._seen_dir.glob("*.json"))
        }

    def save_seen(self, day: date, versions: Mapping[str, datetime]) -> None:
        path = self._seen_dir / f"{day.isoformat()}.json"
        write_json(path, {i: iso_utc(v) for i, v in versions.items()})

    def delete_seen(self, day: date) -> None:
        (self._seen_dir / f"{day.isoformat()}.json").unlink(missing_ok=True)

    @property
    def _watch_dir(self) -> Path:
        return self.root / "watch"

    def load_watch(self) -> dict[str, Watch]:
        if not self._watch_dir.is_dir():
            return {}
        out: dict[str, Watch] = {}
        for path in sorted(self._watch_dir.glob("CVE-*.json")):
            w = Watch.from_json(read_json(path))
            out[w.id] = w
        return out

    def save_watch(self, w: Watch) -> None:
        write_json(self._watch_dir / f"{w.id}.json", w.to_json())

    def load_watch_with_epss(
        self, *, persist: bool = False, dailies: Mapping[date, Daily] | None = None
    ) -> dict[str, Watch]:
        watch = self.load_watch()
        pending = {i for i, w in watch.items() if w.epss_cross}
        if pending:
            if dailies is None:
                dailies = self.load_dailies()
            for daily in dailies.values():
                for i in pending.intersection(daily.new):
                    if watch[i].remember_epss(daily.new[i]) and persist:
                        self.save_watch(watch[i])
        return watch

    def delete_watch(self, cve_id: str) -> None:
        (self._watch_dir / f"{cve_id}.json").unlink(missing_ok=True)

    @property
    def _daily_dir(self) -> Path:
        return self.root / "daily"

    def daily_days(self) -> list[date]:
        if not self._daily_dir.is_dir():
            return []
        return sorted(date.fromisoformat(p.stem) for p in self._daily_dir.glob("*.json"))

    def load_daily(self, day: date) -> Daily:
        path = self._daily_dir / f"{day.isoformat()}.json"
        return Daily.from_json(read_json(path)) if path.is_file() else Daily(day)

    def load_dailies(self) -> dict[date, Daily]:
        """全部的每日紀錄；同一筆 CVE 在兩天都有列時只留一列（見 drop_stale_rows）。"""
        dailies = {day: self.load_daily(day) for day in self.daily_days()}
        drop_stale_rows(dailies)
        return dailies

    def save_daily(self, daily: Daily) -> None:
        write_json(self._daily_dir / f"{daily.day.isoformat()}.json", daily.to_json())

    def upgrade_daily(self) -> None:
        """把 daily/ 改成列有 matched 欄位的格式；daily_format 已經是 DAILY_FORMAT 時不做事。

        沒有 matched 欄位的檔案以 late 記錄 digest.last_day 以前的日子裡還沒比對的 CVE：
        列所在那天的 late 是還沒比對的列，其他日子的 late 與 last_day 之後的 rescored 是補上
        分數後還沒比對的。前者不補 matched；後者當成比對時還沒有分數，達到門檻時會列出；
        其餘當成以目前的分數比對過。補完記下 daily_format 1 才刪除 late：中途停止時下一次
        接著做，結果相同。要在讀寫 daily/ 之前呼叫。
        """
        stage = self._digest().get("daily_format", 0)
        if stage == DAILY_FORMAT:
            return
        paths = sorted(self._daily_dir.glob("*.json")) if self._daily_dir.is_dir() else []
        files = {path: read_json(path) for path in paths}
        if stage == 0:
            # 沒有 last_day 時沒有處理過的日子。
            last = self._digest().get("last_day", "")
            pending = {i for d in files.values() for i in d.get("late", [])}
            pending |= {i for d in files.values() if d["date"] > last for i, *_ in d["rescored"]}
            for path, d in files.items():
                late = set(d.get("late", []))
                changed = False
                for row in d["new"] if d["date"] <= last else []:
                    cve_id, score, _, _, updated, matched, *_ = _pad(row)
                    if matched is None and cve_id not in late:
                        unscored = cve_id in pending or score is None
                        row[4:6] = [updated, UNSCORED if unscored else score]
                        changed = True
                if changed:
                    write_json(path, d)
            write_json(self.root / "digest.json", self._digest() | {"daily_format": 1})
        for path, d in files.items():
            if d.pop("late", None) is not None:
                write_json(path, d)
        write_json(self.root / "digest.json", self._digest() | {"daily_format": DAILY_FORMAT})

    def prune_daily(self, today: date) -> None:
        for day in self.daily_days():
            if (today - day).days >= DAILY_KEEP_DAYS:
                (self._daily_dir / f"{day.isoformat()}.json").unlink()

    def load_epss_meta(self) -> EpssMeta | None:
        path = self.root / "epss.json"
        if not path.is_file():
            return None
        d = read_json(path)
        return EpssMeta(date.fromisoformat(d["date"]), d["model"], d["score_date"])

    def save_epss_meta(self, meta: EpssMeta) -> None:
        write_json(
            self.root / "epss.json",
            {"date": meta.date.isoformat(), "model": meta.model, "score_date": meta.score_date},
        )

    def load_epss_waiting(self, threshold: float | None = None) -> set[str]:
        return set(self.load_epss_pending(threshold))

    def load_epss_pending(self, threshold: float | None = None) -> dict[str, PendingEpss]:
        path = self.root / "epss_waiting.json"
        if not path.is_file():
            return {}
        data = read_json(path)
        if isinstance(data, list):
            return {i: PendingEpss({}, None) for i in data}
        if threshold is not None and data["threshold"] != threshold:
            return {}
        cross = data.get("cross", {})
        baseline = data.get("baseline", {})
        return {
            i: PendingEpss(
                cross.get(i, {}), date.fromisoformat(baseline[i]) if i in baseline else None
            )
            for i in data["ids"]
        }

    def save_epss_waiting(
        self, ids: Set[str], threshold: float, *, rows: Mapping[str, Row] | None = None
    ) -> None:
        path = self.root / "epss_waiting.json"
        if not ids:
            path.unlink(missing_ok=True)
            return
        data: dict[str, Any] = {"threshold": threshold, "ids": sorted(ids)}
        if rows is not None:
            data["cross"] = {i: rows[i].cross for i in ids}
            data["baseline"] = {i: day.isoformat() for i in ids if (day := rows[i].epss_baseline)}
        write_json(path, data)

    @property
    def _epss_dir(self) -> Path:
        return self.root / "epss"

    def epss_days(self) -> list[date]:
        if not self._epss_dir.is_dir():
            return []
        return sorted(date.fromisoformat(p.stem) for p in self._epss_dir.glob("*.json"))

    def load_epss_day(self, day: date) -> dict[str, tuple[float, float]]:
        path = self._epss_dir / f"{day.isoformat()}.json"
        if not path.is_file():
            return {}
        return {i: (s, p) for i, (s, p) in read_json(path)["scores"].items()}

    def save_epss_day(self, day: date, scores: dict[str, tuple[float, float]]) -> None:
        write_json(
            self._epss_dir / f"{day.isoformat()}.json",
            {"date": day.isoformat(), "scores": {i: list(v) for i, v in scores.items()}},
        )

    def add_epss_scores(self, day: date, scores: dict[str, tuple[float, float]]) -> None:
        """把 scores 併入 day 的 EPSS 分數。"""
        self.save_epss_day(day, self.load_epss_day(day) | scores)

    def prune_epss(self, latest: date) -> None:
        for day in self.epss_days():
            if (latest - day).days >= EPSS_KEEP_DAYS:
                (self._epss_dir / f"{day.isoformat()}.json").unlink()

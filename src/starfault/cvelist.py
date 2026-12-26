"""從 CVEProject/cvelistV5 取得 CVE 紀錄：每小時與每日的 delta release，以及單筆紀錄。

hourly delta 包含當天 UTC 0 時以來新增或更新的全部紀錄；end_of_day delta 包含整個 UTC 日的。
"""

from __future__ import annotations

import io
import json
import logging
import lzma
import zipfile
import zlib
from collections.abc import Container, Iterable, Mapping, Set
from compression import zstd
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, time, timedelta

from starfault.http import FetchError, Http, NotFoundError, UnavailableError
from starfault.records import CveRecord, RecordError, parse_record

log = logging.getLogger(__name__)

RELEASES = "https://github.com/CVEProject/cvelistV5/releases/download"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
# 單一紀錄超過這個大小視為異常，不解壓縮。
MAX_MEMBER_BYTES = 5 * 1024 * 1024
# 每次執行最多下載幾個過去日子的 delta，--backfill-days 指定的日子另計。
# 每日摘要的技術棧段落回溯 7 個當地日，最多跨 8 個 UTC 日：停跑後恢復的那一次就要補到。
MAX_EOD_DAYS = 8
# end_of_day 涵蓋到當天的 24 時；hourly 是 0 到 23 時。
EOD_HOUR = 24
# 服務連續這麼多次無法使用時停止讀取，下次再讀。
MAX_CONSECUTIVE_FAILURES = 3
# hourly 每小時發布，end_of_day 在隔天 0 時半左右發布：比這更早的時段還沒讀到，不是正常的延遲。
MAX_LAG = timedelta(hours=3)


def eod_url(day: date) -> str:
    d = day.isoformat()
    return f"{RELEASES}/cve_{d}_at_end_of_day/{d}_delta_CVEs_at_end_of_day.zip"


def hourly_url(day: date, hour: int) -> str:
    d, h = day.isoformat(), f"{hour:02d}00Z"
    return f"{RELEASES}/cve_{d}_{h}/{d}_delta_CVEs_at_{h}.zip"


def record_url(cve_id: str) -> str:
    _, year, number = cve_id.split("-")
    return f"{RAW}/{year}/{int(number) // 1000}xxx/{cve_id}.json"


class DeltaFormatError(ValueError):
    """delta 不是有效的 zip。"""


@dataclass
class Batch:
    """一或多個 delta 解析後的紀錄；同一個 CVE 只留最新的版本。"""

    records: dict[str, CveRecord] = field(default_factory=dict)
    # 無法解析而略過的紀錄數。
    invalid: int = 0
    # 讀到的 delta 涵蓋到的 UTC 時間；沒讀到任何檔案時為 None。
    covered: datetime | None = None

    def add(self, other: Batch) -> None:
        """版本無法比較時，留 other 的。"""
        for cve_id, record in other.records.items():
            mine = self.records.get(cve_id)
            if mine and mine.updated and record.updated and mine.updated > record.updated:
                continue
            self.records[cve_id] = record
        self.invalid += other.invalid
        self.covered = max((c for c in (self.covered, other.covered) if c), default=None)

    @property
    def rejected(self) -> int:
        return sum(1 for r in self.records.values() if r.rejected)


# 讀不出 zip 的一個成員：資料損毀、加密、不支援的壓縮法，或 JSON 巢狀太深。
_MEMBER_ERRORS = (
    ValueError,
    zipfile.BadZipFile,
    zlib.error,
    lzma.LZMAError,
    zstd.ZstdError,
    EOFError,
    RuntimeError,
    OSError,
)


def parse_zip(raw: bytes) -> Batch:
    """解析 delta zip。不是讀得了的 zip 時丟出 DeltaFormatError；個別紀錄損毀時計入 invalid。"""
    batch = Batch()
    try:
        z = zipfile.ZipFile(io.BytesIO(raw))
    except (zipfile.BadZipFile, NotImplementedError) as e:
        raise DeltaFormatError(f"不是 zip：{e}") from None
    with z:
        for info in z.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                batch.invalid += 1
                continue
            try:
                record = parse_record(json.loads(z.read(info)))
            except _MEMBER_ERRORS:
                batch.invalid += 1
                continue
            batch.records[record.id] = record
    return batch


def _fetch_zip(http: Http, url: str, covered: datetime) -> Batch:
    """covered 是這個 delta 涵蓋到的時間。沒有 dateUpdated 的紀錄以它當作版本，才比得出新舊。"""
    try:
        batch = parse_zip(http.get(url))
    except DeltaFormatError as e:
        raise FetchError(f"{url}：{e}") from None
    batch.covered = covered
    for cve_id, record in batch.records.items():
        if record.updated is None:
            batch.records[cve_id] = replace(record, updated=covered)
    return batch


def _end_of(day: date) -> datetime:
    return datetime.combine(day + timedelta(days=1), time(), UTC)


def fetch_eod(http: Http, day: date) -> Batch | None:
    """UTC 日 day 的 end_of_day delta；還沒發布時回傳 None。"""
    try:
        return _fetch_zip(http, eod_url(day), _end_of(day))
    except NotFoundError:
        return None


def fetch_latest_hourly(http: Http, now: datetime, floor: int = 0) -> Batch | None:
    """now 所在 UTC 日最新的 hourly delta，只找涵蓋到 floor 時以後的；沒有時回傳 None。"""
    for hour in range(now.hour, floor - 1, -1):
        covered = datetime.combine(now.date(), time(hour), UTC)
        try:
            batch = _fetch_zip(http, hourly_url(now.date(), hour), covered)
        except NotFoundError:
            continue
        log.info("CVE delta：%s %02d00Z", now.date().isoformat(), hour)
        return batch
    return None


def fetch_last_hourly(http: Http, day: date, floor: int = 0) -> Batch | None:
    """UTC 日 day 最後一個 hourly delta，end_of_day 還沒發布時用；floor 同 fetch_latest_hourly。"""
    return fetch_latest_hourly(http, datetime.combine(day, datetime.max.time()), floor)


def fetch_past_day(http: Http, day: date, floor: int = 0) -> tuple[Batch | None, FetchError | None]:
    """過去的 UTC 日 day 的 delta：end_of_day；還沒發布或這個檔案讀不了時，改讀最後一個 hourly。

    回傳 (內容, end_of_day 讀不了的原因)。服務無法使用時丟出 UnavailableError，不再試 hourly。
    floor 同 fetch_latest_hourly。
    """
    error = None
    try:
        part = fetch_eod(http, day)
    except UnavailableError:
        raise
    except FetchError as e:
        part, error = None, e
    if part is None:
        part = fetch_last_hourly(http, day, floor)
    return part, error


@dataclass(frozen=True)
class Progress:
    """先前執行讀過的範圍。"""

    # 讀過 end_of_day 的最後一天；missing 是更早而還沒讀到的日子。
    through: date | None = None
    missing: frozenset[date] = frozenset()
    # 還沒讀到 end_of_day 的日子與今天 → 讀過的 hourly 涵蓋到當天幾時。
    hours: Mapping[date, int] = field(default_factory=dict)
    # 開始連續讀取的日子：它到 through 之間，missing 以外的日子都讀過 end_of_day。
    start: date | None = None

    def pending(self, today: date) -> set[date]:
        """today 之前還沒讀過 end_of_day 的日子；沒有讀過任何檔案時只有昨天。"""
        yesterday = today - timedelta(days=1)
        after = self.through or yesterday - timedelta(days=1)
        new = {after + timedelta(days=i + 1) for i in range((yesterday - after).days)}
        return new | self.missing

    def extent(self, day: date) -> int:
        """先前讀過的 day 的 delta 涵蓋到當天幾時；沒有讀過時為 0。"""
        started = self.start is None or day >= self.start
        if self.through and started and day <= self.through and day not in self.missing:
            return EOD_HOUR
        return self.hours.get(day, 0)

    def floors(self, today: date, seen: Container[date]) -> dict[date, int]:
        """要讀的日子 → 檔案至少要涵蓋到當天幾時才讀。

        seen 是有版本紀錄的日子。有紀錄時只讀比讀過的新的檔案；沒有時，讀過的同一個檔案也
        重讀，才知道讀過哪些版本。最早一個還沒讀過 end_of_day 的日子之後，已經讀過 end_of_day
        而沒有版本紀錄的日子也在內。
        """
        pending = self.pending(today)
        out = {today: self.extent(today)}
        day = min(pending, default=today)
        while day < today:
            had = self.extent(day)
            if day in pending:
                out[day] = had + 1 if day in seen else max(had, 1)
            elif day not in seen:
                out[day] = EOD_HOUR
            day += timedelta(days=1)
        return out


def hours_before(
    through: date | None, missing: Iterable[date], read_until: datetime | None, today: date
) -> dict[date, int]:
    """狀態檔沒有記錄各日讀到幾時的時候，由讀過的 delta 最晚涵蓋到的時間 read_until 推算。

    還沒讀過 end_of_day 的日子只讀過 hourly，最晚涵蓋到 23 時：through 之後的日子依
    read_until 推算，missing 的日子不知道讀到幾時，當成 23 時。
    """
    out = dict.fromkeys(missing, EOD_HOUR - 1)
    if through is None or read_until is None:
        return out
    day = through + timedelta(days=1)
    while day <= today:
        hours = (read_until - datetime.combine(day, time(), UTC)) // timedelta(hours=1)
        if hours > 0:
            out[day] = min(hours, EOD_HOUR - 1)
        day += timedelta(days=1)
    return out


@dataclass
class Reading:
    """一次執行讀到的 delta。各個日子獨立，缺檔不影響其他日子。"""

    today: date
    # UTC 日 → 那天的 end_of_day 或 hourly。
    files: dict[date, Batch] = field(default_factory=dict)
    failed: dict[date, Exception] = field(default_factory=dict)

    def hour(self, day: date) -> int:
        """這次讀到的 day 的 delta 涵蓋到當天幾時；沒有讀到時為 0。"""
        part = self.files.get(day)
        if part is None or part.covered is None:
            return 0
        return (part.covered - datetime.combine(day, time(), UTC)) // timedelta(hours=1)

    def blocked(self, progress: Progress, seen: Container[date]) -> date | None:
        """最晚一個比對不到先前讀過的版本的日子；沒有時為 None。

        這天與更早的檔案不能套用：裡面的紀錄可能比這天讀過的舊。seen 是有版本紀錄的日子；
        沒有紀錄的日子，這次讀到的檔案要涵蓋先前讀過的範圍才比對得到。
        """
        day = self.today
        first = min(self.files, default=self.today)
        while day >= first:
            if day not in seen and self.hour(day) < progress.extent(day):
                return day
            day -= timedelta(days=1)
        return None

    def gap(
        self, progress: Progress, applied: Container[date], first: date, due: datetime
    ) -> date | None:
        """first 以後最晚一個在 due 之前還有時段沒讀到的日子；沒有時為 None。

        applied 是這次套用的檔案所屬的日子。這天與更早的檔案裡的紀錄不一定是最新版本。
        """
        day = due.date()
        while day >= first:
            # due 當天只看 due 之前的整點。
            need = min((due - datetime.combine(day, time(), UTC)) // timedelta(hours=1), EOD_HOUR)
            read = self.hour(day) if day in applied else 0
            if max(read, progress.extent(day)) < need:
                return day
            day -= timedelta(days=1)
        return None


def read_deltas(
    http: Http, now: datetime, floors: Mapping[date, int], requested: Set[date] = frozenset()
) -> Reading:
    """讀取今天最新的 hourly，以及 floors 與 requested 各日的 end_of_day，由新到舊。

    floors 見 Progress.floors。end_of_day 還沒發布時，改讀涵蓋到 floors 以後的最新 hourly。
    requested 以外的日子最多下載 MAX_EOD_DAYS 個檔案，其餘留給下次。
    """
    today = now.date()
    out = Reading(today)
    downloaded = consecutive = 0
    for day in sorted({today, *floors, *requested}, reverse=True):
        if day != today and day not in requested and downloaded >= MAX_EOD_DAYS:
            continue
        try:
            if day == today:
                part = fetch_latest_hourly(http, now, floors.get(day, 0))
            else:
                part, error = fetch_past_day(http, day, floors.get(day, EOD_HOUR))
                if error:
                    out.failed[day] = error
                downloaded += part is not None and day not in requested
        except (FetchError, ValueError) as e:
            out.failed[day] = e
            # 403 或內容不是 zip 是個別檔案的問題，不代表服務無法使用。
            consecutive = consecutive + 1 if isinstance(e, UnavailableError) else 0
            if consecutive >= MAX_CONSECUTIVE_FAILURES:
                break
            continue
        consecutive = 0
        if part is not None:
            out.files[day] = part
    return out


def fetch_record(http: Http, cve_id: str, at: datetime) -> CveRecord | None:
    """單筆紀錄；cvelistV5 沒有這筆時回傳 None。格式錯誤或不是 cve_id 的紀錄時丟出 RecordError。

    at 是讀取的時間。沒有 dateUpdated 的紀錄以它當作版本：main 分支上的就是這時最新的。
    """
    try:
        raw = http.get(record_url(cve_id))
    except NotFoundError:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise RecordError(f"{cve_id}：不是 JSON：{e}") from e
    record = parse_record(data)
    if record.id != cve_id:
        raise RecordError(f"{cve_id}：內容是 {record.id} 的紀錄")
    return record if record.updated else replace(record, updated=at)


def fetch_utc_days(http: Http, days: Iterable[date], now: datetime) -> Batch:
    """讀取 UTC 日 days 的 delta：過去的日子讀 end_of_day，now 當天讀最新的 hourly。

    end_of_day 還沒發布或讀不了的日子改讀那天最後一個 hourly delta。昨天以前的日子讀取失敗時
    略過，今天或昨天失敗時丟出 FetchError。
    """
    today = now.date()
    parts: dict[date, Batch] = {}
    # 由新到舊：服務無法使用時，第一個請求就失敗。
    for day in sorted({d for d in days if d <= today}, reverse=True):
        try:
            if day == today:
                part = fetch_latest_hourly(http, now)
            else:
                part, error = fetch_past_day(http, day)
                if error and part is None:
                    raise error
                if error:
                    log.warning("CVE：%s 的 end_of_day 讀不了，改讀 hourly：%s", day, error)
                elif part is None or part.covered != _end_of(day):
                    log.info("CVE：%s 的 end_of_day 還沒發布，改讀當天最後的 hourly", day)
        except FetchError as e:
            if day >= today - timedelta(days=1):
                raise
            log.warning("CVE：略過 %s 的 delta：%s", day, e)
            continue
        if part is not None:
            parts[day] = part
    batch = Batch()
    for day in sorted(parts):
        batch.add(parts[day])
    return batch

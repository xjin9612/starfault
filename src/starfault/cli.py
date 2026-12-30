"""命令列入口。指令說明見 docs/DEVELOPMENT.md「命令列」。

log 會出現在公開 repo 的 Actions 頁面：不得印出技術棧清單的內容、命中的 CVE 或命中數。
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx

from starfault import cvelist, epss, kev, notify, track, translate, watchlist
from starfault.config import Config, ConfigError, TranslationConfig, load_config
from starfault.epss import EpssFormatError
from starfault.http import FetchError, Http
from starfault.kev import KevFormatError
from starfault.messages import MESSAGES
from starfault.records import CveRecord
from starfault.site import build_site
from starfault.site_dir import SiteDirError, replacing
from starfault.site_page import detect_repo
from starfault.state import KevState, State, Unconfirmed
from starfault.telegram import TelegramError, TelegramSender
from starfault.view import build_view, latest_epss, pct_text

log = logging.getLogger("starfault")

# 資料來源或發送失敗；已取得的資料照常寫入。
EXIT_FAILED = 1
# 設定或技術棧清單格式錯誤、TELEGRAM_THREAD_ID 不合法、--backfill-days 超出範圍；沒有執行任何工作。
EXIT_USAGE = 2
# 收到 SIGINT：步驟逾時或 workflow 被取消。
EXIT_INTERRUPTED = 130
# kev 與 cve 指令每次執行各自最多抓取幾筆單筆紀錄。
RECORD_BUDGET = 100
# --backfill-days 的上限，與每日紀錄的保留天數相同。
MAX_BACKFILL_DAYS = 90

_THREAD_ID = re.compile(r"[0-9]+")


class UsageError(Exception):
    pass


class _Env:
    """測試時替換的外部相依：HTTP transport 與目前時間。"""

    def __init__(self, transport: httpx.BaseTransport | None, now: datetime | None) -> None:
        self.transport = transport
        self._now = now

    def now(self) -> datetime:
        return self._now or datetime.now(UTC)

    def http(self) -> Http:
        return Http(transport=self.transport)


def thread_id(value: str) -> int | None:
    """解析 TELEGRAM_THREAD_ID：空白回傳 None，不是正整數時丟出 UsageError。"""
    value = value.strip()
    if not value:
        return None
    if not _THREAD_ID.fullmatch(value) or int(value) < 1:
        raise UsageError(f"TELEGRAM_THREAD_ID 必須是正整數：{value!r}")
    return int(value)


def _telegram(env: _Env) -> TelegramSender | None:
    """未設定 bot token 或 chat ID 時回傳 None。"""
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    thread = thread_id(os.environ.get("TELEGRAM_THREAD_ID", ""))
    if not token or not chat_id:
        return None
    if thread is not None:
        log.info("發送到群組主題 %d", thread)
    return TelegramSender(token, chat_id, thread_id=thread, transport=env.transport)


def _watchlist(args: argparse.Namespace) -> watchlist.Watchlist:
    try:
        return watchlist.load(os.environ, args.watchlist)
    except watchlist.WatchlistError as e:
        raise UsageError(f"技術棧清單格式錯誤：{e}") from None


def _translations(state: State, cfg: Config) -> dict[str, str]:
    target = cfg.translation.target
    return translate.load(state.root, target) if target else {}


def _today(cfg: Config, now: datetime) -> date:
    return track.local_date(now, cfg.site.timezone)


def _kev_ids(state: State) -> set[str]:
    k = state.load_kev()
    return set(k.entries) if k else set()


def cmd_kev(args: argparse.Namespace, cfg: Config, env: _Env) -> int:
    state = State(args.state)
    now = env.now()
    today = _today(cfg, now)
    with env.http() as http:
        try:
            catalog = kev.fetch_catalog(http)
        except (FetchError, KevFormatError) as e:
            log.error("KEV 讀取失敗：%s", e)
            state.mark_source("kev", False, now)
            return EXIT_FAILED
        update = track.update_kev(state, catalog, today)
        state.mark_source("kev", True, now)
        if update.baseline:
            log.info(
                "KEV %s：第一次執行，建立 %d 筆的快照，不推播",
                catalog.version,
                len(catalog.entries),
            )
        else:
            log.info(
                "KEV %s：%d 筆，新增 %s",
                catalog.version,
                len(catalog.entries),
                ", ".join(update.new) or "無",
            )
        if update.expired:
            log.warning(
                "KEV：%d 筆新增超過 %d 天仍未推播，不再嘗試", update.expired, track.KEV_PENDING_DAYS
            )
        order = list(update.kev.pending) + [
            e.id
            for e in sorted(catalog.entries.values(), key=lambda e: (e.added, e.id), reverse=True)
        ]
        fetched, failed = track.fill_records(
            state, http, dict.fromkeys(order), cfg, now, RECORD_BUDGET, kev=True
        )
        _fetch_kev_epss(state, http, update.kev)
    found = {i for i, w in state.load_watch().items() if not w.record.rejected}
    missing = len(set(catalog.entries) - found)
    log.info("KEV 紀錄：取得 %d 筆、失敗 %d 筆，還有 %d 筆沒有完整紀錄", fetched, failed, missing)
    return 0


def _fetch_kev_epss(state: State, http: Http, kev_state: KevState) -> None:
    """為 epss_due 裡還沒有保存分數的 CVE 讀取 EPSS，讀取成功才清掉 epss_due。

    epss 指令只保存當時已在關注清單或 KEV 的 CVE。讀取失敗只記警告，下一次再讀。
    """
    if not kev_state.epss_due:
        return
    wanted = kev_state.epss_due - latest_epss(state).keys()
    if wanted:
        try:
            data = epss.fetch(http, wanted.__contains__)
        except (FetchError, EpssFormatError) as e:
            log.warning("KEV：讀不到新增項目的 EPSS，下次再試：%s", e)
            return
        if data.scores:
            state.add_epss_scores(data.date, data.scores)
    kev_state.epss_due = set()
    state.save_kev(kev_state)


def cmd_push(args: argparse.Namespace, cfg: Config, env: _Env) -> int:
    state = State(args.state)
    stack = _watchlist(args)
    sender = _telegram(env)
    if sender is None:
        log.info("未設定 TELEGRAM_BOT_TOKEN 或 TELEGRAM_CHAT_ID，略過推播")
    try:
        result = notify.push_kev(
            state,
            cfg,
            MESSAGES[cfg.site.locale],
            _translations(state, cfg),
            stack,
            (lambda m: sender.send(m.text, silent=m.silent, buttons=m.buttons)) if sender else None,
            now=env.now(),
        )
    except TelegramError as e:
        log.error("Telegram 發送失敗：%s", e)
        return EXIT_FAILED
    finally:
        if sender:
            sender.close()
    # 寫處理的筆數，不寫實際發送幾則：訂閱模式下發送與否取決於技術棧。
    log.info("KEV 推播：處理 %d 則，略過 %d 則", result.done, result.skipped)
    return 0


def _moved_since(
    first: date,
    since: date,
    cfg: Config,
    reading: cvelist.Reading,
    progress: cvelist.Progress,
) -> date:
    """從 first 起 backfill 之後的 since；沒有完成時記警告。"""
    today = reading.today
    days = notify.date_range(first, today - timedelta(days=1))
    absent = [d for d in days if reading.hour(d) < cvelist.EOD_HOUR]
    if absent == days[-1:] and days[-1] in progress.pending(today):
        # 昨天的 end_of_day 通常只是還沒發布，下次執行會讀。
        absent = []
    # 既有 daily 不含 since 之前發布的 CVE，須重讀涵蓋前一個當地日的每日檔。
    # UTC 今天尚未結束，留給正常排程補讀。
    last_required = notify.utc_days([since - timedelta(days=1)], cfg)[-1]
    # since 之前發布而先前讀過的 CVE，要重讀到才補得上列。
    stale = [d for d in (*days, today) if reading.hour(d) < progress.extent(d)]
    if absent:
        log.warning("CVE：backfill 沒有讀到 %s 的 end_of_day", absent[0])
    if absent or stale:
        log.warning("CVE：backfill 沒有完成，請從 %s 重新補讀", first)
    if stale or any(d <= last_required for d in absent):
        return since
    return min(since, first + timedelta(days=1))


def cmd_cve(args: argparse.Namespace, cfg: Config, env: _Env) -> int:
    """讀取還沒處理的 end_of_day delta 與今天最新的 hourly delta。規則見「狀態檔」。"""
    if args.backfill_days is not None and not 1 <= args.backfill_days <= MAX_BACKFILL_DAYS:
        raise UsageError(f"--backfill-days 必須是 1 到 {MAX_BACKFILL_DAYS}")
    state = State(args.state)
    state.upgrade_daily()
    now = env.now()
    utc_now = now.astimezone(UTC)
    utc_today = utc_now.date()
    today = _today(cfg, now)
    yesterday = utc_today - timedelta(days=1)
    oldest = utc_today - timedelta(days=MAX_BACKFILL_DAYS)
    first = utc_today - timedelta(days=args.backfill_days) if args.backfill_days else None
    requested = set(notify.date_range(first, yesterday)) if first else set()
    through, since = state.load_cvelist()
    since = since or utc_today
    # 沒有記錄時，since 是開始連續讀取的 UTC 日加一天。
    start = state.load_start() or since - timedelta(days=1)
    unread = frozenset(d for d in state.load_missing_eod() if d >= oldest)
    hours = state.load_hours()
    if hours is None:
        hours = cvelist.hours_before(through, unread, state.cve_read_until(), utc_today)
    progress = cvelist.Progress(
        # 更早的日子已超出保留期間。
        max(through, oldest - timedelta(days=1)) if through else None,
        unread,
        hours,
        start,
    )
    pending = progress.pending(utc_today)
    stored = state.load_seen()
    seen = {d: v for d, v in stored.items() if min(pending, default=utc_today) <= d <= utc_today}
    kev_ids = _kev_ids(state)
    floors = progress.floors(utc_today, seen)
    for day in requested & pending:
        # since 往前移之後，讀過的 hourly 要重新套用才會補上列。
        floors[day] = max(progress.extent(day), 1)
    held = state.load_unconfirmed()
    ahead = state.load_confirmed()
    with env.http() as http:
        reading = cvelist.read_deltas(http, utc_now, floors, requested)
        blocked = reading.blocked(progress, seen)
        applied = {d: reading.files[d] for d in sorted(reading.files) if not blocked or d > blocked}
        if len(applied) < len(reading.files):
            log.warning(
                "CVE：沒有重新讀到 %s 先前讀過的 delta，這天與更早的檔案這次不套用", blocked
            )
        if first:
            since = _moved_since(first, since, cfg, reading, progress)
        eod = {d for d in applied if reading.hour(d) == cvelist.EOD_HOUR}
        # 先前還沒確認的紀錄當成它那天的檔案的一部分，和這次讀到的合併。
        batch = cvelist.Batch({i: u.record for i, u in held.items()})
        source = {i: u.day for i, u in held.items()}
        for day, part in applied.items():
            batch.add(part)
            source |= {i: day for i, r in part.records.items() if batch.records[i] is r}
        earliest = min(source.values(), default=utc_today)
        gap = reading.gap(progress, applied, earliest, utc_now - cvelist.MAX_LAG)
        exposed = {i for i, day in source.items() if gap and day <= gap}
        known = _newest([*seen.values(), ahead])
        records = batch.records.values()
        # 下載途中停止時還沒有任何變動，epss 照常比對。
        state.begin_cve()
        result = track.apply_records(state, records, cfg, today, kev_ids, since, known, exposed)
        # 上一次確認到較新的版本、還沒套用完就停止的項目，這次讀到的仍然比它舊：再確認一次。
        stopped = [
            batch.records[i]
            for i in held
            if i in ahead and track.newer(ahead[i], batch.records[i].updated)
        ]
        unsure = [
            Unconfirmed(r, source[r.id], held[r.id].tried if r.id in held else 0)
            for r in (*result.held, *stopped)
        ]
        # 先於確認寫入：確認到的版本寫入之後、套用完之前停止時，下次由這裡認出來。
        state.save_unconfirmed({u.record.id: u for u in unsure})
        ready, unconfirmed, newer = track.confirm(http, unsure, RECORD_BUDGET, utc_now)
        if newer:
            # 先於套用寫入：中途停止時，之後讀到的舊檔也不會蓋過確認到的版本。
            ahead = ahead | newer
            state.save_confirmed(ahead)
        if ready:
            result.add(track.apply_records(state, ready, cfg, today, kev_ids, since, known))
    # delta 讀到同樣新的版本之後，由讀取進度與版本紀錄比對，不必再留著。
    # 先於 unconfirmed.json 寫入：這次的紀錄還在裡面時中途停止，下次會再讀到同樣的版本。
    caught_up = {
        i for i, r in batch.records.items() if i in ahead and r.updated and r.updated >= ahead[i]
    }
    state.save_confirmed(
        {
            i: version
            for i, version in ahead.items()
            if i not in caught_up and version.astimezone(UTC).date() >= oldest
        }
    )
    # 先於讀取進度寫入：中途停止時，下次重讀同樣的檔案，不會遺漏。
    state.save_unconfirmed({u.record.id: u for u in unconfirmed})
    if unconfirmed:
        log.warning("CVE：%d 筆紀錄還沒確認是不是最新版本，先不套用，下次再確認", len(unconfirmed))
    removed = track.prune(state, cfg, today, kev_ids)

    left = (pending | (requested if through is None else set())) - eod
    before = progress.through or (first or yesterday) - timedelta(days=1)
    read_through = max(eod | {before})
    missing = {d for d in left if d < read_through}
    if missing:
        text = "、".join(d.isoformat() for d in sorted(missing))
        log.warning("CVE：還沒讀到這些日子的 end_of_day，下次再試：%s", text)
    waiting = missing | set(notify.date_range(read_through + timedelta(days=1), yesterday))
    # 還有更早的日子沒讀完時，留下它之後讀過的版本：更早的檔案晚到時用來比對新舊。
    keep_from = min(waiting, default=utc_today)
    for day in sorted({*stored, *applied}):
        if not keep_from <= day <= utc_today or keep_from == utc_today:
            state.delete_seen(day)
        elif day in applied:
            read = {i: r.updated for i, r in applied[day].records.items()}
            state.save_seen(day, _newest([stored.get(day, {}), read]))
    read_hours = {
        d: max(progress.hours.get(d, 0), reading.hour(d) if d in applied else 0)
        for d in waiting | {utc_today}
    }
    read_hours = {d: h for d, h in read_hours.items() if h}
    if first and all(d in eod | left for d in notify.date_range(first, start - timedelta(days=1))):
        # 補讀起始日以後的日子都讀到了，或列入待讀。
        start = min(start, first)
    state.save_cvelist(read_through, since, missing, read_hours, start)

    errors = []
    for day, e in reading.failed.items():
        # 先前就讀不到的日子重試失敗，不影響這次的結果。
        first_try = day == utc_today or day in pending - progress.missing
        # end_of_day 讀不了，但 hourly 已經讀到最後一個：和還沒發布時一樣，下次再讀。
        hour = max(reading.hour(day), progress.extent(day))
        covered = day != utc_today and hour >= cvelist.EOD_HOUR - 1
        if day in requested or (first_try and not covered):
            errors.append(e)
        else:
            log.warning("CVE：讀不到 %s 的 end_of_day，下次再試：%s", day, e)
    state.mark_cve(not errors, now, batch.covered)
    state.end_cve()
    if not errors and batch.covered is None:
        log.warning("CVE：沒有讀到任何 delta，資料時間不變")
    log.info(
        "CVE：%d 筆紀錄（略過格式錯誤 %d、REJECTED %d、比既有舊 %d），新 CVE %d、補上分數 %d、"
        "關注清單新增 %d、更新 %d、移除 %d",
        result.records,
        batch.invalid,
        result.rejected,
        result.outdated,
        result.new,
        result.rescored,
        result.watch_added,
        result.watch_updated,
        removed,
    )
    for e in errors:
        log.error("CVE delta 讀取失敗：%s", e)
    return EXIT_FAILED if errors else 0


def _newest(days: Iterable[Mapping[str, datetime | None]]) -> dict[str, datetime]:
    """各日的版本紀錄裡，每筆 CVE 最新的版本。"""
    out: dict[str, datetime] = {}
    for versions in days:
        for cve_id, version in versions.items():
            if version and (cve_id not in out or version > out[cve_id]):
                out[cve_id] = version
    return out


def _epss_failed(state: State, cfg: Config, now: datetime) -> int:
    """這次沒有比對：摘要要推播的 Critical 照樣記下，摘要沒有發成功時下一次才不會漏掉。"""
    meta = state.load_epss_meta()
    notify.hold_critical(state, cfg, meta.date if meta else _today(cfg, now), now=now)
    state.mark_source("epss", False, now)
    return EXIT_FAILED


def cmd_epss(args: argparse.Namespace, cfg: Config, env: _Env) -> int:
    state = State(args.state)
    now = env.now()
    if state.cve_unfinished():
        # 列的發布日還沒更新完，會把不該算的列記成首次跨過。
        log.error("EPSS：上一次 cve 沒有執行完，這次不比對；先重新執行 cve")
        return _epss_failed(state, cfg, now)
    state.upgrade_daily()
    today = _today(cfg, now)
    kev_ids = _kev_ids(state)
    wanted = track.wanted_for_epss(state, cfg, today, kev_ids)
    with env.http() as http:
        try:
            data = epss.fetch(http, wanted.__contains__)
        except (FetchError, EpssFormatError) as e:
            log.error("EPSS 讀取失敗：%s", e)
            return _epss_failed(state, cfg, now)
        result = track.apply_epss(state, http, data, cfg, now, kev_ids)
    notify.hold_critical(state, cfg, data.date, now=now)
    state.mark_source("epss", True, now)
    log.info(
        "EPSS %s（模型 %s）：首次跨過 %s 的 CVE %d 筆%s",
        data.date,
        data.model,
        pct_text(cfg.thresholds.epss),
        len(result.crossed),
        f"，{result.deferred} 筆取不到紀錄、下次再試" if result.deferred else "",
    )
    return 0


def _translator(cfg: TranslationConfig, target: str) -> translate.Translator | None:
    """依供應商建立翻成 target 的翻譯函式；沒有對應的 API key 時回傳 None。"""
    if cfg.provider == "gemini":
        api_key = os.environ.get("GEMINI_API_KEY", "").strip()
        if not api_key:
            return None
        models = cfg.models
        return lambda batch: translate.translate_with_gemini(api_key, models, batch, target=target)
    if not os.environ.get("ANTHROPIC_API_KEY", "").strip():
        return None
    import anthropic

    client = anthropic.Anthropic()

    def run(batch: Sequence[tuple[str, str]]) -> dict[str, str]:
        try:
            return translate.translate_with_claude(client, cfg.model, batch, target=target)
        except anthropic.APIStatusError as e:
            raise translate.TranslateError(f"API 回應 {e.status_code}") from e
        except anthropic.APITimeoutError as e:
            raise translate.TranslateError("等待 Claude API 回應逾時") from e
        except anthropic.APIConnectionError as e:
            raise translate.TranslateError("無法連線到 Claude API") from e

    return run


def translation_texts(state: State, cfg: Config, today: date) -> list[str]:
    """要翻譯的文字：網站收錄的 CVE，關注 CVE 依最新事件、再來 KEV 依列入日期；標題在描述前。"""
    view = build_view(state, cfg, today)
    texts: list[str] = []
    for e in (*view.cves, *view.kev):
        texts += [e.title, e.desc]
    return texts


def cmd_translate(args: argparse.Namespace, cfg: Config, env: _Env) -> int:
    """翻譯失敗只記警告並回傳 0：沒有譯文時各處顯示原文，下次執行再補。"""
    target = cfg.translation.target
    if not target:
        log.info("translation.target 為空字串，略過翻譯")
        return 0
    if cfg.translation.max_per_run == 0:
        log.info("translation.max_per_run 為 0，略過翻譯")
        return 0
    translator = _translator(cfg.translation, target)
    if translator is None:
        log.warning("未設定 %s 的 API key，略過翻譯", cfg.translation.provider)
        return 0
    state = State(args.state)
    result = translate.translate_pending(
        translation_texts(state, cfg, _today(cfg, env.now())),
        state.root,
        translator,
        lang=target,
        batch_size=cfg.translation.batch_size,
        max_per_run=cfg.translation.max_per_run,
        interval_seconds=cfg.translation.request_interval_seconds,
    )
    log.info(
        "翻譯 %d 則、失敗 %d 則，剩下 %d 則還沒有譯文",
        result.translated,
        result.failed,
        result.remaining,
    )
    if result.error:
        log.warning("連續失敗，提前停止：%s", result.error)
    return 0


def cmd_digest(args: argparse.Namespace, cfg: Config, env: _Env) -> int:
    state = State(args.state)
    stack = _watchlist(args)
    sender = _telegram(env)
    if sender is None:
        log.info("未設定 TELEGRAM_BOT_TOKEN 或 TELEGRAM_CHAT_ID，略過每日摘要")
        return 0
    now = env.now()
    state.upgrade_daily()
    # 備援排程在同一天再跑一次時，只比對之後才輪到的列。
    today = _today(cfg, now)
    turns, _ = notify.stack_turns(state, cfg, today)
    if state.load_digest_day() == today - timedelta(days=1) and not turns:
        log.info("今天的每日摘要已處理，略過")
        return 0
    http = env.http()

    def load_records(days: list[date]) -> Mapping[str, CveRecord]:
        return cvelist.fetch_utc_days(http, days, now.astimezone(UTC)).records

    try:
        digest = notify.build_digest(
            state,
            cfg,
            MESSAGES[cfg.site.locale],
            _translations(state, cfg),
            stack,
            load_records,
            now=now,
        )
        notify.send_digest(
            state,
            digest,
            lambda m: sender.send(m.text, silent=m.silent, buttons=m.buttons),
            now=now,
        )
    except TelegramError as e:
        log.error("Telegram 發送失敗：%s", e)
        return EXIT_FAILED
    finally:
        http.close()
        sender.close()
    # 不寫是否發送：只有技術棧段落時也會發送。
    log.info("每日摘要：EPSS %d 則、Critical %d 則", digest.epss, digest.critical)
    if digest.stack_error:
        log.error("讀取 CVE 紀錄失敗：%s", digest.stack_error)
        return EXIT_FAILED
    return 0


def cmd_site(args: argparse.Namespace, cfg: Config, env: _Env) -> int:
    state = State(args.state)
    with replacing(args.out, [args.state, args.web, args.assets]) as out:
        stats = build_site(
            state,
            cfg,
            out,
            args.web,
            args.assets,
            env.now(),
            _translations(state, cfg),
            detect_repo(os.environ, Path.cwd()),
        )
    log.info("網站：關注 CVE %d 筆、KEV %d 筆、詳細頁 %d 頁", stats.cves, stats.kev, stats.details)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="starfault", description="每日 CVE 儀表板")
    parser.add_argument("--config", type=Path, default=Path("config.toml"), help="設定檔")
    parser.add_argument("--state", type=Path, default=Path("state"), help="狀態檔目錄")
    parser.add_argument(
        "--watchlist",
        type=Path,
        default=Path("watchlist.toml"),
        help="技術棧清單；環境變數 STARFAULT_WATCHLIST 有值時改用它",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "kev", help="讀取 KEV，更新快照與待推播清單，補抓 KEV 的 CVE 紀錄與新列入項目的 EPSS"
    )
    sub.add_parser("push", help="推播 KEV 新增（需要 TELEGRAM_BOT_TOKEN、TELEGRAM_CHAT_ID）")
    p_cve = sub.add_parser("cve", help="讀取 cvelistV5 的 delta，更新每日新 CVE 與關注清單")
    p_cve.add_argument(
        "--backfill-days", type=int, metavar="N", help="改為重新讀取今天以前 N 個 UTC 日的 delta"
    )
    sub.add_parser("epss", help="讀取 EPSS，記錄分數與首次跨過門檻的 CVE")
    sub.add_parser("translate", help="翻譯網站收錄的 CVE 標題與描述（需要 API key）")
    sub.add_parser("digest", help="發送每日摘要（需要 TELEGRAM_BOT_TOKEN、TELEGRAM_CHAT_ID）")
    p_site = sub.add_parser("site", help="產生網站")
    p_site.add_argument("--out", type=Path, default=Path("_site"), help="輸出目錄，整個換掉")
    p_site.add_argument("--web", type=Path, default=Path("web"), help="前端靜態檔目錄")
    p_site.add_argument("--assets", type=Path, default=Path("assets"), help="icon 與分享圖目錄")
    return parser


_COMMANDS = {
    "kev": cmd_kev,
    "push": cmd_push,
    "cve": cmd_cve,
    "epss": cmd_epss,
    "translate": cmd_translate,
    "digest": cmd_digest,
    "site": cmd_site,
}


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    now: datetime | None = None,
) -> int:
    """transport 與 now 只給測試替換外部連線與時間。"""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    # httpx 在 INFO 會記錄完整請求網址，Telegram 的網址含 bot token。
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
        return _COMMANDS[args.command](args, cfg, _Env(transport, now))
    except (ConfigError, SiteDirError, UsageError) as e:
        log.error("%s", e)
        return EXIT_USAGE
    except KeyboardInterrupt:
        # 不讓 Python 印出呼叫堆疊：log 是公開的，停在發送途中會透露有命中。
        log.error("執行被中斷")
        return EXIT_INTERRUPTED

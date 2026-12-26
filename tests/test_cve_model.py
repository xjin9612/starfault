"""用隨機的來源狀況檢查 cve 指令。

- 狀態檔是套用過的最新版本，不會被舊檔改回去。
- 新加入關注清單或新標記 Critical 的紀錄，不比 3 小時前的版本舊。
- 讀得到的檔案都會讀，讀過的都有記錄。
- 來源恢復後，沒有缺漏。
- 在任何一次狀態檔寫入之前被中斷，重做之後和沒有被中斷一樣。

每個情境隨機產生 CVE 的發布、改分、改發布日與撤回，並隨機缺檔、晚發布、下架、讀取失敗、
停跑、執行 backfill、main 分支讀不到或回傳別筆紀錄，以及換成沒有記錄版本的狀態檔。

hourly 的情境每半小時執行一次，CVE 在幾小時內多次更新，main 分支常比讀得到的 delta 新；
狀態檔依 hourly workflow 的條件保存，沒有保存時下一次從先前的狀態開始。

stops 的情境裡，一部分的執行會在某一次狀態檔寫入之前收到中斷（步驟逾時），留下寫到一半的
狀態，再以同樣的來源重做一次。stops 是 "daily" 時，寫入兩個以上每日檔的執行都停在每日檔之間。
"""

from __future__ import annotations

import copy
import random
import re
import shutil
from collections.abc import Container, Iterable, Mapping
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from typing import Any

import pytest

from starfault import cvelist
from starfault.cli import EXIT_INTERRUPTED
from starfault.config import Config
from starfault.records import CveRecord, parse_record
from starfault.state import State, Watch
from starfault.track import qualifies_critical
from tests.builders import (
    config_text,
    cve,
    drop_versions,
    hourly_commit_paths,
    kev_feed,
    kev_item,
    make_config,
)
from tests.conftest import Run
from tests.fakes import FakeSources

START = datetime(2026, 11, 10, tzinfo=UTC)
# (UTC 日, 涵蓋到幾時) → 紀錄；end_of_day 是 24 時。
Files = dict[tuple[date, int], list[dict[str, Any]]]


def _iso(t: datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def _midnight(day: date) -> datetime:
    return datetime.combine(day, time(), UTC)


class World:
    """CVE 的完整歷史，以及由它產生的 delta 檔。"""

    def __init__(self, rnd: random.Random, hourly: bool = False) -> None:
        self.rnd = rnd
        # CVE 在幾小時內多次更新，hourly 晚幾個小時發布。
        self.hourly = hourly
        self.versions: dict[str, list[tuple[datetime, dict[str, Any]]]] = {}
        for n in range(12):
            self._add(f"CVE-2026-{91000 + n}")
        # main 分支完全沒有資料時，KEV 的紀錄只能從 delta 取得。
        self.has_main = rnd.random() < (0.9 if hourly else 0.7)
        self.kev = set(rnd.sample(sorted(self.versions), 3))
        # 各檔案發布的時間；不在裡面的檔案沒有發布。
        self.published: dict[tuple[date, int], datetime] = {}
        # 發布後又下架的 hourly → 下架的時間。
        self.removed: dict[tuple[date, int], datetime] = {}
        for day in (START.date() + timedelta(days=i) for i in range(-12, 34)):
            if rnd.random() >= 0.04:
                # end_of_day 在隔天 00:35 發布，部分晚幾天。
                at = _midnight(day) + timedelta(days=1, minutes=35)
                if hourly and rnd.random() < 0.45:
                    at += timedelta(minutes=rnd.randrange(1, 2 * 1440))
                elif not hourly and rnd.random() < 0.25:
                    at += timedelta(days=rnd.randrange(1, 4))
                self.published[day, 24] = at
            for hour in range(24):
                roll = rnd.random()
                if roll >= 0.12:
                    late = (
                        rnd.randrange(1, 9 if hourly else 60) if roll < 0.2 + 0.25 * hourly else 0
                    )
                    at = self.published[day, hour] = _midnight(day) + timedelta(hours=hour + late)
                    if roll > 0.96:
                        self.removed[day, hour] = at + timedelta(hours=rnd.randrange(1, 49))

    def _add(self, cve_id: str) -> None:
        rnd = self.rnd
        spread = (-86_400_000, 2 * 86_400_000) if self.hourly else (-9 * 86_400_000, 9 * 86_400_000)
        published = START + timedelta(milliseconds=rnd.randrange(*spread))
        times = {published}
        for _ in range(rnd.randrange(2, 9) if self.hourly else rnd.randrange(5)):
            # 一部分更新與前一版在同一秒內。
            longest = 5 * 3_600_000 if self.hourly else 4 * 86_400_000
            gap = rnd.randrange(1, 900) if rnd.random() < 0.15 else rnd.randrange(longest)
            times.add(max(times) + timedelta(milliseconds=gap))
        out = []
        for i, t in enumerate(sorted(times)):
            if i and rnd.random() < 0.15:
                # 發布日改到別的時間，可能跨過 since 或 Critical 的期限。
                published = min(t, published + timedelta(hours=rnd.randrange(-96, 49)))
            score = None if rnd.random() < 0.15 else rnd.randrange(40, 100) / 10
            if self.hourly and rnd.random() < 0.4:
                score = rnd.randrange(90, 100) / 10
            record = cve(
                cve_id,
                published=_iso(published),
                updated=_iso(t),
                score=score,
                state="REJECTED" if i and rnd.random() < 0.15 + 0.1 * self.hourly else "PUBLISHED",
            )
            out.append((t, record))
        self.versions[cve_id] = out

    def _delta(self, day: date, end: datetime) -> list[dict[str, Any]]:
        start = _midnight(day)
        found = (
            [r for t, r in versions if start <= t < end] for versions in self.versions.values()
        )
        return [records[-1] for records in found if records]

    def current(self, end: datetime, since: datetime | None = None) -> list[dict[str, Any]]:
        """end 之前的最新版本；有 since 時只列之後更新過的。"""
        found = ([(t, r) for t, r in versions if t < end] for versions in self.versions.values())
        return [v[-1][1] for v in found if v and (since is None or v[-1][0] >= since)]

    def recover(self, now: datetime) -> None:
        """到 now 為止該有的檔案全部發布。"""
        self.removed.clear()
        day = START.date() - timedelta(days=12)
        while day <= now.date():
            for hour in range(25):
                if _midnight(day) + timedelta(hours=hour) <= now:
                    self.published[day, hour] = min(self.published.get((day, hour), now), now)
            day += timedelta(days=1)

    def serve(self, fake: FakeSources, now: datetime, failure: float) -> Files:
        """讓 fake 提供 now 看得到的檔案，回傳其中這次讀得到的；failure 是各檔暫時失敗的機率。"""
        rnd = self.rnd
        fake.eod.clear()
        fake.hourly.clear()
        fake.status.clear()
        fake.kev = kev_feed([kev_item(i) for i in sorted(self.kev)])
        current = self.current(now) if self.has_main else []
        fake.records = {r["cveMetadata"]["cveId"]: r for r in current}
        for cve_id in sorted(fake.records):
            roll = rnd.random()
            if roll < failure:
                fake.status[cvelist.record_url(cve_id)] = rnd.choice([403, 404, 429])
            elif roll < failure * 1.3:
                # main 回傳別筆 CVE 的內容。
                fake.records[cve_id] = rnd.choice(current)
        files: Files = {}
        for (day, hour), at in self.published.items():
            if at > now or self.removed.get((day, hour), now) < now:
                continue
            records = self._delta(day, _midnight(day) + timedelta(hours=hour))
            if hour == 24:
                fake.eod[day] = records
            else:
                fake.hourly[day, hour] = records
            if rnd.random() < failure:
                fake.status[_url(day, hour)] = rnd.choice([403, 404, 404, 429])
            else:
                files[day, hour] = records
        return files


def _url(day: date, hour: int) -> str:
    return cvelist.eod_url(day) if hour == 24 else cvelist.hourly_url(day, hour)


class Expected:
    """套用過的最新版本，以及狀態檔應有的內容。"""

    def __init__(self, cfg: Config, kev: Container[str]) -> None:
        self.cfg = cfg
        self.kev = kev
        self.seen: dict[str, CveRecord] = {}
        # 讀到而還沒套用的版本：可能不是最新的，等向 main 分支確認。
        self.held: dict[str, CveRecord] = {}
        # KEV 的紀錄另外從 main 分支取得，可能比 delta 新。
        self.main: dict[str, CveRecord] = {}
        # 向 main 分支確認到、比讀過的 delta 新的版本。
        self.ahead: dict[str, datetime] = {}
        # 換成沒有記錄版本的狀態檔之後，還沒再更新的列沒有版本。
        self.upgraded = False

    def add(self, records: Iterable[dict[str, Any] | CveRecord]) -> None:
        for record in records:
            r = record if isinstance(record, CveRecord) else parse_record(record)
            if r.id not in self.seen or _version(r) > _version(self.seen[r.id]):
                self.seen[r.id] = r

    def read(
        self,
        records: Iterable[dict[str, Any]],
        unconfirmed: Container[str],
        answers: Mapping[str, CveRecord | None],
    ) -> None:
        """records 是這次套用的檔案裡的紀錄，unconfirmed 是執行後還沒確認的 CVE。

        answers 是這次向 main 分支確認到的紀錄，套用時取它與讀到的版本較新的一個。
        """
        newest = dict(self.held)
        for r in map(parse_record, records):
            if r.id not in newest or _version(r) > _version(newest[r.id]):
                newest[r.id] = r
        self.held = {i: r for i, r in newest.items() if i in unconfirmed}
        for cve_id, r in newest.items():
            if cve_id not in unconfirmed:
                self.add(v for v in (r, answers.get(cve_id)) if v)
        for cve_id, answer in answers.items():
            if answer and _version(answer) > _version(newest[cve_id]):
                known = self.ahead.get(cve_id)
                self.ahead[cve_id] = max(_version(answer), known or _version(answer))
        # 讀到同樣新的版本之後不必再記著。
        self.ahead = {
            i: v for i, v in self.ahead.items() if i not in newest or _version(newest[i]) < v
        }

    def newest(self, cve_id: str) -> datetime:
        """讀過的最新版本，還沒套用的也算。"""
        return max(_version(r) for r in (self.seen.get(cve_id), self.held.get(cve_id)) if r)

    def check(self, state: State, today: date) -> None:
        _, since = state.load_cvelist()
        assert since is not None
        rows = {
            i: (d, row) for d in state.daily_days() for i, row in state.load_daily(d).new.items()
        }
        watch = state.load_watch()
        assert state.load_confirmed() == self.ahead
        for cve_id, version in self.ahead.items():
            # 向 main 確認到的版本套用之後，之後讀到的舊檔不會把它改回去。
            row, w = rows.get(cve_id), watch.get(cve_id)
            assert not w or _version(w.record) >= version
            assert not row or not row[1].updated or row[1].updated >= version
        assert set(rows) <= set(self.seen)
        assert set(watch) <= set(self.seen) | set(self.main)
        for cve_id, r in self.seen.items():
            row, w = rows.get(cve_id), watch.get(cve_id)
            main = self.main.get(cve_id)
            if main and _version(main) > _version(r):
                # 還沒從 delta 讀到 main 的版本；狀態檔不得比 delta 舊。
                assert not row or not row[1].updated or row[1].updated >= _version(r)
                assert not w or _version(w.record) >= _version(r)
                continue
            if w:
                assert w.record == r
            if r.rejected and cve_id in self.kev:
                # 已撤回的 KEV 項目留下撤回的紀錄。
                assert w is not None
            if r.published is None:
                assert row is None
                continue
            day = r.published.astimezone(self.cfg.site.timezone).date()
            if row is None and cve_id in self.held:
                # 還沒確認的 CVE 整筆不套用：since 往前移時，它的列等確認後才補上。
                continue
            if since <= day <= today:
                assert row and (row[0], row[1].score) == (day, r.cvss.score if r.cvss else None)
                assert row[1].updated == r.updated or (self.upgraded and not row[1].updated)
            else:
                assert row is None
            if qualifies_critical(r, self.cfg, today):
                assert w is not None


def _version(r: CveRecord) -> datetime:
    assert r.updated is not None
    return r.updated


class Progress:
    """狀態檔記下的讀取進度。"""

    def __init__(self, state: State, today: date) -> None:
        self.through, _ = state.load_cvelist()
        self.missing = state.load_missing_eod()
        self.hours = state.load_hours()
        self.today = today

    def done(self, day: date) -> bool:
        return self.through is not None and day <= self.through and day not in self.missing

    def waiting(self) -> set[date]:
        """還沒讀到 end_of_day 的日子；沒有讀過任何檔案時只有昨天。"""
        yesterday = self.today - timedelta(days=1)
        after = self.through or yesterday - timedelta(days=1)
        return self.missing | {
            after + timedelta(days=i + 1) for i in range((yesterday - after).days)
        }

    def reached(self, day: date, hour: int) -> bool:
        return self.done(day) or (self.hours or {}).get(day, 0) >= hour


def _check_progress(
    state: State,
    expected: Expected,
    before: Progress,
    recorded: Container[date],
    available: Files,
    applied: Files,
    blocked: date | None,
    complete: bool,
) -> None:
    """recorded 是執行前有版本紀錄的日子，applied 是這次套用的檔案。

    complete 表示沒有因為讀取失敗而提早停止。
    """
    today = before.today
    after = Progress(state, today)
    for day, hour in applied:
        assert after.reached(day, hour)
    if before.hours is not None:
        # 記下的整點不超過套用過的檔案。
        read = {d: max(h for x, h in applied if x == d) for d, _ in applied}
        for day, hour in (after.hours or {}).items():
            assert hour <= max(before.hours.get(day, 0), read.get(day, 0))
    if before.through is not None:
        days = (today - timedelta(days=i) for i in range(1, 60))
        newly = {d for d in days if after.done(d) and not before.done(d)}
        assert newly <= {d for d, hour in applied if hour == 24}

    # 還有更早的日子沒讀完時，它之後讀過的版本都留著。
    keep_from = min(after.waiting(), default=today)
    seen = state.load_seen()
    assert all(keep_from <= d <= today for d in seen) and (keep_from < today or not seen)
    for (day, _), records in applied.items():
        if keep_from <= day and keep_from < today:
            for r in map(parse_record, records):
                version = seen[day][r.id]
                assert version and version >= _version(r)
    for versions in seen.values():
        for cve_id, version in versions.items():
            assert version and version <= expected.newest(cve_id)

    if not complete:
        return
    # 讀得到的最新檔案都讀了；每次最多下載 MAX_EOD_DAYS 個過去日子的檔案，由新到舊。
    # 最早的待讀日之後，讀過而沒有版本紀錄的日子也要重讀，同樣佔額度。
    latest = {d: max(h for x, h in available if x == d) for d, _ in available}
    assert after.reached(today, latest.get(today, 0))
    waiting = before.waiting()
    first = min(waiting, default=today)
    again = {
        first + timedelta(days=i)
        for i in range((today - first).days)
        if before.done(first + timedelta(days=i)) and first + timedelta(days=i) not in recorded
    }
    for day in sorted(waiting | again, reverse=True)[: cvelist.MAX_EOD_DAYS]:
        if day in waiting and not (blocked and day <= blocked):
            assert after.reached(day, latest.get(day, 0))


def _blocked(log: str) -> date | None:
    found = re.search(r"沒有重新讀到 (\S+) 先前讀過的 delta", log)
    return date.fromisoformat(found[1]) if found else None


def _answers(fake: FakeSources, urls: set[str]) -> tuple[dict[str, CveRecord | None], set[str]]:
    """cve 指令向 main 分支確認的結果：(CVE → main 的紀錄，沒有這筆時為 None, 沒有結果的 CVE)。"""
    answers: dict[str, CveRecord | None] = {}
    failed = set()
    for cve_id in {u.rsplit("/", 1)[1].removesuffix(".json") for u in urls if "/cves/" in u}:
        status = fake.status.get(cvelist.record_url(cve_id))
        record = fake.records.get(cve_id)
        if status == 404 or record is None:
            answers[cve_id] = None
        elif status in (403, 429) or record["cveMetadata"]["cveId"] != cve_id:
            failed.add(cve_id)
        else:
            answers[cve_id] = parse_record(record)
    return answers, failed


def _critical_score(w: Watch) -> bool:
    return w.record.cvss is not None and w.record.cvss.score >= make_config().thresholds.cvss


def _check_alerts(
    world: World,
    fake: FakeSources,
    before: Mapping[str, Watch],
    after: Mapping[str, Watch],
    urls: set[str],
    now: datetime,
) -> None:
    """會通知的紀錄不得比 MAX_LAG 之前的版本舊。

    新加入關注清單、新標記 Critical，或符合過 Critical 而分數回到門檻以上。那之前的時段
    沒讀完時要向 main 分支確認；main 沒有這筆時才能用讀到的版本。
    """
    due = (now - cvelist.MAX_LAG).replace(minute=0, second=0, microsecond=0)
    for cve_id, w in after.items():
        old = before.get(cve_id)
        if old and old.critical and not (_critical_score(w) and not _critical_score(old)):
            continue
        if old and not old.critical and not w.critical:
            continue
        if w.record.rejected:
            # 已撤回的 KEV 項目只留下撤回的紀錄，不是通知。
            continue
        version = _version(w.record)
        if any(version < t < due for t, _ in world.versions[cve_id]):
            url = cvelist.record_url(cve_id)
            assert url in urls
            assert fake.status.get(url) == 404 or cve_id not in fake.records


# cve 指令寫入狀態檔的函式。
_WRITES = (
    "save_watch",
    "delete_watch",
    "save_daily",
    "save_unconfirmed",
    "save_confirmed",
    "save_seen",
    "delete_seen",
    "save_cvelist",
    "mark_source",
    "end_cve",
    "prune_daily",
)


class Stop:
    """第 at 次狀態檔寫入之前丟出 KeyboardInterrupt；at 為 0 時只記下每次寫入的函式。"""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, at: int = 0) -> None:
        self.at = at
        self.writes: list[str] = []
        for name in _WRITES:
            monkeypatch.setattr(State, name, self._wrap(name, getattr(State, name)))

    def _wrap(self, name: str, write: Any) -> Any:
        def inner(*args: Any, **kwargs: Any) -> Any:
            self.writes.append(name)
            if len(self.writes) == self.at:
                raise KeyboardInterrupt
            return write(*args, **kwargs)

        return inner

    def after_confirming(self) -> range:
        """確認到的版本寫入之後、unconfirmed.json 寫完之前的各次寫入。"""
        confirmed = [n for n, name in enumerate(self.writes, 1) if name == "save_confirmed"]
        if len(confirmed) < 2:
            return range(0)
        later = [
            n
            for n, name in enumerate(self.writes, 1)
            if name == "save_unconfirmed" and n > confirmed[0]
        ]
        return range(confirmed[0] + 1, later[0] + 1) if later else range(0)

    def between_dailies(self) -> list[int]:
        """第二個以後的每日檔寫入：停在這之前，每日紀錄只寫了一部分。"""
        return [n for n, name in enumerate(self.writes, 1) if name == "save_daily"][1:]


def _dailies(root: Path) -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted((root / "daily").glob("*"))}


def _kept(root: Path) -> dict[str, bytes]:
    """hourly workflow 有變動才 commit 的狀態檔 → 內容。"""
    files: dict[str, bytes] = {}
    for name in hourly_commit_paths():
        path = root.parent / name
        for file in sorted(path.rglob("*")) if path.is_dir() else [path]:
            if file.is_file():
                files[str(file.relative_to(root))] = file.read_bytes()
    return files


CASES = [(False, seed) for seed in range(40)] + [(True, seed) for seed in range(20)]
STOPPED = [(False, seed) for seed in range(6)] + [(True, seed) for seed in (*range(6), 16, 27)]
BETWEEN_DAILIES = [(False, seed) for seed in (0, 1, 10, 14, 23, 25)] + [
    (True, seed) for seed in (0, 1, 3, 11, 21, 26)
]


@pytest.mark.parametrize(
    ("hourly", "seed", "stops"),
    [(*case, "") for case in CASES]
    + [(*case, "any") for case in STOPPED]
    + [(*case, "daily") for case in BETWEEN_DAILIES],
    ids=[f"{'hourly' if h else 'mixed'}-{s}" for h, s in CASES]
    + [f"stopped-{'hourly' if h else 'mixed'}-{s}" for h, s in STOPPED]
    + [f"stopped-daily-{'hourly' if h else 'mixed'}-{s}" for h, s in BETWEEN_DAILIES],
)
def test_state_is_the_newest_version_read(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    tmp_path_factory: pytest.TempPathFactory,
    caplog: pytest.LogCaptureFixture,
    hourly: bool,
    seed: int,
    stops: str,
) -> None:
    rnd = random.Random(seed)
    # 中斷的位置另外抽，來源與排程和沒有中斷的情境相同。
    stop_rnd = random.Random(seed * 7919 + 13)
    # 中斷在刪除 seen/ 的途中：沒有版本紀錄的日子要重讀，重讀失敗時那次不套用。
    lost_seen = False
    zone = rnd.choice(["Asia/Taipei", "UTC", "America/New_York", "Pacific/Kiritimati"])
    (workdir / "config.toml").write_text(config_text(timezone=zone), encoding="utf-8")
    cfg = make_config(timezone=zone)
    world = World(rnd, hourly)
    state = State(workdir / "state")
    expected = Expected(cfg, world.kev)
    now = START + timedelta(minutes=rnd.randrange(1440))
    days = 3 if hourly else 10
    upgrade_at = START + timedelta(days=rnd.uniform(1, days - 2)) if rnd.random() < 0.6 else None
    saved = tmp_path_factory.mktemp("saved") / "state"
    trial = tmp_path_factory.mktemp("trial") / "state"

    def today() -> date:
        return now.astimezone(cfg.site.timezone).date()

    def step(*args: str, failure: float, commit: bool = True) -> None:
        """commit 為 False 時照 hourly workflow 的條件保存：沒有保存就回到執行前的狀態。"""
        nonlocal expected
        stop = bool(stops) and stop_rnd.random() < 0.5
        before_run = copy.deepcopy(expected)
        shutil.rmtree(saved, ignore_errors=True)
        if state.root.is_dir():
            shutil.copytree(state.root, saved)
        kept = _kept(state.root)
        check(*args, failure=failure, stop=stop)
        # 被中斷的步驟由 workflow 最後的 commit 保存。
        if not commit and not stop and _kept(state.root) == kept:
            shutil.rmtree(state.root, ignore_errors=True)
            if saved.is_dir():
                shutil.copytree(saved, state.root)
            expected = before_run

    def read(*args: str) -> tuple[int, set[str], date | None]:
        """執行 cve；回傳 (結束碼, 請求的網址, 這天與更早的檔案這次不套用)。"""
        fake.requested.clear()
        caplog.clear()
        code = run("cve", *args, now=now)
        return code, set(fake.requested), _blocked(caplog.text)

    def stopped(*args: str) -> tuple[set[str], date | None, dict[str, str]] | None:
        """先執行一次數出寫入的次數，還原後重新執行，在其中一次寫入之前中斷。

        回傳被中斷那次請求的網址與不套用的日子，以及沒有中斷的那一次寫出的每日紀錄；
        沒有任何寫入時回傳 None。
        """
        nonlocal lost_seen
        shutil.rmtree(trial, ignore_errors=True)
        if state.root.is_dir():
            shutil.copytree(state.root, trial)
        with pytest.MonkeyPatch.context() as patched:
            counted = Stop(patched)
            read(*args)
        plain = _dailies(state.root)
        shutil.rmtree(state.root, ignore_errors=True)
        if trial.is_dir():
            shutil.copytree(trial, state.root)
        if not counted.writes:
            return None
        # 確認到的版本寫入之後有最多連動的寫入，有這一段時一半的機會選在裡面。
        risky = counted.after_confirming()
        if stops == "daily" and counted.between_dailies():
            at = stop_rnd.choice(counted.between_dailies())
        else:
            at = stop_rnd.choice(
                risky if risky and stop_rnd.random() < 0.5 else range(1, len(counted.writes) + 1)
            )
        with pytest.MonkeyPatch.context() as patched:
            Stop(patched, at)
            code, urls, blocked = read(*args)
        assert code == EXIT_INTERRUPTED
        lost_seen = lost_seen or "delete_seen" in counted.writes[:at]
        return urls, blocked, plain

    def check(*args: str, failure: float, stop: bool) -> None:
        available = world.serve(fake, now, failure)

        def files(urls: set[str], blocked: date | None) -> Files:
            return {
                (day, hour): records
                for (day, hour), records in available.items()
                if _url(day, hour) in urls and not (blocked and day <= blocked)
            }

        applied: Files = {}
        answers: dict[str, CveRecord | None] = {}
        failed: set[str] = set()
        cut = None
        if stop:
            run("kev", now=now)
            watch = state.load_watch()
            expected.main |= {i: w.record for i, w in watch.items() if i in world.kev}
            cut = stopped(*args)
        if cut:
            applied = files(*cut[:2])
            answers, failed = _answers(fake, cut[0])
            _check_alerts(world, fake, watch, state.load_watch(), cut[0], now)
        run("kev", now=now)
        watch = state.load_watch()
        expected.main |= {i: w.record for i, w in watch.items() if i in world.kev}
        before = Progress(state, now.date())
        recorded = set(state.load_seen())
        _, urls, blocked = read(*args)
        # 讀到的檔案只在 backfill 沒有重讀完，或先前讀取時沒有記錄版本時才不套用。
        assert blocked is None or args or expected.upgraded or lost_seen
        this_run = files(urls, blocked)
        applied |= this_run
        unconfirmed = state.load_unconfirmed()
        found, bad = _answers(fake, urls)
        # 被中斷那次確認到的也算；重做時確認不了的以重做為準。
        answers = {i: a for i, a in (answers | found).items() if i not in bad}
        failed = (failed | bad) - set(found)
        # 只有向 main 確認不了的紀錄才留著不套用；服務連續無法使用時，後面的不再確認。
        busy = sum(fake.status.get(cvelist.record_url(i)) == 429 for i in failed)
        assert bad <= set(unconfirmed) and not set(answers) & set(unconfirmed)
        assert set(unconfirmed) <= failed or busy >= cvelist.MAX_CONSECUTIVE_FAILURES
        expected.read((r for records in applied.values() for r in records), unconfirmed, answers)
        for cve_id, u in unconfirmed.items():
            assert _version(u.record) >= _version(expected.held[cve_id])
        expected.check(state, today())
        _check_alerts(world, fake, watch, state.load_watch(), urls, now)
        if cut:
            # 重做之後，每日紀錄和沒有中斷的那一次相同。讀取進度分兩次寫入，不和單次執行比。
            assert blocked or _dailies(state.root) == cut[2]
            return
        complete = not any(fake.status.get(u) in (403, 429) for u in urls if "/releases/" in u)
        _check_progress(state, expected, before, recorded, available, this_run, blocked, complete)

    while now < START + timedelta(days=days):
        if upgrade_at and now >= upgrade_at:
            drop_versions(state.root)
            expected.upgraded = True
            upgrade_at = None
        if hourly:
            # 每天兩次 daily，其餘是 hourly；backfill 只由 daily 執行。
            daily = rnd.random() < 0.08
            backfill = (
                ["--backfill-days", str(rnd.randint(1, 4))] if daily and rnd.random() < 0.3 else []
            )
            step(*backfill, failure=0.12, commit=daily)
            now += timedelta(minutes=30 * rnd.choice([1, 1, 1, 1, 2, 3]))
            if rnd.random() < 0.03:
                now += timedelta(hours=rnd.randrange(4, 30))
            continue
        backfill = ["--backfill-days", str(rnd.randint(1, 10))] if rnd.random() < 0.25 else []
        step(*backfill, failure=0.12)
        now += timedelta(minutes=rnd.randrange(20, 1500))
        if rnd.random() < 0.05:
            now += timedelta(days=rnd.randrange(2, 10))

    # 來源全部恢復：照常執行就補齊，完整的 backfill 把 since 往前移。之後不再中斷。
    now = max(now, START + timedelta(days=days + 1, hours=5))
    world.recover(now)
    stops = ""
    # 中斷在刪除 seen/ 的途中之後，沒有版本紀錄的日子要重讀，每次最多 MAX_EOD_DAYS 個檔案。
    for _ in range(10 if lost_seen else 4):
        step(failure=0)
    # 下一個 hourly 發布後，先前向 main 確認到的版本都讀得到。
    now += timedelta(hours=2)
    world.recover(now)
    step(failure=0)
    assert state.load_missing_eod() == set()
    assert state.load_seen() == {}
    assert state.load_unconfirmed() == {}
    # 開始連續讀取之前的版本不在讀過的 delta 裡，留到 backfill 讀到為止。
    start = state.load_start()
    assert start and all(v.date() < start for v in state.load_confirmed().values())
    end = now.replace(minute=0, second=0, microsecond=0)
    expected.add(world.current(end, since=START))
    expected.check(state, today())
    # 檔案從 START 的 12 天前開始有。
    back = 10 if hourly else 20
    step("--backfill-days", str(back), failure=0)
    through, since = state.load_cvelist()
    assert through == now.date() - timedelta(days=1)
    assert since is not None and since <= now.date() - timedelta(days=back - 1)
    assert all(
        v.date() < now.date() - timedelta(days=back) for v in state.load_confirmed().values()
    )
    expected.add(world.current(end, since=now - timedelta(days=back - 1)))
    expected.check(state, today())

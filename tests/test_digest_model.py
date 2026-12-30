"""技術棧段落的模型測試：隨機產生一筆命中清單的 CVE 的版本與排程，檢查它在摘要裡列出幾次。

- 每個版本有 dateUpdated 與出現在 cvelistV5 的時間，delta 依後者收錄。
- hourly 只執行 cve，照 workflow 的條件保存狀態；沒有保存就回到執行前。
- daily 與備援排程執行 cve 與 digest；cve 失敗時略過 digest。
- 另有幾筆 Critical 的 CVE，讓一部分 hourly 的狀態保存下來，摘要也有公開規則的段落。
- Setup 換掉版本的時間分布、排程的時間與時區；products 讓受影響產品在更新時才陸續補上。

產品與 CVE 編號都是虛構的。
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from starfault import notify
from starfault.cli import main
from starfault.config import load_config
from starfault.state import State
from tests.builders import FIXTURES, config_text, cve, delta_zip, hourly_commit_paths

FLOOR = 7.0
CID = "CVE-2026-94001"
# 發布時就符合 Critical 的 CVE 的編號開頭。
CRITICAL = "CVE-2026-95"
WATCHLIST = FIXTURES / "watchlist.toml"
NO_HITS = '[[product]]\nname = "Elsewhere"\nmatch = ["no such product"]\n'
# delta 在整點之後多久發布。
LAG = timedelta(minutes=10)
FIRST, LAST = 8, 24
# 最後幾天不再有失敗，輪到的列都比對得到。
QUIET = 4
_EOD = re.compile(r"/cve_(\d{4}-\d{2}-\d{2})_at_end_of_day/")
_HOURLY = re.compile(r"/cve_(\d{4}-\d{2}-\d{2})_(\d{2})00Z/")
_RECORD = re.compile(r"/(CVE-\d{4}-\d+)\.json$")
UNSCORED = "未評分"
# 清單裡會命中的產品 → 廠商。
VENDORS = {"Quillstore": "Quillstore", "Lantern CMS": "Lantern Labs"}


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Version:
    at: datetime
    published: datetime | None
    score: float | None
    rejected: bool = False
    # 出現在 cvelistV5 的時間。
    commit: datetime = field(default=datetime.min.replace(tzinfo=UTC))
    # CID 命中清單的受影響產品；空的時候還沒寫產品。
    products: tuple[str, ...] = ("Quillstore",)

    def __post_init__(self) -> None:
        self.commit = max(self.commit, self.at + timedelta(minutes=3))

    def record(self, cve_id: str) -> dict[str, Any]:
        if self.rejected:
            return cve(cve_id, state="REJECTED", updated=_iso(self.at))
        assert self.published is not None
        names = self.products if cve_id == CID else ("Pellmar",)
        versions = [{"version": "0", "lessThan": "2.4.1", "status": "affected"}]
        return cve(
            cve_id,
            affected=[
                {"vendor": VENDORS.get(name, name), "product": name, "versions": versions}
                for name in names or ("n/a",)
            ],
            published=_iso(self.published),
            updated=_iso(self.at),
            score=self.score,
        )

    @property
    def shown(self) -> str:
        return UNSCORED if self.score is None else f"{self.score:.1f}"

    @property
    def listable(self) -> bool:
        return not self.rejected and (self.score is None or self.score >= FLOOR)


@dataclass
class World:
    timeline: dict[str, list[Version]] = field(default_factory=dict)
    now: datetime = datetime(2026, 11, 1, tzinfo=UTC)
    telegram_fail: bool = False
    # 今天的 hourly 回應 403，cve 以結束碼 1 結束。
    block_today: bool = False
    block_deltas: bool = False
    # 最近這段時間的 hourly 還沒發布，摘要只讀得到較舊的檔案。
    hide_recent: timedelta = timedelta(0)
    # (訊息, 是否送達)
    attempts: list[tuple[str, bool]] = field(default_factory=list)
    requested: list[str] = field(default_factory=list)

    def _latest(self, cve_id: str, start: datetime, end: datetime) -> Version | None:
        found = [v for v in self.timeline[cve_id] if start <= v.commit < end]
        return found[-1] if found else None

    def _delta(self, start: datetime, end: datetime) -> bytes:
        latest = {i: self._latest(i, start, end) for i in self.timeline}
        return delta_zip([v.record(i) for i, v in latest.items() if v])

    def readable(self, cve_id: str, *times: datetime) -> list[Version]:
        """times 各個時間讀得到的版本：delta 裡最新的，以及 main 分支上的。"""
        oldest = datetime.min.replace(tzinfo=UTC)
        found = []
        for t in times:
            cut = (t - LAG).replace(minute=0, second=0, microsecond=0)
            found += [self._latest(cve_id, oldest, cut), self._latest(cve_id, oldest, t)]
        return [v for v in found if v]

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.url.host == "api.telegram.org":
            self.attempts.append((json.loads(request.content)["text"], not self.telegram_fail))
            if self.telegram_fail:
                return httpx.Response(400, json={"ok": False, "description": "Bad Request"})
            return httpx.Response(200, json={"ok": True})
        self.requested.append(url)
        if m := _EOD.search(url):
            start = datetime.combine(date.fromisoformat(m[1]), datetime.min.time(), UTC)
            if self.block_deltas:
                return httpx.Response(403)
            if self.now < start + timedelta(days=1, minutes=30):
                return httpx.Response(404)
            return httpx.Response(200, content=self._delta(start, start + timedelta(days=1)))
        if m := _HOURLY.search(url):
            start = datetime.combine(date.fromisoformat(m[1]), datetime.min.time(), UTC)
            end = start + timedelta(hours=int(m[2]))
            if self.block_deltas or (self.block_today and start.date() == self.now.date()):
                return httpx.Response(403)
            if self.now < end + LAG + self.hide_recent:
                return httpx.Response(404)
            return httpx.Response(200, content=self._delta(start, end))
        if (m := _RECORD.search(url)) and m[1] in self.timeline:
            found = [v for v in self.timeline[m[1]] if v.commit <= self.now]
            if found:
                return httpx.Response(200, content=json.dumps(found[-1].record(m[1])).encode())
        return httpx.Response(404)


def _timeline(rng: random.Random) -> list[Version]:
    """發布後 0 到 5 次更新，全部在 3 天內：寫進每日紀錄時都還在摘要回溯的範圍裡。"""
    start = datetime(2026, 11, FIRST + 3, tzinfo=UTC)
    t = start + timedelta(seconds=rng.randrange(86400))
    versions = [Version(t, t, rng.choice([None, None, 5.0, 8.0]))]
    for _ in range(rng.randrange(6)):
        prev = versions[-1]
        t = prev.commit + timedelta(minutes=rng.choice([20, 70, 180, 400, 900, 1500]))
        t += timedelta(seconds=rng.randrange(3600))
        if t - versions[0].at > timedelta(days=3):
            break
        lag = timedelta(minutes=rng.randrange(1, 10))
        if rng.random() < 0.25:
            lag = timedelta(minutes=rng.randrange(60, 20 * 60))
        kind = rng.choices(["score", "move", "both", "reject"], [6, 3, 2, 1])[0]
        if prev.rejected:
            base = next(v for v in reversed(versions) if not v.rejected)
            score = rng.choice([None, 5.0, 8.0])
            versions.append(Version(t, base.published, score, commit=t + lag))
        elif kind == "reject":
            versions.append(Version(t, None, None, rejected=True, commit=t + lag))
        else:
            published, score = prev.published, prev.score
            assert published is not None
            if kind in ("score", "both"):
                score = rng.choice([s for s in (None, 5.0, 6.5, 8.0, 9.5) if s != prev.score])
            if kind in ("move", "both"):
                shift = timedelta(hours=rng.choice([-40, -26, -12, 12, 26, 40]))
                published = max(min(published + shift, t), start)
            versions.append(Version(t, published, score, commit=t + lag))
    return versions


def _between_runs(hour: int) -> Callable[[random.Random], list[Version]]:
    """一半的更新在 UTC hour 時出現：這個小時的 cve 讀不到，晚 45 分的摘要讀得到。

    撤回與重新發布也比 _timeline 多。
    """

    def timeline(rng: random.Random) -> list[Version]:
        start = datetime(2026, 11, FIRST + 3, tzinfo=UTC)
        t = start + timedelta(seconds=rng.randrange(86400))
        versions = [Version(t, t, rng.choice([None, None, 5.0, 8.0]))]
        for _ in range(rng.randrange(7)):
            prev = versions[-1]
            if rng.random() < 0.5:
                base = prev.commit.replace(hour=22, minute=0, second=0, microsecond=0)
                if base <= prev.commit:
                    base += timedelta(days=1)
                t = base + timedelta(minutes=rng.randrange(1, 55))
                lag = timedelta(minutes=3)
            else:
                t = prev.commit + timedelta(minutes=rng.choice([20, 70, 180, 400, 900, 1500]))
                t += timedelta(seconds=rng.randrange(3600))
                lag = timedelta(minutes=rng.randrange(1, 10))
            if t - versions[0].at > timedelta(days=3):
                break
            kind = rng.choices(["score", "move", "both", "reject"], [5, 2, 1, 3])[0]
            if prev.rejected:
                last = next(v for v in reversed(versions) if not v.rejected)
                score = rng.choice([None, 5.0, 8.0, last.score])
                versions.append(Version(t, last.published, score, commit=t + lag))
            elif kind == "reject":
                versions.append(Version(t, None, None, rejected=True, commit=t + lag))
            else:
                published, score = prev.published, prev.score
                assert published is not None
                if kind in ("score", "both"):
                    score = rng.choice([s for s in (None, 5.0, 6.5, 8.0, 9.5) if s != prev.score])
                if kind in ("move", "both"):
                    shift = timedelta(hours=rng.choice([-40, -26, -12, 12, 26, 40]))
                    published = max(min(published + shift, t), start)
                versions.append(Version(t, published, score, commit=t + lag))
        for v in versions[1:]:
            if v.at.hour == 22 and v.commit - v.at == timedelta(minutes=3):
                v.at -= timedelta(hours=22 - hour)
                v.commit -= timedelta(hours=22 - hour)
        return sorted(versions, key=lambda v: v.commit)

    return timeline


@dataclass(frozen=True)
class Setup:
    timeline: Callable[[random.Random], list[Version]] = _timeline
    # daily 與備援排程執行的 UTC 時間。
    daily: tuple[int, int] = (22, 30)
    backup: tuple[int, int] = (3, 47)
    zone: str = "Asia/Taipei"
    products: bool = False


# GitHub 實際執行排程的時間比設定的晚幾個小時。
DELAYED = Setup(_between_runs(2), daily=(2, 50), backup=(10, 57))


@dataclass(frozen=True)
class Line:
    """技術棧段落裡 CID 那一行。"""

    score: str
    products: frozenset[str]
    delivered: bool


def read_lines(attempts: list[tuple[str, bool]]) -> list[Line]:
    out = []
    for text, delivered in attempts:
        for line in text.splitlines():
            # 「CVE 編號  產品、產品：標題  分數」
            parts = line.split("  ")
            if CID in line and len(parts) == 3 and "：" in parts[1]:
                names = parts[1].split("：", 1)[0].split("、")
                out.append(Line(parts[2], frozenset(names), delivered))
    return out


def add_products(seed: int, versions: list[Version]) -> None:
    """產品陸續補上：每個版本的產品包含前一個版本的。撤回不影響。"""
    rng = random.Random(f"products-{seed}")
    names = rng.choice([(), (), ("Quillstore",), ("Lantern CMS",)])
    for v in versions:
        if v is not versions[0] and rng.random() < 0.4:
            names = tuple(sorted({*names, rng.choice(sorted(VENDORS))}))
        v.products = names


@dataclass
class Digest:
    at: datetime
    # 這筆 CVE 第幾次有每日列：撤回後重新發布算新的一次。
    life: int
    # cve 與摘要讀得到的版本。
    readable: list[Version]
    listed: list[Line]


@dataclass
class Result:
    digests: list[Digest] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    # 每次執行的公開結果：結束碼、向資料來源發出的請求、state/ 的內容。
    trace: list[str] = field(default_factory=list)
    log: list[str] = field(default_factory=list)


def _digest_of(root: Path) -> str:
    h = hashlib.sha256()
    for file in sorted(root.rglob("*")) if root.is_dir() else []:
        if file.is_file():
            h.update(str(file.relative_to(root)).encode() + b"\0" + file.read_bytes() + b"\0")
    return h.hexdigest()[:16]


def _kept(root: Path) -> str:
    """hourly workflow 有變動才 commit 的狀態檔的內容。"""
    h = hashlib.sha256()
    for name in hourly_commit_paths():
        path = root.parent / name
        for file in sorted(path.rglob("*")) if path.is_dir() else [path]:
            if file.is_file():
                h.update(str(file.relative_to(root)).encode() + b"\0" + file.read_bytes())
    return h.hexdigest()


def _has_row(state: State) -> bool:
    return any(CID in state.load_daily(day).new for day in state.daily_days())


def simulate(seed: int, tmp: Path, *, hits: bool = True, setup: Setup = Setup()) -> Result:
    rng = random.Random(seed)
    world = World({CID: setup.timeline(rng)})
    if setup.products:
        add_products(seed, world.timeline[CID])
    subscribe = rng.random() < 0.3
    late_digest = rng.random() < 0.4
    stale_digest = rng.random() < 0.3
    for n in range(rng.randrange(4)):
        t = datetime(
            2026, 11, rng.randrange(FIRST + 2, LAST - 4), rng.randrange(24), 15, tzinfo=UTC
        )
        world.timeline[f"{CRITICAL}{n:03d}"] = [Version(t, t, 9.8)]
    runs: set[tuple[datetime, str]] = set()
    for d in range(FIRST, LAST + 1):
        if d > LAST - QUIET or rng.random() < 0.93:
            runs.add((datetime(2026, 11, d, *setup.daily, tzinfo=UTC), "daily"))
        if rng.random() < 0.7:
            runs.add((datetime(2026, 11, d, *setup.backup, tzinfo=UTC), "backup"))
        for _ in range(rng.randrange(4)):
            hour = rng.choice([h for h in range(1, 24) if h not in (3, 22)])
            runs.add((datetime(2026, 11, d, hour, 23, tzinfo=UTC), "hourly"))
    text = config_text(subscribe=subscribe, timezone=setup.zone)
    (tmp / "config.toml").write_text(text, encoding="utf-8")
    (tmp / "nohits.toml").write_text(NO_HITS, encoding="utf-8")
    root = tmp / "state"
    saved = tmp / "saved"
    state = State(root)
    base = ["--config", str(tmp / "config.toml"), "--state", str(root)]
    base += ["--watchlist", str(WATCHLIST if hits else tmp / "nohits.toml")]
    transport = httpx.MockTransport(world.handler)
    out = Result(log=[f"subscribe={subscribe} late={late_digest} stale={stale_digest}"])
    for v in world.timeline[CID]:
        out.log.append(
            f"  版本 {_iso(v.at)} 出現 {_iso(v.commit)} 發布 "
            f"{_iso(v.published) if v.published else None} 分數 {v.score} 撤回 {v.rejected} "
            f"產品 {v.products}"
        )

    def call(*args: str, now: datetime) -> int:
        world.now = now
        n = len(world.requested)
        code = main([*base, *args], transport=transport, now=now)
        out.trace.append(f"{_iso(now)} {args[0]} {code} {world.requested[n:]} {_digest_of(root)}")
        if code not in (0, 1):
            out.problems.append(f"{_iso(now)} {args[0]} 的結束碼是 {code}")
        return code

    life = 0
    alive = False
    for now, kind in sorted(runs):
        quiet = now.day > LAST - QUIET
        if kind == "hourly":
            shutil.rmtree(saved, ignore_errors=True)
            if root.is_dir():
                shutil.copytree(root, saved)
            kept = _kept(root)
            code = call("cve", now=now)
            committed = _kept(root) != kept
            if not committed:
                shutil.rmtree(root, ignore_errors=True)
                if saved.is_dir():
                    shutil.copytree(saved, root)
            out.log.append(f"{_iso(now)} hourly cve={code} 保存={committed}")
        else:
            world.block_today = not quiet and rng.random() < 0.05
            code = call("cve", now=now)
            world.block_today = False
            out.log.append(f"{_iso(now)} {kind} cve={code}")
        if _has_row(state) != alive:
            alive = not alive
            life += alive
        if kind == "hourly" or code != 0:
            continue
        at = now + timedelta(minutes=45) if late_digest and rng.random() < 0.5 else now
        world.telegram_fail = not quiet and rng.random() < 0.05
        world.block_deltas = not quiet and rng.random() < 0.06
        if stale_digest and not quiet and rng.random() < 0.3:
            world.hide_recent = timedelta(hours=rng.choice([2, 5, 9]))
        sent = len(world.attempts)
        code = call("digest", now=at)
        shown = read_lines(world.attempts[sent:])
        out.digests.append(Digest(at, life, world.readable(CID, now, at), shown))
        out.log.append(
            f"{_iso(at)} digest={code} 發送失敗={world.telegram_fail} delta 失敗="
            f"{world.block_deltas} 較舊={world.hide_recent} 列出={shown} "
            f"last_day={state.load_digest_day()}"
        )
        world.telegram_fail = world.block_deltas = False
        world.hide_recent = timedelta(0)
    cfg = load_config(tmp / "config.toml")
    turns, _ = notify.stack_turns(state, cfg, world.now.astimezone(cfg.site.timezone).date())
    if turns:
        out.problems.append(f"最後 {QUIET} 天沒有失敗，還有輪到而沒比對的列：{sorted(turns)}")
    _check(world, state, out, life, alive)
    return out


def repeated(digests: list[Digest], life: int) -> list[str]:
    """一筆 CVE 的每項產品最多列兩次：還沒有分數時一次，達到門檻時一次。"""
    problems = []
    for n in range(1, life + 1):
        lines = [x for d in digests if d.life == n for x in d.listed if x.delivered]
        for name in sorted({name for x in lines for name in x.products}):
            shown = [x.score for x in lines if name in x.products]
            scored = [s for s in shown if s != UNSCORED]
            if len(scored) > 1 or shown.count(UNSCORED) > 1 or UNSCORED in shown[1:]:
                problems.append(f"第 {n} 次發布重複列出 {name}：{shown}")
    return problems


def _check(world: World, state: State, out: Result, life: int, alive: bool) -> None:
    for d in out.digests:
        for line in d.listed:
            if not any(
                v.listable and v.shown == line.score and line.products <= {*v.products}
                for v in d.readable
            ):
                out.problems.append(f"{_iso(d.at)} 列出 {line}，讀得到的版本不是這樣")
    out.problems += repeated(out.digests, life)
    final = world.timeline[CID][-1]
    if final.rejected or not alive:
        return
    current = [d for d in out.digests if d.life == life]
    tried = [line.score for d in current for line in d.listed]
    # 列在門檻以上或未評分時記下比對過，就一定以那個分數列出過。
    row = next(r for d in state.daily_days() if (r := state.load_daily(d).new.get(CID)))
    named = {name for d in current for line in d.listed for name in line.products}
    if final.listable and final.score is not None and not {*final.products} <= named:
        out.problems.append(f"最後的產品是 {final.products}，這次發布只列出過 {named}")
    # 產品都一開始就有時，才知道哪些分數該列。
    if len({v.products for v in world.timeline[CID]}) > 1 or not final.products:
        return
    if row.matched is not None and not 0 <= row.matched < FLOOR:
        shown = UNSCORED if row.matched < 0 else f"{row.matched:.1f}"
        if shown not in tried:
            out.problems.append(f"matched 是 {row.matched}，這次發布只列出過 {tried}")
    if final.score is not None and final.score >= FLOOR and all(s == UNSCORED for s in tried):
        out.problems.append(f"最後的分數是 {final.score}，這次發布沒有以門檻以上的分數列出過")
    # 第一次比對時不論讀到哪個版本都該列出。
    if not tried and all(v.listable for d in current for v in d.readable):
        out.problems.append("讀得到的版本都沒有低於門檻的分數，這次發布從來沒有列出")


SETUPS = {
    "plain": Setup(),
    "between-runs": Setup(_between_runs(22)),
    "delayed": DELAYED,
    "delayed-10": Setup(_between_runs(10), daily=(2, 50), backup=(10, 57)),
    "utc": Setup(zone="UTC"),
    "new-york": Setup(zone="America/New_York"),
    "kiritimati": Setup(zone="Pacific/Kiritimati"),
    "kolkata": Setup(zone="Asia/Kolkata"),
    "products": Setup(products=True),
    "products-delayed": Setup(_between_runs(2), daily=(2, 50), backup=(10, 57), products=True),
}
CASES = [
    *(("plain", seed) for seed in (*range(40), 78, 191, 280, 291)),
    *(("between-runs", seed) for seed in (*range(12), 80, 536, 1024, 1063, 1198, 1529)),
    *(("delayed", seed) for seed in (*range(8), 319, 2068)),
    ("delayed-10", 226),
    *(("products", seed) for seed in range(24)),
    *(("products-delayed", seed) for seed in range(12)),
    *((zone, seed) for zone in ("utc", "new-york", "kiritimati", "kolkata") for seed in range(4)),
]


@pytest.mark.parametrize(("name", "seed"), CASES)
def test_hit_is_listed_once_unscored_and_once_at_the_threshold(
    tmp_path: Path, telegram: None, name: str, seed: int
) -> None:
    result = simulate(seed, tmp_path, setup=SETUPS[name])
    assert not result.problems, "\n".join([*result.problems, *result.log])


@pytest.mark.parametrize(("name", "seed"), [case for case in CASES if case[1] < 6])
def test_public_results_do_not_depend_on_hits(
    tmp_path_factory: pytest.TempPathFactory, telegram: None, name: str, seed: int
) -> None:
    """命中與沒有命中的清單，結束碼、向資料來源發出的請求與 state/ 都相同。"""
    hit = simulate(seed, tmp_path_factory.mktemp("hit"), setup=SETUPS[name])
    miss = simulate(seed, tmp_path_factory.mktemp("miss"), hits=False, setup=SETUPS[name])
    assert hit.trace == miss.trace

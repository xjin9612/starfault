"""技術棧段落的模型測試，長時間的情境：停跑一兩週、版本隔很多天、cve 在寫入途中被中斷、各地時區。

版本與排程的產生方式與 tests/test_digest_model.py 相同，只是時間拉長到一個月。產品與 CVE 編號
都是虛構的。
"""

from __future__ import annotations

import random
import shutil
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from starfault import notify
from starfault.cli import EXIT_INTERRUPTED, main
from starfault.config import Config, load_config
from starfault.state import State
from tests import test_digest_model as model
from tests.builders import config_text, epss_csv
from tests.test_cve_model import Stop
from tests.test_digest_model import CID, FLOOR, UNSCORED, Version

FIRST, LAST = date(2026, 11, 4), date(2026, 12, 6)
# 最後幾天不再有失敗與停跑，輪到的列都比對得到。
QUIET = LAST - timedelta(days=4)
ZONES = (
    "Asia/Taipei",
    "UTC",
    "America/New_York",
    "Pacific/Kiritimati",
    "Asia/Kolkata",
    "Etc/GMT+12",
)


@dataclass
class World(model.World):
    epss: bytes | None = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.epss is not None and "epss" in request.url.host:
            self.requested.append(str(request.url))
            return httpx.Response(200, content=self.epss)
        return super().handler(request)


def _timeline(rng: random.Random) -> list[Version]:
    """兩週內最多 6 次更新，間隔可達 9 天；一部分的 CVE 很晚才出現在 cvelistV5。"""
    start = datetime(2026, 11, 8, tzinfo=UTC)
    published = start + timedelta(days=rng.randrange(8), seconds=rng.randrange(86400))
    at, commit = published, published + timedelta(minutes=3)
    roll = rng.random()
    if roll < 0.25:
        # datePublished 比第一次出現早。
        at += timedelta(
            hours=rng.choice([5, 30, 80, 150, 166, 168, 170, 190, 215, 260]),
            seconds=rng.randrange(3600),
        )
        commit = at + timedelta(minutes=3)
    elif roll < 0.4:
        # dateUpdated 也比第一次出現早。
        commit = published + timedelta(hours=rng.choice([2, 20, 50, 100, 170, 200]))
    versions = [Version(at, published, rng.choice([None, None, 5.0, 8.0]), commit=commit)]
    gaps = [20, 70, 180, 400, 900, 1500, *(days * 1440 for days in (2, 4, 6, 7, 8, 9))]
    for _ in range(rng.randrange(7)):
        prev = versions[-1]
        t = prev.commit + timedelta(minutes=rng.choice(gaps), seconds=rng.randrange(3600))
        if t - versions[0].commit > timedelta(days=14):
            break
        minutes = rng.randrange(60, 1200) if rng.random() < 0.25 else rng.randrange(1, 10)
        shown = t + timedelta(minutes=minutes)
        kind = rng.choices(["score", "move", "both", "reject", "same"], [6, 3, 2, 1, 2])[0]
        if prev.rejected:
            last = next(v for v in reversed(versions) if not v.rejected)
            versions.append(Version(t, last.published, rng.choice([None, 5.0, 8.0]), commit=shown))
            continue
        if kind == "reject":
            versions.append(Version(t, None, None, rejected=True, commit=shown))
            continue
        published, score = prev.published or t, prev.score
        if kind in ("score", "both"):
            score = rng.choice([s for s in (None, 5.0, 6.5, 8.0, 9.5) if s != prev.score])
        if kind in ("move", "both"):
            shift = timedelta(hours=rng.choice([-40, -26, -12, 12, 26, 40]))
            published = max(min(published + shift, t), start)
        versions.append(Version(t, published, score, commit=shown))
    return versions


def _runs(rng: random.Random) -> dict[tuple[datetime, str], bool]:
    """(執行的時間, 種類) → 是否執行摘要。停跑時全部不執行，或只有摘要不執行。"""
    down: dict[date, str] = {}
    for _ in range(rng.randrange(3)):
        begin = FIRST + timedelta(days=rng.randrange(3, 22))
        kind = rng.choice(["all", "all", "digest"])
        for n in range(rng.randrange(2, 13)):
            if begin + timedelta(days=n) < QUIET:
                down[begin + timedelta(days=n)] = kind
    runs = {}
    for n in range((LAST - FIRST).days + 1):
        day = FIRST + timedelta(days=n)
        if down.get(day) == "all":
            continue
        with_digest = day not in down
        midnight = datetime(day.year, day.month, day.day, tzinfo=UTC)
        if n <= 2 or day > QUIET or rng.random() < 0.93:
            runs[midnight + timedelta(hours=22, minutes=30), "daily"] = with_digest
        if rng.random() < 0.7:
            runs[midnight + timedelta(hours=3, minutes=47), "backup"] = with_digest
        for _ in range(rng.randrange(4)):
            hour = rng.choice([h for h in range(1, 24) if h not in (3, 22)])
            runs[midnight + timedelta(hours=hour, minutes=23), "hourly"] = False
    return runs


@dataclass
class Digest(model.Digest):
    today: date
    # 這次沒有任何失敗。
    ok: bool
    # cve 讀得到的全部版本。
    known: list[Version]
    # 摘要執行前那一列的 matched。
    before: float | None


@dataclass
class Result:
    digests: list[Digest] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    trace: list[str] = field(default_factory=list)
    log: list[str] = field(default_factory=list)


def simulate(seed: int, tmp: Path, *, hits: bool = True) -> Result:
    rng = random.Random(seed)
    zone = rng.choice(ZONES)
    world = World({CID: _timeline(rng)})
    if seed % 2:
        model.add_products(seed, world.timeline[CID])
    for n in range(rng.randrange(4)):
        t = datetime(2026, 11, rng.randrange(6, 28), rng.randrange(24), 15, tzinfo=UTC)
        world.timeline[f"{model.CRITICAL}{n:03d}"] = [Version(t, t, 9.8)]
    late_digest, stale_digest = rng.random() < 0.3, rng.random() < 0.2
    text = config_text(subscribe=rng.random() < 0.3, timezone=zone)
    (tmp / "config.toml").write_text(text, encoding="utf-8")
    (tmp / "nohits.toml").write_text(model.NO_HITS, encoding="utf-8")
    root, saved = tmp / "state", tmp / "saved"
    state, cfg = State(root), load_config(tmp / "config.toml")
    base = ["--config", str(tmp / "config.toml"), "--state", str(root)]
    base += ["--watchlist", str(model.WATCHLIST if hits else tmp / "nohits.toml")]
    transport = httpx.MockTransport(world.handler)
    out = Result(log=[f"zone={zone}", *(f"  {v}" for v in world.timeline[CID])])

    def call(command: str, now: datetime, stop: int = 0) -> tuple[int, int]:
        """回傳 (結束碼, 寫入的次數)；stop 是在第幾次寫入之前中斷。"""
        world.now = now
        seen = len(world.requested)
        with pytest.MonkeyPatch.context() as patched:
            writes = Stop(patched, stop).writes
            code = main([*base, command], transport=transport, now=now)
        requests = world.requested[seen:]
        digest = model._digest_of(root)
        out.trace.append(f"{model._iso(now)} {command} {code} {requests} {digest}")
        out.log.append(f"{model._iso(now)} {command} {code} stop={stop}")
        if code not in ((EXIT_INTERRUPTED,) if stop else (0, 1)):
            out.problems.append(f"{model._iso(now)} {command} 的結束碼是 {code}")
        return code, len(writes)

    def snapshot() -> None:
        shutil.rmtree(saved, ignore_errors=True)
        if root.is_dir():
            shutil.copytree(root, saved)

    def restore() -> None:
        shutil.rmtree(root, ignore_errors=True)
        if saved.is_dir():
            shutil.copytree(saved, root)

    life, alive = 0, False
    for (now, kind), with_digest in sorted(_runs(rng).items()):
        quiet = now.date() > QUIET
        if kind == "hourly":
            snapshot()
            kept = model._kept(root)
            code, _ = call("cve", now)
            if model._kept(root) == kept:
                restore()
        else:
            world.block_today = not quiet and rng.random() < 0.05
            stopped = not quiet and rng.random() < 0.15
            if stopped:
                snapshot()
            code, writes = call("cve", now)
            if stopped:
                restore()
                code, _ = call("cve", now, rng.randrange(1, writes + 1))
            world.block_today = False
            day = (now - timedelta(hours=14)).date().isoformat()
            world.epss = epss_csv({CID: (rng.choice([0.01, 0.01, 0.2]), 0.5)}, day)
            if call("epss", now)[0] != (1 if stopped else 0):
                out.problems.append(f"{model._iso(now)} cve 被中斷={stopped}，epss 的結束碼不對")
        if model._has_row(state) != alive:
            alive = not alive
            life += alive
        if kind == "hourly" or code != 0 or not with_digest:
            continue
        at = now + timedelta(minutes=45) if late_digest and rng.random() < 0.5 else now
        world.telegram_fail = not quiet and rng.random() < 0.05
        world.block_deltas = not quiet and rng.random() < 0.06
        if stale_digest and not quiet and rng.random() < 0.3:
            world.hide_recent = timedelta(hours=rng.choice([2, 5, 9]))
        failing = world.block_deltas or world.hide_recent
        sent = len(world.attempts)
        rows = [daily.new[CID] for daily in state.load_dailies().values() if CID in daily.new]
        before = rows[0].matched if rows else None
        code, _ = call("digest", at)
        cut = (now - model.LAG).replace(minute=0, second=0, microsecond=0)
        listed = model.read_lines(world.attempts[sent:])
        out.log.append(f"  列出 {listed}")
        out.digests.append(
            Digest(
                at,
                life,
                world.readable(CID, now, at),
                listed,
                at.astimezone(cfg.site.timezone).date(),
                code == 0 and not failing,
                [v for v in world.timeline[CID] if v.commit < cut],
                before,
            )
        )
        world.telegram_fail = world.block_deltas = False
        world.hide_recent = timedelta(0)
    turns, _ = notify.stack_turns(state, cfg, world.now.astimezone(cfg.site.timezone).date())
    if turns:
        out.problems.append(f"最後 4 天沒有失敗，還有輪到而沒比對的列：{sorted(turns)}")
    _check(out, life, cfg)
    return out


def _check(out: Result, life: int, cfg: Config) -> None:
    out.problems += model.repeated(list(out.digests), life)
    listed = False
    first = True
    for d in out.digests:
        if any(
            not any(v.listable and v.shown == line.score for v in d.readable) for line in d.listed
        ):
            out.problems.append(f"{model._iso(d.at)} 列出 {d.listed}，讀得到的版本不是這樣")
        listed = listed or bool(d.listed)
        oldest = d.today - timedelta(days=1 if first else 7)
        first = first and not d.ok
        versions = [*d.known, *d.readable]
        if not d.ok or not d.known or any(v.rejected or not v.products for v in versions):
            continue
        tz = cfg.site.timezone
        latest = d.known[-1]
        recent = latest.at.astimezone(tz).date() >= d.today - timedelta(days=7)
        reached = all((v.score or 0) >= FLOOR for v in (latest, *d.readable))
        raised = d.before is not None and d.before < FLOOR and recent and reached
        # 比對過而低於門檻或沒有分數的列，在回溯範圍內升到門檻以上：這次就以分數列出。
        if raised and all(line.score == UNSCORED for line in d.listed):
            out.problems.append(f"{model._iso(d.at)} 升到 {latest.score}，卻沒有列出")
        days = {v.published.astimezone(tz).date() for v in d.known if v.published}
        in_range = all(oldest <= day < d.today for day in days)
        if in_range and all(v.listable for v in versions) and not listed:
            out.problems.append(f"{model._iso(d.at)} 發布日 {days} 在回溯範圍內，卻從來沒有列出")


@pytest.mark.parametrize("seed", range(48))
def test_hit_is_listed_once_across_outages(tmp_path: Path, telegram: None, seed: int) -> None:
    result = simulate(seed, tmp_path)
    assert not result.problems, "\n".join([*result.problems, *result.log])


@pytest.mark.parametrize("seed", range(8))
def test_public_results_across_outages_do_not_depend_on_hits(
    tmp_path_factory: pytest.TempPathFactory, telegram: None, seed: int
) -> None:
    hit = simulate(seed, tmp_path_factory.mktemp("hit"))
    miss = simulate(seed, tmp_path_factory.mktemp("miss"), hits=False)
    assert hit.trace == miss.trace

"""daily 的流程：CVE delta、EPSS、每日摘要（含技術棧段落）。

時區是 Asia/Taipei。NOW 是台灣 11-26 06:30，摘要處理的「昨天」是 11-25，
涵蓋 UTC 11-24 16:00 到 11-25 16:00。
"""

from __future__ import annotations

import logging
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest

from starfault import cvelist
from starfault.epss import EpssData
from starfault.http import Http
from starfault.notify import Digest, _critical_pending, hold_critical, send_digest
from starfault.records import parse_record
from starfault.state import Daily, EpssMeta, State, Watch
from starfault.track import apply_epss
from starfault.view import Entry, Epss
from tests.builders import (
    FIXTURES,
    SITE_URL,
    config_text,
    cve,
    epss_csv,
    kev_feed,
    kev_item,
    make_config,
    waiting,
)
from tests.conftest import Run
from tests.fakes import FakeSources

# 前一次 hourly：只讀到 R1 還沒有分數的版本。
EARLY = datetime(2026, 11, 25, 1, 0, tzinfo=UTC)
NOW = datetime(2026, 11, 25, 22, 30, tzinfo=UTC)
NEXT_DAY = datetime(2026, 11, 26, 22, 30, tzinfo=UTC)
WATCHLIST = FIXTURES / "watchlist.toml"

N1 = cve(
    "CVE-2026-91001",
    published="2026-11-25T02:00:00Z",
    score=9.8,
    title="Pellmar CivicForms hard-coded credentials",
)
N2 = cve(
    "CVE-2026-91002",
    published="2026-11-25T03:00:00Z",
    score=6.0,
    title="Nimbra agent authentication bypass",
)
N3 = cve(
    "CVE-2026-91003",
    published="2026-11-25T04:00:00Z",
    score=7.5,
    title="Memory corruption in replication",
    vendor="Quillstore",
    product="Quillstore",
    versions=[{"version": "7.0", "lessThan": "7.2.4", "status": "affected"}],
)
N4 = cve(
    "CVE-2026-91004",
    published="2026-11-25T05:00:00Z",
    score=5.0,
    vendor="Quillstore",
    product="Quillstore",
)
N5 = cve(
    "CVE-2026-91005",
    published="2026-11-25T06:00:00Z",
    score=None,
    title="Network component validation bypass",
    vendor="Tidewater",
    product="HPS",
    versions=[
        {"version": "4.2.0", "status": "affected"},
        {"version": "5.1.1", "status": "affected"},
    ],
)
N6 = cve(
    "CVE-2026-91006",
    published="2026-11-25T07:00:00Z",
    score=9.0,
    title="Acme cache flaw",
    vendor="Acme",
    product="Quillstore",
)
R1_OLD = cve(
    "CVE-2026-91007",
    published="2026-11-24T20:00:00Z",
    score=None,
    title="Management plugin path traversal",
    vendor="Gullwing Networks",
    product="Gullwing Router",
)
R1 = cve(
    "CVE-2026-91007",
    published="2026-11-24T20:00:00Z",
    updated="2026-11-25T10:00:00Z",
    score=None,
    adp_score=9.1,
    title="Management plugin path traversal",
    vendor="Gullwing Networks",
    product="Gullwing Router",
)


NO_HITS = '[[product]]\nname = "Nothing"\nmatch = ["zzzz nothing"]\n'


@pytest.fixture(autouse=True)
def _send_all(workdir: Path) -> None:
    """這個檔案預設驗全發模式；訂閱模式的測試用 _subscribe 改設定。"""
    (workdir / "config.toml").write_text(config_text(subscribe=False), encoding="utf-8")


def _subscribe(workdir: Path) -> None:
    (workdir / "config.toml").write_text(config_text(subscribe=True), encoding="utf-8")


def _sources(fake: FakeSources) -> None:
    fake.eod[date(2026, 11, 24)] = [R1_OLD]
    fake.hourly[(date(2026, 11, 25), 0)] = [N1, N2, N3, N4, N5, N6]
    fake.hourly[(date(2026, 11, 25), 22)] = [N1, N2, N3, N4, N5, N6, R1]
    fake.eod[date(2026, 11, 25)] = [N1, N2, N3, N4, N5, N6, R1]
    fake.epss = epss_csv(
        {"CVE-2026-91002": (0.25, 0.97), "CVE-2026-91003": (0.004, 0.3)}, "2026-11-25"
    )
    for r in (N1, N2, N3, N4, N5, N6, R1):
        fake.records[r["cveMetadata"]["cveId"]] = r


def _daily(run: Run, now: datetime = NOW, **kw: Any) -> list[int]:
    if now == NOW:
        assert run("cve", now=EARLY, **kw) == 0
    return [
        run("cve", now=now, **kw),
        run("epss", now=now, **kw),
        run("digest", now=now, watchlist=WATCHLIST),
    ]


def test_cve_and_epss_update_state(run: Run, fake: FakeSources, workdir: Path) -> None:
    _sources(fake)
    # 第一次執行時從前一個 UTC 日的 end_of_day 開始讀。
    assert run("cve", now=EARLY) == 0
    assert run("cve", now=NOW) == 0
    state = State(workdir / "state")
    daily = state.load_daily(date(2026, 11, 25))
    assert set(daily.new) == {f"CVE-2026-9100{i}" for i in range(1, 8)}
    assert daily.new["CVE-2026-91007"].score == 9.1
    assert daily.rescored == {"CVE-2026-91007": (9.1, "critical")}
    # Critical 規則：發布 7 天內、CVSS ≥ 9。
    assert set(state.load_watch()) == {"CVE-2026-91001", "CVE-2026-91006", "CVE-2026-91007"}
    assert run("epss", now=NOW) == 0
    watch = state.load_watch()
    assert watch["CVE-2026-91002"].epss_cross == date(2026, 11, 25)
    assert state.load_daily(date(2026, 11, 25)).new["CVE-2026-91002"].cross == {
        "0.01": "2026-11-25",
        "0.05": "2026-11-25",
        "0.1": "2026-11-25",
        "0.2": "2026-11-25",
    }
    meta = state.load_epss_meta()
    assert meta is not None and meta.model == "v2026.06.15"


def test_digest_sections(run: Run, fake: FakeSources, telegram: None) -> None:
    _sources(fake)
    assert _daily(run) == [0, 0, 0]
    assert len(fake.sent) == 1
    msg = fake.sent[0]

    def link(cve_id: str) -> str:
        return f'<a href="{SITE_URL}#/cve/{cve_id}">{cve_id}</a>'

    assert msg.text.splitlines() == [
        "<b>starfault 每日摘要 2026-11-26</b>",
        "",
        "<b>你的技術棧（3）</b>",
        link("CVE-2026-91007") + "  Gullwing Router：Management plugin path traversal  9.1",
        "  受影響 &lt; 2.4.1・修補 2.4.1（分店路由器）",
        'CVE-2026-91003 <a href="https://www.cve.org/CVERecord?id=CVE-2026-91003">CVE.org</a>・'
        '<a href="https://nvd.nist.gov/vuln/detail/CVE-2026-91003">NVD</a>'
        "  Quillstore：Memory corruption in replication  7.5",
        "  受影響 7.0 – &lt; 7.2.4・修補 7.2.4（文件庫）",
        'CVE-2026-91005 <a href="https://www.cve.org/CVERecord?id=CVE-2026-91005">CVE.org</a>・'
        '<a href="https://nvd.nist.gov/vuln/detail/CVE-2026-91005">NVD</a>'
        "  Harbor Print：Network component validation bypass  未評分",
        "  受影響 4.2.0, 5.1.1・修補版本不明（辦公室印表機）",
        "",
        "<b>EPSS 跨過 10%（1）</b>",
        link("CVE-2026-91002") + "  Nimbra agent authentication bypass  25%",
        "",
        "<b>CVSS ≥ 9.0（3）</b>",
        link("CVE-2026-91001") + "  Pellmar CivicForms hard-coded credentials  9.8",
        link("CVE-2026-91007") + "  Management plugin path traversal  9.1",
        link("CVE-2026-91006") + "  Acme cache flaw  9.0",
    ]
    # 有技術棧段落時有通知音。
    assert msg.silent is False
    assert msg.buttons == [{"text": "今日", "url": SITE_URL}]


def test_subscribe_digest_lists_only_your_stack(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _subscribe(workdir)
    _sources(fake)
    assert _daily(run) == [0, 0, 0]
    lines = fake.sent[0].text.splitlines()
    assert lines[2] == "<b>你的技術棧（3）</b>"
    # 公開規則只列筆數；EPSS 跨過門檻的 Nimbra 沒有命中，不列出。
    assert lines[-1] == "公開規則：KEV 新增 0、EPSS 跨過 10% 1、Critical（CVSS ≥ 9.0）3"
    assert "Nimbra" not in fake.sent[0].text and "Pellmar" not in fake.sent[0].text
    assert fake.sent[0].silent is False
    # 公開規則的項目照樣標記，和全發模式一樣不會再出現。
    notified = State(workdir / "state").load_notified()
    assert notified.keys() == {f"CVE-2026-9100{i}" for i in (1, 2, 6, 7)}


def test_subscribe_digest_keeps_epss_crossings_that_hit(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """技術棧段落只看新 CVE；舊 CVE 跨過 EPSS 門檻且命中時，由 EPSS 段落列出。"""
    _subscribe(workdir)
    _sources(fake)
    fake.epss = epss_csv(
        {"CVE-2026-91002": (0.25, 0.97), "CVE-2026-91003": (0.3, 0.98)}, "2026-11-25"
    )
    _daily(run)
    text = fake.sent[0].text
    assert "<b>EPSS 跨過 10%，命中你的技術棧（1）</b>" in text
    assert "Memory corruption in replication  30%・命中：Quillstore" in text
    assert "EPSS 跨過 10% 2" in text.splitlines()[-1]


def test_subscribe_digest_without_hits_is_one_silent_line(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _subscribe(workdir)
    _sources(fake)
    (workdir / "nohits.toml").write_text(NO_HITS, encoding="utf-8")
    run("cve", now=EARLY)
    run("cve", now=NOW)
    run("epss", now=NOW)
    assert run("digest", now=NOW, watchlist=workdir / "nohits.toml") == 0
    assert fake.sent[0].text.splitlines() == [
        "<b>starfault 每日摘要 2026-11-26</b>",
        "",
        "公開規則：KEV 新增 0、EPSS 跨過 10% 1、Critical（CVSS ≥ 9.0）3",
    ]
    assert fake.sent[0].silent is True


def test_subscribe_summary_counts_each_kev_addition_once(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """技術棧段落讀取 delta 失敗，備援排程重新處理同一天：算過的 KEV 新增不再發一次。"""
    _subscribe(workdir)
    items = [
        kev_item(f"CVE-2026-9000{i}", added=f"2026-11-{d}") for i, d in ((1, 20), (2, 25), (3, 26))
    ]
    fake.records = {f"CVE-2026-9000{i}": cve(f"CVE-2026-9000{i}", score=8.6) for i in (1, 2, 3)}
    fake.kev = kev_feed(items[:1])
    assert run("kev", now=EARLY) == 0
    fake.kev = kev_feed(items[:2])
    assert [run(step, now=NOW, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
    fake.eod[date(2026, 11, 24)] = []
    # 有輪到比對的列，摘要才會重新讀取 delta。
    fake.hourly[(date(2026, 11, 25), 22)] = [N2]
    assert run("cve", now=NOW) == 0
    fake.status[cvelist.hourly_url(date(2026, 11, 25), 22)] = 403
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 1
    tail = "公開規則：KEV 新增 1、EPSS 跨過 10% 0、Critical（CVSS ≥ 9.0）0"
    assert [m.text.splitlines()[-1] for m in fake.sent] == [tail]
    state = State(workdir / "state")
    assert state.load_digest_day() is None and state.load_kev_counted() == NOW
    fake.status.clear()
    fake.hourly[(date(2026, 11, 26), 3)] = []
    assert [run(step, now=BACKUP, watchlist=WATCHLIST) for step in ("cve", "digest")] == [0, 0]
    assert state.load_digest_day() == date(2026, 11, 25) and len(fake.sent) == 1
    # 之後推播的照常計算。
    fake.kev = kev_feed(items)
    assert [run(step, now=NEXT_DAY, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
    fake.hourly[(date(2026, 11, 26), 22)] = []
    assert [run(step, now=NEXT_DAY, watchlist=WATCHLIST) for step in ("cve", "digest")] == [0, 0]
    assert [m.text.splitlines()[-1] for m in fake.sent] == [tail, tail]
    assert state.load_kev_counted() == NEXT_DAY


def test_kev_added_after_the_digest_of_its_day_is_counted_by_the_next(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """列入日是 25 日的項目在台灣 26 日 07:23 才偵測到，這時處理 25 日的摘要已經發出。"""
    _subscribe(workdir)
    items = [
        kev_item("CVE-2026-90001", added="2026-11-20"),
        kev_item("CVE-2026-90002", added="2026-11-25"),
    ]
    fake.records = {f"CVE-2026-9000{i}": cve(f"CVE-2026-9000{i}", score=8.6) for i in (1, 2)}
    fake.kev = kev_feed(items[:1])
    assert run("kev", now=EARLY) == 0
    fake.eod[date(2026, 11, 24)] = []
    fake.hourly[(date(2026, 11, 25), 22)] = []
    assert [run(step, now=NOW, watchlist=WATCHLIST) for step in ("cve", "digest")] == [0, 0]
    state = State(workdir / "state")
    assert state.load_kev_counted() == NOW and fake.sent == []
    fake.kev = kev_feed(items)
    late = datetime(2026, 11, 25, 23, 23, tzinfo=UTC)
    assert [run(step, now=late, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
    fake.eod[date(2026, 11, 25)] = []
    fake.hourly[(date(2026, 11, 26), 22)] = []
    assert [run(step, now=NEXT_DAY, watchlist=WATCHLIST) for step in ("cve", "digest")] == [0, 0]
    tail = "公開規則：KEV 新增 1、EPSS 跨過 10% 0、Critical（CVSS ≥ 9.0）0"
    assert [m.text.splitlines()[-1] for m in fake.sent] == [tail]
    # 算過了，後天不再算。
    later = datetime(2026, 11, 27, 22, 30, tzinfo=UTC)
    fake.hourly[(date(2026, 11, 27), 22)] = []
    assert [run(step, now=later, watchlist=WATCHLIST) for step in ("cve", "digest")] == [0, 0]
    assert len(fake.sent) == 1


def test_digest_day_and_counted_kev_additions_are_written_together(tmp_path: Path) -> None:
    """分兩次寫入時，中途停止會讓下一次重複計算 KEV 新增。"""
    writes: list[str] = []
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr("starfault.state.write_json", lambda path, obj: writes.append(path.name))
        digest = Digest(None, last_day=date(2026, 11, 25), kev_counted=NEXT_DAY)
        send_digest(State(tmp_path), digest, lambda message: None, now=NEXT_DAY)
    assert writes.count("digest.json") == 1


def test_backup_run_leaves_kev_additions_for_the_next_summary(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """備援排程只補發晚到的技術棧命中：主排程之後推播的 KEV 新增留到隔天的摘要再算。"""
    _subscribe(workdir)
    items = [kev_item("CVE-2026-90001", added="2026-11-20"), kev_item("CVE-2026-90002")]
    fake.records = {f"CVE-2026-9000{i}": cve(f"CVE-2026-9000{i}", score=8.6) for i in (1, 2)}
    fake.kev = kev_feed(items[:1])
    assert run("kev", now=EARLY) == 0
    fake.eod[date(2026, 11, 24)] = []
    fake.hourly[(date(2026, 11, 25), 22)] = []
    assert [run(step, now=NOW, watchlist=WATCHLIST) for step in ("cve", "digest")] == [0, 0]
    fake.kev = kev_feed(items)
    late = datetime(2026, 11, 25, 23, 23, tzinfo=UTC)
    assert [run(step, now=late, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
    # 晚到的 CVE 沒有命中清單：備援排程處理它，不發訊息。
    fake.eod[date(2026, 11, 25)] = [cve("CVE-2026-91302", published="2026-11-25T15:00:00Z")]
    fake.hourly[(date(2026, 11, 26), 3)] = []
    assert [run(step, now=BACKUP, watchlist=WATCHLIST) for step in ("cve", "digest")] == [0, 0]
    state = State(workdir / "state")
    assert fake.sent == [] and state.load_kev_counted() == NOW
    assert waiting(workdir, BACKUP) == set()
    fake.hourly[(date(2026, 11, 26), 22)] = []
    assert [run(step, now=NEXT_DAY, watchlist=WATCHLIST) for step in ("cve", "digest")] == [0, 0]
    tail = "公開規則：KEV 新增 1、EPSS 跨過 10% 0、Critical（CVSS ≥ 9.0）0"
    assert [m.text.splitlines()[-1] for m in fake.sent] == [tail]


def test_subscribe_failed_send_still_records(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """訂閱模式的摘要只給自己看：失敗時照常寫入、結束碼 0，否則公開輸出會透露有沒有命中。"""
    _subscribe(workdir)
    _sources(fake)
    run("cve", now=EARLY)
    run("cve", now=NOW)
    run("epss", now=NOW)
    fake.telegram_fail = True
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 0
    state = State(workdir / "state")
    assert state.load_digest_day() == date(2026, 11, 25)
    assert "CVE-2026-91001" in state.load_notified()


def test_digest_is_sent_once_a_day(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """備援排程在同一天再跑一次：之後才符合 Critical 規則的 CVE 留到隔天的摘要。"""
    _sources(fake)
    _daily(run)
    late = cve("CVE-2026-91190", published="2026-11-25T23:00:00Z", score=9.9)
    fake.hourly[(date(2026, 11, 26), 3)] = [late]
    backup = datetime(2026, 11, 26, 3, 47, tzinfo=UTC)
    assert run("cve", now=backup) == 0
    assert run("digest", now=backup, watchlist=WATCHLIST) == 0
    assert len(fake.sent) == 1
    assert run("digest", now=NEXT_DAY, watchlist=WATCHLIST) == 0
    assert "CVE-2026-91190" in fake.sent[1].text


def test_rerun_does_not_resend(run: Run, fake: FakeSources, telegram: None) -> None:
    _sources(fake)
    _daily(run)
    assert _daily(run) == [0, 0, 0]
    assert len(fake.sent) == 1


def test_digest_without_stack_is_silent(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _sources(fake)
    run("cve", now=EARLY)
    run("cve", now=NOW)
    run("epss", now=NOW)
    assert run("digest", now=NOW, watchlist=workdir / "none.toml") == 0
    assert fake.sent[0].silent is True
    assert "你的技術棧" not in fake.sent[0].text


def test_missed_day_is_caught_up_once(
    run: Run, fake: FakeSources, workdir: Path, monkeypatch: pytest.MonkeyPatch, telegram: None
) -> None:
    _sources(fake)
    assert _daily(run) == [0, 0, 0]
    assert len(fake.sent) == 1
    # 11-26 發布的新 CVE；11-27 早上的執行沒有設定 Telegram，摘要略過、進度不前進。
    n7 = cve(
        "CVE-2026-91008",
        published="2026-11-26T03:00:00Z",
        score=8.0,
        title="Quillstore scripting sandbox escape",
        vendor="Quillstore",
        product="Quillstore",
    )
    fake.hourly[(NEXT_DAY.date(), 22)] = [n7]
    fake.eod[NEXT_DAY.date()] = [n7]
    fake.epss = epss_csv({"CVE-2026-91002": (0.25, 0.97)}, "2026-11-26")
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN")
    assert _daily(run, NEXT_DAY) == [0, 0, 0]
    assert len(fake.sent) == 1
    assert State(workdir / "state").load_digest_day() == date(2026, 11, 25)
    # 11-28 早上補上 11-26 與 11-27，已發過的 11-25 不再出現。
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "t")
    third = datetime(2026, 11, 27, 22, 30, tzinfo=UTC)
    fake.hourly[(third.date(), 22)] = []
    fake.epss = epss_csv({"CVE-2026-91002": (0.25, 0.97)}, "2026-11-27")
    assert _daily(run, third) == [0, 0, 0]
    text = fake.sent[1].text
    assert "<b>你的技術棧（1）</b>" in text and "CVE-2026-91008" in text
    assert "CVE-2026-91003" not in text
    assert State(workdir / "state").load_digest_day() == date(2026, 11, 27)
    assert _daily(run, third) == [0, 0, 0]
    assert len(fake.sent) == 2


def test_epss_drop_and_recross_is_not_resent(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _sources(fake)
    _daily(run)
    later = [
        (NEXT_DAY, "2026-11-26", 0.05),
        (datetime(2026, 11, 27, 22, 30, tzinfo=UTC), "2026-11-27", 0.30),
    ]
    for now, day, score in later:
        fake.hourly[(now.date(), 22)] = []
        fake.epss = epss_csv({"CVE-2026-91002": (score, 0.9)}, day)
        assert _daily(run, now) == [0, 0, 0]
    # 跌回再跨過不算新的跨過：之後兩天都沒有內容，不發摘要。
    assert len(fake.sent) == 1
    assert State(workdir / "state").load_watch()["CVE-2026-91002"].epss_cross == date(2026, 11, 25)


def test_critical_rule_stops_once_epss_exists(run: Run, fake: FakeSources, telegram: None) -> None:
    _sources(fake)
    fake.epss = epss_csv({"CVE-2026-91001": (0.002, 0.1)}, "2026-11-25")
    _daily(run)
    assert "CVE-2026-91001" not in fake.sent[0].text


@pytest.mark.parametrize("reason", ["send fails", "cve fails", "epss fails", "cve stopped"])
def test_critical_cve_is_sent_by_a_late_digest_after_it_gets_epss(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, reason: str
) -> None:
    """25 日的摘要沒有發成功；26 日補發時，這筆 Critical 已經有 EPSS。"""
    cve_id = "CVE-2026-91100"
    fake.hourly[(date(2026, 11, 25), 22)] = [
        cve(cve_id, published="2026-11-25T10:00:00Z", score=9.8)
    ]
    fake.eod[date(2026, 11, 24)] = []
    fake.epss = epss_csv({"CVE-2020-90001": (0.5, 0.9)}, "2026-11-25")
    if reason == "cve fails":
        # workflow 在 cve 失敗時略過 digest。
        fake.status[cvelist.eod_url(date(2026, 11, 24))] = 403
        assert [run(step, now=NOW) for step in ("cve", "epss")] == [1, 0]
    elif reason == "epss fails":
        fake.telegram_fail = True
        fake.epss = None
        assert [run(step, now=NOW) for step in ("cve", "epss", "digest")] == [0, 1, 1]
    elif reason == "cve stopped":
        # 先前的 hourly 讀到這筆之後，daily 的 cve 中途停止：epss 不比對，workflow 略過 digest。
        assert run("cve", now=NOW) == 0
        State(workdir / "state").begin_cve()
        assert run("epss", now=NOW) == 1
    else:
        fake.telegram_fail = True
        assert [run(step, now=NOW) for step in ("cve", "epss", "digest")] == [0, 0, 1]
    state = State(workdir / "state")
    # 還沒有比對過 EPSS 時記當天的日期。
    held = date(2026, 11, 26 if reason in ("epss fails", "cve stopped") else 25)
    assert state.load_watch()[cve_id].no_epss == held
    assert state.load_notified() == {}
    fake.status.clear()
    fake.telegram_fail = False
    fake.hourly[(date(2026, 11, 26), 22)] = []
    fake.epss = epss_csv({cve_id: (0.002, 0.4)}, "2026-11-26")
    assert [run(step, now=NEXT_DAY) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    assert [cve_id in m.text for m in fake.sent] == [True]
    assert state.load_watch()[cve_id].no_epss == held
    later = datetime(2026, 11, 27, 22, 30, tzinfo=UTC)
    fake.hourly[(date(2026, 11, 27), 22)] = []
    assert [run(step, now=later) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    assert len(fake.sent) == 1


@pytest.mark.parametrize("backup_runs", [False, True], ids=["no-backup", "backup"])
def test_backup_run_does_not_change_which_criticals_are_sent(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, backup_runs: bool
) -> None:
    """一筆在主排程之後、備援排程之前發布，另一筆在備援排程之後發布。

    備援排程讀到的 EPSS 檔還是前一天的，裡面沒有第一筆。隔天主排程時兩筆都有 EPSS 了：
    備援排程有沒有執行，兩筆都不以 Critical 規則推播。
    """
    first, second = "CVE-2026-91101", "CVE-2026-91102"
    fake.eod[date(2026, 11, 24)] = []
    fake.hourly[(date(2026, 11, 25), 22)] = []
    fake.epss = epss_csv({"CVE-2020-90001": (0.5, 0.9)}, "2026-11-25")
    assert [run(step, now=NOW) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    state = State(workdir / "state")
    assert state.load_digest_day() == date(2026, 11, 25)
    fake.eod[date(2026, 11, 25)] = [cve(first, published="2026-11-25T23:30:00Z", score=9.8)]
    fake.hourly[(date(2026, 11, 26), 3)] = []
    if backup_runs:
        backup = datetime(2026, 11, 26, 3, 47, tzinfo=UTC)
        assert [run(step, now=backup) for step in ("cve", "epss", "digest")] == [0, 0, 0]
        assert state.load_watch()[first].no_epss is None
    later = cve(second, published="2026-11-26T05:00:00Z", score=9.8)
    fake.hourly[(date(2026, 11, 26), 22)] = fake.eod[date(2026, 11, 26)] = [later]
    fake.epss = epss_csv({first: (0.002, 0.4), second: (0.002, 0.4)}, "2026-11-26")
    assert [run(step, now=NEXT_DAY) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    watch = state.load_watch()
    assert watch[first].critical and watch[second].critical
    assert fake.sent == [] and state.load_notified() == {}


def test_critical_cve_below_the_threshold_is_not_held_for_a_late_digest(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """符合過 Critical 的 CVE 在摘要之前降到 5.0，這時還沒有 EPSS；隔天升回 9.9 時已經有了。

    摘要那次不會推播它，所以不算「摘要要推播而還沒有 EPSS」。
    """
    cve_id = "CVE-2026-91100"
    published = "2026-11-25T10:00:00Z"
    fake.eod[date(2026, 11, 24)] = []
    fake.hourly[(date(2026, 11, 25), 12)] = [cve(cve_id, published=published, score=9.8)]
    assert run("cve", now=datetime(2026, 11, 25, 12, 30, tzinfo=UTC)) == 0
    lowered = cve(cve_id, published=published, updated="2026-11-25T20:00:00Z", score=5.0)
    fake.hourly[(date(2026, 11, 25), 22)] = fake.eod[date(2026, 11, 25)] = [lowered]
    fake.epss = epss_csv({"CVE-2020-90001": (0.5, 0.9)}, "2026-11-25")
    assert [run(step, now=NOW) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    state = State(workdir / "state")
    w = state.load_watch()[cve_id]
    assert w.critical and w.no_epss is None
    raised = cve(cve_id, published=published, updated="2026-11-26T10:00:00Z", score=9.9)
    fake.hourly[(date(2026, 11, 26), 22)] = [raised]
    fake.epss = epss_csv({cve_id: (0.002, 0.4)}, "2026-11-26")
    assert [run(step, now=NEXT_DAY) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    assert fake.sent == []


def test_only_criticals_without_epss_are_held(tmp_path: Path) -> None:
    """發布 7 天以上才達到門檻的 Critical 不看 EPSS：摘要會推播它，但它有 EPSS，不記 no_epss。"""
    state = State(tmp_path)
    late = Watch(
        parse_record(cve("CVE-2026-91001", published="2026-11-10T02:00:00Z", score=9.8)),
        cvss_cross=date(2026, 11, 24),
        critical=date(2026, 11, 24),
    )
    fresh = Watch(
        parse_record(cve("CVE-2026-91002", published="2026-11-25T02:00:00Z", score=9.8)),
        critical=date(2026, 11, 25),
    )
    for w in (late, fresh):
        state.save_watch(w)
    epss_date = date(2026, 11, 25)
    state.save_epss_day(epss_date, {late.id: (0.002, 0.4)})
    state.save_epss_meta(EpssMeta(epss_date, "v2025.03.14", "2026-11-25T00:00:00+0000"))
    hold_critical(state, make_config(), epss_date, now=NOW)
    watch = state.load_watch()
    assert (watch[late.id].no_epss, watch[fresh.id].no_epss) == (None, epss_date)


def test_critical_cve_keeps_the_first_date_it_had_no_epss(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    cve_id = "CVE-2026-91100"
    fake.hourly[(date(2026, 11, 25), 22)] = [
        cve(cve_id, published="2026-11-25T10:00:00Z", score=9.8)
    ]
    fake.eod[date(2026, 11, 24)] = []
    assert run("cve", now=NOW) == 0
    for day, now in ((25, NOW), (26, NEXT_DAY)):
        fake.epss = epss_csv({"CVE-2020-90001": (0.5, 0.9)}, f"2026-11-{day}")
        assert run("epss", now=now) == 0
    assert State(workdir / "state").load_watch()[cve_id].no_epss == date(2026, 11, 25)


def test_critical_cve_with_epss_when_first_compared_is_not_marked(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    _sources(fake)
    scores = {"CVE-2026-91001": (0.002, 0.1), "CVE-2026-91002": (0.25, 0.97)}
    fake.epss = epss_csv(scores, "2026-11-25")
    _daily(run)
    # 因 EPSS 加入關注清單、不符合 Critical 的 CVE，之後沒有分數時也不記。
    fake.epss = epss_csv({"CVE-2026-91001": (0.002, 0.1)}, "2026-11-26")
    assert run("epss", now=NEXT_DAY) == 0
    watch = State(workdir / "state").load_watch()
    assert watch["CVE-2026-91001"].critical and watch["CVE-2026-91001"].no_epss is None
    assert watch["CVE-2026-91002"].critical is None and watch["CVE-2026-91002"].no_epss is None


@pytest.mark.parametrize(
    ("no_epss", "notified", "sent"),
    [
        (None, {}, False),
        (date(2026, 11, 25), {}, True),
        (date(2026, 11, 25), {"critical": "2026-11-26T22:00:00Z"}, False),
    ],
)
def test_critical_without_epss_when_first_compared_stays_pending(
    no_epss: date | None, notified: dict[str, str], sent: bool
) -> None:
    w = Watch(parse_record(cve("CVE-2026-91001", score=9.8)), no_epss=no_epss)
    e = Entry(w.id, w.record, None, w, date(2026, 11, 25), Epss(0.002, 0.1, date(2026, 11, 26)))
    assert _critical_pending(e, notified) is sent


@pytest.mark.parametrize(
    ("cross_day", "notified", "sent"),
    [
        (None, {}, False),
        (date(2026, 11, 25), {}, False),
        (date(2026, 11, 26), {}, True),
        (date(2026, 11, 26), {"epss": "2026-11-26T22:00:00Z"}, False),
        (date(2026, 11, 26), {"critical": "2026-11-26T22:00:00Z"}, False),
    ],
)
def test_late_critical_ignores_epss(
    cross_day: date | None, notified: dict[str, str], sent: bool
) -> None:
    """發布 7 天以上才達到門檻的不看 EPSS；未滿 7 天的照舊。"""
    pub = date(2026, 11, 19)
    w = Watch(parse_record(cve("CVE-2026-91001", score=9.8)), cvss_cross=cross_day)
    e = Entry(w.id, w.record, None, w, pub, Epss(0.002, 0.1, date(2026, 11, 26)))
    assert _critical_pending(e, notified) is sent


def test_failed_send_writes_nothing(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _sources(fake)
    run("cve", now=EARLY)
    run("cve", now=NOW)
    run("epss", now=NOW)
    state = State(workdir / "state")
    # 發送當下還沒有寫入：job 在發送途中被終止時，下次整份重發。
    at_send: list[object] = []
    fake.on_telegram = lambda: at_send.append((state.load_notified(), state.load_digest_day()))
    fake.telegram_fail = True
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 1
    assert state.load_notified() == {} and state.load_digest_day() is None
    fake.telegram_fail = False
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 0
    assert "你的技術棧（3）" in fake.sent[0].text
    assert at_send and all(a == ({}, None) for a in at_send)
    assert state.load_digest_day() == date(2026, 11, 25)


def test_stack_records_failure_still_sends_public_sections(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    from starfault import cvelist

    _sources(fake)
    run("cve", now=EARLY)
    run("cve", now=NOW)
    run("epss", now=NOW)
    fake.status[cvelist.eod_url(date(2026, 11, 24))] = 500
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 1
    text = fake.sent[0].text
    assert "<b>EPSS 跨過 10%（1）</b>" in text and "你的技術棧" not in text
    state = State(workdir / "state")
    assert state.load_digest_day() is None
    assert "epss" in state.load_notified()["CVE-2026-91002"]
    # 下一次重新處理技術棧段落，已發送的段落不重發。
    fake.status.clear()
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 0
    assert "你的技術棧（3）" in fake.sent[1].text and "EPSS" not in fake.sent[1].text
    assert state.load_digest_day() == date(2026, 11, 25)


def test_thresholds_in_digest_follow_config(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    (workdir / "config.toml").write_text(
        config_text(thresholds__epss=0.2, thresholds__cvss=9.5, subscribe=False)
    )
    _sources(fake)
    _daily(run)
    text = fake.sent[0].text
    assert "<b>EPSS 跨過 20%（1）</b>" in text
    assert "<b>CVSS ≥ 9.5（1）</b>" in text


def test_empty_digest_is_not_sent_but_progress_moves(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    fake.eod[date(2026, 11, 24)] = []
    fake.epss = epss_csv({"CVE-2026-99999": (0.5, 0.99)}, "2026-11-25")
    assert _daily(run) == [0, 0, 0]
    assert fake.sent == []
    assert State(workdir / "state").load_digest_day() == date(2026, 11, 25)


def test_stale_epss_is_noted(run: Run, fake: FakeSources, telegram: None) -> None:
    _sources(fake)
    fake.epss = epss_csv({"CVE-2026-91002": (0.25, 0.97)}, "2026-11-23")
    _daily(run)
    assert fake.sent[0].text.splitlines()[-1] == "EPSS 資料日期 2026-11-23，還沒有更新的分數。"


def test_epss_failure_fails_and_marks_source(run: Run, fake: FakeSources, workdir: Path) -> None:
    fake.epss = b"broken"
    assert run("epss", now=NOW) == 1
    assert State(workdir / "state").load_sources()["epss"]["ok"] is False


def test_epss_missing_ids_preserve_previous_scores(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    state = State(workdir / "state")
    previous = EpssMeta(date(2026, 11, 24), "v1", "2026-11-24")
    scores = {"CVE-2026-91002": (0.25, 0.97)}
    state.save_epss_meta(previous)
    state.save_epss_day(previous.date, scores)
    fake.epss = epss_csv({"": (0.7, 0.8)}, "2026-11-25")
    assert run("epss", now=NOW) == 1
    assert state.load_sources()["epss"]["ok"] is False
    assert state.load_epss_meta() == previous
    assert state.epss_days() == [previous.date]
    assert state.load_epss_day(previous.date) == scores


def test_cve_failure_fails_and_marks_source(run: Run, fake: FakeSources, workdir: Path) -> None:
    from starfault import cvelist

    fake.status[cvelist.eod_url(date(2026, 11, 24))] = 500
    assert run("cve", now=NOW) == 1
    assert State(workdir / "state").load_sources()["cve"]["ok"] is False


def test_english_digest(run: Run, fake: FakeSources, workdir: Path, telegram: None) -> None:
    (workdir / "config.toml").write_text(config_text(locale="en", target=""))
    _sources(fake)
    _daily(run)
    lines = fake.sent[0].text.splitlines()
    assert lines[0] == "<b>starfault daily digest 2026-11-26</b>"
    assert "<b>Your stack (3)</b>" in lines
    assert "  affected 4.2.0, 5.1.1 · fixed version unknown (辦公室印表機)" in lines


@pytest.mark.parametrize("days", ["0", "91", "-1"])
def test_backfill_days_out_of_range(run: Run, days: str) -> None:
    assert run("cve", "--backfill-days", days, now=NOW) == 2


def test_backfill_reads_past_days(run: Run, fake: FakeSources, workdir: Path) -> None:
    fake.eod[date(2026, 11, 22)] = [cve("CVE-2026-91100", published="2026-11-22T20:00:00Z")]
    fake.eod[date(2026, 11, 23)] = []
    fake.eod[date(2026, 11, 24)] = []
    assert run("cve", "--backfill-days", "3", now=NOW) == 0
    state = State(workdir / "state")
    # 第一個讀取的 UTC 日之後才是完整的日子；台灣 11-23 04:00 屬於 11-23。
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 23))
    assert "CVE-2026-91100" in state.load_daily(date(2026, 11, 23)).new


def test_backfill_never_moves_since_later(run: Run, fake: FakeSources, workdir: Path) -> None:
    for d in range(18, 25):
        fake.eod[date(2026, 11, d)] = []
    state = State(workdir / "state")
    assert run("cve", "--backfill-days", "7", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 19))
    assert run("cve", "--backfill-days", "1", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 19))


def test_backfill_also_reads_days_not_yet_processed(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    for d in range(21, 25):
        fake.eod[date(2026, 11, d)] = []
    missed = cve("CVE-2026-91100", published="2026-11-23T02:00:00Z", score=9.8)
    fake.eod[date(2026, 11, 23)] = [missed]
    state = State(workdir / "state")
    assert run("cve", now=datetime(2026, 11, 22, 22, 30, tzinfo=UTC)) == 0
    assert state.load_cvelist() == (date(2026, 11, 21), date(2026, 11, 22))
    assert run("cve", "--backfill-days", "1", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 22))
    assert "CVE-2026-91100" in state.load_watch()


def test_backfill_without_the_first_day_keeps_since(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    fake.eod[date(2026, 11, 24)] = []
    state = State(workdir / "state")
    assert run("cve", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 25))
    assert run("cve", "--backfill-days", "3", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 25))
    assert "backfill 沒有讀到 2026-11-22 的 end_of_day" in caplog.text


@pytest.mark.parametrize(("status", "code"), [(404, 0), (403, 1)])
def test_interrupted_backfill_keeps_since_until_it_is_contiguous(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    caplog: pytest.LogCaptureFixture,
    status: int,
    code: int,
) -> None:
    from starfault import cvelist

    for d in range(20, 25):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[date(2026, 11, 23)] = [
        cve("CVE-2026-91100", published="2026-11-23T02:00:00Z", score=9.8)
    ]
    state = State(workdir / "state")
    assert run("cve", now=NOW) == 0
    blocked = cvelist.eod_url(date(2026, 11, 22))
    fake.status[blocked] = status
    assert run("cve", "--backfill-days", "5", now=NOW) == code
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 25))
    assert "backfill 沒有讀到 2026-11-22 的 end_of_day" in caplog.text
    del fake.status[blocked]
    assert run("cve", "--backfill-days", "5", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 21))
    assert "CVE-2026-91100" in state.load_watch()


@pytest.mark.parametrize(("status", "code"), [(404, 0), (403, 1)])
def test_backfill_requires_the_entire_local_day_before_since(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    caplog: pytest.LogCaptureFixture,
    status: int,
    code: int,
) -> None:
    from starfault import cvelist

    day = date(2026, 11, 24)
    for d in range(20, 26):
        fake.eod[date(2026, 11, d)] = []
    # 台灣 11-24 的兩筆 CVE 分屬不同 UTC 日。
    fake.eod[date(2026, 11, 23)] = [cve("CVE-2026-91101", published="2026-11-23T18:00:00Z")]
    fake.eod[day] = [cve("CVE-2026-91102", published="2026-11-24T02:00:00Z")]
    state = State(workdir / "state")
    assert run("cve", now=NOW) == 0
    assert not state.load_daily(day).new

    blocked = cvelist.eod_url(day)
    fake.status[blocked] = status
    assert run("cve", "--backfill-days", "5", now=NOW) == code
    assert state.load_cvelist() == (day, date(2026, 11, 25))
    assert not state.load_daily(day).new
    assert "請從 2026-11-20 重新補讀" in caplog.text

    del fake.status[blocked]
    assert run("cve", now=NEXT_DAY) == 0
    assert state.load_cvelist() == (date(2026, 11, 25), date(2026, 11, 25))
    assert not state.load_daily(day).new
    assert run("cve", "--backfill-days", "6", now=NEXT_DAY) == 0
    assert state.load_cvelist() == (date(2026, 11, 25), date(2026, 11, 21))
    assert set(state.load_daily(day).new) == {"CVE-2026-91101", "CVE-2026-91102"}


@pytest.mark.parametrize(("timezone", "published_day"), [("UTC", 25), ("America/New_York", 24)])
def test_backfill_uses_site_midnight_to_join_existing_days(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    timezone: str,
    published_day: int,
) -> None:
    (workdir / "config.toml").write_text(config_text(timezone=timezone), encoding="utf-8")
    for d in range(20, 25):
        fake.eod[date(2026, 11, d)] = []
    state = State(workdir / "state")
    assert run("cve", now=NOW) == 0
    # UTC 11-25 的每日檔尚未發布，由下次執行補讀。紐約 11-24 的最後五小時在這個檔案裡。
    assert run("cve", "--backfill-days", "6", now=NEXT_DAY) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 21))

    fake.eod[date(2026, 11, 25)] = [cve("CVE-2026-91103", published="2026-11-25T04:00:00Z")]
    assert run("cve", now=NEXT_DAY) == 0
    assert state.load_cvelist() == (date(2026, 11, 25), date(2026, 11, 21))
    assert "CVE-2026-91103" in state.load_daily(date(2026, 11, published_day)).new


def test_backfill_in_western_timezone_requires_processed_utc_yesterday(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    from starfault import cvelist

    (workdir / "config.toml").write_text(config_text(timezone="America/New_York"), encoding="utf-8")
    for d in range(20, 26):
        fake.eod[date(2026, 11, d)] = []
    state = State(workdir / "state")
    assert run("cve", now=NOW) == 0
    assert run("cve", now=NEXT_DAY) == 0
    # eod_through 已到 11-25，下次執行不會再讀。紐約 11-24 的最後五小時在這個檔案裡。
    fake.status[cvelist.eod_url(date(2026, 11, 25))] = 404
    assert run("cve", "--backfill-days", "6", now=NEXT_DAY) == 0
    assert state.load_cvelist() == (date(2026, 11, 25), date(2026, 11, 25))


def test_first_backfill_before_yesterdays_file_is_published(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    for d in range(18, 24):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[date(2026, 11, 20)] = [cve("CVE-2026-91100", published="2026-11-20T02:00:00Z")]
    state = State(workdir / "state")
    assert run("cve", "--backfill-days", "7", now=EARLY) == 0
    assert state.load_cvelist() == (date(2026, 11, 23), date(2026, 11, 19))
    assert "CVE-2026-91100" in state.load_daily(date(2026, 11, 20)).new
    assert "重新補讀" not in caplog.text
    fake.eod[date(2026, 11, 24)] = [cve("CVE-2026-91101", published="2026-11-24T02:00:00Z")]
    assert run("cve", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 19))
    assert "CVE-2026-91101" in state.load_daily(date(2026, 11, 24)).new


def test_backfill_applies_the_hourly_read_in_place_of_yesterday_again(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """昨天的 end_of_day 還沒發布：since 往前移時，先前從 hourly 讀到的 CVE 也要補上列。"""
    from starfault import cvelist

    for d in range(20, 24):
        fake.eod[date(2026, 11, d)] = []
    fake.hourly[(date(2026, 11, 24), 23)] = [
        cve("CVE-2026-91100", published="2026-11-24T10:00:00Z")
    ]
    state = State(workdir / "state")
    assert run("cve", now=EARLY) == 0
    assert state.load_cvelist() == (date(2026, 11, 23), date(2026, 11, 25))
    assert not state.load_daily(date(2026, 11, 24)).new
    fake.requested.clear()
    assert run("cve", "--backfill-days", "5", now=EARLY) == 0
    assert cvelist.hourly_url(date(2026, 11, 24), 23) in fake.requested
    assert state.load_cvelist() == (date(2026, 11, 23), date(2026, 11, 21))
    assert "CVE-2026-91100" in state.load_daily(date(2026, 11, 24)).new


def test_backfill_keeps_since_until_every_day_read_before_is_read_again(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """since 之前發布的 CVE 最新的版本在 22 日的檔案裡，重讀不到時不能只照 19 日的舊版本補列。"""
    from starfault import cvelist

    cve_id, published = "CVE-2026-91100", "2026-11-19T20:00:00Z"
    for d in range(18, 23):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[date(2026, 11, 19)] = [cve(cve_id, published=published, score=5.0)]
    fake.eod[date(2026, 11, 22)] = [
        cve(cve_id, published=published, updated="2026-11-22T05:00:00Z", score=7.0)
    ]
    # 21 日還沒讀到，所以留著 22 日讀過的版本。
    fake.status[cvelist.eod_url(date(2026, 11, 21))] = 404
    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 20), date(2026, 11, 21))
    now = datetime(2026, 11, 23, 22, 30, tzinfo=UTC)
    assert run("cve", now=now) == 0
    assert state.load_missing_eod() == {date(2026, 11, 21)}

    fake.status[cvelist.eod_url(date(2026, 11, 22))] = 404
    assert run("cve", "--backfill-days", "5", now=now) == 0
    assert state.load_cvelist() == (date(2026, 11, 22), date(2026, 11, 21))
    assert "請從 2026-11-18 重新補讀" in caplog.text

    del fake.status[cvelist.eod_url(date(2026, 11, 22))]
    assert run("cve", "--backfill-days", "5", now=now) == 0
    assert state.load_cvelist() == (date(2026, 11, 22), date(2026, 11, 19))
    assert state.load_daily(date(2026, 11, 20)).new[cve_id].score == 7.0


def test_backfill_reads_the_hourly_of_an_old_unread_day_again(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """13 日一直沒有 end_of_day，只讀過 22 時的 hourly，裡面有 since 之前發布的 CVE。"""
    from starfault import cvelist

    cve_id, published = "CVE-2026-91100", "2026-11-09T20:00:00Z"
    for d in range(8, 25):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[date(2026, 11, 9)] = [cve(cve_id, published=published, score=5.0)]
    fake.hourly[(date(2026, 11, 13), 22)] = [
        cve(cve_id, published=published, updated="2026-11-13T05:00:00Z", score=7.0)
    ]
    fake.status[cvelist.eod_url(date(2026, 11, 13))] = 404
    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 12), date(2026, 11, 11))
    assert run("cve", now=datetime(2026, 11, 14, 22, 30, tzinfo=UTC)) == 0
    assert state.load_hours() == {date(2026, 11, 13): 22}
    fake.requested.clear()
    for _ in range(2):
        assert run("cve", now=NOW) == 0
    assert state.load_missing_eod() == {date(2026, 11, 13)}
    # 讀過 22 時的 hourly，只再找 23 時的；第一次執行先讀較新的 7 天。
    assert [u for u in fake.requested if "11-13_delta_CVEs_at_2" in u] == [
        cvelist.hourly_url(date(2026, 11, 13), 23)
    ]
    assert state.daily_days() == []

    assert run("cve", "--backfill-days", "17", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 9))
    assert state.load_daily(date(2026, 11, 10)).new[cve_id].score == 7.0


def test_interrupted_backfill_after_since_warns(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from starfault import cvelist

    for d in range(10, 25):
        fake.eod[date(2026, 11, d)] = []
    fake.status[cvelist.eod_url(date(2026, 11, 12))] = 404
    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 24), date(2026, 11, 1))
    assert run("cve", "--backfill-days", "15", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 1))
    assert "backfill 沒有讀到 2026-11-12 的 end_of_day" in caplog.text
    assert "請從 2026-11-10 重新補讀" in caplog.text


def _versions(cve_id: str, day: str, *updates: tuple[str, float]) -> list[dict[str, Any]]:
    """同一筆 CVE 的各個版本：(dateUpdated, 分數)。"""
    return [cve(cve_id, published=f"{day}T02:00:00Z", updated=u, score=s) for u, s in updates]


@pytest.mark.parametrize(("status", "code"), [(404, 0), (403, 1)])
@pytest.mark.parametrize(("old", "new"), [(5.0, 9.8), (9.8, 5.0)])
def test_interrupted_reread_keeps_newer_scores(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    old: float,
    new: float,
    status: int,
    code: int,
) -> None:
    from starfault import cvelist

    cve_id, day = "CVE-2026-91100", date(2026, 11, 23)
    v1, v2 = _versions(
        cve_id, "2026-11-23", ("2026-11-23T02:00:00Z", old), ("2026-11-24T02:00:00Z", new)
    )
    for d in range(20, 26):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[day] = [v1]
    fake.eod[date(2026, 11, 24)] = [v2]
    state = State(workdir / "state")
    assert run("cve", "--backfill-days", "5", now=NOW) == 0
    watch = state.load_watch()

    blocked = cvelist.eod_url(date(2026, 11, 24))
    fake.status[blocked] = status
    assert run("cve", "--backfill-days", "5", now=NOW) == code
    assert state.load_daily(day).new[cve_id].score == new
    assert state.load_watch() == watch

    del fake.status[blocked]
    assert run("cve", now=NEXT_DAY) == 0
    assert state.load_daily(day).new[cve_id].score == new
    assert run("digest", now=NEXT_DAY) == 0
    assert any(cve_id in m.text for m in fake.sent) == (new >= 9.0)


@pytest.mark.parametrize(("status", "code"), [(404, 0), (403, 1)])
def test_interrupted_reread_keeps_rows_without_a_version(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, status: int, code: int
) -> None:
    from starfault import cvelist

    cve_id, day = "CVE-2026-91100", date(2026, 11, 23)
    v1, v2 = _versions(
        cve_id, "2026-11-23", ("2026-11-23T02:00:00Z", 9.8), ("2026-11-24T02:00:00Z", 5.0)
    )
    for d in range(20, 26):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[day] = [v1]
    fake.eod[date(2026, 11, 24)] = [v2]
    state = State(workdir / "state")
    assert run("cve", "--backfill-days", "5", now=NOW) == 0
    daily = state.load_daily(day)
    daily.new[cve_id].updated = None
    state.save_daily(daily)

    fake.status[cvelist.eod_url(date(2026, 11, 24))] = status
    assert run("cve", "--backfill-days", "5", now=NOW) == code
    assert state.load_daily(day).new[cve_id].score == 5.0
    assert state.load_watch() == {}
    fake.status.clear()
    assert run("cve", now=NEXT_DAY) == 0
    assert run("digest", now=NEXT_DAY) == 0
    assert not any(cve_id in m.text for m in fake.sent)


@pytest.mark.parametrize(("old", "new"), [(5.0, 9.8), (9.8, 5.0)])
def test_backfill_with_an_older_hourly_does_not_widen_the_range(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    caplog: pytest.LogCaptureFixture,
    old: float,
    new: float,
) -> None:
    from starfault import cvelist

    cve_id, day, today = "CVE-2026-91100", date(2026, 11, 24), date(2026, 11, 25)
    v1, v2 = _versions(
        cve_id, "2026-11-24", ("2026-11-24T02:00:00Z", old), ("2026-11-25T21:30:00Z", new)
    )
    for d in range(20, 24):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[day] = [v1]
    fake.hourly[(today, 21)] = []
    fake.hourly[(today, 22)] = [v2]
    state = State(workdir / "state")
    # 發布日早於 since，每日紀錄沒有這筆。
    assert run("cve", now=NOW) == 0
    watch = state.load_watch()
    assert (cve_id in watch) == (new >= 9.0)

    blocked = cvelist.hourly_url(today, 22)
    fake.status[blocked] = 404
    assert run("cve", "--backfill-days", "5", now=NOW) == 0
    assert state.load_cvelist() == (day, today)
    assert state.load_watch() == watch
    assert "請從 2026-11-20 重新補讀" in caplog.text

    del fake.status[blocked]
    assert run("cve", "--backfill-days", "5", now=NOW) == 0
    assert state.load_cvelist() == (day, date(2026, 11, 21))
    assert state.load_daily(day).new[cve_id].score == new


def test_interrupted_reread_does_not_restore_a_rejected_cve(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    from starfault import cvelist

    cve_id = "CVE-2026-91100"
    for d in range(20, 25):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[date(2026, 11, 23)] = [cve(cve_id, published="2026-11-23T02:00:00Z", score=9.8)]
    fake.eod[date(2026, 11, 24)] = [cve(cve_id, state="REJECTED", updated="2026-11-24T02:00:00Z")]
    state = State(workdir / "state")
    assert run("cve", "--backfill-days", "5", now=NOW) == 0
    fake.status[cvelist.eod_url(date(2026, 11, 24))] = 404
    assert run("cve", "--backfill-days", "5", now=NOW) == 0
    assert not state.load_daily(date(2026, 11, 23)).new
    assert state.load_watch() == {}


@pytest.mark.parametrize(("already_read", "since"), [(False, 21), (True, 25)])
def test_last_hourly_stands_in_only_for_an_unread_end_of_day(
    run: Run, fake: FakeSources, workdir: Path, already_read: bool, since: int
) -> None:
    from starfault import cvelist

    cve_id, day, today = "CVE-2026-91100", date(2026, 11, 24), date(2026, 11, 25)
    v1, v2 = _versions(
        cve_id, "2026-11-24", ("2026-11-24T02:00:00Z", 9.8), ("2026-11-24T23:30:00Z", 5.0)
    )
    for d in range(20, 24):
        fake.eod[date(2026, 11, d)] = []
    fake.eod[day] = [v2]
    fake.hourly[(day, 23)] = [v1]
    fake.hourly[(today, 0)] = []
    fake.hourly[(today, 1)] = []
    blocked = cvelist.eod_url(day)
    if not already_read:
        fake.status[blocked] = 404
    state = State(workdir / "state")
    assert run("cve", now=EARLY) == 0
    fake.status[blocked] = 404
    fake.requested.clear()
    assert run("cve", "--backfill-days", "5", now=EARLY) == 0
    assert state.load_cvelist()[1] == date(2026, 11, since)
    assert (cvelist.hourly_url(day, 23) in fake.requested) != already_read
    if already_read:
        assert state.load_watch() == {}
    fake.status.clear()
    assert run("cve", now=NOW) == 0
    if not already_read:
        assert state.load_daily(day).new[cve_id].score == 5.0


def test_recovered_end_of_day_is_applied_while_the_next_is_missing(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    cve_id, day = "CVE-2026-91100", date(2026, 11, 18)
    state = State(workdir / "state")

    def at(d: int) -> datetime:
        return datetime(2026, 11, d, 22, 30, tzinfo=UTC)

    fake.eod[date(2026, 11, 16)] = []
    for d in range(17, 26):
        fake.hourly[(date(2026, 11, d), 22)] = []
    for d in (17, 18, 19):
        assert run("cve", now=at(d)) == 0
    assert run("digest", now=at(19)) == 0
    # 17 日最後的 hourly 沒有這筆，只有 end_of_day 有。18 日的 end_of_day 仍缺。
    fake.eod[date(2026, 11, 17)] = [cve(cve_id, published="2026-11-17T23:30:00Z", score=9.8)]
    assert run("cve", now=at(20)) == 0
    assert cve_id in state.load_daily(day).new
    assert run("digest", now=at(20)) == 0
    assert cve_id in fake.sent[-1].text
    for d in range(18, 25):
        fake.eod[date(2026, 11, d)] = []
    assert run("cve", now=at(25)) == 0
    assert state.load_cvelist()[0] == date(2026, 11, 24)
    assert cve_id in state.load_daily(day).new


@pytest.mark.parametrize("today", [None, [], [cve("CVE-2026-91101", score=7.0)]])
@pytest.mark.parametrize(("old", "new"), [(5.0, 9.8), (9.8, 5.0)])
def test_older_fallback_hourly_keeps_newer_scores(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    old: float,
    new: float,
    today: list[dict[str, Any]] | None,
) -> None:
    from starfault import cvelist

    cve_id, day = "CVE-2026-91100", date(2026, 11, 24)
    v1, v2 = _versions(
        cve_id, "2026-11-24", ("2026-11-24T20:30:00Z", old), ("2026-11-24T21:30:00Z", new)
    )
    fake.eod[date(2026, 11, 23)] = []
    fake.hourly[(day, 21)] = [v1]
    fake.hourly[(day, 22)] = [v2]
    state = State(workdir / "state")
    assert run("cve", now=datetime(2026, 11, 24, 22, 30, tzinfo=UTC)) == 0
    fake.status[cvelist.hourly_url(day, 22)] = 404
    if today is not None:
        fake.hourly[(date(2026, 11, 25), 3)] = today
    assert run("cve", now=datetime(2026, 11, 25, 3, 30, tzinfo=UTC)) == 0
    assert state.load_daily(day).new[cve_id].score == new
    assert (cve_id in state.load_watch()) == (new >= 9.0)
    assert ("CVE-2026-91101" in state.load_daily(day).new) == bool(today)


def test_first_backfill_in_western_timezone_leaves_utc_today_for_next_run(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    (workdir / "config.toml").write_text(config_text(timezone="America/New_York"), encoding="utf-8")
    for d in range(20, 25):
        fake.eod[date(2026, 11, d)] = []
    state = State(workdir / "state")
    assert run("cve", "--backfill-days", "5", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 21))
    fake.eod[date(2026, 11, 25)] = [cve("CVE-2026-91103", published="2026-11-25T04:00:00Z")]
    assert run("cve", now=NEXT_DAY) == 0
    assert "CVE-2026-91103" in state.load_daily(date(2026, 11, 24)).new


def test_interrupted_backfill_on_the_first_run_does_not_claim_the_gap(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    from starfault import cvelist

    for d in range(5, 25):
        fake.eod[date(2026, 11, d)] = []
    blocked = cvelist.eod_url(date(2026, 11, 8))
    fake.status[blocked] = 404
    state = State(workdir / "state")
    assert run("cve", "--backfill-days", "20", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 25))
    assert state.load_missing_eod() == {date(2026, 11, 8)}
    del fake.status[blocked]
    assert run("cve", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 25))
    assert state.load_missing_eod() == set()


def test_unpublished_end_of_day_is_read_next_time(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    state = State(workdir / "state")
    assert run("cve", now=EARLY) == 0
    assert state.load_cvelist() == (date(2026, 11, 23), date(2026, 11, 25))
    fake.eod[date(2026, 11, 24)] = [cve("CVE-2026-91100", published="2026-11-24T20:00:00Z")]
    assert run("cve", now=NOW) == 0
    assert state.load_cvelist() == (date(2026, 11, 24), date(2026, 11, 25))
    assert "CVE-2026-91100" in state.load_daily(date(2026, 11, 25)).new


def test_long_outage_catches_up_over_several_runs(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    from starfault import cvelist

    for d in range(1, 25):
        fake.eod[date(2026, 11, d)] = []
    old = cve("CVE-2026-91100", published="2026-11-05T02:00:00Z", score=8.0)
    fake.eod[date(2026, 11, 5)] = [old]
    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 1), date(2026, 11, 2))
    read = []
    for _ in range(4):
        fake.requested.clear()
        assert run("cve", now=NOW) == 0
        read.append([u for u in fake.requested if "end_of_day" in u])
    assert read[0] == [cvelist.eod_url(date(2026, 11, d)) for d in range(24, 16, -1)]
    assert [len(r) for r in read] == [8, 8, 7, 0]
    assert state.load_missing_eod() == set()
    assert "CVE-2026-91100" in state.load_daily(date(2026, 11, 5)).new


def test_backfill_days_do_not_count_toward_the_catch_up_limit(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    for d in range(11, 25):
        fake.eod[date(2026, 11, d)] = []
    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 10), date(2026, 11, 1))
    assert run("cve", "--backfill-days", "8", now=NOW) == 0
    assert state.load_cvelist()[0] == date(2026, 11, 24)
    assert state.load_missing_eod() == set()


def test_unpublished_days_do_not_count_toward_the_catch_up_limit(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """最近 7 天都沒有檔案時，更早的日子照樣讀取。"""
    for d in range(11, 18):
        fake.eod[date(2026, 11, d)] = []
    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 10), date(2026, 11, 1))
    assert run("cve", now=NOW) == 0
    assert state.load_cvelist()[0] == date(2026, 11, 17)


def test_retry_of_an_old_day_does_not_fail_the_run(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """第一次讀取失敗時結束碼 1；之後重試失敗只記警告，不擋每日摘要。"""
    from starfault import cvelist

    for d in range(22, 26):
        fake.eod[date(2026, 11, d)] = []
    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 22), date(2026, 11, 1))
    fake.status[cvelist.eod_url(date(2026, 11, 23))] = 403
    assert run("cve", now=NOW) == 1
    assert state.load_cvelist()[0] == date(2026, 11, 24)
    assert state.load_missing_eod() == {date(2026, 11, 23)}
    assert run("cve", now=NEXT_DAY) == 0
    assert "2026-11-23" in caplog.text
    assert state.load_missing_eod() == {date(2026, 11, 23)}


@pytest.mark.parametrize(("status", "requests"), [(429, 3), (403, 23)])
def test_reading_stops_when_the_service_is_down(
    run: Run, fake: FakeSources, workdir: Path, status: int, requests: int
) -> None:
    """429 代表服務無法使用，連續 3 次就停；403 是個別檔案的問題，其餘的照常讀。"""
    from starfault import cvelist

    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 1), date(2026, 11, 2))
    for d in range(2, 25):
        fake.status[cvelist.eod_url(date(2026, 11, d))] = status
    assert run("cve", now=NOW) == 1
    assert len([u for u in fake.requested if "end_of_day" in u]) == requests
    assert state.load_cvelist()[0] == date(2026, 11, 1)


def test_reading_goes_on_after_failures_that_are_not_consecutive(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    from starfault import cvelist

    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 1), date(2026, 11, 2))
    for d in range(2, 25):
        fake.eod[date(2026, 11, d)] = []
    for d in (24, 23, 21, 20):
        fake.status[cvelist.eod_url(date(2026, 11, d))] = 429
    assert run("cve", now=NOW) == 1
    # 4 個失敗，加上每次最多下載的檔案數。
    assert len([u for u in fake.requested if "end_of_day" in u]) == 4 + cvelist.MAX_EOD_DAYS


def test_cve_failure_keeps_what_was_read(run: Run, fake: FakeSources, workdir: Path) -> None:
    from starfault import cvelist

    fake.eod[date(2026, 11, 24)] = [cve("CVE-2026-91100", published="2026-11-24T20:00:00Z")]
    fake.status[cvelist.hourly_url(date(2026, 11, 25), 22)] = 500
    assert run("cve", now=NOW) == 1
    state = State(workdir / "state")
    assert "CVE-2026-91100" in state.load_daily(date(2026, 11, 25)).new
    assert state.load_cvelist()[0] == date(2026, 11, 24)
    assert state.load_sources()["cve"]["ok"] is False


def test_backfilled_epss_crossings_are_not_in_the_digest(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    old = cve("CVE-2026-91100", published="2026-11-22T20:00:00Z", score=5.0)
    fresh = cve("CVE-2026-91101", published="2026-11-25T03:00:00Z", score=5.0)
    fake.eod[date(2026, 11, 22)] = [old]
    fake.eod[date(2026, 11, 23)] = []
    fake.eod[date(2026, 11, 24)] = []
    fake.hourly[(date(2026, 11, 25), 22)] = [fresh]
    fake.records |= {"CVE-2026-91100": old, "CVE-2026-91101": fresh}
    fake.epss = epss_csv(
        {"CVE-2026-91100": (0.5, 0.99), "CVE-2026-91101": (0.3, 0.98)}, "2026-11-25"
    )
    assert run("cve", "--backfill-days", "3", now=NOW) == 0
    assert run("epss", now=NOW) == 0
    assert run("digest", now=NOW) == 0
    text = fake.sent[0].text
    assert "<b>EPSS 跨過 10%（1）</b>" in text
    assert "CVE-2026-91101" in text and "CVE-2026-91100" not in text
    assert set(State(workdir / "state").load_watch()) >= {"CVE-2026-91100", "CVE-2026-91101"}


def test_backfilled_epss_crossing_stays_silent_after_a_failed_record_fetch(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """第一次比對時已達門檻的 CVE 取不到紀錄、下次才加入關注清單時，仍不算新的跨過。"""
    old = cve("CVE-2026-91100", published="2026-11-22T20:00:00Z", score=5.0)
    fake.eod |= {date(2026, 11, 22): [old], date(2026, 11, 23): [], date(2026, 11, 24): []}
    fake.epss = epss_csv({"CVE-2026-91100": (0.5, 0.99)}, "2026-11-25")
    assert run("cve", "--backfill-days", "3", now=NOW) == 0
    assert run("epss", now=NOW) == 0
    state = State(workdir / "state")
    assert state.load_watch() == {}
    fake.records["CVE-2026-91100"] = old
    fake.epss = epss_csv({"CVE-2026-91100": (0.5, 0.99)}, "2026-11-26")
    assert run("epss", now=NEXT_DAY) == 0
    watch = state.load_watch()["CVE-2026-91100"]
    assert watch.epss_cross == date(2026, 11, 26)
    assert watch.epss_evidence(0.1) == (date(2026, 11, 25), True)
    assert run("digest", now=NEXT_DAY) == 0
    assert fake.sent == []


def test_backfilled_cve_below_the_epss_threshold_alerts_when_it_crosses_later(
    run: Run, fake: FakeSources, telegram: None
) -> None:
    old = cve("CVE-2026-91100", published="2026-11-22T20:00:00Z", score=5.0)
    fake.eod |= {date(2026, 11, 22): [old], date(2026, 11, 23): [], date(2026, 11, 24): []}
    fake.records["CVE-2026-91100"] = old
    fake.epss = epss_csv({"CVE-2026-91100": (0.05, 0.9)}, "2026-11-25")
    assert run("cve", "--backfill-days", "3", now=NOW) == 0
    assert run("epss", now=NOW) == 0
    fake.epss = epss_csv({"CVE-2026-91100": (0.3, 0.99)}, "2026-11-26")
    assert run("epss", now=NEXT_DAY) == 0
    assert run("digest", now=NEXT_DAY) == 0
    assert "CVE-2026-91100" in fake.sent[0].text


@pytest.mark.parametrize("failure", ["refused", "another CVE", "missing"])
def test_epss_crossing_is_alerted_once_the_record_arrives(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, failure: str
) -> None:
    """首次跨過門檻那天取不到單筆紀錄，隔天分數已經跌回門檻以下。"""
    cve_id = "CVE-2026-91100"
    record = cve(cve_id, published="2026-11-25T03:00:00Z", score=6.0)
    fake.eod[date(2026, 11, 24)] = []
    fake.hourly[(date(2026, 11, 25), 22)] = [record]
    if failure == "refused":
        fake.status[cvelist.record_url(cve_id)] = 403
    elif failure == "another CVE":
        fake.records[cve_id] = cve("CVE-2026-91101", published="2026-11-25T03:00:00Z")
    fake.epss = epss_csv({cve_id: (0.25, 0.97)}, "2026-11-25")
    assert [run(step, now=NOW) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    state = State(workdir / "state")
    assert state.load_watch() == {} and fake.sent == []
    fake.status.clear()
    fake.records[cve_id] = record
    fake.hourly[(date(2026, 11, 26), 22)] = []
    fake.epss = epss_csv({cve_id: (0.08, 0.9)}, "2026-11-26")
    assert [run(step, now=NEXT_DAY) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    # 記的是首次跨過的日期，不是加入的日期。
    assert state.load_watch()[cve_id].epss_cross == date(2026, 11, 25)
    assert [cve_id in m.text for m in fake.sent] == [True]
    assert [run(step, now=NEXT_DAY) for step in ("epss", "digest")] == [0, 0]
    assert len(fake.sent) == 1


@pytest.mark.parametrize(("threshold", "listed"), [(0.05, ["CVE-2026-91101"]), (0.07, [])])
def test_lowering_the_epss_threshold_adds_only_what_is_over_it_now(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    threshold: float,
    listed: list[str],
) -> None:
    """門檻 10% 時兩筆都到過 8%，每日紀錄記下跨過 5%；調低時 91100 已跌到 0.1%，91101 是 6%。"""
    ids = ("CVE-2026-91100", "CVE-2026-91101")
    records = [cve(i, published="2026-11-25T03:00:00Z", score=6.0) for i in ids]
    fake.eod[date(2026, 11, 24)] = []
    fake.hourly[(date(2026, 11, 25), 22)] = records
    fake.records = dict(zip(ids, records, strict=True))
    fake.epss = epss_csv(dict.fromkeys(ids, (0.08, 0.9)), "2026-11-25")
    assert [run(step, now=NOW) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    config = config_text(thresholds__epss=threshold)
    (workdir / "config.toml").write_text(config, encoding="utf-8")
    fake.hourly[(date(2026, 11, 26), 22)] = []
    fake.epss = epss_csv({ids[0]: (0.001, 0.1), ids[1]: (0.06, 0.9)}, "2026-11-26")
    assert [run(step, now=NEXT_DAY) for step in ("cve", "epss", "digest")] == [0, 0, 0]
    assert sorted(State(workdir / "state").load_watch()) == listed
    assert [[i for i in ids if i in m.text] for m in fake.sent] == ([listed] if listed else [])


def test_epss_reads_each_daily_file_once(
    run: Run, fake: FakeSources, workdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sources(fake)
    assert run("cve", now=EARLY) == 0
    assert run("cve", now=NOW) == 0
    reads: list[date] = []
    load = State.load_daily

    def counted(self: State, day: date) -> Daily:
        reads.append(day)
        return load(self, day)

    monkeypatch.setattr(State, "load_daily", counted)
    state = State(workdir / "state")
    data = EpssData("v", "2026-11-25", {"CVE-2026-91001": (0.001, 0.1)})
    with Http(transport=fake.transport()) as http:
        apply_epss(state, http, data, make_config(), NOW, set())
    assert len(reads) == len(set(reads)) > 0


BACKUP = datetime(2026, 11, 26, 3, 47, tzinfo=UTC)


def _late_sources(fake: FakeSources) -> None:
    fake.eod[date(2026, 11, 24)] = []
    fake.epss = epss_csv({"CVE-2026-99999": (0.5, 0.99)}, "2026-11-25")


@pytest.mark.parametrize(
    "hourly",
    [{}, {(date(2026, 11, 25), 2): [N1]}],
    ids=["no-delta", "delta-stops-early"],
)
def test_cves_read_after_the_digest_are_sent_once_by_the_backup_run(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    hourly: dict[tuple[date, int], list[dict[str, Any]]],
) -> None:
    _late_sources(fake)
    fake.hourly |= hourly
    assert _daily(run) == [0, 0, 0]
    state = State(workdir / "state")
    assert state.load_digest_day() == date(2026, 11, 25)
    before = len(fake.sent)
    fake.eod[date(2026, 11, 25)] = [N1, N3, N4]
    assert _daily(run, BACKUP) == [0, 0, 0]
    assert len(fake.sent) == before + 1
    text = fake.sent[-1].text
    # 補發的只有技術棧段落；公開規則的項目留到隔天的摘要。
    assert "<b>你的技術棧（1）</b>" in text and "CVE-2026-91003" in text
    assert "CVSS ≥" not in text and "EPSS" not in text
    assert waiting(workdir, BACKUP) == set()
    assert _daily(run, BACKUP) == [0, 0, 0]
    assert len(fake.sent) == before + 1


def test_late_cves_without_a_hit_send_nothing(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _late_sources(fake)
    _daily(run)
    fake.eod[date(2026, 11, 25)] = [N2]
    assert _daily(run, BACKUP) == [0, 0, 0]
    assert fake.sent == [] and waiting(workdir, BACKUP) == set()


def test_backup_run_with_nothing_left_to_match_is_skipped(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _late_sources(fake)
    assert _daily(run) == [0, 0, 0]
    files = {p: p.read_bytes() for p in (workdir / "state").rglob("*.json")}
    fake.requested.clear()
    with caplog.at_level(logging.INFO):
        assert run("digest", now=BACKUP, watchlist=WATCHLIST) == 0
    assert "今天的每日摘要已處理，略過" in caplog.text and fake.requested == []
    assert {p: p.read_bytes() for p in (workdir / "state").rglob("*.json")} == files


def test_late_rescored_cve_is_matched_again(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """摘要發出後才讀到分數的版本：以新分數再比對一次。"""
    _late_sources(fake)
    fake.eod[date(2026, 11, 24)] = [R1_OLD]
    _daily(run)
    assert "未評分" in fake.sent[0].text
    fake.eod[date(2026, 11, 25)] = [R1]
    _daily(run, BACKUP)
    assert len(fake.sent) == 2
    assert "CVE-2026-91007" in fake.sent[1].text and "9.1" in fake.sent[1].text


def test_candidate_without_a_record_is_retried(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """摘要重新讀取的 delta 少了候選的 CVE：留給下一次執行。"""
    _late_sources(fake)
    delta = (date(2026, 11, 25), 22)
    fake.hourly[delta] = [N3]
    assert run("cve", now=NOW) == 0
    del fake.hourly[delta]
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 0
    state = State(workdir / "state")
    assert fake.sent == [] and state.load_digest_day() == date(2026, 11, 25)
    assert waiting(workdir, BACKUP) == {"CVE-2026-91003"}
    fake.eod[date(2026, 11, 25)] = [N3]
    assert run("digest", now=BACKUP, watchlist=WATCHLIST) == 0
    assert "CVE-2026-91003" in fake.sent[0].text


def test_late_cves_older_than_the_digest_window_are_not_matched(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """發布日與版本都超出回溯範圍的列不會輪到，摘要記下它的分數。"""
    state = State(workdir / "state")
    state.save_digest(date(2026, 11, 25))
    # 摘要最多回溯 7 天：11-26 執行時，最早是 11-19。
    days = {"CVE-2026-91201": "2026-11-18T03:00:00Z", "CVE-2026-91202": "2026-11-19T03:00:00Z"}
    for cve_id, published in days.items():
        fake.eod[date.fromisoformat(published[:10])] = [cve(cve_id, published=published)]
    for d in (17, 20, 21, 22, 23, 24):
        fake.eod[date(2026, 11, d)] = []
    assert run("cve", "--backfill-days", "8", now=NOW) == 0
    assert waiting(workdir, NOW) == {"CVE-2026-91202"}
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 0
    assert state.load_daily(date(2026, 11, 18)).new["CVE-2026-91201"].matched == 7.5


def test_moved_cve_is_matched_only_if_it_was_not_matched_yet(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """datePublished 改到另一天：比對過的列不再輪到，還沒比對的照樣輪到。"""
    state = State(workdir / "state")
    fake.eod[date(2026, 11, 24)] = [cve("CVE-2026-91301", published="2026-11-24T20:00:00Z")]
    assert run("cve", now=NOW) == 0
    assert run("digest", now=NOW, watchlist=WATCHLIST) == 0
    late = cve("CVE-2026-91302", published="2026-11-24T21:00:00Z")
    fake.hourly[(date(2026, 11, 25), 22)] = [late]
    assert run("cve", now=NOW) == 0
    assert waiting(workdir, NOW) == {"CVE-2026-91302"}
    moved = [cve(f"CVE-2026-9130{i}", published="2026-11-25T18:00:00Z") for i in (1, 2)]
    fake.hourly[(date(2026, 11, 26), 22)] = moved
    assert run("cve", now=NEXT_DAY) == 0
    rows = state.load_daily(date(2026, 11, 26)).new
    assert (rows["CVE-2026-91301"].matched, rows["CVE-2026-91302"].matched) == (7.5, None)
    assert waiting(workdir, NEXT_DAY) == {"CVE-2026-91302"}


def test_last_hourly_fills_in_for_an_unpublished_end_of_day(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """UTC 換日後、end_of_day 發布前執行：前一天的 CVE 從當天最後的 hourly 讀取。"""
    fake.hourly[(date(2026, 11, 25), 23)] = [N3]
    fake.hourly[(date(2026, 11, 26), 0)] = []
    state = State(workdir / "state")
    state.save_cvelist(date(2026, 11, 24), date(2026, 11, 1))
    assert run("cve", now=datetime(2026, 11, 26, 0, 40, tzinfo=UTC)) == 0
    assert "CVE-2026-91003" in state.load_daily(date(2026, 11, 25)).new
    # end_of_day 還沒讀到，下次仍要補讀。
    assert state.load_cvelist()[0] == date(2026, 11, 24)


def _cve_source(workdir: Path) -> dict[str, Any]:
    return State(workdir / "state").load_sources()["cve"]


def test_cve_data_time_follows_the_newest_delta(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """data_at 是資料涵蓋到的時間，不是讀取的時間。"""
    # 第一次執行就沒有任何檔案：讀取算成功，但沒有資料時間。
    assert run("cve", now=EARLY) == 0
    assert _cve_source(workdir) == {"at": "2026-11-25T01:00:00Z", "ok": True, "data_at": None}
    assert "沒有讀到任何 delta" in caplog.text
    # 內容是零筆的新檔也算更新。
    fake.hourly[(date(2026, 11, 25), 21)] = []
    assert run("cve", now=NOW) == 0
    assert _cve_source(workdir)["data_at"] == "2026-11-25T21:00:00Z"
    # 重讀同一份舊檔。
    late = datetime(2026, 11, 25, 23, 50, tzinfo=UTC)
    assert run("cve", now=late) == 0
    assert _cve_source(workdir) == {
        "at": "2026-11-25T23:50:00Z",
        "ok": True,
        "data_at": "2026-11-25T21:00:00Z",
    }
    # 上游停止發檔超過 12 小時。
    fake.hourly.clear()
    assert run("cve", now=NEXT_DAY) == 0
    assert _cve_source(workdir)["data_at"] == "2026-11-25T21:00:00Z"
    # 恢復發檔；end_of_day 涵蓋到隔天 0 時。
    fake.eod |= {date(2026, 11, 24): [], date(2026, 11, 25): []}
    assert run("cve", now=NEXT_DAY) == 0
    assert _cve_source(workdir)["data_at"] == "2026-11-26T00:00:00Z"


def test_cve_data_time_survives_a_failed_read(run: Run, fake: FakeSources, workdir: Path) -> None:
    from starfault import cvelist

    fake.hourly[(date(2026, 11, 25), 1)] = []
    assert run("cve", now=EARLY) == 0
    fake.status[cvelist.hourly_url(NOW.date(), 22)] = 500
    assert run("cve", now=NOW) == 1
    assert _cve_source(workdir) == {
        "at": "2026-11-25T01:00:00Z",
        "ok": False,
        "data_at": "2026-11-25T01:00:00Z",
    }


def test_state_without_data_time_starts_from_the_last_success(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    State(workdir / "state").mark_source("cve", True, EARLY)
    assert run("cve", now=NOW) == 0
    assert _cve_source(workdir)["data_at"] == "2026-11-25T01:00:00Z"
    fake.hourly[(date(2026, 11, 25), 22)] = []
    assert run("cve", now=NOW) == 0
    assert _cve_source(workdir)["data_at"] == "2026-11-25T22:00:00Z"

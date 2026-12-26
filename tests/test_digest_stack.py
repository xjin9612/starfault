"""每日摘要的技術棧段落：每筆 CVE 何時比對、用哪個分數篩選。

時區是 Asia/Taipei，全發模式。22:30Z 的執行在台灣是隔天 06:30，摘要處理到台灣的前一天。
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest

from starfault.state import State
from tests.builders import FIXTURES, config_text, cve, kev_feed, kev_item
from tests.conftest import Run
from tests.fakes import FakeSources

WATCHLIST = FIXTURES / "watchlist.toml"
CID = "CVE-2026-94001"


def day(d: int) -> date:
    return date(2026, 11, d)


def at(d: int, hour: int = 22) -> datetime:
    return datetime(2026, 11, d, hour, 30, tzinfo=UTC)


def _hit(published: str, stamp: str | None = None, **kw: Any) -> dict[str, Any]:
    """命中清單裡「Quillstore」的紀錄；stamp 是 11 月幾日幾時更新。"""
    updated = f"2026-11-{stamp}:00:00Z" if stamp else None
    return cve(
        CID, vendor="Quillstore", product="Quillstore", published=published, updated=updated, **kw
    )


@pytest.fixture
def daily(run: Run, fake: FakeSources, workdir: Path, telegram: None) -> Any:
    """依 daily workflow 的順序執行 cve 與 digest；records 是當天 hourly 與 end_of_day 的內容。"""
    (workdir / "config.toml").write_text(config_text(subscribe=False), encoding="utf-8")
    fake.eod[day(23)] = []

    def call(d: int, *records: dict[str, Any], hour: int = 22, digest: bool = True) -> None:
        fake.hourly[day(d), hour] = list(records)
        if hour == 22:
            fake.eod[day(d)] = list(records)
        assert run("cve", now=at(d, hour)) == 0
        if digest:
            assert run("digest", now=at(d, hour), watchlist=WATCHLIST) == 0

    return call


def _listed(fake: FakeSources) -> list[str]:
    """各則摘要的技術棧段落裡，CID 那一行顯示的分數。"""
    return [
        line.rsplit("  ", 1)[-1]
        for message in fake.sent
        for line in message.text.splitlines()
        if CID in line and "Quillstore：" in line
    ]


def test_cve_scored_before_it_is_matched_is_listed_once(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """24 日發布、未評分，25 日 02:00 補上 8.0，都在第一次摘要之前。

    rescored 記在 25 日；24 日的段落列出時已經有分數，25 日的段落不再列一次。
    """
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None), hour=15, digest=False)
    daily(24, _hit(published, "24T18", score=None, adp_score=8.0))
    assert _listed(fake) == ["8.0"]
    state = State(workdir / "state")
    assert state.load_daily(day(25)).prescored == {CID}
    daily(25)
    assert _listed(fake) == ["8.0"]


def test_cve_scored_after_it_is_matched_is_listed_again(daily: Any, fake: FakeSources) -> None:
    """列出時還沒有分數，之後才補上：再列一次。"""
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T10", score=8.0))
    assert _listed(fake) == ["未評分", "8.0"]
    daily(26)
    assert _listed(fake) == ["未評分", "8.0"]


def test_late_cve_scored_before_it_is_matched_is_listed_once(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """摘要處理過 24 日之後才讀到的未評分 CVE，下一次摘要之前補上分數。"""
    published = "2026-11-24T15:00:00Z"
    daily(24)
    daily(25, _hit(published, score=None), hour=3, digest=False)
    state = State(workdir / "state")
    assert state.load_daily(day(24)).late == {CID}
    daily(25, _hit(published, "25T18", score=8.0))
    assert _listed(fake) == ["8.0"]
    daily(26)
    assert _listed(fake) == ["8.0"]


@pytest.mark.parametrize(
    ("scores", "listed"),
    [
        # 比對前改過的分數，以目前的為準。
        ([5.0, 8.0], ["8.0"]),
        ([8.0, 5.0], []),
    ],
)
def test_score_changed_before_matching_uses_the_current_score(
    daily: Any, fake: FakeSources, scores: list[float], listed: list[str]
) -> None:
    """25 日發布、未評分，同一天補上分數後又改過；rescored 記的是第一次的分數。"""
    published = "2026-11-25T01:00:00Z"
    daily(25, _hit(published, score=None), hour=2, digest=False)
    daily(25, _hit(published, "25T05", score=scores[0]), hour=6, digest=False)
    daily(25, _hit(published, "25T09", score=scores[1]))
    assert _listed(fake) == listed


@pytest.mark.parametrize("first", [None, 5.0])
def test_score_raised_to_the_threshold_after_matching_is_listed(
    daily: Any, fake: FakeSources, workdir: Path, first: float | None
) -> None:
    """比對時是 5.0（低於 watchlist.cvss），隔天才升到 8.0。first 是發布時的分數。"""
    published = "2026-11-24T12:00:00Z"
    if first is None:
        daily(24, _hit(published, score=None), hour=13, digest=False)
    daily(24, _hit(published, "24T20", score=5.0))
    assert _listed(fake) == []
    daily(25, _hit(published, "25T05", score=8.0), digest=False)
    state = State(workdir / "state")
    assert state.load_daily(day(24)).late == {CID}
    daily(25, _hit(published, "25T05", score=8.0))
    assert _listed(fake) == ["8.0"]
    # 已經列出過，分數在門檻以上再變動時不再列。
    daily(26, _hit(published, "26T05", score=9.5))
    assert _listed(fake) == ["8.0"]


def test_score_raised_exactly_to_the_threshold_is_listed(daily: Any, fake: FakeSources) -> None:
    published = "2026-11-24T12:00:00Z"
    daily(24, _hit(published, score=6.9))
    daily(25, _hit(published, "25T05", score=7.0))
    assert _listed(fake) == ["7.0"]
    # 列出時已經達到門檻，之後再升分不算。
    daily(26, _hit(published, "26T05", score=8.0))
    assert _listed(fake) == ["7.0"]


def test_moved_cve_is_listed_when_its_score_reaches_the_threshold(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """5.0 時比對過，datePublished 改到還沒處理的日子，之後升到 8.0。"""
    daily(25, _hit("2026-11-25T03:00:00Z", score=5.0))
    daily(26, _hit("2026-11-26T03:00:00Z", "26T03", score=5.0), hour=4, digest=False)
    state = State(workdir / "state")
    assert state.load_daily(day(26)).checked == {CID}
    daily(26, _hit("2026-11-26T03:00:00Z", "26T05", score=8.0))
    assert state.load_daily(day(26)).checked == set()
    assert _listed(fake) == ["8.0"]


def test_cve_moved_away_and_back_is_matched_on_the_day_it_ends_up(
    daily: Any, fake: FakeSources
) -> None:
    """5.0 時比對過；datePublished 改到 26 日、再改到 27 日，升到 8.0 後又改回 26 日。"""
    daily(25, _hit("2026-11-25T03:00:00Z", score=5.0))
    daily(26, _hit("2026-11-26T03:00:00Z", "26T03", score=5.0), hour=4, digest=False)
    daily(26, _hit("2026-11-26T17:00:00Z", "26T04", score=5.0), hour=5, digest=False)
    daily(26, _hit("2026-11-26T17:00:00Z", "26T05", score=8.0), hour=6, digest=False)
    daily(26, _hit("2026-11-26T03:00:00Z", "26T06", score=8.0))
    assert _listed(fake) == ["8.0"]


def test_cve_scored_on_a_processed_day_is_listed_by_the_next_digest(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """未評分時列出過。分數的更新時間在 25 日，26 日才讀到，這時 25 日已經處理過。"""
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25)
    daily(26, _hit(published, "25T10", score=8.0), hour=3, digest=False)
    assert State(workdir / "state").load_daily(day(25)).late == {CID}
    daily(26, _hit(published, "25T10", score=8.0))
    assert _listed(fake) == ["未評分", "8.0"]


@pytest.mark.parametrize(("applied", "current", "listed"), [(5.0, 8.0, ["8.0"]), (8.0, 5.0, [])])
def test_record_newer_than_the_daily_row_decides(
    daily: Any,
    run: Run,
    fake: FakeSources,
    applied: float,
    current: float,
    listed: list[str],
) -> None:
    """cve 讀過之後、摘要重新讀取之前，分數又改了：以摘要讀到的為準。"""
    published = "2026-11-25T03:00:00Z"
    daily(25, _hit(published, score=applied), digest=False)
    fake.hourly[day(25), 22] = fake.eod[day(25)] = [_hit(published, "25T21", score=current)]
    assert run("digest", now=at(25), watchlist=WATCHLIST) == 0
    assert _listed(fake) == listed


def test_cve_rejected_after_it_was_read_is_not_listed(
    daily: Any, run: Run, fake: FakeSources
) -> None:
    """KEV 的產品欄位命中清單；摘要重新讀取時這筆已經撤回。"""
    fake.kev = kev_feed([kev_item(CID, vendor="Quillstore", product="Quillstore")])
    assert run("kev", now=at(25, 1)) == 0
    daily(25, cve(CID, published="2026-11-25T03:00:00Z", score=8.0), digest=False)
    fake.hourly[day(25), 22] = fake.eod[day(25)] = [
        cve(CID, state="REJECTED", updated="2026-11-25T21:00:00Z")
    ]
    assert run("digest", now=at(25), watchlist=WATCHLIST) == 0
    assert _listed(fake) == [] and not any(CID in m.text for m in fake.sent)


def test_cve_scored_long_after_an_unprocessed_day_is_listed(
    run: Run, daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """摘要停了超過 7 天：12 日的列不會再處理，補上分數時照常比對 rescored。"""
    state = State(workdir / "state")
    published = "2026-11-12T03:00:00Z"
    fake.eod[day(12)] = [_hit(published, score=None)]
    for d in range(11, 24):
        fake.eod.setdefault(day(d), [])
    fake.hourly[day(24), 22] = []
    assert run("cve", "--backfill-days", "13", now=at(24)) == 0
    state.save_digest_day(day(10))
    daily(25, _hit(published, "25T10", score=8.0))
    assert state.load_daily(day(25)).prescored == set()
    assert _listed(fake) == ["8.0"]


def test_score_raised_before_matching_is_listed_once(daily: Any, fake: FakeSources) -> None:
    published = "2026-11-25T01:00:00Z"
    daily(25, _hit(published, score=5.0), hour=2, digest=False)
    daily(25, _hit(published, "25T09", score=8.0))
    daily(26)
    assert _listed(fake) == ["8.0"]


def test_cve_moved_to_a_day_not_processed_yet_is_not_listed_again(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """列出之後，datePublished 改到還沒處理的日子。"""
    daily(25, _hit("2026-11-25T03:00:00Z", score=8.0))
    assert _listed(fake) == ["8.0"]
    daily(26, _hit("2026-11-26T03:00:00Z", "26T03", score=8.0))
    state = State(workdir / "state")
    assert CID in state.load_daily(day(26)).new and state.load_daily(day(26)).checked == {CID}
    assert _listed(fake) == ["8.0"]


def test_cve_moved_before_it_is_matched_is_listed_once(daily: Any, fake: FakeSources) -> None:
    """還沒比對的 CVE，datePublished 從 25 日改到 26 日，兩天都還沒處理。"""
    daily(24)
    daily(25, _hit("2026-11-25T01:00:00Z", score=8.0), hour=2, digest=False)
    daily(25, _hit("2026-11-25T17:00:00Z", "25T17", score=8.0))
    assert _listed(fake) == []
    daily(26)
    assert _listed(fake) == ["8.0"]
    daily(27)
    assert _listed(fake) == ["8.0"]


def test_moved_cve_is_listed_when_it_gets_its_first_score(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """未評分時列出過，之後 datePublished 改到還沒處理的日子，再補上分數。"""
    daily(25, _hit("2026-11-25T03:00:00Z", score=None))
    daily(26, _hit("2026-11-26T03:00:00Z", "26T03", score=None), hour=4, digest=False)
    daily(26, _hit("2026-11-26T03:00:00Z", "26T05", score=8.0))
    state = State(workdir / "state")
    assert state.load_daily(day(26)).prescored == set()
    assert _listed(fake) == ["未評分", "8.0"]
    daily(27)
    assert _listed(fake) == ["未評分", "8.0"]


def test_rejected_cve_leaves_no_marks(daily: Any, workdir: Path) -> None:
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None), hour=15, digest=False)
    daily(24, _hit(published, "24T18", score=8.0), digest=False)
    state = State(workdir / "state")
    assert state.load_daily(day(25)).prescored == {CID}
    daily(25, cve(CID, state="REJECTED", updated="2026-11-25T10:00:00Z"), digest=False)
    assert state.load_daily(day(25)).prescored == set()
    assert CID not in state.load_daily(day(25)).rescored


def test_unreadable_record_waits_only_if_the_daily_score_passes(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """摘要重新讀取的 delta 沒有這筆時，每日紀錄的分數低於門檻的不必留到下一次。"""
    published = "2026-11-25T03:00:00Z"
    scores = {CID: 8.0, "CVE-2026-94002": 5.0, "CVE-2026-94003": 7.0, "CVE-2026-94004": None}
    daily(25, *(cve(i, published=published, score=s) for i, s in scores.items()), digest=False)
    del fake.hourly[day(25), 22], fake.eod[day(25)]
    fake.hourly[day(25), 21] = []
    assert run("digest", now=at(25), watchlist=WATCHLIST) == 0
    late = State(workdir / "state").load_daily(day(25)).late
    assert late == {CID, "CVE-2026-94003", "CVE-2026-94004"}


def test_unreadable_rescored_cve_waits_only_if_its_current_score_passes(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """24 日未評分時比對過；25 日補上 7.5 後降到 5.0，摘要重新讀取時讀不到這筆。"""
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T05", score=7.5), hour=6, digest=False)
    daily(25, _hit(published, "25T09", score=5.0), digest=False)
    state = State(workdir / "state")
    assert state.load_daily(day(25)).rescored[CID][0] == 7.5
    del fake.hourly[day(25), 22], fake.eod[day(25)]
    fake.hourly[day(25), 21] = []
    assert run("digest", now=at(25), watchlist=WATCHLIST) == 0
    assert state.load_daily(day(25)).late == set() and state.load_digest_day() == day(25)

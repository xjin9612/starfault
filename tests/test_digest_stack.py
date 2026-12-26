"""每日摘要的技術棧段落：每筆 CVE 何時比對、用哪個分數篩選、列出幾次。

時區是 Asia/Taipei，全發模式。22:30Z 的執行在台灣是隔天 06:30，摘要處理到台灣的前一天。
"""

from __future__ import annotations

import json
import re
import shutil
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest

from starfault import cvelist
from starfault.cli import EXIT_INTERRUPTED, main
from starfault.notify import _older
from starfault.records import parse_record
from starfault.state import UNSCORED, Daily, Row, State
from tests.builders import (
    FIXTURES,
    config_text,
    cve,
    drop_versions,
    epss_csv,
    kev_feed,
    kev_item,
    waiting,
)
from tests.conftest import Run
from tests.fakes import FakeSources
from tests.test_cve_model import Stop

WATCHLIST = FIXTURES / "watchlist.toml"
CID = "CVE-2026-94001"
OTHER = "CVE-2026-94002"


def day(d: int) -> date:
    return date(2026, 11, d)


def at(d: int, hour: int = 22) -> datetime:
    return datetime(2026, 11, d, hour, 30, tzinfo=UTC)


def _hit(
    published: str, stamp: str | None = None, *, cve_id: str = CID, **kw: Any
) -> dict[str, Any]:
    """命中清單裡「Quillstore」的紀錄；stamp 是 11 月幾日幾時更新，例如 25T05 或 25T05:40。"""
    updated = f"2026-11-{stamp}{':00Z' if ':' in stamp else ':00:00Z'}" if stamp else None
    return cve(
        cve_id,
        vendor="Quillstore",
        product="Quillstore",
        published=published,
        updated=updated,
        **kw,
    )


def _hit_ids(fake: FakeSources) -> list[str]:
    """各則摘要的技術棧段落依序列出的 CVE。"""
    lines = [line for m in fake.sent for line in m.text.splitlines() if "Quillstore：" in line]
    return [found[0] for line in lines if (found := re.search(r"CVE-\d{4}-\d+", line))]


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


def _late(workdir: Path) -> dict[str, list[str]]:
    """各個每日檔裡的 late：沒有 matched 欄位的狀態檔才有。"""
    files = (json.loads(p.read_text(encoding="utf-8")) for p in (workdir / "state/daily").glob("*"))
    return {data["date"]: data["late"] for data in files if "late" in data}


def _waiting(workdir: Path, d: int) -> set[str]:
    """11 月 d 日 22:30Z 的摘要輪到比對的 CVE。"""
    return waiting(workdir, at(d))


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

    rescored 記在 25 日；列出時已經有分數，處理 25 日時不再列一次。
    """
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None), hour=15, digest=False)
    daily(24, _hit(published, "24T18", score=None, adp_score=8.0))
    assert _listed(fake) == ["8.0"]
    state = State(workdir / "state")
    assert state.load_daily(day(24)).new[CID].matched == 8.0
    assert CID in state.load_daily(day(25)).rescored and _waiting(workdir, 25) == set()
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
    assert _waiting(workdir, 25) == {CID}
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
    assert _waiting(workdir, 25) == {CID}
    daily(25, _hit(published, "25T05", score=8.0))
    assert _listed(fake) == ["8.0"]
    # 已經列出過，分數在門檻以上再變動時不再列。
    daily(26, _hit(published, "26T05", score=9.5))
    assert _listed(fake) == ["8.0"]


def test_score_raised_exactly_to_the_threshold_is_listed(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    published = "2026-11-24T12:00:00Z"
    daily(24, _hit(published, score=6.9))
    daily(25, _hit(published, "25T05", score=7.0))
    assert _listed(fake) == ["7.0"]
    # 列出時已經達到門檻，之後再升分不算。
    daily(26, _hit(published, "26T05", score=8.0), digest=False)
    assert _waiting(workdir, 26) == set()
    daily(26, _hit(published, "26T05", score=8.0))
    assert _listed(fake) == ["7.0"]


def test_cve_listed_exactly_at_the_threshold_is_not_listed_again_when_it_moves(
    daily: Any, fake: FakeSources
) -> None:
    """7.0 時列出過；發布日改到還沒處理的日子，分數也升到 8.0。"""
    daily(25, _hit("2026-11-25T03:00:00Z", score=7.0))
    daily(26, _hit("2026-11-26T03:00:00Z", "26T05", score=8.0))
    daily(27)
    assert _listed(fake) == ["7.0"]


def test_moved_cve_is_listed_when_its_score_reaches_the_threshold(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """5.0 時比對過，datePublished 改到還沒處理的日子，之後升到 8.0。"""
    daily(25, _hit("2026-11-25T03:00:00Z", score=5.0))
    daily(26, _hit("2026-11-26T03:00:00Z", "26T03", score=5.0), hour=4, digest=False)
    state = State(workdir / "state")
    assert state.load_daily(day(26)).new[CID].matched == 5.0
    daily(26, _hit("2026-11-26T03:00:00Z", "26T05", score=8.0), hour=6, digest=False)
    assert _waiting(workdir, 26) == {CID}
    daily(26, _hit("2026-11-26T03:00:00Z", "26T05", score=8.0))
    assert _listed(fake) == ["8.0"]
    daily(27)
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
    assert _waiting(workdir, 26) == {CID}
    daily(26, _hit(published, "25T10", score=8.0))
    assert _listed(fake) == ["未評分", "8.0"]


@pytest.mark.parametrize("applied", [5.0, None], ids=["raised", "first-score"])
def test_record_newer_than_the_row_is_not_listed_again_when_cve_applies_it(
    daily: Any, run: Run, fake: FakeSources, workdir: Path, applied: float | None
) -> None:
    """cve 在 22:30Z 讀到 applied；摘要 23:30Z 才執行，這時 23 時的 hourly 已經是 8.0 的版本。

    摘要照 8.0 列出。之後 cve 套用同一個版本，備援排程與隔天的摘要都不再列。
    """
    published = "2026-11-25T03:00:00Z"
    daily(25, _hit(published, score=applied), digest=False)
    del fake.eod[day(25)]
    newer = _hit(published, "25T22", score=8.0)
    fake.hourly[day(25), 23] = [newer]
    assert run("digest", now=at(25, 23), watchlist=WATCHLIST) == 0
    assert _listed(fake) == ["8.0"]
    state = State(workdir / "state")
    row = state.load_daily(day(25)).new[CID]
    assert (row.score, row.matched) == (applied, 8.0)
    fake.eod[day(25)] = [newer]
    daily(26, hour=3)
    daily(26)
    assert state.load_digest_day() == day(26) and _waiting(workdir, 27) == set()
    assert _listed(fake) == ["8.0"]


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


def test_cve_rejected_only_when_the_digest_reads_it_is_listed_once_published_again(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """摘要讀到撤回的版本，cve 還沒讀到；之後重新發布，cve 沒有套用過撤回，列一直都在。"""
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=8.0), digest=False)
    del fake.eod[day(24)]
    fake.hourly[day(24), 23] = [cve(CID, state="REJECTED", updated="2026-11-24T22:40:00Z")]
    assert run("digest", now=at(24, 23), watchlist=WATCHLIST) == 0
    assert _listed(fake) == [] and _waiting(workdir, 25) == {CID}
    fake.eod[day(24)] = [_hit(published, "24T23:40", score=8.0)]
    daily(25)
    assert _listed(fake) == ["8.0"]
    daily(26)
    assert _listed(fake) == ["8.0"]


def test_cve_rejected_only_when_the_digest_reads_it_is_listed_when_it_reaches_the_threshold(
    daily: Any, run: Run, fake: FakeSources
) -> None:
    """同上，重新發布之後先降到 5.0 才升到 9.5：沒有列出過，第一次達到門檻時列出。"""
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=8.0), digest=False)
    del fake.eod[day(24)]
    fake.hourly[day(24), 23] = [cve(CID, state="REJECTED", updated="2026-11-24T22:40:00Z")]
    assert run("digest", now=at(24, 23), watchlist=WATCHLIST) == 0
    fake.eod[day(24)] = [_hit(published, "24T23:40", score=8.0)]
    daily(25, _hit(published, "25T10", score=5.0))
    assert _listed(fake) == []
    daily(26, _hit(published, "26T10", score=9.5))
    daily(27)
    assert _listed(fake) == ["9.5"]


def test_score_raise_keeps_waiting_while_the_digest_reads_a_rejection(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """6.5 時比對過，升到 9.5；摘要讀到撤回的版本，之後重新發布，分數還是 9.5。"""
    published = "2026-11-24T10:00:00Z"
    daily(24, _hit(published, score=6.5))
    daily(25, _hit(published, "25T03", score=9.5), digest=False)
    del fake.eod[day(25)]
    fake.hourly[day(25), 23] = [cve(CID, state="REJECTED", updated="2026-11-25T22:40:00Z")]
    assert run("digest", now=at(25, 23), watchlist=WATCHLIST) == 0
    assert _listed(fake) == [] and _waiting(workdir, 26) == {CID}
    fake.eod[day(25)] = [_hit(published, "25T23:40", score=9.5)]
    daily(26)
    assert _listed(fake) == ["9.5"]
    daily(27)
    assert _listed(fake) == ["9.5"]


@pytest.mark.parametrize(
    ("between", "later", "listed"),
    [(6.5, 8.5, ["8.5"]), (None, 8.0, ["未評分", "8.0"])],
    ids=["lowered", "score-removed"],
)
def test_score_the_digest_read_between_two_versions_cve_applied_counts(
    daily: Any,
    run: Run,
    fake: FakeSources,
    between: float | None,
    later: float,
    listed: list[str],
) -> None:
    """cve 套用 8.0；摘要讀到下一個版本，在門檻以下；cve 之後直接讀到再下一個版本，回到門檻以上。

    cve 看到的是 8.0 變成 later，分數一直在門檻以上；摘要比對時的分數低於門檻，仍然要再列。
    """
    published = "2026-11-24T10:00:00Z"
    daily(24, _hit(published, score=8.0), digest=False)
    del fake.eod[day(24)]
    fake.hourly[day(24), 23] = [_hit(published, "24T22:40", score=between)]
    assert run("digest", now=at(24, 23), watchlist=WATCHLIST) == 0
    fake.eod[day(24)] = [_hit(published, "24T23:40", score=later)]
    daily(25)
    daily(26)
    assert _listed(fake) == listed


def test_unmatched_cve_moved_to_an_earlier_day_keeps_waiting_after_a_stale_read(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """晚到的未評分 CVE 還沒比對，發布日往前改一天；那次摘要只讀到舊版本，下一次照樣比對。"""
    daily(24)
    daily(25)
    daily(26, _hit("2026-11-25T10:00:00Z", score=None), hour=3, digest=False)
    moved = _hit("2026-11-24T10:00:00Z", "26T09", score=None)
    daily(26, moved, digest=False)
    assert CID in State(workdir / "state").load_daily(day(24)).new
    newest = cvelist.hourly_url(day(26), 22)
    fake.status[newest] = 404
    assert run("digest", now=at(26), watchlist=WATCHLIST) == 0
    del fake.status[newest]
    assert _listed(fake) == [] and _waiting(workdir, 27) == {CID}
    daily(27)
    assert _listed(fake) == ["未評分"]
    daily(28)
    assert _listed(fake) == ["未評分"]


def test_cve_published_a_week_before_it_is_read_is_matched(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """24 日的摘要發出之後才讀到，發布日是 17 日：隔天回溯到 18 日，這個版本還在範圍內。"""
    fake.eod[day(15)] = []
    for d in range(16, 24):
        daily(d)
    late = _hit("2026-11-17T03:00:00Z", "24T09", score=None)
    daily(24, late, hour=10, digest=False)
    assert _waiting(workdir, 24) == {CID}
    daily(24, late)
    assert _listed(fake) == ["未評分"]
    daily(25)
    assert _listed(fake) == ["未評分"] and _waiting(workdir, 26) == set()


@pytest.mark.parametrize(
    ("first", "listed"),
    [(None, ["未評分", "8.0"]), (8.0, ["8.0"])],
    ids=["unscored", "over-the-floor"],
)
def test_cve_first_read_long_after_publication_is_matched_by_its_version(
    daily: Any, fake: FakeSources, workdir: Path, first: float | None, listed: list[str]
) -> None:
    """第一次讀到的版本比發布日晚了 8 天：列的日子超出回溯範圍，版本還在範圍內，照常比對。"""
    fake.eod[day(15)] = []
    for d in range(16, 24):
        daily(d)
    published = "2026-11-16T03:00:00Z"
    daily(24, _hit(published, "24T09", score=first), hour=10, digest=False)
    row = State(workdir / "state").load_daily(day(16)).new[CID]
    assert row.matched is None and _waiting(workdir, 24) == {CID}
    daily(24, _hit(published, "24T09", score=first))
    daily(25, _hit(published, "25T05", score=8.0))
    daily(26)
    assert _listed(fake) == listed


@pytest.mark.parametrize("kept", [True, False], ids=["hourly-kept", "hourly-not-kept"])
@pytest.mark.parametrize("again", ["24T09", "24T17"], ids=["same-version", "updated-again"])
def test_cve_is_matched_the_same_whether_the_run_that_read_it_first_was_kept(
    daily: Any, fake: FakeSources, kept: bool, again: str
) -> None:
    """讀到它的那次 hourly 沒有保存狀態，之後的 daily 才第一次寫入這一列：結果和有保存時相同。

    發布日是讀到那天往前 7 天。updated-again：daily 讀到的是同一天稍晚的版本，日期已經是台灣
    的隔天，離發布日 8 天。
    """
    fake.eod[day(15)] = []
    for d in range(16, 24):
        daily(d)
    published = "2026-11-17T03:00:00Z"
    if kept:
        daily(24, _hit(published, "24T09", score=None), hour=10, digest=False)
    daily(24, _hit(published, again, score=None))
    daily(25)
    assert _listed(fake) == ["未評分"]


@pytest.mark.parametrize("kept", [True, False], ids=["hourlies-kept", "hourlies-not-kept"])
def test_score_given_after_a_long_outage_is_listed_whether_the_hourlies_were_kept(
    daily: Any, run: Run, fake: FakeSources, kept: bool
) -> None:
    """停跑 11 天（10 到 20 日），12 日發布的未評分 CVE 在恢復當天（21 日 10 時）補上 8.0。

    恢復後 cve 每次補讀 8 個過去的日子，由新到舊，第二次執行才讀到 12 日。兩次 hourly 的狀態
    有保存時，列先以未評分的版本寫入；沒有保存時，daily 第一個寫入的版本就是 8.0。兩種情況
    列的內容相同，8.0 的版本在回溯範圍內，都列出。
    """
    published = "2026-11-12T03:00:00Z"
    fake.eod[day(7)] = []
    daily(8)
    daily(9)
    for d in range(10, 21):
        fake.eod[day(d)] = []
    fake.eod[day(12)] = [_hit(published, score=None)]
    if kept:
        for hour in (1, 5):
            fake.hourly[day(21), hour] = []
            assert run("cve", now=at(21, hour)) == 0
    daily(21, _hit(published, "21T10", score=8.0))
    daily(22)
    assert _listed(fake) == ["8.0"]


def test_cve_published_again_after_a_rejection_is_matched_by_its_new_version(
    daily: Any, fake: FakeSources
) -> None:
    """列出過的 CVE 撤回後，以 9 天前的原發布日重新發布：列是新的，版本在回溯範圍內，再比對一次。"""
    published = "2026-11-14T03:00:00Z"
    daily(13)
    daily(14, _hit(published, score=8.0))
    for d in range(15, 20):
        daily(d)
    daily(20, _hit(published, "20T05", state="REJECTED"))
    daily(21)
    daily(22)
    assert _listed(fake) == ["8.0"]
    daily(23, _hit(published, "23T05", score=8.0))
    daily(24)
    assert _listed(fake) == ["8.0", "8.0"]


def test_unscored_cve_is_not_listed_again_when_the_digest_reads_its_score_removed(
    daily: Any, run: Run, fake: FakeSources
) -> None:
    """未評分時列出過，cve 套用了 8.0；摘要讀到的下一個版本又沒有分數：不再列一次未評分。"""
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T05", score=8.0), digest=False)
    del fake.eod[day(25)]
    fake.hourly[day(25), 23] = [_hit(published, "25T22:40", score=None)]
    assert run("digest", now=at(25, 23), watchlist=WATCHLIST) == 0
    assert _listed(fake) == ["未評分"]


@pytest.mark.parametrize("skipped", [0, 6], ids=["yesterday", "first-day-in-range"])
def test_cve_updated_before_its_publication_date_is_matched_by_its_day(
    daily: Any, run: Run, fake: FakeSources, skipped: int
) -> None:
    """dateUpdated 比 datePublished 早了超過 7 天：列的日子還在回溯範圍內，照常比對。

    skipped 是摘要停了幾天：停 6 天時，這一列在回溯範圍的第一天。
    """
    daily(16)
    daily(17, _hit("2026-11-17T02:00:00Z", "03T02", score=8.0), digest=False)
    for d in range(18, 18 + skipped):
        daily(d, digest=False)
    fake.requested.clear()
    assert run("digest", now=at(17 + skipped), watchlist=WATCHLIST) == 0
    assert _listed(fake) == ["8.0"]
    # 版本的日期早於回溯範圍：從範圍的第一天（台灣的今天往前 7 天）讀起，不往前讀。
    first = min(url for url in fake.requested if "end_of_day" in url)
    assert first == cvelist.eod_url(day(17 + skipped + 1 - 7 - 1))


def test_version_from_the_first_day_in_range_is_matched(daily: Any, fake: FakeSources) -> None:
    """摘要停了幾天：14 日的列超出範圍，但它的版本在回溯範圍的第一天，照常比對。"""
    published = "2026-11-14T02:00:00Z"
    daily(13)
    daily(14, _hit(published, score=8.0), digest=False)
    daily(15, digest=False)
    daily(16, _hit(published, "16T17", score=8.5), digest=False)
    for d in range(17, 23):
        daily(d, digest=False)
    daily(23)
    assert _listed(fake) == ["8.5"]


def test_digest_reads_deltas_from_the_oldest_version_it_matches(
    daily: Any, run: Run, fake: FakeSources
) -> None:
    """摘要重新讀取的範圍：輪到的列裡最早的版本那天到今天，不是整個回溯範圍。"""
    fake.eod[day(15)] = []
    for d in range(16, 24):
        daily(d)
    daily(24, _hit("2026-11-24T02:00:00Z", score=8.0), digest=False)
    fake.requested.clear()
    assert run("digest", now=at(24), watchlist=WATCHLIST) == 0
    deltas = {url for url in fake.requested if "/releases/" in url}
    assert deltas == {cvelist.eod_url(day(23)), cvelist.hourly_url(day(24), 22)}
    # 22 日發布、24 日才讀到的那一筆：22 日與 23 日的列都比對過了，只讀它的版本所在的 24 日以後。
    late = _hit("2026-11-22T02:00:00Z", "25T03", cve_id=OTHER, score=8.0)
    daily(25, late, digest=False)
    fake.requested.clear()
    assert run("digest", now=at(25), watchlist=WATCHLIST) == 0
    deltas = {url for url in fake.requested if "/releases/" in url}
    assert deltas == {cvelist.eod_url(day(24)), cvelist.hourly_url(day(25), 22)}
    assert _hit_ids(fake) == [CID, OTHER]
    # 兩筆的版本在不同的日子：從較早的那天讀起，一次讀完。
    records = [
        _hit("2026-11-25T02:00:00Z", cve_id="CVE-2026-94003", score=8.0),
        _hit("2026-11-26T02:00:00Z", cve_id="CVE-2026-94004", score=8.0),
    ]
    daily(26, *records, digest=False)
    fake.requested.clear()
    assert run("digest", now=at(26), watchlist=WATCHLIST) == 0
    deltas = {url for url in fake.requested if "/releases/" in url}
    assert deltas == {
        cvelist.eod_url(day(24)),
        cvelist.eod_url(day(25)),
        cvelist.hourly_url(day(26), 22),
    }
    assert _hit_ids(fake)[2:] == ["CVE-2026-94003", "CVE-2026-94004"]


def _products(record: dict[str, Any], versions: list[list[tuple[str, str]]]) -> dict[str, Any]:
    """把 record 的受影響產品換成幾項命中的產品，各有幾個 (起始版本, 修補版本)。"""
    affected = record["containers"]["cna"]["affected"][0]
    record["containers"]["cna"]["affected"] = [
        affected
        | {"versions": [{"version": a, "lessThan": b, "status": "affected"} for a, b in ranges]}
        for ranges in versions
    ]
    return record


@pytest.mark.parametrize(
    ("versions", "detail"),
    [
        # 200 項產品各一個範圍。
        (
            [[(f"{n}.0", f"{n}.2")] for n in range(1, 201)],
            "1.0 – &lt; 1.2, 2.0 – &lt; 2.2, 3.0 – &lt; 3.2, 4.0 – &lt; 4.2…"
            "・修補 1.2, 2.2, 3.2, 4.2…",
        ),
        # 6 項產品各 6 個範圍：每項的摘要已經各取 4 個，合起來還是只列 4 個。
        (
            [[(f"{p}.{n}", f"{p}.{n}.9") for n in range(6)] for p in range(1, 7)],
            "1.0 – &lt; 1.0.9, 1.1 – &lt; 1.1.9, 1.2 – &lt; 1.2.9, 1.3 – &lt; 1.3.9…"
            "・修補 1.0.9, 1.1.9, 1.2.9, 1.3.9…",
        ),
        # 一項產品 6 個範圍：摘要取了 4 個，結尾的「…」要留著。
        (
            [[(f"1.{n}", f"1.{n}.9") for n in range(6)]],
            "1.0 – &lt; 1.0.9, 1.1 – &lt; 1.1.9, 1.2 – &lt; 1.2.9, 1.3 – &lt; 1.3.9…"
            "・修補 1.0.9, 1.1.9, 1.2.9, 1.3.9…",
        ),
        # 兩項產品有一個範圍相同：只列一次。
        (
            [[("1.0", "1.5"), ("2.0", "2.5")], [("2.0", "2.5"), ("3.0", "3.5")]],
            "1.0 – &lt; 1.5, 2.0 – &lt; 2.5, 3.0 – &lt; 3.5・修補 1.5, 2.5, 3.5",
        ),
    ],
    ids=["many-products", "many-ranges-each", "one-product", "shared-range"],
)
def test_stack_line_lists_at_most_four_version_ranges(
    daily: Any, fake: FakeSources, versions: list[list[tuple[str, str]]], detail: str
) -> None:
    """命中的受影響產品很多時，受影響版本與修補版本各只列 4 個，整行不會被硬切成幾則訊息。"""
    daily(24, _products(_hit("2026-11-24T02:00:00Z", score=8.0), versions))
    (message,) = fake.sent
    assert message.text.splitlines()[-1] == f"  受影響 {detail}（文件庫）"


@pytest.mark.parametrize(
    ("versions", "detail"),
    [
        # 一項產品 3 個範圍，不到上限：最後一個範圍不能只剩前半。
        (
            [["< 2.27.7", ">= 2.28.0, < 2.28.6", ">= 3.0.0, < 3.0.2"]],
            "&lt; 2.27.7, &gt;= 2.28.0, &lt; 2.28.6, &gt;= 3.0.0, &lt; 3.0.2",
        ),
        # 兩項產品的範圍下界相同、上界不同：是兩個範圍，下界不算重複。
        (
            [[">= 2.0.0, < 2.5.1"], [">= 2.0.0, < 3.0.0"]],
            "&gt;= 2.0.0, &lt; 2.5.1, &gt;= 2.0.0, &lt; 3.0.0",
        ),
        # 一個字串列了 8 個版本：是 1 個項目，不截斷。
        ([[", ".join(f"1.{n}" for n in range(8))]], ", ".join(f"1.{n}" for n in range(8))),
        # 5 個範圍：列出完整的 4 個。
        (
            [[f">= {n}.0, < {n}.5" for n in range(1, 6)]],
            ", ".join(f"&gt;= {n}.0, &lt; {n}.5" for n in range(1, 5)) + "…",
        ),
    ],
    ids=["ranges", "shared-bound", "version-list", "over-the-limit"],
)
def test_stack_line_keeps_a_version_written_with_commas_whole(
    daily: Any, fake: FakeSources, versions: list[list[str]], detail: str
) -> None:
    """版本字串本身含「, 」（一個字串寫一個範圍，或列出幾個版本）：是一個項目，不拆開。"""
    record = _hit("2026-11-24T02:00:00Z", score=8.0)
    affected = record["containers"]["cna"]["affected"][0]
    record["containers"]["cna"]["affected"] = [
        affected | {"versions": [{"version": v, "status": "affected"} for v in product]}
        for product in versions
    ]
    daily(24, record)
    (message,) = fake.sent
    assert message.text.splitlines()[-1] == f"  受影響 {detail}・修補版本不明（文件庫）"


def test_record_without_date_updated_is_matched_in_a_utc_site(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """site.timezone 是 UTC，紀錄沒有 dateUpdated：版本是讀到它的 delta 涵蓋到的時間。

    end_of_day 涵蓋到隔天 0 時，列的版本落在隔天；摘要補讀更早的 delta 才讀得到這一筆。
    另一筆在 26 日升到門檻，它較舊的版本在補讀的 delta 裡，不能蓋過先讀到的新版本。
    """
    text = config_text(subscribe=False, timezone="UTC")
    (workdir / "config.toml").write_text(text, encoding="utf-8")
    record = _hit("2026-11-25T10:00:00Z", score=8.0)
    del record["cveMetadata"]["dateUpdated"]
    other = "2026-11-24T10:00:00Z"
    daily(24, _hit(other, cve_id=OTHER, score=5.0))
    daily(25, record)
    assert _hit_ids(fake) == []
    daily(26, _hit(other, "26T10", cve_id=OTHER, score=8.5), digest=False)
    fake.requested.clear()
    assert run("digest", now=at(26), watchlist=WATCHLIST) == 0
    assert _hit_ids(fake) == [OTHER, CID]
    deltas = [url for url in fake.requested if "/releases/" in url]
    assert len(deltas) == len(set(deltas)) and cvelist.eod_url(day(25)) in deltas
    daily(27)
    assert _hit_ids(fake) == [OTHER, CID]


def test_same_version_date_in_two_deltas_uses_the_later_delta(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """補讀到的版本和先讀到的日期相同時，用日子較晚的 delta 裡的，和 cve 合併 delta 的規則相同。

    25 日的 end_of_day 裡沒有 dateUpdated 的 5.0，版本是隔天 0 時；26 日的版本 dateUpdated
    正好是 0 時，升到 8.5。另一筆沒有 dateUpdated，讓摘要補讀 25 日的 delta。
    """
    text = config_text(subscribe=False, timezone="UTC")
    (workdir / "config.toml").write_text(text, encoding="utf-8")
    published = "2026-11-24T10:00:00Z"
    daily(24, _hit(published, cve_id=OTHER, score=5.0))
    undated = [_hit("2026-11-25T10:00:00Z", score=8.0), _hit(published, cve_id=OTHER, score=5.0)]
    for record in undated:
        del record["cveMetadata"]["dateUpdated"]
    daily(25, *undated)
    daily(26, _hit(published, "26T00", cve_id=OTHER, score=8.5))
    assert _hit_ids(fake) == [OTHER, CID]


def test_version_dated_later_than_its_delta_is_read_from_the_earlier_delta(
    daily: Any, fake: FakeSources
) -> None:
    """dateUpdated 寫成未來的時間：這個版本在 22 日的 delta 裡，之後的版本日期都比它早。

    摘要先讀到 24 日那個日期較早的版本，補讀更早的 delta 之後，以日期較晚的為準。
    """
    published = "2026-11-22T02:00:00Z"
    daily(21)
    daily(22, _hit(published, "30T00", score=8.0), digest=False)
    daily(23, digest=False)
    other = _hit("2026-11-24T03:00:00Z", cve_id=OTHER, score=8.0)
    daily(24, _hit(published, "24T10", score=8.0), other)
    assert _hit_ids(fake) == [CID, OTHER]
    daily(25)
    assert _hit_ids(fake) == [CID, OTHER]


def test_score_raised_on_the_first_day_in_range_is_listed_when_the_runs_resume(
    daily: Any, fake: FakeSources
) -> None:
    """停跑 8 個 UTC 日之後恢復：恢復那天往前 7 天（台灣 14 日）升到門檻的分數要列出。

    未評分時列出過；13 日 21 時補上 6.5，23:46Z（台灣 14 日）升到 9.5，只在 13 日的 end_of_day
    裡。14 到 20 日沒有執行。21 日恢復的那一次 cve 就要補到 13 日：隔天才套用的話，這個版本
    已經超出回溯範圍。
    """
    published = "2026-11-11T10:00:00Z"
    fake.eod[day(10)] = []
    daily(11, _hit(published, score=None))
    daily(12)
    daily(13, _hit(published, "13T21", score=6.5))
    fake.eod[day(13)] = [_hit(published, "13T23:46", score=9.5)]
    for d in range(14, 21):
        fake.eod[day(d)] = []
    daily(21, hour=3)
    assert _listed(fake) == ["未評分", "9.5"]
    daily(21)
    daily(22)
    assert _listed(fake) == ["未評分", "9.5"]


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
    assert _listed(fake) == ["8.0"]


def test_score_raised_long_after_publication_is_listed(
    run: Run, daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """發布超過 7 天才升到門檻：記在更新那天，不受發布日的期限影響。"""
    state = State(workdir / "state")
    published = "2026-11-12T03:00:00Z"
    fake.eod[day(12)] = [_hit(published, score=5.0)]
    for d in range(11, 24):
        fake.eod.setdefault(day(d), [])
    fake.hourly[day(24), 22] = []
    assert run("cve", "--backfill-days", "13", now=at(24)) == 0
    state.save_digest_day(day(24))
    daily(25, _hit(published, "25T10", score=8.0))
    assert _listed(fake) == ["8.0"]
    daily(26)
    assert _listed(fake) == ["8.0"]


def test_old_update_is_not_kept_for_matching(
    run: Run, daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """補讀到 14 日的升分，距今超過 7 天：不比對，記下升分後的分數，之後不再輪到。"""
    state = State(workdir / "state")
    published = "2026-11-12T03:00:00Z"
    fake.eod[day(12)] = [_hit(published, score=5.0)]
    for d in range(11, 24):
        fake.eod.setdefault(day(d), [])
    fake.hourly[day(24), 22] = []
    assert run("cve", "--backfill-days", "13", now=at(24)) == 0
    state.save_digest_day(day(24))
    fake.eod[day(14)] = [_hit(published, "14T03", score=8.0)]
    fake.hourly[day(25), 22] = []
    assert run("cve", "--backfill-days", "14", now=at(25)) == 0
    assert state.load_daily(day(12)).new[CID].score == 8.0
    assert _waiting(workdir, 25) == set()
    assert run("digest", now=at(25), watchlist=WATCHLIST) == 0
    assert _listed(fake) == [] and state.load_daily(day(12)).new[CID].matched == 8.0
    assert _waiting(workdir, 26) == set()


def test_late_cve_does_not_bring_back_the_rest_of_its_day(daily: Any, fake: FakeSources) -> None:
    """24 日處理過之後才讀到另一筆 24 日的 CVE：下一次只列晚到的那一筆。"""
    other = "CVE-2026-94002"
    published = "2026-11-24T10:00:00Z"
    daily(24, _hit(published, score=8.0))
    late = cve(other, vendor="Quillstore", product="Quillstore", published=published, score=7.5)
    daily(25, late)
    hits = [line for m in fake.sent for line in m.text.splitlines() if "Quillstore：" in line]
    assert [(CID in line, other in line) for line in hits] == [(True, False), (False, True)]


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
    assert state.load_daily(day(26)).new[CID].matched == 8.0
    assert _listed(fake) == ["8.0"]
    daily(27)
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
    assert _listed(fake) == ["未評分", "8.0"]
    daily(27)
    assert _listed(fake) == ["未評分", "8.0"]


def test_rejected_cve_leaves_no_marks(daily: Any, workdir: Path) -> None:
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None), hour=15, digest=False)
    daily(24, _hit(published, "24T18", score=8.0), digest=False)
    state = State(workdir / "state")
    assert CID in state.load_daily(day(25)).rescored and _waiting(workdir, 24) == {CID}
    daily(25, cve(CID, state="REJECTED", updated="2026-11-25T10:00:00Z"), digest=False)
    assert CID not in state.load_daily(day(25)).rescored and _waiting(workdir, 25) == set()
    assert not any(CID in state.load_daily(d).new for d in state.daily_days())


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
    rows = State(workdir / "state").load_daily(day(25)).new
    assert {i for i, row in rows.items() if row.matched is None} == {
        CID,
        "CVE-2026-94003",
        "CVE-2026-94004",
    }
    assert rows["CVE-2026-94002"].matched == 5.0
    assert _waiting(workdir, 26) == {CID, "CVE-2026-94003", "CVE-2026-94004"}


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
    assert _waiting(workdir, 26) == set() and state.load_digest_day() == day(25)


def test_cve_moved_out_of_range_is_not_matched_again(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """補上分數之後，發布日改到收錄範圍之前：列已經移除，不再比對。"""
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T05", score=8.0), hour=6, digest=False)
    daily(25, _hit("2026-11-20T15:00:00Z", "25T09", score=8.0))
    state = State(workdir / "state")
    assert CID in state.load_daily(day(25)).rescored
    assert not any(CID in state.load_daily(d).new for d in state.daily_days())
    assert _listed(fake) == ["未評分"]
    assert _waiting(workdir, 26) == set()


def test_score_raised_while_its_first_score_waits_is_listed_once(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """未評分時列出過。第一次的分數 5.0 記在 26 日的 rescored，隔天又升到 8.0：只列一次。"""
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T17", score=5.0))
    state = State(workdir / "state")
    assert CID in state.load_daily(day(26)).rescored
    daily(26, _hit(published, "26T17", score=8.0))
    assert _listed(fake) == ["未評分", "8.0"]
    daily(27)
    daily(28)
    assert _listed(fake) == ["未評分", "8.0"]


def test_score_removed_and_added_back_at_the_threshold_is_listed(
    daily: Any, fake: FakeSources
) -> None:
    """未評分 → 6.5 → 分數被移除 → 8.0：第一次達到門檻，列出。"""
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T05", score=6.5))
    daily(26, _hit(published, "26T05", score=None))
    daily(27, _hit(published, "27T05", score=8.0))
    daily(28)
    assert _listed(fake) == ["未評分", "8.0"]


def test_unscored_cve_is_not_listed_again_when_its_score_is_removed(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """未評分時列出過；補上 6.5（rescored 記在還沒處理的 26 日）之後分數又被移除。"""
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T17", score=6.5), digest=False)
    assert CID in State(workdir / "state").load_daily(day(26)).rescored
    daily(26, _hit(published, "26T05", score=None))
    daily(27)
    assert _listed(fake) == ["未評分"]


@pytest.mark.parametrize("dip", [5.0, None])
def test_cve_listed_at_the_threshold_is_not_listed_again(
    daily: Any, fake: FakeSources, dip: float | None
) -> None:
    """列出過門檻以上的分數：降到門檻以下再升回來、分數被移除再補上，都不再列。"""
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=8.0))
    daily(25, _hit(published, "25T05", score=dip))
    daily(26, _hit(published, "26T05", score=9.5))
    daily(27)
    assert _listed(fake) == ["8.0"]


def test_cve_scored_while_the_digest_is_down_is_listed_when_it_resumes(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """14 日發布、未評分，摘要從 14 日起停了 8 天，19 日補上 8.0。

    23 日恢復時 14 日的列已經超過回溯範圍，由 19 日的 rescored 比對。
    """
    state = State(workdir / "state")
    published = "2026-11-14T03:00:00Z"
    daily(13)
    daily(14, _hit(published, score=None), digest=False)
    for d in (15, 16, 17):
        daily(d, digest=False)
    daily(18, _hit(published, "18T17", score=8.0), digest=False)
    assert CID in state.load_daily(day(19)).rescored
    for d in (19, 20, 21):
        daily(d, digest=False)
    daily(22)
    assert state.load_digest_day() == day(22)
    assert _listed(fake) == ["8.0"]
    daily(23)
    assert _listed(fake) == ["8.0"]


def test_cve_moved_while_its_first_score_waits_is_listed_once(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """未評分時列出過；第一次的分數晚到，記在處理過的 24 日。下一次摘要之前發布日改到今天。"""
    daily(24, _hit("2026-11-24T02:00:00Z", score=None))
    state = State(workdir / "state")
    daily(25, _hit("2026-11-24T02:00:00Z", "24T10", score=8.0), hour=5, digest=False)
    assert _waiting(workdir, 25) == {CID}
    moved = _hit("2026-11-25T17:00:00Z", "25T18", score=8.0)
    daily(25, moved)
    assert CID in state.load_daily(day(26)).new
    assert _listed(fake) == ["未評分", "8.0"]
    daily(26, moved)
    daily(27)
    assert _listed(fake) == ["未評分", "8.0"]


def test_raised_floor_lists_a_cve_that_reaches_it(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """8.0 時列出過；watchlist.cvss 調高到 9.0 之後升到 9.5，對新的門檻是第一次達到。"""
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=8.0))
    text = config_text(subscribe=False, watchlist__cvss=9.0)
    (workdir / "config.toml").write_text(text, encoding="utf-8")
    daily(25, _hit(published, "25T05", score=9.5))
    assert _listed(fake) == ["8.0", "9.5"]


@pytest.mark.parametrize(
    ("record", "older"),
    [
        (cve(CID, score=8.0), False),
        (cve(CID, score=5.0), True),
        (cve(CID, score=None), True),
        (cve(CID, state="REJECTED"), True),
    ],
    ids=["same-score", "other-score", "unscored", "rejected"],
)
def test_record_is_compared_by_score_when_the_row_has_no_version(
    record: dict[str, Any], older: bool
) -> None:
    """升級前寫入的列沒有版本：讀到的分數和列不同時，當成比列舊。"""
    assert _older(parse_record(record), Row(8.0, "high")) is older


def test_matched_does_not_depend_on_hits(daily: Any, workdir: Path) -> None:
    """matched 記在公開的狀態檔：有沒有命中都記比對時的分數。"""
    published = "2026-11-24T02:00:00Z"
    scores = {"CVE-2026-94002": 7.5, "CVE-2026-94003": None, "CVE-2026-94004": 5.0}
    daily(
        24,
        _hit(published, score=8.0),
        *(cve(i, published=published, score=s) for i, s in scores.items()),
    )
    rows = State(workdir / "state").load_daily(day(24)).new
    assert {i: r.matched for i, r in rows.items()} == {
        CID: 8.0,
        "CVE-2026-94002": 7.5,
        "CVE-2026-94003": UNSCORED,
        "CVE-2026-94004": 5.0,
    }


def test_digest_without_a_watchlist_marks_rows_and_reads_no_records(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """沒有技術棧清單時照樣記下比對過，不讀取 delta；之後加上清單，只有升到門檻的才列。"""
    published = "2026-11-24T02:00:00Z"
    low = "CVE-2026-94002"

    def other(score: float, updated: str | None = None) -> dict[str, Any]:
        return cve(
            low,
            vendor="Quillstore",
            product="Quillstore",
            published=published,
            updated=updated,
            score=score,
        )

    # 9.8 分的在關注清單裡有紀錄，不必讀取 delta。
    critical = cve("CVE-2026-94003", published=published, score=9.8)
    daily(24, _hit(published, score=8.0), other(5.0), critical, digest=False)
    fake.requested.clear()
    assert run("digest", now=at(24)) == 0
    assert not any("cvelistV5" in url for url in fake.requested)
    rows = State(workdir / "state").load_daily(day(24)).new
    assert {i: r.matched for i, r in rows.items()} == {CID: 8.0, low: 5.0, "CVE-2026-94003": 9.8}
    assert [r.products for r in rows.values()] == [None] * 3
    daily(25, _hit(published, "25T05", score=9.5), other(8.5, "2026-11-25T05:00:00Z"))
    hits = [line for m in fake.sent for line in m.text.splitlines() if "Quillstore：" in line]
    assert len(hits) == 1 and low in hits[0]


def test_row_compared_before_matched_was_recorded_is_not_listed_again(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """列只有四欄的狀態檔：處理過的日子裡的列當成以目前的分數比對過。

    之後發布日改到還沒處理的日子，分數降下又升回來，都不再列。
    """
    daily(24, _hit("2026-11-24T02:00:00Z", score=8.0))
    drop_versions(workdir / "state")
    daily(25, _hit("2026-11-25T17:00:00Z", "25T18", score=5.0))
    state = State(workdir / "state")
    assert state.load_daily(day(26)).new[CID].matched == 8.0
    daily(26, _hit("2026-11-25T17:00:00Z", "26T05", score=9.5))
    daily(27)
    assert _listed(fake) == ["8.0"]


@pytest.mark.parametrize(("later", "listed"), [(8.0, ["未評分", "8.0"]), (None, ["未評分"])])
def test_first_score_waiting_in_an_old_state_file_is_listed_once(
    daily: Any,
    fake: FakeSources,
    workdir: Path,
    later: float | None,
    listed: list[str],
) -> None:
    """列只有四欄的狀態檔：未評分時列出過，第一次的分數記在還沒處理的日子的 rescored。

    當成比對時還沒有分數。later 是那天處理時的分數：分數又被移除的不再列一次未評分。
    """
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T17", score=6.5 if later is None else later), digest=False)
    state = State(workdir / "state")
    drop_versions(state.root)
    assert CID in state.load_daily(day(26)).rescored and _late(workdir) == {}
    daily(26, _hit(published, "26T05", score=later))
    assert state.load_daily(day(24)).new[CID].matched == (UNSCORED if later is None else later)
    daily(27)
    assert _listed(fake) == listed


def test_unscored_row_from_an_old_state_file_is_not_listed_again_when_it_moves(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """列只有四欄的狀態檔：未評分時列出過，之後發布日改到還沒處理的日子。"""
    daily(24, _hit("2026-11-24T02:00:00Z", score=None))
    drop_versions(workdir / "state")
    daily(25, _hit("2026-11-25T17:00:00Z", "25T18", score=None))
    assert State(workdir / "state").load_daily(day(26)).new[CID].matched == UNSCORED
    daily(26)
    assert _listed(fake) == ["未評分"]
    daily(27, _hit("2026-11-25T17:00:00Z", "27T05", score=8.0))
    daily(28)
    assert _listed(fake) == ["未評分", "8.0"]


def test_first_score_already_listed_in_an_old_state_file_is_not_listed_again(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """列只有四欄的狀態檔：rescored 那天處理過了，補上的分數已經列出，不算還在等。"""
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T05", score=8.0))
    assert _listed(fake) == ["未評分", "8.0"]
    drop_versions(workdir / "state")
    daily(26, _hit(published, "26T05", score=5.0))
    daily(27, _hit(published, "27T05", score=9.5))
    daily(28)
    assert _listed(fake) == ["未評分", "8.0"]


def test_digest_alone_on_an_old_state_file_does_not_list_again(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """列只有四欄的狀態檔，沒有先執行 cve 就執行摘要。

    未評分時列出過，補上 6.5 之後分數又被移除；rescored 在還沒處理的 26 日。
    """
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T17", score=6.5), digest=False)
    daily(26, _hit(published, "26T04", score=None), hour=5, digest=False)
    state = State(workdir / "state")
    drop_versions(state.root)
    assert CID in state.load_daily(day(26)).rescored
    assert run("digest", now=at(26), watchlist=WATCHLIST) == 0
    assert state.load_digest_day() == day(26)
    assert _listed(fake) == ["未評分"]


def test_unmatched_cve_moved_to_today_is_listed_tomorrow(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """24 日處理過之後才讀到的 CVE，比對之前發布日改到今天（台灣 26 日）：和今天的列一樣等明天。"""
    daily(24)
    daily(25, _hit("2026-11-24T03:00:00Z", score=8.0), hour=3, digest=False)
    assert _waiting(workdir, 25) == {CID}
    moved = _hit("2026-11-25T17:00:00Z", "25T18", score=8.0)
    daily(25, moved)
    assert _listed(fake) == [] and _waiting(workdir, 25) == set()
    daily(26, moved)
    assert _listed(fake) == ["8.0"]
    daily(27)
    assert _listed(fake) == ["8.0"]


def test_score_raised_today_is_listed_by_the_next_digest(daily: Any, fake: FakeSources) -> None:
    """5.0 時比對過；台灣 26 日凌晨升到 8.0，當天 06:30 的摘要就列出，隔天不再列。"""
    published = "2026-11-23T02:00:00Z"
    daily(23, _hit(published, score=5.0))
    daily(24)
    daily(25, _hit(published, "25T18", score=8.0))
    assert _listed(fake) == ["8.0"]
    daily(26)
    assert _listed(fake) == ["8.0"]


def test_first_score_waiting_in_late_in_an_old_state_file_is_listed(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """列只有四欄的狀態檔：未評分時列出過，第一次的分數記在處理過的 25 日的 late。"""
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25)
    daily(26, _hit(published, "25T10", score=8.0), hour=3, digest=False)
    state = State(workdir / "state")
    drop_versions(state.root)
    assert _late(workdir) == {"2026-11-25": [CID]}
    daily(26, _hit(published, "25T10", score=8.0))
    assert _late(workdir) == {}
    assert _listed(fake) == ["未評分", "8.0"]
    daily(27)
    assert _listed(fake) == ["未評分", "8.0"]


def test_first_score_waiting_in_an_old_state_file_is_listed_for_a_row_out_of_range(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """列只有四欄的狀態檔：14 日發布、未評分時列出過，補上的分數記在還沒處理的日子的 rescored。

    沒有先執行 cve 就執行摘要，列沒有版本，日子也超出回溯範圍：依 rescored 的日子算，照樣比對。
    """
    published = "2026-11-14T02:00:00Z"
    fake.eod[day(13)] = []
    daily(14, _hit(published, score=None))
    for d in range(15, 24):
        daily(d)
    daily(24, _hit(published, "24T17", score=8.0), digest=False)
    state = State(workdir / "state")
    drop_versions(state.root)
    assert CID in state.load_daily(day(25)).rescored and _late(workdir) == {}
    assert run("digest", now=at(24), watchlist=WATCHLIST) == 0
    assert _listed(fake) == ["未評分", "8.0"]
    daily(25)
    assert _listed(fake) == ["未評分", "8.0"]


def test_first_score_in_an_old_state_file_counts_after_the_digest_was_down(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """列只有四欄的狀態檔：摘要停了 8 天，14 日發布的未評分 CVE 在 19 日補上分數，還沒比對過。

    列沒有版本，日子超出回溯範圍：依 rescored 的日子算，還在範圍內，恢復時照常比對。
    """
    published = "2026-11-14T03:00:00Z"
    daily(13)
    daily(14, _hit(published, score=None), digest=False)
    for d in (15, 16, 17):
        daily(d, digest=False)
    daily(18, _hit(published, "18T17", score=8.0), digest=False)
    for d in (19, 20, 21):
        daily(d, digest=False)
    drop_versions(workdir / "state")
    daily(22)
    assert _listed(fake) == ["8.0"]
    daily(23)
    assert _listed(fake) == ["8.0"]


def test_epss_alone_on_an_old_state_file_keeps_the_cves_that_wait(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """列只有四欄的狀態檔，沒有先執行 cve 就執行 epss。

    epss 改寫每日檔之前先補上 matched：late 裡還沒比對的列不會被當成比對過。
    """
    published = "2026-11-24T15:00:00Z"
    daily(24)
    daily(25, _hit(published, score=8.0), hour=3, digest=False)
    state = State(workdir / "state")
    drop_versions(state.root)
    assert _late(workdir) == {"2026-11-24": [CID]}
    fake.epss = epss_csv({CID: (0.5, 0.99)}, "2026-11-25")
    assert run("epss", now=at(25)) == 0
    assert state.load_daily(day(24)).new[CID].cross
    daily(25, _hit(published, score=8.0))
    assert _listed(fake) == ["8.0"]


def test_first_digest_covers_only_yesterday(daily: Any, fake: FakeSources) -> None:
    """沒有 last_day：只處理昨天，前天發布的不列。"""
    daily(23, _hit("2026-11-23T02:00:00Z", cve_id="CVE-2026-94002", score=8.0), digest=False)
    daily(24, _hit("2026-11-24T02:00:00Z", score=8.0))
    daily(25)
    assert _hit_ids(fake) == [CID]


def test_digest_goes_back_seven_days(daily: Any, fake: FakeSources, workdir: Path) -> None:
    """摘要從 14 日起沒有執行，23 日恢復：回溯到 16 日，15 日發布的不列，記下比對過。"""
    daily(13)
    daily(14, digest=False)
    daily(15, _hit("2026-11-15T02:00:00Z", cve_id="CVE-2026-94002", score=8.0), digest=False)
    daily(16, _hit("2026-11-16T02:00:00Z", score=8.0), digest=False)
    for d in range(17, 22):
        daily(d, digest=False)
    daily(22)
    daily(23)
    assert _hit_ids(fake) == [CID]
    skipped = State(workdir / "state").load_daily(day(15)).new["CVE-2026-94002"]
    assert skipped.matched == 8.0 and _waiting(workdir, 24) == set()


# 名稱 → (先前各日的紀錄, 最後一天的紀錄, 各則摘要依序列出的 CVE, 最後各筆的列在 11 月幾日)。
# 最後一天的 cve 被停止。
STOPPED: dict[str, tuple[dict[int, list[Any]], tuple[int, list[Any]], list[str], dict[str, int]]]
STOPPED = {
    # 24 日的列補上分數：rescored 寫在 26 日的檔案。
    "scored-on-a-later-day": (
        {24: [_hit("2026-11-24T15:00:00Z", score=None)], 25: []},
        (26, [_hit("2026-11-24T15:00:00Z", "26T03", score=8.0)]),
        [CID, CID],
        {CID: 24},
    ),
    "moved-later": (
        {24: [_hit("2026-11-24T15:00:00Z", score=8.0)]},
        (25, [_hit("2026-11-25T10:00:00Z", "25T10", score=8.0)]),
        [CID],
        {CID: 25},
    ),
    "moved-earlier": (
        {23: [], 24: [], 25: [_hit("2026-11-25T03:00:00Z", score=8.0)]},
        (26, [_hit("2026-11-24T03:00:00Z", "26T03", score=8.0)]),
        [CID],
        {CID: 24},
    ),
    "moved-later-and-scored": (
        {24: [_hit("2026-11-24T03:00:00Z", score=None)]},
        (25, [_hit("2026-11-25T03:00:00Z", "25T05", score=8.0)]),
        [CID, CID],
        {CID: 25},
    ),
    "moved-earlier-and-scored": (
        {23: [], 24: [], 25: [_hit("2026-11-25T03:00:00Z", score=None)]},
        (26, [_hit("2026-11-24T03:00:00Z", "26T03", score=8.0)]),
        [CID, CID],
        {CID: 24},
    ),
    # 原來的版本 dateUpdated 比 datePublished 早：rescored 寫在原來的日子與新的日子之間。
    "moved-earlier-and-scored-in-between": (
        {23: [], 24: [], 25: [], 26: [_hit("2026-11-26T03:00:00Z", "24T20", score=None)]},
        (27, [_hit("2026-11-24T03:00:00Z", "25T03", score=8.0)]),
        [CID, CID],
        {CID: 24},
    ),
    # 26 日才讀到的列在 baseline 裡，搬到更早的日子。
    "moved-earlier-with-baseline": (
        {22: [], 23: [], 24: [], 25: [], 26: [_hit("2026-11-24T03:00:00Z", "26T03", score=8.0)]},
        (27, [_hit("2026-11-23T03:00:00Z", "27T03", score=8.0)]),
        [CID],
        {CID: 23},
    ),
    # 兩筆在同樣的兩天之間對調，其中一筆同時補上分數。
    "swapped": (
        {
            23: [],
            24: [_hit("2026-11-24T03:00:00Z", score=8.0)],
            25: [_hit("2026-11-25T03:00:00Z", cve_id=OTHER, score=None)],
        },
        (
            26,
            [
                _hit("2026-11-25T03:00:00Z", "26T03", score=8.0),
                _hit("2026-11-24T03:00:00Z", "26T03", cve_id=OTHER, score=9.5),
            ],
        ),
        [CID, OTHER, OTHER],
        {CID: 25, OTHER: 24},
    ),
    "rejected": (
        {
            24: [_hit("2026-11-24T15:00:00Z", score=None)],
            25: [_hit("2026-11-24T15:00:00Z", "25T03", score=8.0)],
        },
        (26, [cve(CID, state="REJECTED", updated="2026-11-26T03:00:00Z")]),
        [CID, CID],
        {},
    ),
}


@pytest.mark.parametrize("name", STOPPED)
def test_cve_stopped_before_a_write_and_run_again_ends_the_same(
    tmp_path: Path, telegram: None, name: str
) -> None:
    """cve 在任何一次寫入狀態檔之前停止，下一次讀到同樣的 delta。

    state/ 與之後摘要列出的，都要和沒有停止時相同。
    """
    earlier, (last, records), listed, rows = STOPPED[name]
    base = tmp_path / "base"
    base.mkdir()
    (base / "config.toml").write_text(config_text(subscribe=False), encoding="utf-8")
    fake = FakeSources()
    fake.eod[day(min(earlier) - 1)] = []

    def call(root: Path, command: str, d: int) -> int:
        argv = ["--config", str(root / "config.toml"), "--state", str(root / "state")]
        argv += ["--watchlist", str(WATCHLIST), command]
        return main(argv, transport=fake.transport(), now=at(d))

    for d, found in earlier.items():
        fake.hourly[day(d), 22] = fake.eod[day(d)] = found
        assert call(base, "cve", d) == 0 and call(base, "digest", d) == 0
    fake.hourly[day(last), 22] = records

    def finish(root: Path, stop: int) -> tuple[dict[str, str], list[str], list[str]]:
        shutil.copytree(base, root)
        sent = len(fake.sent)
        with pytest.MonkeyPatch.context() as patched:
            writes = Stop(patched, stop).writes
            assert call(root, "cve", last) == (EXIT_INTERRUPTED if stop else 0)
        if stop:
            assert call(root, "cve", last) == 0
        files = {str(p.relative_to(root)): p.read_text() for p in sorted(root.rglob("*.json"))}
        assert call(root, "digest", last) == 0
        shown = _hit_ids(fake)
        del fake.sent[sent:]
        return files, shown, writes

    files, shown, writes = finish(tmp_path / "plain", 0)
    if "baseline" in name:
        assert json.loads(files["state/daily/2026-11-23.json"])["baseline"] == [CID]
    state = State(tmp_path / "plain/state")
    where = {i: d.day.day for d in map(state.load_daily, state.daily_days()) for i in d.new}
    assert shown == listed and where == rows
    for n, write in enumerate(writes, 1):
        got, got_shown, _ = finish(tmp_path / f"stop{n}", n)
        different = sorted(k for k in files.keys() | got.keys() if files.get(k) != got.get(k))
        assert not different and got_shown == shown, (
            f"在第 {n} 次寫入（{write}）之前停止：列出 {got_shown}，不同的檔案 {different}"
        )


def test_digest_does_not_match_the_row_a_stopped_cve_left_on_its_old_day(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """還沒比對的列從 25 日搬到台灣的今天（26 日），從原來的日子刪掉之前被中斷。

    今天的列等明天；留在 25 日的舊列不能先列一次，否則明天會再列一次。
    """
    (workdir / "config.toml").write_text(config_text(subscribe=False), encoding="utf-8")
    state = State(workdir / "state")
    old = Row(8.0, "high", updated=datetime(2026, 11, 25, 3, tzinfo=UTC))
    new = Row(8.0, "high", updated=datetime(2026, 11, 25, 17, tzinfo=UTC))
    state.save_daily(Daily(day(25), new={CID: old}))
    state.save_daily(Daily(day(26), new={CID: new}))
    state.save_digest_day(day(24))
    fake.hourly[day(25), 22] = [_hit("2026-11-25T17:00:00Z", score=8.0)]
    assert run("digest", now=at(25), watchlist=WATCHLIST) == 0
    assert fake.sent == []
    assert [state.load_daily(day(d)).new[CID].matched for d in (25, 26)] == [None, None]


def _affecting(published: str, stamp: str | None, *names: str, **kw: Any) -> dict[str, Any]:
    """受影響產品是 names 的紀錄；名稱也是廠商。沒有名稱時是還沒寫產品的「n/a」。"""
    affected = [
        {
            "vendor": {"Lantern CMS": "Lantern Labs"}.get(name, name),
            "product": name,
            "versions": [{"version": "1.0", "status": "affected"}],
        }
        for name in names or ("n/a",)
    ]
    return _hit(published, stamp, affected=affected, **kw)


def _named(fake: FakeSources) -> list[str]:
    """各則摘要的技術棧段落裡，CID 那一行顯示的清單產品。"""
    lines = [line for m in fake.sent for line in m.text.splitlines()]
    names = ("Quillstore", "Lantern CMS")
    return [
        "、".join(n for n in names if n in line)
        for line in lines
        if CID in line and any(f"{n}：" in line or f"{n}、" in line for n in names)
    ]


@pytest.mark.parametrize("score", [None, 8.0])
def test_product_added_after_the_cve_is_matched_is_listed(
    daily: Any, fake: FakeSources, workdir: Path, score: float | None
) -> None:
    """24 日發布時還沒寫產品，25 日補上：下一次摘要列出，之後不再列。"""
    published = "2026-11-24T03:00:00Z"
    daily(24, _affecting(published, None, score=score))
    assert _named(fake) == [] and _waiting(workdir, 25) == set()
    daily(25, _affecting(published, "25T05", "Quillstore", score=score))
    assert _named(fake) == ["Quillstore"]
    daily(26)
    daily(27, _affecting(published, "27T05", "Quillstore", score=score))
    assert _named(fake) == ["Quillstore"]


@pytest.mark.parametrize(
    "newer",
    [
        {"cpes": ["cpe:2.3:a:quillstore:quillstore:1.0:*:*:*:*:*:*:*"]},
        {"adp_affected": [{"vendor": "quillstore", "product": "quillstore_server"}]},
        {"adp_affected": [{"vendor": "Pellmar", "product": "Pellmar"}]},
    ],
    ids=["cpe", "another-spelling", "not-in-the-list"],
)
def test_product_that_was_already_listed_is_not_listed_again(
    daily: Any, fake: FakeSources, workdir: Path, newer: dict[str, Any]
) -> None:
    """列出之後才補上同一個產品的 CPE 或其他寫法，或補上清單以外的產品。"""
    published = "2026-11-24T03:00:00Z"
    daily(24, _hit(published, score=8.0))
    daily(25, _hit(published, "25T05", score=8.0, **newer))
    daily(26)
    assert _hit_ids(fake) == [CID]
    row = State(workdir / "state").load_daily(day(24)).new[CID]
    assert row.products and not row.more


def test_only_the_added_product_is_listed(daily: Any, fake: FakeSources) -> None:
    published = "2026-11-24T03:00:00Z"
    daily(24, _affecting(published, None, "Quillstore", score=8.0))
    daily(25, _affecting(published, "25T05", "Quillstore", "Lantern CMS", score=8.0))
    assert _named(fake) == ["Quillstore", "Lantern CMS"]


def test_added_product_is_listed_once_the_score_reaches_the_threshold(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """列出過 8.0 之後降到 5.0，同時多了產品；升回 8.0 時只列多出來的產品。"""
    published = "2026-11-24T03:00:00Z"
    both = ("Quillstore", "Lantern CMS")
    daily(24, _affecting(published, None, "Quillstore", score=8.0))
    daily(25, _affecting(published, "25T05", *both, score=5.0), digest=False)
    assert _waiting(workdir, 25) == set()
    daily(25, _affecting(published, "25T05", *both, score=5.0))
    assert _named(fake) == ["Quillstore"]
    daily(26, _affecting(published, "26T05", *both, score=8.0))
    assert _named(fake) == ["Quillstore", "Lantern CMS"]
    daily(27, _affecting(published, "27T05", *both, score=5.0))
    daily(28, _affecting(published, "28T05", *both, score=8.0))
    assert _named(fake) == ["Quillstore", "Lantern CMS"]


def test_added_product_and_first_score_are_listed_together(daily: Any, fake: FakeSources) -> None:
    published = "2026-11-24T03:00:00Z"
    daily(24, _affecting(published, None, "Quillstore", score=None))
    daily(25, _affecting(published, "25T05", "Quillstore", "Lantern CMS", score=8.0))
    daily(26)
    assert _named(fake) == ["Quillstore", "Quillstore、Lantern CMS"]


def test_added_product_read_first_by_the_digest_is_listed_once(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """摘要讀到的版本比 cve 套用的新，已經有產品；之後 cve 套用同一個版本，不再列。"""
    published = "2026-11-25T03:00:00Z"
    daily(25, _affecting(published, None, score=8.0), digest=False)
    del fake.eod[day(25)]
    newer = _affecting(published, "25T22", "Quillstore", score=8.0)
    fake.hourly[day(25), 23] = [newer]
    assert run("digest", now=at(25, 23), watchlist=WATCHLIST) == 0
    fake.eod[day(25)] = [newer]
    daily(26)
    assert _named(fake) == ["Quillstore"] and _waiting(workdir, 27) == set()


def test_product_matched_through_kev_is_not_listed_again(
    daily: Any, run: Run, fake: FakeSources
) -> None:
    """KEV 的產品命中而列出過，CVE 紀錄之後才補上同一個產品。"""
    published = "2026-11-24T03:00:00Z"
    fake.kev = kev_feed([kev_item(CID, vendor="Quillstore", product="Quillstore")])
    assert run("kev", now=at(24, 21)) == 0
    daily(24, _affecting(published, None, score=8.0))
    daily(25, _affecting(published, "25T05", "Quillstore", score=8.0))
    assert _hit_ids(fake) == [CID]


def test_product_that_kev_added_after_the_comparison_is_listed(
    daily: Any, run: Run, fake: FakeSources
) -> None:
    """比對之後 KEV 目錄才有這個產品：看不出推播過沒有，CVE 紀錄補上時照樣列出。"""
    published = "2026-11-24T03:00:00Z"
    daily(24, _affecting(published, None, score=8.0))
    fake.kev = kev_feed([kev_item(CID, vendor="Quillstore", product="Quillstore")])
    assert run("kev", now=at(25, 1)) == 0
    daily(25, _affecting(published, "25T05", "Quillstore", score=8.0))
    daily(26)
    assert _hit_ids(fake) == [CID]


def test_renamed_product_is_listed_again(daily: Any, fake: FakeSources) -> None:
    """舊寫法不在紀錄裡了：狀態檔不記哪一項命中過，每次改寫都再列一次。"""
    published = "2026-11-24T03:00:00Z"
    for d, name in ((24, "Quillstore"), (25, "Quillstore Server"), (26, "Quillstore Server")):
        product = [{"vendor": "Quillstore", "product": name}]
        daily(d, _hit(published, f"{d}T05", affected=product, score=8.0))
    assert _hit_ids(fake) == [CID, CID]


def test_added_product_is_not_listed_when_the_cve_was_never_compared(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """沒有讀過紀錄就記下 matched 的列不知道比對過哪些產品：之後只看分數。"""
    published = "2026-11-24T03:00:00Z"
    daily(24, _affecting(published, None, "Quillstore", score=5.0))
    state = State(workdir / "state")
    assert state.load_daily(day(24)).new[CID].products is None
    daily(25, _affecting(published, "25T05", "Quillstore", "Lantern CMS", score=5.0))
    assert _waiting(workdir, 26) == set() and _named(fake) == []
    daily(26, _affecting(published, "26T05", "Quillstore", "Lantern CMS", score=8.0))
    assert _named(fake) == ["Quillstore、Lantern CMS"]


def test_product_added_before_the_range_is_not_listed(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """補上產品的版本是 7 天以前的：不比對。之後的版本仍有這個產品時照樣列出。"""
    published = "2026-11-10T03:00:00Z"
    for d in range(9, 24):
        fake.eod[day(d)] = []
    daily(10, _affecting(published, None, score=8.0))
    late = _affecting(published, "12T05", "Quillstore", score=8.0)
    fake.hourly[day(24), 22] = fake.eod[day(24)] = [late]
    assert run("cve", now=at(24)) == 0
    state = State(workdir / "state")
    assert state.load_daily(day(10)).new[CID].more
    assert run("digest", now=at(24), watchlist=WATCHLIST) == 0
    assert _named(fake) == [] and not state.load_daily(day(10)).new[CID].more
    daily(25, _affecting(published, "25T05", "Quillstore", score=8.0))
    assert _named(fake) == ["Quillstore"]


def test_score_that_cannot_be_confirmed_for_a_week_is_still_listed(
    daily: Any, run: Run, fake: FakeSources, workdir: Path
) -> None:
    """21 日的檔案與 main 分支一直讀不到，20 日的 9.8 先存進 unconfirmed.json。

    滿 7 天後不再算 Critical，不必確認就套用；這時版本的日期還在摘要回溯的範圍裡。
    """
    published = "2026-11-20T03:00:00Z"
    for d in range(18, 31):
        fake.eod[day(d)] = []
        fake.hourly[day(d), 22] = []
    raised = _hit(published, "20T23:30", score=9.8)
    fake.hourly[day(20), 22] = [_hit(published, score=5.0)]
    fake.eod[day(20)] = [raised]
    fake.status = {
        cvelist.eod_url(day(21)): 404,
        cvelist.hourly_url(day(21), 22): 404,
        cvelist.record_url(CID): 403,
    }
    state = State(workdir / "state")
    applied = []
    for d in range(20, 31):
        assert run("cve", now=at(d)) == 0
        assert run("digest", now=at(d), watchlist=WATCHLIST) == 0
        applied.append((d, CID in state.load_unconfirmed(), _listed(fake)))
    assert [(d, held) for d, held, _ in applied if held] == [(d, True) for d in range(21, 27)]
    assert _listed(fake) == ["9.8"]


def test_product_removed_and_added_back_is_not_listed_again(daily: Any, fake: FakeSources) -> None:
    published = "2026-11-24T03:00:00Z"
    daily(24, _affecting(published, None, "Quillstore", score=8.0))
    daily(25, _affecting(published, "25T05", "Pellmar", score=8.0))
    daily(26, _affecting(published, "26T05", "Pellmar", "Quillstore", score=8.0))
    assert _named(fake) == ["Quillstore"]


def test_product_added_while_the_score_is_withdrawn_does_not_reset_the_score(
    daily: Any, fake: FakeSources
) -> None:
    """列出過 8.0；分數撤掉的同時多了產品，列出多的那項。分數補回 8.0 時不再列。"""
    published = "2026-11-24T03:00:00Z"
    both = ("Quillstore", "Lantern CMS")
    daily(24, _affecting(published, None, "Quillstore", score=8.0))
    daily(25, _affecting(published, "25T05", *both, score=None))
    daily(26, _affecting(published, "26T05", *both, score=8.0))
    assert _named(fake) == ["Quillstore", "Lantern CMS"]

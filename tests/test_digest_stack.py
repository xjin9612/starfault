"""每日摘要的技術棧段落：每筆 CVE 何時比對、用哪個分數篩選、列出幾次。

時區是 Asia/Taipei，全發模式。22:30Z 的執行在台灣是隔天 06:30，摘要處理到台灣的前一天。
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest

from starfault.state import UNSCORED, State
from tests.builders import FIXTURES, config_text, cve, drop_versions, kev_feed, kev_item
from tests.conftest import Run
from tests.fakes import FakeSources

WATCHLIST = FIXTURES / "watchlist.toml"
CID = "CVE-2026-94001"


def day(d: int) -> date:
    return date(2026, 11, d)


def at(d: int, hour: int = 22) -> datetime:
    return datetime(2026, 11, d, hour, 30, tzinfo=UTC)


def _hit(
    published: str, stamp: str | None = None, *, cve_id: str = CID, **kw: Any
) -> dict[str, Any]:
    """命中清單裡「Quillstore」的紀錄；stamp 是 11 月幾日幾時更新。"""
    updated = f"2026-11-{stamp}:00:00Z" if stamp else None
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

    rescored 與 late 記在 25 日；24 日的段落列出時已經有分數，25 日的段落不再列一次。
    """
    published = "2026-11-24T15:00:00Z"
    daily(24, _hit(published, score=None), hour=15, digest=False)
    daily(24, _hit(published, "24T18", score=None, adp_score=8.0))
    assert _listed(fake) == ["8.0"]
    state = State(workdir / "state")
    assert state.load_daily(day(24)).new[CID].matched == 8.0
    assert CID in state.load_daily(day(25)).rescored and state.load_daily(day(25)).late == {CID}
    daily(25)
    assert _listed(fake) == ["8.0"]
    assert state.load_daily(day(25)).late == set()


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
    # 記在更新那天，不是發布日。
    assert state.load_daily(day(25)).late == {CID} and state.load_daily(day(24)).late == set()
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
    # 列出時已經達到門檻，之後再升分不算，也不留下待比對的紀錄。
    daily(26, _hit(published, "26T05", score=8.0), digest=False)
    state = State(workdir / "state")
    assert not any(state.load_daily(d).late for d in state.daily_days())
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
    assert state.load_daily(day(26)).late == {CID}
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
    assert State(workdir / "state").load_daily(day(25)).late == {CID}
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
    assert state.load_digest_day() == day(26) and state.load_daily(day(26)).late == set()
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
    """補讀到 14 日的升分，距今超過 7 天：摘要不會再處理那天，不留下待比對的紀錄。"""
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
    assert state.load_daily(day(14)).late == set()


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
    assert state.load_daily(day(25)).late == {CID}
    daily(25, cve(CID, state="REJECTED", updated="2026-11-25T10:00:00Z"), digest=False)
    assert state.load_daily(day(25)).late == set()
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
    assert state.load_daily(day(25)).late == set()


def test_score_raised_while_its_first_score_waits_is_listed_once(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """未評分時列出過。第一次的分數 5.0 記在還沒處理的 26 日，那天處理之前又升到 8.0。

    rescored 在 26 日、late 在 27 日，兩天都要比對這筆：只列一次。
    """
    published = "2026-11-24T02:00:00Z"
    daily(24, _hit(published, score=None))
    daily(25, _hit(published, "25T17", score=5.0))
    state = State(workdir / "state")
    assert CID in state.load_daily(day(26)).rescored
    daily(26, _hit(published, "26T17", score=8.0))
    assert state.load_daily(day(27)).late == {CID}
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
    assert state.load_daily(day(24)).late == {CID}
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

    daily(24, _hit(published, score=8.0), other(5.0), digest=False)
    fake.requested.clear()
    assert run("digest", now=at(24)) == 0
    assert fake.requested == []
    rows = State(workdir / "state").load_daily(day(24)).new
    assert {i: r.matched for i, r in rows.items()} == {CID: 8.0, low: 5.0}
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
    waiting = state.load_daily(day(26))
    assert CID in waiting.rescored
    waiting.late = set()
    state.save_daily(waiting)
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


def test_matching_a_moved_row_keeps_the_other_cves_waiting_on_its_new_day(
    daily: Any, fake: FakeSources, workdir: Path
) -> None:
    """晚到的列在比對前搬到今天，由原來那天的 late 比對；今天的 late 裡另一筆照樣等到明天。"""
    other = "CVE-2026-94002"

    def raised(score: float, updated: str | None = None) -> dict[str, Any]:
        return cve(
            other,
            vendor="Quillstore",
            product="Quillstore",
            published="2026-11-23T02:00:00Z",
            updated=updated,
            score=score,
        )

    daily(23, raised(5.0))
    daily(24)
    daily(25, _hit("2026-11-24T03:00:00Z", score=8.0), hour=3, digest=False)
    state = State(workdir / "state")
    assert state.load_daily(day(24)).late == {CID}
    # 台灣 26 日凌晨：發布日改到 26 日，另一筆升到 8.0。
    moved = _hit("2026-11-25T17:00:00Z", "25T18", score=8.0)
    daily(25, moved, raised(8.0, "2026-11-25T18:00:00Z"))
    assert state.load_daily(day(26)).new[CID].matched == 8.0
    assert state.load_daily(day(26)).late == {other}
    daily(26, moved, raised(8.0, "2026-11-25T18:00:00Z"))
    daily(27)
    hits = [line for m in fake.sent for line in m.text.splitlines() if "Quillstore：" in line]
    assert [(CID in line, other in line) for line in hits] == [(True, False), (False, True)]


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
    assert state.load_daily(day(25)).late == {CID}
    daily(26, _hit(published, "25T10", score=8.0))
    assert _listed(fake) == ["未評分", "8.0"]
    daily(27)
    assert _listed(fake) == ["未評分", "8.0"]


def test_first_digest_covers_only_yesterday(daily: Any, fake: FakeSources) -> None:
    """沒有 last_day：只處理昨天，前天發布的不列。"""
    daily(23, _hit("2026-11-23T02:00:00Z", cve_id="CVE-2026-94002", score=8.0), digest=False)
    daily(24, _hit("2026-11-24T02:00:00Z", score=8.0))
    daily(25)
    assert _hit_ids(fake) == [CID]


def test_digest_goes_back_seven_days(daily: Any, fake: FakeSources) -> None:
    """摘要從 14 日起沒有執行，23 日恢復：處理 16 日到 22 日，15 日發布的不列。"""
    daily(13)
    daily(14, digest=False)
    daily(15, _hit("2026-11-15T02:00:00Z", cve_id="CVE-2026-94002", score=8.0), digest=False)
    daily(16, _hit("2026-11-16T02:00:00Z", score=8.0), digest=False)
    for d in range(17, 22):
        daily(d, digest=False)
    daily(22)
    daily(23)
    assert _hit_ids(fake) == [CID]

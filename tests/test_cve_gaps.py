"""檔案缺漏、晚到或讀取失敗時的讀取進度、版本比對與摘要。"""

import json
import logging
import shutil
from collections.abc import Mapping
from datetime import UTC, date, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

import httpx
import pytest

from starfault import cvelist, track
from starfault.cli import EXIT_INTERRUPTED, RECORD_BUDGET, main
from starfault.records import parse_record, record_to_json
from starfault.state import State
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

CID, OTHER = "CVE-2026-93101", "CVE-2026-93102"
PUBLISHED = "2026-11-19T02:00:00Z"


def day(d: int) -> date:
    return date(2026, 11, d)


def at(d: int, h: int = 22) -> datetime:
    return datetime(2026, 11, d, h, 30, tzinfo=UTC)


def _update(stamp: str, score: float) -> dict[str, Any]:
    return cve(CID, published=PUBLISHED, updated=f"2026-11-{stamp}:00Z", score=score)


def _prepare(fake: FakeSources) -> None:
    """每天都有 end_of_day 與 22 時的 hourly，只有 20 日的 end_of_day 讀不到。"""
    for d in range(18, 31):
        fake.eod[day(d)] = []
        fake.hourly[day(d), 22] = []
    fake.hourly[day(21), 21] = []
    fake.status[cvelist.eod_url(day(20))] = 404


def _recover_twentieth(
    run: Run, fake: FakeSources, status: Mapping[str, int] = MappingProxyType({})
) -> None:
    """22 日讀到 20 日的 end_of_day，這時 21 日的檔案讀不到。status 是這時其他網址的狀態碼。"""
    for d in (20, 21):
        assert run("cve", now=at(d)) == 0
    fake.status = {
        cvelist.eod_url(day(21)): 404,
        cvelist.hourly_url(day(21), 22): 404,
        **status,
    }
    assert run("cve", now=at(22)) == 0


def _lookups(fake: FakeSources) -> list[str]:
    """向 main 分支請求過的 CVE。"""
    return [u.rsplit("/", 1)[1].removesuffix(".json") for u in fake.requested if "/cves/" in u]


@pytest.mark.parametrize("status", [200, 403, 404])
@pytest.mark.parametrize("legacy", [True, False], ids=["legacy-gap", "before-since"])
def test_gap_recovery_keeps_critical_update(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, status: int, legacy: bool
) -> None:
    state = State(workdir / "state")
    for d in range(20, 29):
        fake.eod[day(d)] = []
        fake.hourly[day(d), 22] = []
    pub = "2026-11-23T02:00:00Z"
    fake.eod[day(23)] = [cve(CID, published=pub, score=5.0)]
    fake.hourly[day(23), 22] = fake.eod[day(23)]
    fake.eod[day(24)] = [cve(CID, published=pub, updated="2026-11-24T23:30:00Z", score=9.8)]
    fake.hourly[day(25), 21] = []
    fake.status[cvelist.eod_url(day(24))] = 404
    for d in range(23 if legacy else 24, 26):
        assert run("cve", now=at(d)) == 0
    if legacy:
        drop_versions(state.root)
    fake.status.clear()
    if status != 200:
        fake.status[cvelist.eod_url(day(25))] = status
        fake.status[cvelist.hourly_url(day(25), 22)] = 404
    assert run("cve", now=at(26)) == (1 if status == 403 else 0)
    fake.status.clear()
    for d in (27, 28):
        assert run("cve", now=at(d)) == 0
    assert run("digest", now=at(28)) == 0
    notified = any(CID in m.text for m in fake.sent)
    tracked = CID in state.load_watch()
    assert run("cve", "--backfill-days", "8", now=at(28)) == 0
    assert (tracked, notified, state.load_daily(day(23)).new[CID].score) == (True, True, 9.8)


@pytest.mark.parametrize("in_kev", [False, True])
def test_older_file_does_not_undo_a_rejection(
    run: Run, fake: FakeSources, workdir: Path, in_kev: bool
) -> None:
    """23 日的 end_of_day 晚到，裡面的版本比 24 日讀到的撤回舊。"""
    state = State(workdir / "state")
    pub = "2026-11-23T20:00:00Z"
    fake.eod[day(23)] = [cve(CID, published=pub, score=9.8)]
    fake.hourly[day(24), 21] = [cve(CID, published=pub, updated="2026-11-24T20:30:00Z", score=9.8)]
    fake.hourly[day(24), 22] = [cve(CID, updated="2026-11-24T21:30:00Z", state="REJECTED")]
    fake.hourly[day(25), 3] = []
    fake.status[cvelist.eod_url(day(23))] = 404
    if in_kev:
        fake.kev = kev_feed([kev_item(CID)])
        fake.records[CID] = fake.hourly[day(24), 21][0]
        assert run("kev", now=at(24, 21)) == 0
    for h in (21, 22):
        assert run("cve", now=at(24, h)) == 0
    watch = state.load_watch()
    assert (CID in watch) == in_kev and CID not in state.load_daily(day(24)).new
    fake.status.clear()
    assert run("cve", now=at(25, 3)) == 0
    assert state.load_cvelist()[0] == day(23)
    assert CID not in state.load_daily(day(24)).new
    assert state.load_watch() == watch


@pytest.mark.parametrize("corrected", [False, True])
def test_older_file_does_not_undo_a_changed_publish_date(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, corrected: bool
) -> None:
    """21 日讀到的更新把發布日改到 since 之前、分數降到 5.0，沒有留下列；之後才讀到 20 日的 9.8。"""
    _prepare(fake)
    pub = "2026-11-20T23:30:00Z"
    fake.eod[day(20)] = [cve(CID, published=pub, score=9.8)]
    newer = cve(
        CID, published=PUBLISHED if corrected else pub, updated="2026-11-21T20:30:00Z", score=5.0
    )
    fake.eod[day(21)] = fake.hourly[day(21), 22] = [newer]
    for d in (20, 21, 22):
        assert run("cve", now=at(d)) == 0
    fake.status.clear()
    assert run("cve", now=at(23)) == 0
    assert run("digest", now=at(23)) == 0
    state = State(workdir / "state")
    row = state.load_daily(day(21)).new.get(CID)
    assert (
        CID in state.load_watch(),
        row.score if row else None,
        any(CID in m.text for m in fake.sent),
    ) == (False, None if corrected else 5.0, False)


def test_record_from_a_late_file_is_confirmed_before_it_alerts(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, caplog: pytest.LogCaptureFixture
) -> None:
    """20 日的檔案晚到時 21 日的還讀不到：CID 在 21 日已降到 5.0，OTHER 沒有再更新。"""
    _prepare(fake)
    state = State(workdir / "state")
    other = cve(OTHER, published=PUBLISHED, updated="2026-11-20T23:30:00Z", score=9.8)
    fake.eod[day(20)] = [_update("20T23:30", 9.9), other]
    fake.eod[day(21)] = [_update("21T23:30", 5.0)]
    fake.records = {CID: _update("21T23:30", 5.0), OTHER: other}
    with caplog.at_level(logging.INFO, logger="starfault"):
        _recover_twentieth(run, fake)
    assert sorted(_lookups(fake)) == [CID, OTHER]
    assert set(state.load_watch()) == {OTHER} and "關注清單新增 1" in caplog.text
    assert state.load_unconfirmed() == {}
    # main 上比讀到的新的版本要記下來；OTHER 的相同，不必記。
    assert state.load_confirmed() == {CID: datetime(2026, 11, 21, 23, 30, tzinfo=UTC)}
    assert run("digest", now=at(22)) == 0
    assert [(OTHER in m.text, CID in m.text) for m in fake.sent] == [(True, False)]


def test_record_missing_from_main_is_applied_as_read(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """main 分支沒有這筆時照 20 日的版本套用，讀到 21 日的檔案再更正。"""
    _prepare(fake)
    state = State(workdir / "state")
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.eod[day(21)] = [_update("21T23:30", 5.0)]
    _recover_twentieth(run, fake)
    assert _lookups(fake) == [CID]
    cvss = state.load_watch()[CID].record.cvss
    assert cvss and cvss.score == 9.8
    fake.status.clear()
    assert run("cve", now=at(23)) == 0
    cvss = state.load_watch()[CID].record.cvss
    assert cvss and cvss.score == 5.0
    assert run("digest", now=at(23)) == 0
    assert not any(CID in m.text for m in fake.sent)


@pytest.mark.parametrize("failure", ["refused", "another CVE"])
def test_record_waits_while_main_cannot_confirm_it(
    run: Run, fake: FakeSources, workdir: Path, failure: str
) -> None:
    _prepare(fake)
    state = State(workdir / "state")
    record = cve(CID, published="2026-11-20T20:00:00Z", updated="2026-11-20T23:30:00Z", score=9.8)
    fake.eod[day(20)] = [record]
    url = cvelist.record_url(CID)
    fake.records[CID] = record if failure == "refused" else cve(OTHER, score=9.8)
    _recover_twentieth(run, fake, {url: 403} if failure == "refused" else {})
    for tried in (1, 2):
        unconfirmed = state.load_unconfirmed()
        assert set(unconfirmed) == {CID}
        assert (unconfirmed[CID].day, unconfirmed[CID].tried) == (day(20), tried)
        assert state.load_watch() == {} and state.load_daily(day(21)).new == {}
        # 21 日還沒讀完，下一次仍然要確認。
        assert (state.load_hours() or {})[day(21)] == 22
        assert run("cve", now=at(22 + tried)) == 0
    fake.status.pop(url, None)
    fake.records[CID] = record
    assert run("cve", now=at(25)) == 0
    assert set(state.load_watch()) == {CID} and CID in state.load_daily(day(21)).new
    assert not (state.root / "unconfirmed.json").exists()


@pytest.mark.parametrize("newer", [None, 5.0])
def test_unconfirmed_record_is_applied_once_the_days_after_it_are_read(
    run: Run, fake: FakeSources, workdir: Path, newer: float | None
) -> None:
    """main 分支一直讀不到。21 日的檔案讀到之後不必再確認：newer 是其中更新的分數。"""
    _prepare(fake)
    state = State(workdir / "state")
    url = cvelist.record_url(CID)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.records[CID] = fake.eod[day(20)][0]
    if newer:
        fake.eod[day(21)] = [_update("21T23:30", newer)]
    _recover_twentieth(run, fake, {url: 403})
    assert set(state.load_unconfirmed()) == {CID} and state.load_watch() == {}
    fake.status = {url: 403}
    fake.requested.clear()
    assert run("cve", now=at(23)) == 0
    assert _lookups(fake) == []
    assert state.load_unconfirmed() == {}
    assert set(state.load_watch()) == (set() if newer else {CID})


def test_unconfirmed_record_does_not_depend_on_reading_the_file_again(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """20 日的檔案讀過之後又讀不到；main 分支恢復後照樣套用。"""
    _prepare(fake)
    state = State(workdir / "state")
    url = cvelist.record_url(CID)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.records[CID] = fake.eod[day(20)][0]
    _recover_twentieth(run, fake, {url: 403})
    assert state.load_watch() == {}
    del fake.status[url]
    fake.status[cvelist.eod_url(day(20))] = 404
    assert run("cve", now=at(23)) == 0
    assert set(state.load_watch()) == {CID} and state.load_unconfirmed() == {}


def test_unconfirmed_record_waits_while_the_file_after_it_is_not_applied(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """21 日的檔案讀到了，但 22 日讀過的版本比對不到，這次不套用：還不算讀完。"""
    _prepare(fake)
    state = State(workdir / "state")
    url = cvelist.record_url(CID)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.eod[day(21)] = [_update("21T23:30", 5.0)]
    fake.records[CID] = fake.eod[day(20)][0]
    _recover_twentieth(run, fake, {url: 403})
    assert run("cve", now=at(23)) == 0
    assert state.load_missing_eod() == {day(21)}
    shutil.rmtree(state.root / "seen")
    fake.status = {url: 403, cvelist.eod_url(day(22)): 404}
    fake.requested.clear()
    assert run("cve", now=at(24)) == 0
    assert cvelist.eod_url(day(21)) in fake.requested
    assert state.load_missing_eod() == {day(21)}
    assert set(state.load_unconfirmed()) == {CID} and state.load_watch() == {}

    del fake.status[cvelist.eod_url(day(22))]
    assert run("cve", now=at(25)) == 0
    assert state.load_unconfirmed() == {} and state.load_watch() == {}
    assert state.load_missing_eod() == set()


def test_unconfirmed_record_keeps_its_day_when_a_later_file_has_an_older_version(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """22 日的檔案裡是 20 日 10 時的舊版本：待確認的那筆比較新，仍然算 20 日的檔案讀到的。"""
    _prepare(fake)
    state = State(workdir / "state")
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.records[CID] = fake.eod[day(20)][0]
    _recover_twentieth(run, fake, {cvelist.record_url(CID): 403})
    fake.eod[day(22)] = [_update("20T10:00", 9.1)]
    assert run("cve", now=at(23)) == 0
    assert state.load_cvelist()[0] == day(22)
    assert set(state.load_unconfirmed()) == {CID} and state.load_watch() == {}


def test_confirmation_is_spread_over_runs(run: Run, fake: FakeSources, workdir: Path) -> None:
    _prepare(fake)
    state = State(workdir / "state")
    ids = [f"CVE-2026-{95000 + i}" for i in range(RECORD_BUDGET + 1)]
    fake.records = {
        i: cve(i, published=PUBLISHED, updated="2026-11-20T23:30:00Z", score=9.8) for i in ids
    }
    fake.eod[day(20)] = list(fake.records.values())
    _recover_twentieth(run, fake)
    assert _lookups(fake) == ids[:-1]
    assert set(state.load_watch()) == set(ids[:-1])
    assert set(state.load_unconfirmed()) == {ids[-1]}
    fake.requested.clear()
    assert run("cve", now=at(23)) == 0
    assert _lookups(fake) == ids[-1:]
    assert set(state.load_watch()) == set(ids) and state.load_unconfirmed() == {}


@pytest.mark.parametrize(("current", "tracked"), [(5.0, False), (9.8, True), (None, True)])
def test_late_hourly_is_confirmed_while_its_end_of_day_is_missing(
    run: Run, fake: FakeSources, workdir: Path, current: float | None, tracked: bool
) -> None:
    """20 日 23 時的 hourly 晚到，當天 23 時以後還沒讀到。current 是 main 分支 23:40 的分數。"""
    _prepare(fake)
    published = "2026-11-20T22:30:00Z"
    fake.hourly[day(20), 23] = [cve(CID, published=published, score=9.8)]
    url = cvelist.hourly_url(day(20), 23)
    fake.status[url] = 404
    if current:
        fake.records[CID] = cve(
            CID, published=published, updated="2026-11-20T23:40:00Z", score=current
        )
    for d in (20, 21, 22):
        assert run("cve", now=at(d)) == 0
    del fake.status[url]
    assert run("cve", now=at(23)) == 0
    assert _lookups(fake) == [CID]
    assert (CID in State(workdir / "state").load_watch()) == tracked


@pytest.mark.parametrize("both_late", [False, True])
def test_late_file_needs_no_confirmation_once_the_days_after_it_are_read(
    run: Run, fake: FakeSources, workdir: Path, both_late: bool
) -> None:
    """both_late：21 日的 end_of_day 也晚到，和 20 日的同一次讀到。"""
    _prepare(fake)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.records[CID] = _update("23T22:10", 5.0)
    if both_late:
        fake.status[cvelist.eod_url(day(21))] = 404
    for d in (20, 21, 22):
        assert run("cve", now=at(d)) == 0
    fake.status.clear()
    assert run("cve", now=at(23)) == 0
    assert _lookups(fake) == []
    assert set(State(workdir / "state").load_watch()) == {CID}


@pytest.mark.parametrize(("hour", "overdue"), [(3, False), (4, True)])
def test_late_file_is_confirmed_when_todays_hourly_is_overdue(
    run: Run, fake: FakeSources, workdir: Path, hour: int, overdue: bool
) -> None:
    """23 日還沒有當天的 hourly。3 小時前的時段沒讀到才算缺：4 時半缺 0 到 1 時。"""
    _prepare(fake)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.records[CID] = _update("23T00:10", 5.0)
    for d in (20, 21, 22):
        assert run("cve", now=at(d)) == 0
    fake.status.clear()
    assert run("cve", now=at(23, hour)) == 0
    assert _lookups(fake) == ([CID] if overdue else [])
    assert set(State(workdir / "state").load_watch()) == (set() if overdue else {CID})


def test_watched_cve_is_confirmed_before_it_is_marked_critical(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """KEV 的 CVE 已在關注清單。晚到的 20 日檔案把它升到 9.8，但 21 日已降回 5.0。"""
    _prepare(fake)
    state = State(workdir / "state")
    fake.kev = kev_feed([kev_item(CID)])
    fake.records[CID] = cve(CID, published=PUBLISHED, score=5.0)
    assert run("kev", now=at(20)) == 0
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.records[CID] = _update("21T23:30", 5.0)
    _recover_twentieth(run, fake)
    w = state.load_watch()[CID]
    assert w.critical is None and w.record.updated == datetime(2026, 11, 21, 23, 30, tzinfo=UTC)


@pytest.mark.parametrize("stamp", ["22T22:10", "23T05:00"])
def test_confirmed_version_is_not_undone_by_an_older_file(
    run: Run, fake: FakeSources, workdir: Path, stamp: str
) -> None:
    """22 日 22:30 向 main 分支確認到 5.0，這個版本還不在任何讀得到的 delta 裡。

    之後才讀到 21 日的檔案，裡面是 9.8。stamp 是 main 的版本時間，可能比執行時間晚。
    """
    _prepare(fake)
    state = State(workdir / "state")
    fake.eod[day(20)] = [_update("20T23:30", 9.9)]
    fake.eod[day(21)] = [_update("21T23:30", 9.8)]
    fake.records[CID] = _update(stamp, 5.0)
    _recover_twentieth(run, fake)
    assert _lookups(fake) == [CID]
    assert list(state.load_confirmed()) == [CID]
    # 再讀一次 22 日的 hourly，確認到的版本仍然留著。
    assert run("cve", now=at(22, 23)) == 0
    del fake.records[CID]
    fake.status.clear()
    assert run("cve", now=at(23)) == 0
    assert state.load_watch() == {} and state.load_missing_eod() == set()
    # delta 讀到這個版本之後不必再留著。
    assert list(state.load_confirmed()) == [CID]
    fake.eod[day(23)] = [_update(stamp, 5.0)]
    assert run("cve", now=at(24)) == 0
    assert state.load_confirmed() == {} and state.load_watch() == {}


def _reject_on_main(run: Run, fake: FakeSources) -> None:
    """22 日 21:30 補到 20 日的 9.8，main 分支上這筆已在 21:15 撤回，還不在讀得到的 delta 裡。

    這時 21 日的 end_of_day 讀不到，22 日的 hourly 只到 18 時。
    """
    _prepare(fake)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    for d in (20, 21):
        assert run("cve", now=at(d)) == 0
    fake.status = {cvelist.eod_url(day(21)): 404, cvelist.hourly_url(day(21), 22): 404}
    del fake.hourly[day(22), 22]
    fake.hourly[day(22), 18] = []
    fake.records[CID] = cve(CID, state="REJECTED", updated="2026-11-22T21:15:00Z")
    assert run("cve", now=at(22, 21)) == 0
    assert _lookups(fake) == [CID]


@pytest.mark.parametrize("recovers", [False, True])
def test_rejection_confirmed_on_main_outlasts_the_missing_day(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, recovers: bool
) -> None:
    """撤回只向 main 分支確認到。之後 21 日補齊，22 日 21 時的 hourly 裡還是撤回前的 9.8。"""
    _reject_on_main(run, fake)
    state = State(workdir / "state")
    rejected = datetime(2026, 11, 22, 21, 15, tzinfo=UTC)
    assert state.load_confirmed() == {CID: rejected} and state.load_watch() == {}
    if recovers:
        fake.status.clear()
    assert run("cve", now=at(22, 21)) == 0
    assert state.load_cvelist()[0] == day(21 if recovers else 20)
    stale = _update("22T20:30", 9.8)
    fake.hourly[day(22), 21] = [stale]
    assert run("cve", now=at(22, 22)) == 0
    assert run("digest", now=at(22, 22)) == 0
    assert state.load_watch() == {} and fake.sent == []
    assert state.load_confirmed() == {CID: rejected}
    # 讀到撤回的那個檔案之後，不必再留著確認到的版本。
    fake.eod[day(22)] = [cve(CID, state="REJECTED", updated="2026-11-22T21:15:00Z")]
    fake.status.clear()
    assert run("cve", now=at(23)) == 0
    assert state.load_confirmed() == {} and state.load_watch() == {}
    assert not (state.root / "confirmed.json").exists()
    assert state.load_daily(day(19)).new == {}


def test_confirmed_versions_are_kept_until_each_is_read(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """兩次執行各確認到一筆撤回：後一次確認不會丟掉前一次記下的版本。"""
    _reject_on_main(run, fake)
    state = State(workdir / "state")
    fake.hourly[day(22), 19] = [cve(OTHER, published="2026-11-22T18:30:00Z", score=9.8)]
    fake.records[OTHER] = cve(OTHER, state="REJECTED", updated="2026-11-22T21:40:00Z")
    # 22 日的 hourly 只到 19 時，3 小時前的時段還沒讀到。
    assert run("cve", now=at(22, 23)) == 0
    assert _lookups(fake)[-1] == OTHER
    assert state.load_confirmed() == {
        CID: datetime(2026, 11, 22, 21, 15, tzinfo=UTC),
        OTHER: datetime(2026, 11, 22, 21, 40, tzinfo=UTC),
    }
    assert state.load_watch() == {}


def test_version_read_earlier_is_kept_when_a_later_file_cannot_parse_the_record(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """21 日的 hourly 讀到撤回；之後的 end_of_day 裡這筆格式錯誤。20 日晚到的檔案是撤回前的 9.8。"""
    _prepare(fake)
    state = State(workdir / "state")
    fake.hourly[day(21), 22] = [cve(CID, state="REJECTED", updated="2026-11-21T20:00:00Z")]
    fake.eod[day(21)] = [cve(CID, state="RESERVED")]
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    for d in (20, 21, 22):
        assert run("cve", now=at(d)) == 0
    assert state.load_seen()[day(21)] == {CID: datetime(2026, 11, 21, 20, tzinfo=UTC)}
    fake.status.clear()
    assert run("cve", now=at(22, 23)) == 0
    assert state.load_missing_eod() == set() and state.load_watch() == {}


def test_confirmed_version_is_saved_before_it_is_applied(
    run: Run, fake: FakeSources, workdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """套用到一半停止時，確認到的版本已經寫入；之後讀到的舊檔不會蓋過它。"""
    apply = track.apply_records
    calls = 0

    def stop_at_the_confirmed(*args: Any, **kwargs: Any) -> track.CveResult:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise KeyboardInterrupt
        return apply(*args, **kwargs)

    _prepare(fake)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    for d in (20, 21):
        assert run("cve", now=at(d)) == 0
    fake.status = {cvelist.eod_url(day(21)): 404, cvelist.hourly_url(day(21), 22): 404}
    fake.records[CID] = cve(CID, state="REJECTED", updated="2026-11-22T21:15:00Z")
    monkeypatch.setattr(track, "apply_records", stop_at_the_confirmed)
    assert run("cve", now=at(22)) == EXIT_INTERRUPTED
    monkeypatch.undo()
    state = State(workdir / "state")
    assert list(state.load_confirmed()) == [CID]
    # 21 日補齊後重讀同樣的檔案：20 日的 9.8 比確認到的舊。
    fake.status.clear()
    del fake.records[CID]
    assert run("cve", now=at(22)) == 0
    assert state.load_watch() == {}


@pytest.mark.parametrize("stopped", [False, True], ids=["clean", "stopped"])
def test_confirmed_version_is_applied_after_a_stop_before_it_was_applied(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    monkeypatch: pytest.MonkeyPatch,
    stopped: bool,
) -> None:
    """20 日的檔案晚到，裡面是 9.1；main 上是 21 日 23:30 的 9.8，21 日的檔案一直讀不到。

    stopped：確認到的版本寫入 confirmed.json 之後、套用之前被中斷。下一次再確認並套用。
    """
    apply = track.apply_records
    calls = 0

    def stop_at_the_confirmed(*args: Any, **kwargs: Any) -> track.CveResult:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise KeyboardInterrupt
        return apply(*args, **kwargs)

    _prepare(fake)
    state = State(workdir / "state")
    fake.eod[day(20)] = [_update("20T23:30", 9.1)]
    for d in (20, 21):
        assert run("cve", now=at(d)) == 0
    fake.status = {cvelist.eod_url(day(21)): 404, cvelist.hourly_url(day(21), 22): 404}
    fake.records[CID] = _update("21T23:30", 9.8)
    if stopped:
        with monkeypatch.context() as patched:
            patched.setattr(track, "apply_records", stop_at_the_confirmed)
            assert run("cve", now=at(22)) == EXIT_INTERRUPTED
        assert list(state.load_confirmed()) == [CID] and state.load_watch() == {}
        assert list(state.load_unconfirmed()) == [CID]
    fake.requested.clear()
    assert run("cve", now=at(22, 23)) == 0
    assert _lookups(fake) == [CID]
    w = state.load_watch()[CID]
    assert w.record.cvss is not None and w.record.cvss.score == 9.8
    assert state.load_unconfirmed() == {}
    # 套用之後不必再確認。
    fake.requested.clear()
    assert run("cve", now=at(23)) == 0
    assert _lookups(fake) == []
    assert run("digest", now=at(23)) == 0
    assert any(CID in m.text and "9.8" in m.text for m in fake.sent)


def test_confirmed_version_is_cleared_after_a_stop_before_it_was_cleared(
    run: Run, fake: FakeSources, workdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """main 的版本和先前讀到、還沒確認的一樣新：套用之後 confirmed.json 不必留著。

    清掉之前被中斷時，這筆還在 unconfirmed.json 裡，重做時照樣清掉。
    """
    _prepare(fake)
    state = State(workdir / "state")
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    _recover_twentieth(run, fake, {cvelist.record_url(CID): 403})
    assert list(state.load_unconfirmed()) == [CID] and state.load_cvelist()[0] == day(20)
    del fake.status[cvelist.record_url(CID)]
    fake.records[CID] = _update("20T23:30", 9.8)
    save = State.save_confirmed
    calls = 0

    def stop_at_the_second(self: State, versions: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise KeyboardInterrupt
        save(self, versions)

    with monkeypatch.context() as patched:
        patched.setattr(State, "save_confirmed", stop_at_the_second)
        assert run("cve", now=at(22, 23)) == EXIT_INTERRUPTED
    assert list(state.load_confirmed()) == [CID] and CID in state.load_watch()
    fake.requested.clear()
    assert run("cve", now=at(22, 23)) == 0
    # 套用過了，讀到的版本也不比確認到的舊：不必再確認。
    assert _lookups(fake) == []
    assert state.load_confirmed() == {} and state.load_unconfirmed() == {}
    w = state.load_watch()[CID]
    assert w.record.cvss is not None and w.record.cvss.score == 9.8


def test_confirmed_version_is_dropped_after_the_days_that_can_be_read(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """超過 90 天的檔案不會再讀，裡面的版本也不必再比對。"""
    _prepare(fake)
    state = State(workdir / "state")
    state.root.mkdir()
    kept, expired = datetime(2026, 8, 22, tzinfo=UTC), datetime(2026, 8, 21, 23, 59, tzinfo=UTC)
    state.save_confirmed({CID: kept, OTHER: expired})
    assert run("cve", now=at(20)) == 0
    assert state.load_confirmed() == {CID: kept}


def test_update_without_a_time_is_newer_than_what_was_read(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """20 日的 hourly 把分數調到 9.8，這個版本沒有 dateUpdated：以檔案涵蓋到的時間當作版本。"""
    _prepare(fake)
    state = State(workdir / "state")
    fake.eod[day(19)] = fake.hourly[day(19), 22] = [_update("19T17:30", 5.0)]
    raised = _update("20T17:30", 9.8)
    del raised["cveMetadata"]["dateUpdated"]
    fake.hourly[day(20), 22] = [raised]
    for d in (19, 20):
        assert run("cve", now=at(d)) == 0
    row = state.load_daily(day(19)).new[CID]
    assert (row.score, row.updated) == (9.8, datetime(2026, 11, 20, 22, tzinfo=UTC))
    assert state.load_watch()[CID].cvss_cross == day(21)
    assert run("digest", now=at(20)) == 0
    assert [CID in m.text for m in fake.sent] == [True]


def test_newest_version_wins_whatever_file_it_is_in(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """20 日的檔案晚產生，內容是 21 日 10 時的版本，比 21 日檔案裡的新。"""
    _prepare(fake)
    state = State(workdir / "state")
    published = "2026-11-20T20:00:00Z"
    fake.eod[day(20)] = [cve(CID, published=published, updated="2026-11-21T10:00:00Z", score=5.0)]
    fake.eod[day(21)] = [cve(CID, published=published, updated="2026-11-21T05:00:00Z", score=9.8)]
    fake.status[cvelist.eod_url(day(21))] = 404
    for d in (20, 21):
        assert run("cve", now=at(d)) == 0
    fake.status.clear()
    assert run("cve", now=at(22)) == 0
    assert state.load_daily(day(21)).new[CID].score == 5.0
    assert state.load_watch() == {}


def test_unconfirmed_items_without_a_readable_record_are_skipped(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _prepare(fake)
    state = State(workdir / "state")
    path = state.root / "unconfirmed.json"
    path.parent.mkdir()
    items = {CID: {"record": {"id": CID}, "day": "2026-11-19", "tried": 0}, OTHER: "2026-11-19"}
    path.write_text(json.dumps(items), encoding="utf-8")
    assert run("cve", now=at(20)) == 0
    assert f"略過格式不符的 {CID}" in caplog.text and f"略過格式不符的 {OTHER}" in caplog.text
    assert not path.exists()


@pytest.mark.parametrize("item", [{}, {"day": "soon"}, {"days": ["2026-11-21"], "tried": 1}])
@pytest.mark.parametrize("gap", [False, True])
def test_unconfirmed_item_without_its_day_is_kept(
    run: Run, fake: FakeSources, workdir: Path, item: dict[str, Any], gap: bool
) -> None:
    """沒有 day 的項目算作紀錄版本那一天讀到的：之後的時段都讀到才套用，否則向 main 確認。"""
    _prepare(fake)
    state = State(workdir / "state")
    for d in (19, 20):
        assert run("cve", now=at(d)) == 0
    record = record_to_json(parse_record(_update("19T23:30", 9.8)))
    path = state.root / "unconfirmed.json"
    path.write_text(json.dumps({CID: item | {"record": record}}), encoding="utf-8")
    if gap:
        fake.status[cvelist.record_url(CID)] = 403
    else:
        fake.status.clear()
    assert run("cve", now=at(21)) == 0
    assert (_lookups(fake) == [CID]) == gap
    assert (CID in state.load_watch()) != gap
    assert [(u.day, u.tried) for u in state.load_unconfirmed().values()] == (
        [(day(19), item.get("tried", 0) + 1)] if gap else []
    )


@pytest.mark.parametrize("missing_again", [False, True])
def test_missing_day_does_not_block_later_days(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, missing_again: bool
) -> None:
    _prepare(fake)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.eod[day(21)] = [cve(OTHER, published="2026-11-21T23:30:00Z", score=9.8)]
    _recover_twentieth(run, fake)
    fake.status.clear()
    if missing_again:
        fake.status[cvelist.eod_url(day(20))] = 404
    fake.requested.clear()
    assert run("cve", now=at(23)) == 0
    assert run("digest", now=at(23)) == 0
    assert cvelist.eod_url(day(21)) in fake.requested
    assert OTHER in State(workdir / "state").load_watch()
    assert any(OTHER in m.text for m in fake.sent)


@pytest.mark.parametrize("eod_recovers", [True, False])
def test_hourly_published_late_is_read_while_the_end_of_day_is_missing(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, eod_recovers: bool
) -> None:
    """20 日 22:30 發布的 CVE 只在 23 時的 hourly 與 end_of_day 裡，兩個檔案到 23 日才有。"""
    _prepare(fake)
    record = cve(CID, published="2026-11-20T22:30:00Z", score=9.8)
    fake.eod[day(20)] = fake.hourly[day(20), 23] = [record]
    url = cvelist.hourly_url(day(20), 23)
    fake.status[url] = 404
    for d in (20, 21, 22):
        assert run("cve", now=at(d)) == 0
    del fake.status[url]
    if eod_recovers:
        fake.status.clear()
    fake.requested.clear()
    assert run("cve", now=at(23)) == 0
    assert run("digest", now=at(23)) == 0
    state = State(workdir / "state")
    assert (
        url in fake.requested,
        CID in state.load_watch(),
        any(CID in m.text for m in fake.sent),
    ) == (not eod_recovers, True, True)
    assert state.load_missing_eod() == (set() if eod_recovers else {day(20)})


def test_versions_are_kept_only_while_an_earlier_day_is_unread(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    state = State(workdir / "state")
    seen = state.root / "seen"
    _prepare(fake)
    fake.hourly[day(20), 22] = [cve(CID, published="2026-11-20T20:00:00Z", score=5.0)]
    assert run("cve", now=at(20)) == 0
    assert not seen.exists()
    assert run("cve", now=at(21)) == 0
    assert state.load_seen() == {
        day(20): {CID: datetime(2026, 11, 20, 20, tzinfo=UTC)},
        day(21): {},
    }

    fake.requested.clear()
    assert run("cve", now=at(22)) == 0
    # 20 日讀過 22 時的 hourly，只再找更新的。
    urls = [cvelist.eod_url(day(20)), cvelist.hourly_url(day(20), 23)]
    assert [u for u in fake.requested if "2026-11-20" in u] == urls
    assert state.load_missing_eod() == {day(20)}
    assert sorted(state.load_seen()) == [day(20), day(21), day(22)]

    fake.status.clear()
    assert run("cve", now=at(23)) == 0
    assert state.load_missing_eod() == set()
    assert state.load_seen() == {}


def _read_twenty_first_before_versions_were_recorded(
    run: Run, fake: FakeSources, state: State
) -> None:
    """19 日有一列 5.0。21 日的 hourly 是還沒記錄版本時讀的，之後 21 日的檔案都讀不到。

    20 日的 end_of_day 這時才讀得到，裡面是 9.8 的更新。
    """
    _prepare(fake)
    fake.eod[day(19)] = fake.hourly[day(19), 22] = [cve(CID, published=PUBLISHED, score=5.0)]
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    for d in (19, 20, 21):
        assert run("cve", now=at(d)) == 0
    drop_versions(state.root)
    fake.status = {cvelist.eod_url(day(21)): 404, cvelist.hourly_url(day(21), 22): 404}
    assert run("cve", now=at(22)) == 0
    assert state.load_daily(day(19)).new[CID].score == 5.0
    # 20 日的 end_of_day 讀到了但沒有套用，不算讀過。
    assert state.load_hours() == {day(20): 23, day(21): 22, day(22): 22}


@pytest.mark.parametrize("restore", [27, 28, 30])
@pytest.mark.parametrize("newer", [None, 9.9])
def test_file_waits_until_the_days_after_it_can_be_compared(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    caplog: pytest.LogCaptureFixture,
    restore: int,
    newer: float | None,
) -> None:
    state = State(workdir / "state")
    _read_twenty_first_before_versions_were_recorded(run, fake, state)
    assert "沒有重新讀到 2026-11-21 先前讀過的 delta" in caplog.text
    if newer:
        fake.eod[day(21)] = [_update("21T23:30", newer)]
    for d in range(23, restore):
        assert run("cve", now=at(d)) == 0
    assert state.load_daily(day(19)).new[CID].score == 5.0
    assert state.load_missing_eod() == {day(20), day(21)}
    fake.status.clear()
    assert run("cve", now=at(restore)) == 0
    assert state.load_daily(day(19)).new[CID].score == (newer or 9.8)
    assert state.load_missing_eod() == set()


def test_newer_file_is_applied_while_an_older_one_waits(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """21 日仍讀不到，但 22 日的檔案有更新的版本。"""
    state = State(workdir / "state")
    _read_twenty_first_before_versions_were_recorded(run, fake, state)
    fake.eod[day(22)] = [_update("22T23:30", 9.1)]
    assert run("cve", now=at(23)) == 0
    assert state.load_daily(day(19)).new[CID].score == 9.1
    assert state.load_missing_eod() == {day(20), day(21)}
    fake.status.clear()
    assert run("cve", now=at(24)) == 0
    assert state.load_daily(day(19)).new[CID].score == 9.1
    assert state.load_missing_eod() == set()


def test_last_hourly_covers_a_day_read_before_versions_were_recorded(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """20 日讀過的 hourly 沒有記錄版本，end_of_day 一直沒有：23 時的 hourly 涵蓋當天讀過的全部。"""
    state = State(workdir / "state")
    _prepare(fake)
    for d in (20, 21):
        assert run("cve", now=at(d)) == 0
    drop_versions(state.root)
    fake.hourly[day(20), 23] = [cve(OTHER, published="2026-11-20T22:30:00Z", score=9.8)]
    assert run("cve", now=at(22)) == 0
    assert set(state.load_watch()) == {OTHER}
    assert sorted(state.load_seen()) == [day(20), day(21), day(22)]


def test_hours_are_inferred_from_the_last_success_without_a_data_time(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """sources.json 沒有 data_at 時，以上次成功的時間推算 24 日讀到 22 時。"""
    state = State(workdir / "state")
    published = "2026-11-23T20:00:00Z"
    fake.eod[day(22)] = []
    fake.eod[day(23)] = [cve(CID, published=published, score=9.8)]
    fake.hourly[day(24), 22] = [
        cve(CID, published=published, updated="2026-11-24T20:30:00Z", score=5.0)
    ]
    fake.hourly[day(25), 0] = []
    fake.status[cvelist.eod_url(day(23))] = 404
    assert run("cve", now=at(24)) == 0
    drop_versions(state.root)
    path = state.root / "sources.json"
    sources = json.loads(path.read_text(encoding="utf-8"))
    del sources["cve"]["data_at"]
    path.write_text(json.dumps(sources), encoding="utf-8")
    fake.status = {cvelist.hourly_url(day(24), 22): 404}
    assert run("cve", now=at(25, 0)) == 0
    assert state.load_daily(day(24)).new[CID].score == 5.0 and state.load_watch() == {}


def test_backfill_is_not_blocked_by_a_day_that_was_never_read(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """第一次執行之後才補讀。21 日從來沒有 end_of_day：沒有讀過的版本要比對，不擋更早的日子。"""
    state = State(workdir / "state")
    for d in (*range(14, 21), 22, 23):
        fake.eod[day(d)] = []
    fake.hourly[day(24), 22] = []
    fake.eod[day(20)] = [cve(CID, published="2026-11-20T20:00:00Z", score=9.8)]
    assert run("cve", now=at(24)) == 0
    assert run("cve", "--backfill-days", "10", now=at(24)) == 0
    assert "先前讀過的 delta" not in caplog.text
    assert set(state.load_watch()) == {CID}
    # 缺 21 日的每日檔，since 與開始連續讀取的日子都不變。
    assert state.load_cvelist() == (day(23), day(24))
    assert state.load_start() == day(23)


def test_complete_backfill_moves_the_start_of_reading(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    state = State(workdir / "state")
    for d in range(14, 24):
        fake.eod[day(d)] = []
    fake.hourly[day(24), 22] = []
    assert run("cve", now=at(24)) == 0
    assert state.load_start() == day(23)
    assert run("cve", "--backfill-days", "10", now=at(24)) == 0
    assert (state.load_cvelist(), state.load_start()) == ((day(23), day(15)), day(14))


def test_first_backfill_records_where_reading_started(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """第一次執行就補讀 10 天，缺 21 日。之後的日子都讀過：21 日的檔案晚到時不必確認。"""
    state = State(workdir / "state")
    for d in (*range(14, 21), 22, 23):
        fake.eod[day(d)] = []
    fake.hourly[day(24), 22] = []
    assert run("cve", "--backfill-days", "10", now=at(24)) == 0
    assert (state.load_missing_eod(), state.load_start()) == ({day(21)}, day(14))
    fake.eod[day(21)] = [cve(CID, published="2026-11-21T20:00:00Z", score=9.8)]
    fake.records[CID] = cve(
        CID, published="2026-11-21T20:00:00Z", updated="2026-11-24T22:10:00Z", score=5.0
    )
    assert run("cve", now=at(24, 23)) == 0
    assert _lookups(fake) == [] and set(state.load_watch()) == {CID}
    # 補讀完整時才往前移：這次只補 21 日以後。
    assert run("cve", "--backfill-days", "2", now=at(24, 23)) == 0
    assert state.load_start() == day(14)


def test_backfill_waits_for_the_first_day_read_to_be_read_again(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """第一次執行讀過 23 日的 end_of_day，裡面是撤回。補讀時它讀不到：22 日的 9.8 不套用。"""
    state = State(workdir / "state")
    for d in range(18, 24):
        fake.eod[day(d)] = []
    fake.hourly[day(24), 22] = []
    fake.eod[day(22)] = [cve(CID, published="2026-11-22T10:00:00Z", score=9.8)]
    fake.eod[day(23)] = [cve(CID, updated="2026-11-23T10:00:00Z", state="REJECTED")]
    assert run("cve", now=at(24)) == 0
    assert state.load_cvelist() == (day(23), day(24))
    fake.status[cvelist.eod_url(day(23))] = 404
    assert run("cve", "--backfill-days", "5", now=at(24)) == 0
    assert "沒有重新讀到 2026-11-23 先前讀過的 delta" in caplog.text
    assert state.load_watch() == {}


def test_days_that_keep_failing_do_not_block_an_older_day(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """20 到 22 日的檔案一直回應 403，是個別檔案的問題：更早的 19 日晚到時照樣讀。"""
    _prepare(fake)
    state = State(workdir / "state")
    fake.eod[day(19)] = [cve(CID, published="2026-11-19T20:00:00Z", score=9.8)]
    # end_of_day 讀不了時改讀 23 時的 hourly，兩個都是 403 那天才算失敗。
    refused = {
        url: 403
        for d in (20, 21, 22)
        for url in (cvelist.eod_url(day(d)), cvelist.hourly_url(day(d), 23))
    }
    fake.status = {cvelist.eod_url(day(19)): 404, **refused}
    # 讀到 23 日的 end_of_day 之前，這幾天都是第一次讀取；之後才算重試。
    codes = [run("cve", now=at(d)) for d in range(19, 25)]
    assert codes == [0, 0, 1, 1, 1, 1]
    assert state.load_missing_eod() == {day(19), day(20), day(21), day(22)}
    fake.status = refused
    fake.requested.clear()
    assert run("cve", now=at(24, 23)) == 0
    assert cvelist.eod_url(day(19)) in fake.requested
    assert set(state.load_watch()) == {CID}
    assert state.load_missing_eod() == {day(20), day(21), day(22)}


def _unversioned_rejection(cve_id: str) -> dict[str, Any]:
    record = cve(cve_id, state="REJECTED")
    del record["cveMetadata"]["dateUpdated"]
    return record


def test_rejection_without_a_version_is_not_undone_by_an_older_file(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """23 日的檔案裡的撤回沒有 dateUpdated；之後才讀到 22 日的檔案，裡面是撤回前的 9.8。"""
    _prepare(fake)
    state = State(workdir / "state")
    fake.status = {cvelist.eod_url(day(22)): 404}
    fake.eod[day(22)] = [cve(CID, published="2026-11-22T10:00:00Z", score=9.8)]
    fake.eod[day(23)] = [_unversioned_rejection(CID)]
    for d in (22, 23, 24, 25):
        assert run("cve", now=at(d)) == 0
    # 版本算作那個檔案涵蓋到的時間。
    assert state.load_seen()[day(23)] == {CID: datetime(2026, 11, 24, tzinfo=UTC)}
    fake.status.clear()
    assert run("cve", now=at(25, 23)) == 0
    assert state.load_missing_eod() == set()
    assert state.load_watch() == {} and state.load_daily(day(22)).new == {}


def test_late_rejection_without_a_version_does_not_remove_a_republished_cve(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """22 日的檔案晚到，裡面是沒有 dateUpdated 的撤回；23 日已經讀到重新發布的 9.8。"""
    _prepare(fake)
    state = State(workdir / "state")
    fake.status = {cvelist.eod_url(day(22)): 404}
    fake.eod[day(22)] = [_unversioned_rejection(CID)]
    fake.eod[day(23)] = [cve(CID, published="2026-11-23T10:00:00Z", score=9.8)]
    for d in (22, 23, 24, 25):
        assert run("cve", now=at(d)) == 0
    assert set(state.load_watch()) == {CID}
    fake.status.clear()
    assert run("cve", now=at(25, 23)) == 0
    assert state.load_missing_eod() == set()
    assert set(state.load_watch()) == {CID} and CID in state.load_daily(day(23)).new


def test_unread_day_without_recorded_hours_needs_its_last_files(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """狀態檔沒有記錄 20 日讀到幾時：只有 end_of_day 或 23 時的 hourly 涵蓋得了讀過的範圍。"""
    state = State(workdir / "state")
    _prepare(fake)
    fake.hourly[day(20), 10] = [cve(CID, published="2026-11-20T08:00:00Z", score=9.8)]
    fake.hourly[day(20), 22] = [cve(CID, updated="2026-11-20T21:30:00Z", state="REJECTED")]
    for d in (20, 21, 22):
        assert run("cve", now=at(d)) == 0
    assert state.load_missing_eod() == {day(20)} and state.load_watch() == {}
    drop_versions(state.root)
    fake.status[cvelist.hourly_url(day(20), 22)] = 404
    fake.requested.clear()
    assert run("cve", now=at(23)) == 0
    assert cvelist.hourly_url(day(20), 23) in fake.requested
    assert cvelist.hourly_url(day(20), 10) not in fake.requested
    assert state.load_watch() == {} and state.load_hours() == {day(20): 23, day(23): 22}


def test_days_without_recorded_versions_are_read_again(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """21 日讀過 5.0 的更新，但版本紀錄不見了：重讀到 21 日之前，20 日的 9.8 不套用。"""
    state = State(workdir / "state")
    _prepare(fake)
    fake.eod[day(20)] = [_update("20T23:30", 9.8)]
    fake.eod[day(21)] = [_update("21T23:30", 5.0)]
    for d in (20, 21, 22):
        assert run("cve", now=at(d)) == 0
    assert state.load_missing_eod() == {day(20)}
    shutil.rmtree(state.root / "seen")
    fake.status = {cvelist.eod_url(day(21)): 404}
    assert run("cve", now=at(23)) == 0
    assert state.load_watch() == {}
    assert state.load_missing_eod() == {day(20)}

    fake.status.clear()
    fake.requested.clear()
    assert run("cve", now=at(24)) == 0
    assert cvelist.eod_url(day(21)) in fake.requested
    assert state.load_watch() == {}
    assert state.load_missing_eod() == set()


def test_older_file_waits_for_todays_hourly_read_before_versions_were_recorded(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """還沒記錄版本時讀過今天 22 時的 hourly，之後暫時讀不到；這時才讀到昨天的 end_of_day。"""
    state = State(workdir / "state")
    fake.eod[day(23)] = [cve(OTHER, published="2026-11-23T20:00:00Z", score=9.8)]
    fake.hourly[day(24), 21] = []
    fake.hourly[day(24), 22] = [cve(CID, published="2026-11-24T01:00:00Z", score=9.8)]
    fake.hourly[day(24), 23] = []
    fake.status[cvelist.eod_url(day(23))] = 404
    assert run("cve", now=at(24)) == 0
    drop_versions(state.root)
    fake.status = {cvelist.hourly_url(day(24), 22): 404}
    fake.requested.clear()
    assert run("cve", now=at(24)) == 0
    assert "沒有重新讀到 2026-11-24 先前讀過的 delta" in caplog.text
    # 比讀過的舊的 hourly 補不上版本，不必下載。
    assert cvelist.hourly_url(day(24), 21) not in fake.requested
    assert set(state.load_watch()) == {CID}
    assert state.load_cvelist()[0] == day(22)

    assert run("cve", now=at(24, 23)) == 0
    assert set(state.load_watch()) == {CID, OTHER}
    assert state.load_cvelist()[0] == day(23)


@pytest.mark.parametrize("score", [8.8, 9.8])
@pytest.mark.parametrize("versioned", [True, False])
def test_digest_does_not_use_an_older_record(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, score: float, versioned: bool
) -> None:
    """摘要只讀得到較舊的備援檔時，用關注清單的紀錄；沒有時留到讀得到的時候再發。"""

    def version(updated: str, score: float, fixed: str) -> dict[str, Any]:
        return cve(
            CID,
            published="2026-11-24T18:00:00Z",
            updated=updated,
            score=score,
            vendor="Quillstore",
            product="Quillstore",
            versions=[{"version": "7.0", "lessThan": fixed, "status": "affected"}],
        )

    fake.eod[day(24)] = [version("2026-11-24T18:00:00Z", 7.1, "7.2.4")]
    fake.hourly[day(25), 22] = [version("2026-11-25T21:30:00Z", score, "7.2.5")]
    assert run("cve", now=at(25)) == 0
    if not versioned:
        drop_versions(workdir / "state")
    fake.status[cvelist.hourly_url(day(25), 22)] = 404
    watchlist = FIXTURES / "watchlist.toml"
    assert run("digest", now=at(25), watchlist=watchlist) == 0
    assert any("你的技術棧" in m.text for m in fake.sent) == (score >= 9.0)
    fake.status.clear()
    assert run("digest", now=at(25, 23), watchlist=watchlist) == 0
    stack = [m.text.split("你的技術棧")[1] for m in fake.sent if "你的技術棧" in m.text]
    assert len(stack) == 1
    assert f"  {score}\n" in stack[0] and "7.2.5" in stack[0] and "7.2.4" not in stack[0]


def test_unreadable_old_day_does_not_block_the_stack_section(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """23 日的檔案一直讀取失敗：當天的 CVE 留到讀得到時再發，之後的照常發送。"""

    def affected(cve_id: str, published: str) -> dict[str, Any]:
        return cve(cve_id, published=published, vendor="Quillstore", product="Quillstore")

    watchlist = FIXTURES / "watchlist.toml"
    state = State(workdir / "state")
    state.save_digest_day(day(22))
    for d in (22, 23, 24, 25):
        fake.eod[day(d)] = []
    fake.eod[day(23)] = [affected(CID, "2026-11-23T02:00:00Z")]
    fake.eod[day(24)] = [affected(OTHER, "2026-11-24T02:00:00Z")]
    state.save_cvelist(day(22), day(1))
    assert run("cve", now=at(25)) == 0
    fake.status[cvelist.eod_url(day(23))] = 403
    assert run("digest", now=at(25), watchlist=watchlist) == 0
    assert OTHER in fake.sent[0].text and CID not in fake.sent[0].text
    assert waiting(workdir, at(26)) == {CID}
    fake.status.clear()
    assert run("digest", now=at(26), watchlist=watchlist) == 0
    assert CID in fake.sent[1].text and OTHER not in fake.sent[1].text


@pytest.mark.parametrize(
    ("first", "dip", "late"),
    [(5.0, 5.0, 9.9), (9.8, 5.0, 9.9), (9.8, None, 9.0)],
    ids=["never-critical", "was-critical", "unscored-to-the-threshold"],
)
def test_late_record_that_raises_a_watched_cve_back_to_critical_is_confirmed(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    first: float,
    dip: float | None,
    late: float,
) -> None:
    """20 日的 end_of_day 晚到，裡面是 20 日 23:30 的 late；main 上是 21 日 23:30 的 5.0。

    - never-critical：發布時是 5.0，因為 KEV 在關注清單裡。
    - 其他：發布時是 9.8（標記 critical），20 日 10 時降到 dip，摘要還沒列過。
    都先向 main 確認，摘要不把這筆列為 Critical。
    """
    _prepare(fake)
    state = State(workdir / "state")
    published = "2026-11-19T20:00:00Z"

    def version(stamp: str, score: float | None) -> dict[str, Any]:
        return cve(CID, published=published, updated=f"2026-11-{stamp}:00Z", score=score)

    fake.hourly[day(19), 22] = fake.eod[day(19)] = [version("19T20:00", first)]
    fake.hourly[day(20), 22] = [version("20T10:00", dip)]
    fake.eod[day(20)] = [version("20T23:30", late)]
    fake.eod[day(21)] = [version("21T23:30", 5.0)]
    if first < 9.0:
        fake.kev = kev_feed([kev_item(CID)])
        fake.records[CID] = version("19T20:00", first)
        assert run("kev", now=at(19)) == 0
    fake.records[CID] = version("21T23:30", 5.0)
    for d in (19, 20):
        assert run("cve", now=at(d)) == 0
    w = state.load_watch()[CID]
    assert (w.record.cvss.score if w.record.cvss else None) == dip
    assert (w.critical is not None) == (first >= 9.0)
    assert run("digest", now=at(20)) == 0
    assert run("cve", now=at(21)) == 0
    fake.status = {cvelist.eod_url(day(21)): 404, cvelist.hourly_url(day(21), 22): 404}
    fake.requested.clear()
    assert [run(step, now=at(22)) for step in ("cve", "digest")] == [0, 0]
    assert state.load_cvelist()[0] == day(20)
    w = state.load_watch()[CID]
    assert w.record.cvss is not None
    assert (_lookups(fake), w.record.cvss.score) == ([CID], 5.0)
    assert not any(CID in m.text for m in fake.sent)


def test_late_record_that_raises_an_old_cve_back_over_the_threshold_is_confirmed(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """發布超過 7 天的 CVE：19 日升到 9.8（記下 cvss_cross），20 日 10 時降回 5.0。

    20 日的 end_of_day 晚到，裡面是 23:30 的 9.9；main 上是 21 日 23:30 的 5.0。
    """
    state = State(workdir / "state")
    published = "2026-11-11T02:00:00Z"

    def version(stamp: str, score: float) -> dict[str, Any]:
        return cve(CID, published=published, updated=f"2026-11-{stamp}:00Z", score=score)

    for d in range(9, 31):
        fake.eod[day(d)] = []
        fake.hourly[day(d), 22] = []
    fake.eod[day(11)] = fake.hourly[day(11), 22] = [version("11T02:00", 5.0)]
    fake.eod[day(19)] = fake.hourly[day(19), 22] = [version("19T20:00", 9.8)]
    fake.hourly[day(20), 22] = [version("20T10:00", 5.0)]
    fake.eod[day(20)] = [version("20T23:30", 9.9)]
    fake.eod[day(21)] = [version("21T23:30", 5.0)]
    fake.records[CID] = version("21T23:30", 5.0)
    fake.status[cvelist.eod_url(day(20))] = 404
    for d in range(10, 21):
        assert run("cve", now=at(d)) == 0
    w = state.load_watch()[CID]
    assert w.cvss_cross == day(20) and w.critical is not None
    assert run("digest", now=at(20)) == 0
    assert run("cve", now=at(21)) == 0
    fake.status = {cvelist.eod_url(day(21)): 404, cvelist.hourly_url(day(21), 22): 404}
    fake.requested.clear()
    assert [run(step, now=at(22)) for step in ("cve", "digest")] == [0, 0]
    w = state.load_watch()[CID]
    assert w.record.cvss is not None
    assert (_lookups(fake), w.record.cvss.score) == ([CID], 5.0)
    assert not any(CID in m.text for m in fake.sent)


@pytest.mark.parametrize("failure", ["404", "403", "not a zip"])
def test_last_hourly_is_read_when_the_end_of_day_cannot_be_read(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, failure: str
) -> None:
    """20 日 22:30 發布的 9.8 只在 23 時的 hourly 與 end_of_day 裡，end_of_day 一直讀不了。"""
    for d in range(18, 31):
        fake.eod[day(d)] = []
        fake.hourly[day(d), 22] = []
    fake.hourly[day(20), 23] = [cve(CID, published="2026-11-20T22:30:00Z", score=9.8)]
    eod = cvelist.eod_url(day(20))
    if failure == "not a zip":
        fake.raw[eod] = b"<html>error</html>"
    else:
        fake.status[eod] = int(failure)
    codes = [run("cve", now=at(d)) for d in (20, 21, 22, 23)]
    # 讀不了和還沒發布一樣：23 時的 hourly 已經讀到，不算失敗。
    assert codes == [0, 0, 0, 0]
    assert run("digest", now=at(23)) == 0
    state = State(workdir / "state")
    assert state.load_missing_eod() == {day(20)}
    assert state.load_hours() == {day(20): 23, day(23): 22}
    assert CID in state.load_watch() and any(CID in m.text for m in fake.sent)


@pytest.mark.parametrize("hour", [23, 21], ids=["last-hourly", "hourly-before-the-last"])
def test_unreadable_end_of_day_fails_only_while_its_hourlies_are_incomplete(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture, hour: int
) -> None:
    """20 日的 end_of_day 回應 403：hourly 讀到 23 時就只記警告，只讀到 21 時仍算失敗。"""
    for d in (18, 19):
        fake.eod[day(d)] = []
    fake.hourly[day(20), hour] = []
    fake.hourly[day(21), 22] = []
    fake.status[cvelist.eod_url(day(20))] = 403
    assert run("cve", now=at(20, 18)) == 0
    assert run("cve", now=at(21)) == (0 if hour == 23 else 1)
    state = State(workdir / "state")
    assert state.load_sources()["cve"]["ok"] == (hour == 23)
    assert state.load_missing_eod() | {day(20)} == {day(20)}
    assert "2026-11-20" in caplog.text
    # 已經讀到 23 時的 hourly，同一天再執行也不算失敗。
    assert run("cve", now=at(21, 23)) == (0 if hour == 23 else 1)
    del fake.status[cvelist.eod_url(day(20))]
    fake.eod[day(20)] = [cve(CID, published="2026-11-20T23:30:00Z", score=8.0)]
    assert run("cve", now=at(21, 23)) == 0
    assert CID in state.load_daily(day(21)).new


def test_epss_waits_until_a_stopped_cve_is_run_again(fake: FakeSources, tmp_path: Path) -> None:
    """新版本把發布日改到 EPSS 視窗之外，同一天 EPSS 升到 50%。

    cve 在任何一次寫入之前被中斷，epss 都不能拿還沒更新的列記下首次跨過。
    """
    base = tmp_path / "base"
    base.mkdir()
    (base / "config.toml").write_text(config_text(), encoding="utf-8")

    def call(root: Path, command: str, d: int) -> int:
        argv = ["--config", str(root / "config.toml"), "--state", str(root / "state"), command]
        return main(argv, transport=fake.transport(), now=at(d))

    state = State(base / "state")
    state.save_cvelist(day(22), date(2026, 10, 15), start=date(2026, 10, 14))
    fake.eod[day(23)] = []
    published = "2026-11-24T03:00:00Z"
    fake.hourly[day(24), 22] = fake.eod[day(24)] = [cve(CID, published=published, score=5.0)]
    fake.epss = epss_csv({CID: (0.01, 0.2)}, "2026-11-24")
    assert [call(base, step, 24) for step in ("cve", "epss")] == [0, 0]
    moved = "2026-10-18T03:00:00Z"
    newer = cve(CID, published=moved, updated="2026-11-25T05:00:00Z", score=5.0)
    fake.records[CID] = newer
    fake.hourly[day(25), 22] = [newer]
    fake.epss = epss_csv({CID: (0.5, 0.99)}, "2026-11-25")

    def finish(root: Path, stop: int) -> tuple[dict[str, str], list[str]]:
        shutil.copytree(base, root)
        with pytest.MonkeyPatch.context() as patched:
            writes = Stop(patched, stop).writes
            assert call(root, "cve", 25) == (EXIT_INTERRUPTED if stop else 0)
        if stop:
            assert call(root, "epss", 25) == 1
            assert not State(root / "state").load_sources()["epss"]["ok"]
            assert not State(root / "state").load_watch()
            assert call(root, "cve", 25) == 0
        assert call(root, "epss", 25) == 0
        files = {str(p.relative_to(root)): p.read_text() for p in sorted(root.rglob("*.json"))}
        return files, writes

    files, writes = finish(tmp_path / "plain", 0)
    assert not State(tmp_path / "plain/state").load_watch()
    for n, write in enumerate(writes, 1):
        got, _ = finish(tmp_path / f"stop{n}", n)
        assert got == files, f"在第 {n} 次寫入（{write}）之前停止"


def test_unreadable_hourly_of_today_fails_even_after_the_last_one_was_read(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """end_of_day 的例外只用在過去的日子。"""
    fake.eod[day(19)] = []
    fake.hourly[day(20), 23] = []
    assert run("cve", now=at(20, 23)) == 0
    fake.status[cvelist.hourly_url(day(20), 23)] = 403
    assert run("cve", now=at(20, 23)) == 1


def test_epss_runs_when_cve_stops_while_downloading(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """還沒開始套用紀錄，狀態檔沒有變動：epss 照常比對。"""
    published = "2026-11-24T03:00:00Z"
    fake.records[CID] = cve(CID, published=published, score=5.0)
    fake.eod[day(23)] = []
    fake.hourly[day(24), 22] = [fake.records[CID]]
    fake.epss = epss_csv({CID: (0.01, 0.2)}, "2026-11-24")
    assert [run("cve", now=at(24)), run("epss", now=at(24))] == [0, 0]

    def stop(request: httpx.Request) -> httpx.Response:
        raise KeyboardInterrupt

    argv = ["--config", str(workdir / "config.toml"), "--state", str(workdir / "state"), "cve"]
    assert main(argv, transport=httpx.MockTransport(stop), now=at(25)) == EXIT_INTERRUPTED
    fake.epss = epss_csv({CID: (0.5, 0.99)}, "2026-11-25")
    assert run("epss", now=at(25)) == 0
    assert State(workdir / "state").load_watch()[CID].epss_cross == day(25)

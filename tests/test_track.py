"""狀態更新的細節：保留期間、REJECTED、EPSS 取不到紀錄時延後。"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from starfault import cvelist
from starfault.epss import EpssData
from starfault.http import Http
from starfault.jsonio import write_json
from starfault.kev import parse_catalog
from starfault.records import parse_record
from starfault.state import UNSCORED, Daily, Row, State, Unconfirmed, Watch, row_days
from starfault.track import (
    apply_epss,
    apply_records,
    confirm,
    fill_records,
    prune,
    qualifies_critical,
    update_kev,
)
from starfault.view import build_view
from tests.builders import cve, kev_feed, kev_item, make_config
from tests.fakes import FakeSources

CFG = make_config()
TODAY = date(2026, 11, 26)
NOW = datetime(2026, 11, 26, 4, tzinfo=UTC)
SINCE = date(2026, 11, 1)


def test_critical_window_boundaries(tmp_path: Path) -> None:
    state = State(tmp_path)
    records = [
        parse_record(
            cve("CVE-2026-94001", published="2026-11-19T17:00:00Z", score=9.0)
        ),  # 台灣 11-20，第 7 天
        parse_record(
            cve("CVE-2026-94002", published="2026-11-19T15:00:00Z", score=9.9)
        ),  # 台灣 11-19，第 8 天
        parse_record(cve("CVE-2026-94003", published="2026-11-25T00:00:00Z", score=8.9)),
    ]
    apply_records(state, records, CFG, TODAY, set(), SINCE)
    assert set(state.load_watch()) == {"CVE-2026-94001"}
    assert state.load_watch()["CVE-2026-94001"].critical == TODAY


def test_rejected_record_is_removed(tmp_path: Path) -> None:
    state = State(tmp_path)
    apply_records(
        state,
        [parse_record(cve("CVE-2026-94001", published="2026-11-25T00:00:00Z", score=9.8))],
        CFG,
        TODAY,
        set(),
        SINCE,
    )
    rejected = parse_record(cve("CVE-2026-94001", state="REJECTED", updated="2026-11-25T01:00:00Z"))
    result = apply_records(state, [rejected], CFG, TODAY, set(), SINCE)
    assert result.rejected == 1
    assert state.load_watch() == {}
    assert state.load_daily(date(2026, 11, 25)).new == {}


def test_older_version_does_not_restore_a_rejected_cve(tmp_path: Path) -> None:
    state = State(tmp_path)
    cve_id, day = "CVE-2026-94001", date(2026, 11, 25)
    published = parse_record(cve(cve_id, published="2026-11-25T00:00:00Z", score=9.8))
    rejected = parse_record(cve(cve_id, state="REJECTED", updated="2026-11-25T01:00:00Z"))
    restored = parse_record(
        cve(
            cve_id,
            published="2026-11-25T00:00:00Z",
            updated="2026-11-25T02:00:00Z",
            score=9.1,
        )
    )
    # 撤回之前沒有讀到發布的版本：狀態檔沒有列也沒有關注紀錄，只有讀過的版本可比。
    apply_records(state, [rejected], CFG, TODAY, set(), SINCE)
    seen = {cve_id: datetime(2026, 11, 25, 1, tzinfo=UTC)}
    result = apply_records(state, [published], CFG, TODAY, set(), SINCE, seen)
    assert result.outdated == 1
    assert state.load_watch() == {}
    assert state.daily_days() == []

    apply_records(state, [restored], CFG, TODAY, set(), SINCE, seen)
    assert state.load_daily(day).new[cve_id].score == 9.1
    # 列記下的版本比撤回的新。
    result = apply_records(state, [rejected], CFG, TODAY, set(), SINCE)
    assert result.outdated == 1
    assert cve_id in state.load_watch()


@pytest.mark.parametrize("newer", ["REJECTED", "PUBLISHED"])
def test_versions_within_the_same_second_are_ordered(tmp_path: Path, newer: str) -> None:
    state = State(tmp_path)
    published = "2026-11-25T00:00:00Z"
    first = parse_record(
        cve(
            "CVE-2026-94001",
            published=published,
            updated="2026-11-25T12:00:00.900Z",
            score=5.0,
            state=newer,
        )
    )
    late = parse_record(
        cve("CVE-2026-94001", published=published, updated="2026-11-25T12:00:00.100Z", score=9.8)
    )
    apply_records(state, [first], CFG, TODAY, set(), SINCE)
    # 發布中的版本記在列上；撤回的沒有列，由讀過的版本比對。
    seen = {first.id: first.updated} if first.rejected and first.updated else {}
    assert apply_records(state, [late], CFG, TODAY, set(), SINCE, seen).outdated == 1
    assert state.load_watch() == {}
    scores = [r.score for r in state.load_daily(date(2026, 11, 25)).new.values()]
    assert scores == ([] if newer == "REJECTED" else [5.0])


def test_older_version_is_skipped_when_the_newer_one_left_no_trace(tmp_path: Path) -> None:
    """讀過的新版本把發布日改到 since 之前：沒有列，也不在關注清單。"""
    state = State(tmp_path)
    since = date(2026, 11, 25)
    older = parse_record(cve("CVE-2026-94001", published="2026-11-25T00:00:00Z", score=9.8))
    newer = parse_record(
        cve(
            "CVE-2026-94001",
            published="2026-11-23T00:00:00Z",
            updated="2026-11-25T02:00:00Z",
            score=5.0,
        )
    )
    apply_records(state, [newer], CFG, TODAY, set(), since)
    assert state.daily_days() == [] and state.load_watch() == {}
    seen = {"CVE-2026-94001": datetime(2026, 11, 25, 2, tzinfo=UTC)}
    assert apply_records(state, [older], CFG, TODAY, set(), since, seen).outdated == 1
    assert state.daily_days() == [] and state.load_watch() == {}


def test_version_already_read_is_applied_again(tmp_path: Path) -> None:
    """since 往前移之後，讀過的同一個版本要補上列。"""
    state = State(tmp_path)
    r = parse_record(cve("CVE-2026-94001", published="2026-11-23T00:00:00Z", score=7.0))
    seen = {r.id: datetime(2026, 11, 23, tzinfo=UTC)}
    apply_records(state, [r], CFG, TODAY, set(), date(2026, 11, 25), seen)
    assert state.daily_days() == []
    result = apply_records(state, [r], CFG, TODAY, set(), date(2026, 11, 20), seen)
    assert (result.new, result.outdated) == (1, 0)
    assert r.id in state.load_daily(date(2026, 11, 23)).new


def test_newer_watch_record_fills_the_missing_row(tmp_path: Path) -> None:
    state = State(tmp_path)
    published = "2026-11-25T00:00:00Z"
    newer = parse_record(
        cve("CVE-2026-94001", published=published, updated="2026-11-25T02:00:00Z", score=9.8)
    )
    older = parse_record(cve("CVE-2026-94001", published=published, score=5.0))
    state.save_watch(Watch(newer, critical=TODAY))
    apply_records(state, [older], CFG, TODAY, set(), SINCE)
    assert state.load_watch()["CVE-2026-94001"].record == newer
    row = state.load_daily(date(2026, 11, 25)).new["CVE-2026-94001"]
    assert (row.score, row.updated) == (9.8, newer.updated)


def test_rows_without_a_version_are_updated(tmp_path: Path) -> None:
    state = State(tmp_path)
    day = date(2026, 11, 25)
    old_format = {
        "baseline": [],
        "date": "2026-11-25",
        "new": [["CVE-2026-94001", 5.0, "medium", None], ["CVE-2026-94002", 6.0, "medium", None]],
        "rescored": [],
    }
    state.save_daily(Daily.from_json(old_format))
    assert state.load_daily(day).new["CVE-2026-94001"].updated is None
    record = parse_record(cve("CVE-2026-94001", published="2026-11-25T00:00:00Z", score=8.0))
    apply_records(state, [record], CFG, TODAY, set(), SINCE)
    row = state.load_daily(day).new["CVE-2026-94001"]
    assert (row.score, row.updated) == (8.0, datetime(2026, 11, 25, tzinfo=UTC))
    # 沒有更新的列維持原本的格式。
    assert state.load_daily(day).to_json()["new"][1] == old_format["new"][1]


_VERSION = datetime(2026, 11, 25, tzinfo=UTC)


@pytest.mark.parametrize(
    ("row", "tail"),
    [
        (Row(5.0, "medium"), []),
        (Row(5.0, "medium", updated=_VERSION), ["2026-11-25T00:00:00Z"]),
        (Row(5.0, "medium", matched=5.0), [None, 5.0]),
        (Row(None, "none", updated=_VERSION, matched=UNSCORED), ["2026-11-25T00:00:00Z", -1.0]),
    ],
)
def test_daily_row_leaves_out_trailing_fields_without_a_value(row: Row, tail: list[Any]) -> None:
    daily = Daily(date(2026, 11, 25), new={"CVE-2026-94001": row})
    assert daily.to_json()["new"] == [["CVE-2026-94001", row.score, row.sev, None, *tail]]
    assert Daily.from_json(daily.to_json()).new == daily.new


def _old_daily(
    state: State,
    day: int,
    rows: Mapping[str, float | None],
    *,
    rescored: Mapping[str, float] = MappingProxyType({}),
    late: Sequence[str] = (),
) -> None:
    """寫入列沒有 matched 欄位的每日檔；late 是那種檔案記錄還沒比對的 CVE 的地方。"""
    data: dict[str, Any] = {
        "date": f"2026-11-{day}",
        "new": [[i, score, "none" if score is None else "high", None] for i, score in rows.items()],
        "rescored": [[i, score, "high"] for i, score in rescored.items()],
        "baseline": [],
    }
    if late:
        data["late"] = list(late)
    write_json(state.root / "daily" / f"2026-11-{day}.json", data)


def _old_state(state: State) -> None:
    """技術棧段落處理到 25 日的狀態檔，列都沒有 matched 欄位。"""
    rows: dict[str, float | None] = {f"CVE-2026-9400{n}": 8.0 for n in (1, 3, 5, 6)}
    rows |= {"CVE-2026-94002": None, "CVE-2026-94004": 6.0}
    _old_daily(state, 24, rows, late=["CVE-2026-94003"])
    _old_daily(state, 25, {}, rescored={"CVE-2026-94006": 8.0}, late=["CVE-2026-94006"])
    _old_daily(state, 26, {"CVE-2026-94007": 8.0}, rescored={"CVE-2026-94004": 6.0})
    state.save_digest(date(2026, 11, 25))


def _matched(state: State, day: int) -> dict[str, float | None]:
    return {i: row.matched for i, row in state.load_daily(date(2026, 11, day)).new.items()}


def _daily_files(state: State) -> dict[str, str]:
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(state.root.rglob("*.json"))}


def test_upgrade_gives_rows_of_processed_days_matched(tmp_path: Path) -> None:
    """列沒有 matched 欄位的狀態檔：last_day 以前的日子裡，不在那天 late 的列補上 matched。"""
    state = State(tmp_path)
    _old_state(state)
    state.upgrade_daily()
    assert _matched(state, 24) == {
        "CVE-2026-94001": 8.0,
        "CVE-2026-94002": UNSCORED,
        # 還在那天的 late 裡等。
        "CVE-2026-94003": None,
        # 第一次的分數記在還沒處理的日子、列在另一天的 late：當成比對時還沒有分數。
        "CVE-2026-94004": UNSCORED,
        "CVE-2026-94005": 8.0,
        "CVE-2026-94006": UNSCORED,
    }
    assert _matched(state, 26) == {"CVE-2026-94007": None}
    files = _daily_files(state)
    assert not any('"late"' in text for text in files.values())
    assert json.loads(files["digest.json"]) == {"daily_format": 2, "last_day": "2026-11-25"}


def test_upgrade_runs_once(tmp_path: Path) -> None:
    """daily_format 寫入之後，處理過的日子裡還沒比對的列不會再被補上 matched。"""
    state = State(tmp_path)
    _old_state(state)
    state.upgrade_daily()
    daily = state.load_daily(date(2026, 11, 24))
    daily.new["CVE-2026-94008"] = Row(8.0, "high")
    state.save_daily(daily)
    before = _daily_files(state)
    state.upgrade_daily()
    apply_records(state, [], CFG, TODAY, set(), SINCE)
    assert _daily_files(state) == before
    assert _matched(state, 24)["CVE-2026-94008"] is None


def test_upgrade_without_a_processed_day_only_marks_the_format(tmp_path: Path) -> None:
    state = State(tmp_path)
    _old_daily(state, 24, {"CVE-2026-94001": 8.0}, late=["CVE-2026-94001"])
    state.upgrade_daily()
    assert _matched(state, 24) == {"CVE-2026-94001": None}
    assert json.loads(_daily_files(state)["digest.json"]) == {"daily_format": 2}
    assert '"late"' not in _daily_files(state)["2026-11-24.json"]


def test_upgrade_stopped_before_a_write_and_run_again_ends_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = State(tmp_path / "done")
    _old_state(done)
    writes = 0

    def count(path: Path, obj: Any) -> None:
        nonlocal writes
        writes += 1
        write_json(path, obj)

    monkeypatch.setattr("starfault.state.write_json", count)
    done.upgrade_daily()
    assert writes > 3
    for stop in range(1, writes + 1):
        left = stop

        def stopping(path: Path, obj: Any) -> None:
            nonlocal left
            left -= 1
            if left == 0:
                raise KeyboardInterrupt
            write_json(path, obj)

        state = State(tmp_path / f"stop{stop}")
        _old_state(state)
        monkeypatch.setattr("starfault.state.write_json", stopping)
        with pytest.raises(KeyboardInterrupt):
            state.upgrade_daily()
        monkeypatch.setattr("starfault.state.write_json", write_json)
        state.upgrade_daily()
        assert _daily_files(state) == _daily_files(done), f"在第 {stop} 次寫入之前停止"


@pytest.mark.parametrize(
    ("early", "late", "kept"),
    [
        (_VERSION, _VERSION + timedelta(hours=1), 25),
        (_VERSION + timedelta(hours=1), _VERSION, 24),
        (None, _VERSION, 25),
        (_VERSION, None, 24),
        (_VERSION, _VERSION, 25),
        (None, None, 25),
    ],
    ids=["newer-later", "newer-earlier", "unknown-earlier", "unknown-later", "same", "unknown"],
)
def test_row_left_on_two_days_counts_on_the_day_with_the_newer_version(
    early: datetime | None, late: datetime | None, kept: int
) -> None:
    """列搬到另一天的途中停止而留在兩天：取版本較新的，一樣新或都不明時取較晚的日子。"""
    dailies = {
        date(2026, 11, 24): Daily(date(2026, 11, 24), new={"CVE-2026-94001": Row(5.0, "medium")}),
        date(2026, 11, 25): Daily(date(2026, 11, 25), new={"CVE-2026-94001": Row(8.0, "high")}),
    }
    dailies[date(2026, 11, 24)].new["CVE-2026-94001"].updated = early
    dailies[date(2026, 11, 25)].new["CVE-2026-94001"].updated = late
    assert row_days(dailies) == {"CVE-2026-94001": date(2026, 11, kept)}


def test_rejected_record_is_removed_from_rescored(tmp_path: Path) -> None:
    state = State(tmp_path)
    pub = "2026-11-24T00:00:00Z"
    for score in (None, 9.8):
        record = parse_record(cve("CVE-2026-94001", published=pub, updated=pub, score=score))
        apply_records(state, [record], CFG, TODAY, set(), SINCE)
    assert state.load_daily(date(2026, 11, 24)).rescored
    apply_records(
        state, [parse_record(cve("CVE-2026-94001", state="REJECTED"))], CFG, TODAY, set(), SINCE
    )
    assert state.load_daily(date(2026, 11, 24)).to_json()["rescored"] == []


def test_changed_publish_date_moves_the_row(tmp_path: Path) -> None:
    state = State(tmp_path)
    first = parse_record(cve("CVE-2026-94001", published="2026-11-23T00:00:00Z"))
    apply_records(state, [first], CFG, TODAY, set(), SINCE)
    moved = parse_record(cve("CVE-2026-94001", published="2026-11-25T00:00:00Z", score=8.0))
    result = apply_records(state, [moved], CFG, TODAY, set(), SINCE)
    assert result.new == 0
    assert state.load_daily(date(2026, 11, 23)).new == {}
    assert state.load_daily(date(2026, 11, 25)).new == {
        "CVE-2026-94001": Row(8.0, "high", updated=datetime(2026, 11, 25, tzinfo=UTC))
    }
    # 搬到 since 之前的日子時只移除。
    early = parse_record(
        cve("CVE-2026-94001", published="2026-10-01T00:00:00Z", updated="2026-11-25T01:00:00Z")
    )
    apply_records(state, [early], CFG, TODAY, set(), SINCE)
    assert state.load_daily(date(2026, 11, 25)).new == {}


def test_late_rows_are_an_epss_baseline(tmp_path: Path) -> None:
    """晚於隔天才寫入的列，第一次 EPSS 只記錄，不算首次跨過。"""
    state = State(tmp_path)
    late = cve("CVE-2026-94001", published="2026-11-20T00:00:00Z", score=5.0)
    fresh = cve("CVE-2026-94002", published="2026-11-25T00:00:00Z", score=5.0)
    apply_records(state, [parse_record(late), parse_record(fresh)], CFG, TODAY, set(), SINCE)
    assert state.load_daily(date(2026, 11, 20)).baseline == {"CVE-2026-94001"}
    assert state.load_daily(date(2026, 11, 25)).baseline == set()
    data = EpssData(
        "v1", "2026-11-25T12:00:00Z", {"CVE-2026-94001": (0.3, 0.9), "CVE-2026-94002": (0.3, 0.9)}
    )
    fake = FakeSources(records={"CVE-2026-94001": late, "CVE-2026-94002": fresh})
    with Http(transport=fake.transport()) as http:
        apply_epss(state, http, data, CFG, NOW, set())
    # 兩筆都進關注清單；舊的那筆記為已通知，不進每日摘要，也不算進門檻校準。
    watch = state.load_watch()
    assert watch["CVE-2026-94001"].epss_cross == watch["CVE-2026-94002"].epss_cross
    assert set(state.load_notified()) == {"CVE-2026-94001"}
    old_row = state.load_daily(date(2026, 11, 20)).new["CVE-2026-94001"]
    assert set(old_row.cross.values()) == {""}
    assert state.load_daily(date(2026, 11, 20)).baseline == set()
    assert set(state.load_daily(date(2026, 11, 25)).new["CVE-2026-94002"].cross.values()) == {
        "2026-11-25"
    }


def test_epss_stopped_before_a_write_and_run_again_ends_the_same(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """第一次比對時已達門檻的、這次跨過的、跨過而取不到紀錄的各一筆。"""
    late = cve("CVE-2026-94001", published="2026-11-20T00:00:00Z", score=5.0)
    fresh = cve("CVE-2026-94002", published="2026-11-25T00:00:00Z", score=5.0)
    lost = cve("CVE-2026-94003", published="2026-11-24T00:00:00Z", score=5.0)
    records = [parse_record(r) for r in (late, fresh, lost)]
    data = EpssData("v1", "2026-11-25T12:00:00Z", {r.id: (0.3, 0.9) for r in records})
    fake = FakeSources(records={"CVE-2026-94001": late, "CVE-2026-94002": fresh})

    def compare(state: State, stop: int = 0) -> int:
        """第 stop 次寫入之前停止，回傳寫入的次數。"""
        writes = 0

        def stopping(path: Path, obj: Any) -> None:
            nonlocal writes
            writes += 1
            if writes == stop:
                raise KeyboardInterrupt
            write_json(path, obj)

        with monkeypatch.context() as patched, Http(transport=fake.transport()) as http:
            patched.setattr("starfault.state.write_json", stopping)
            apply_epss(state, http, data, CFG, NOW, set())
        return writes

    def files(state: State) -> dict[str, str]:
        return {str(p.relative_to(state.root)): p.read_text() for p in state.root.rglob("*.json")}

    done = State(tmp_path / "done")
    apply_records(done, records, CFG, TODAY, set(), SINCE)
    writes = compare(done)
    assert done.load_epss_waiting() == {"CVE-2026-94003"}
    assert writes > 8
    for stop in range(1, writes + 1):
        state = State(tmp_path / f"stop{stop}")
        apply_records(state, records, CFG, TODAY, set(), SINCE)
        with pytest.raises(KeyboardInterrupt):
            compare(state, stop)
        # 停止之後不能有第一次比對時已達門檻、卻還沒記為已通知的。
        added = state.load_watch().get("CVE-2026-94001")
        if added and added.epss_cross:
            assert "epss" in state.load_notified()["CVE-2026-94001"], stop
        compare(state)
        assert files(state) == files(done), f"在第 {stop} 次寫入之前停止"


@pytest.mark.parametrize(
    "stop_at", ["starfault.state.State.save_daily", "starfault.track.fill_records"]
)
@pytest.mark.parametrize("late", [False, True])
@pytest.mark.parametrize("next_score", [0.01, 0.5])
def test_epss_retry_next_day_preserves_first_comparison(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stop_at: str, late: bool, next_score: float
) -> None:
    cve_id = "CVE-2026-94001"
    pub = date(2026, 11, 20 if late else 25)
    record = cve(cve_id, published=f"{pub}T00:00:00Z", score=5.0)
    state = State(tmp_path)
    apply_records(state, [parse_record(record)], CFG, TODAY, set(), SINCE)
    fake = FakeSources(records={cve_id: record})

    def stop(*args: Any, **kwargs: Any) -> None:
        raise KeyboardInterrupt

    with Http(transport=fake.transport()) as http:
        data = EpssData("v1", "2026-11-25T12:00:00Z", {cve_id: (0.3, 0.9)})
        with monkeypatch.context() as patched, pytest.raises(KeyboardInterrupt):
            patched.setattr(stop_at, stop)
            apply_epss(state, http, data, CFG, NOW, set())
        assert state.load_epss_waiting(0.1) == {cve_id}
        data = EpssData("v1", "2026-11-26T12:00:00Z", {cve_id: (next_score, 0.9)})
        result = apply_epss(state, http, data, CFG, NOW + timedelta(days=1), set())
        assert not state.load_epss_waiting()
        assert not apply_epss(state, http, data, CFG, NOW + timedelta(days=1), set()).crossed
    assert result.crossed == [cve_id]
    first = date(2026, 11, 25)
    watch = state.load_watch()[cve_id]
    assert watch.epss_cross == (TODAY if late else first)
    assert watch.epss_evidence(0.1) == (first, late)
    assert (cve_id in state.load_notified()) is late
    row = state.load_daily(pub).new[cve_id]
    assert row.cross["0.2"] == row.cross["0.01"] == ("" if late else str(first))
    assert row.cross.get("0.5") == (str(TODAY) if next_score >= 0.5 else None)


def test_epss_baseline_precedes_admission_at_higher_threshold(tmp_path: Path) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    record = cve(cid, published="2026-11-10T00:00:00Z", score=6.0)
    higher = make_config(epss=0.2)
    first = EpssData("v1", "2026-11-24", {cid: (0.12, 0.9)})
    raised = EpssData("v1", str(TODAY), {cid: (0.21, 0.9)})
    apply_records(state, [parse_record(record)], higher, first.date, set(), SINCE)
    with Http(transport=FakeSources(records={cid: record}).transport()) as http:
        assert not apply_epss(state, http, first, higher, NOW, set()).crossed
        assert cid not in state.load_watch()
        assert apply_epss(state, http, raised, higher, NOW, set()).crossed == [cid]
    assert build_view(state, higher, TODAY).cves[0].epss_cross == TODAY
    assert cid not in state.load_notified()
    last = TODAY + timedelta(days=89)
    prune(state, CFG, last, set())
    assert not state.daily_days()
    entry = build_view(state, CFG, last).cves[0]
    assert entry.epss_observed and entry.epss_cross == first.date
    assert entry.last_event() == TODAY


@pytest.mark.parametrize("legacy", [False, True])
def test_epss_crossing_belongs_to_its_threshold(tmp_path: Path, legacy: bool) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    record = parse_record(cve(cid, published="2026-11-25T00:00:00Z", score=9.8))
    apply_records(state, [record], CFG, TODAY, set(), SINCE)
    higher = make_config(epss=0.20)
    data = EpssData("v1", "2026-11-25", {cid: (0.11, 0.9)})
    with Http(transport=FakeSources().transport()) as http:
        apply_epss(state, http, data, CFG, NOW, set())
        if legacy:
            w = state.load_watch()[cid]
            w.epss_threshold = None
            state.save_watch(w)
        assert build_view(state, CFG, TODAY).cves[0].epss_cross == data.date
        assert build_view(state, higher, TODAY).cves[0].reasons(higher) == ["critical"]
        apply_epss(state, http, data, higher, NOW, set())
        assert build_view(state, higher, TODAY).cves[0].epss_cross is None
        raised = EpssData("v1", "2026-11-26", {cid: (0.20, 0.9)})
        assert apply_epss(state, http, raised, higher, NOW, set()).crossed == [cid]
        assert build_view(state, higher, TODAY).cves[0].epss_cross == raised.date
        assert state.load_watch()[cid].epss_threshold == 0.20


@pytest.mark.parametrize("apply_before_prune", [False, True])
def test_epss_survives_daily_expiry(tmp_path: Path, apply_before_prune: bool) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    pub = TODAY - timedelta(days=90)
    crossed = pub + timedelta(days=15)
    earlier = pub + timedelta(days=2)
    record = parse_record(cve(cid, published=f"{pub}T00:00:00Z", score=6.0))
    state.save_watch(Watch(record, epss_cross=crossed))
    row = Row(6.0, "medium", {"0.05": str(earlier), "0.1": str(crossed)})
    state.save_daily(Daily(pub, new={cid: row}))
    low = make_config(epss=0.05)
    assert build_view(state, low, TODAY).cves[0].epss_cross == earlier
    assert state.load_watch()[cid].epss_threshold is None
    if apply_before_prune:
        data = EpssData("v1", str(TODAY), {cid: (0.3, 0.9)})
        with Http(transport=FakeSources().transport()) as http:
            assert apply_epss(state, http, data, low, NOW, set()).crossed == []
        assert state.load_watch()[cid].epss_threshold == 0.1
        assert state.load_daily(pub).new[cid] == row
    prune(state, CFG, TODAY, set())
    assert state.daily_days() == []
    saved = state.load_watch()[cid]
    assert saved.epss_threshold == 0.1
    assert saved.epss_cross == crossed
    assert build_view(state, CFG, TODAY).cves[0].epss_cross == crossed
    assert not build_view(state, make_config(epss=0.2), TODAY).cves
    last = crossed + timedelta(days=89)
    assert build_view(state, low, last).cves[0].epss_cross == earlier
    assert not build_view(state, low, last + timedelta(days=1)).cves
    prune(state, low, TODAY, set())
    assert state.load_watch()[cid] == saved


@pytest.mark.parametrize("legacy", [False, True])
def test_lowering_epss_keeps_admission_and_does_not_alert_again(
    tmp_path: Path, legacy: bool
) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    record = cve(cid, published="2026-11-24T00:00:00Z", score=6.0)
    apply_records(state, [parse_record(record)], CFG, TODAY - timedelta(days=1), set(), SINCE)
    low = make_config(epss=0.05)
    with Http(transport=FakeSources(records={cid: record}).transport()) as http:
        for day, score in [(24, 0.05), (25, 0.1)]:
            data = EpssData("v1", f"2026-11-{day}", {cid: (score, 0.9)})
            apply_epss(state, http, data, CFG, NOW, set())
        if legacy:
            state.save_watch(Watch(parse_record(record), epss_cross=data.date))
        notified = {cid: {"epss": "2026-11-25T00:00:00Z"}}
        state.save_notified(notified)
        assert build_view(state, low, TODAY).cves[0].epss_cross == date(2026, 11, 24)
        for score in (0.01, 0.05):
            fallen = EpssData("v1", str(TODAY), {cid: (score, 0.9)})
            assert apply_epss(state, http, fallen, low, NOW, set()).crossed == []
            assert build_view(state, low, TODAY).cves[0].epss_cross == date(2026, 11, 24)
            assert build_view(state, CFG, TODAY).cves[0].epss_cross == data.date
            assert state.load_notified() == notified


@pytest.mark.parametrize("legacy", [False, True])
def test_later_epss_levels_survive_the_window_and_pruning(tmp_path: Path, legacy: bool) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    pub = TODAY - timedelta(days=50)
    admission, raised = pub + timedelta(days=1), pub + timedelta(days=29)
    record = parse_record(cve(cid, published=f"{pub}T00:00:00Z", score=6.0))
    w = Watch(record, epss_cross=admission)
    if not legacy:
        w.epss_threshold = 0.1
        w.epss_dates = {"0.1": str(admission)}
    state.save_watch(w)
    row = Row(6.0, "medium", {"0.1": str(admission), "0.2": str(raised)})
    state.save_daily(Daily(pub, new={cid: row}))
    higher = make_config(epss=0.2)
    assert build_view(state, higher, TODAY).cves[0].epss_cross == raised
    assert state.load_watch()[cid] == w
    assert not build_view(state, make_config(epss=0.21), TODAY).cves
    notified = {cid: {"epss": f"{admission}T00:00:00Z"}}
    state.save_notified(notified)
    with Http(transport=FakeSources().transport()) as http:
        data = EpssData("v1", str(TODAY), {cid: (0.01, 0.2)})
        assert apply_epss(state, http, data, higher, NOW, set()).crossed == []
    assert state.load_notified() == notified
    assert state.load_watch()[cid].epss_dates == row.cross
    last = raised + timedelta(days=89)
    prune(state, higher, last, set())
    assert not state.daily_days()
    assert build_view(state, higher, last).cves[0].epss_cross == raised
    assert not build_view(state, higher, last + timedelta(days=1)).cves


def test_epss_records_higher_levels_without_changing_the_alert_rule(tmp_path: Path) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    record = cve(cid, published="2026-11-24T00:00:00Z", score=6.0)
    apply_records(state, [parse_record(record)], CFG, TODAY - timedelta(days=1), set(), SINCE)
    with Http(transport=FakeSources(records={cid: record}).transport()) as http:
        for day, score in [(24, 0.1), (25, 0.5), (26, 0.1)]:
            data = EpssData("v1", f"2026-11-{day}", {cid: (score, 0.9)})
            result = apply_epss(state, http, data, CFG, NOW, set())
            assert result.crossed == ([cid] if day == 24 else [])
    assert state.load_watch()[cid].epss_dates == state.load_daily(date(2026, 11, 24)).new[cid].cross
    assert build_view(state, CFG, TODAY).cves[0].epss_cross == date(2026, 11, 24)
    for threshold in (0.2, 0.35, 0.5):
        entry = build_view(state, make_config(epss=threshold), TODAY).cves[0]
        assert entry.epss_cross == date(2026, 11, 25)
        assert entry.epss_observed == (threshold == 0.35)
    assert not build_view(state, make_config(epss=0.51), TODAY).cves


@pytest.mark.parametrize("late", [False, True])
@pytest.mark.parametrize("interrupted", [False, True])
def test_epss_round_trip_keeps_both_dates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, late: bool, interrupted: bool
) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    published = "2026-11-10" if late else "2026-11-23"
    record = cve(cid, published=f"{published}T00:00:00Z", score=6.0)
    first = EpssData("v1", "2026-11-24", {cid: (0.1, 0.9)})
    raised = EpssData("v1", str(TODAY), {cid: (0.2, 0.9)})
    higher = make_config(epss=0.2)
    apply_records(state, [parse_record(record)], CFG, first.date, set(), SINCE)

    def stop(*args: Any, **kwargs: Any) -> None:
        raise KeyboardInterrupt

    with Http(transport=FakeSources(records={cid: record}).transport()) as http:
        apply_epss(state, http, first, CFG, NOW, set())
        if interrupted:
            with monkeypatch.context() as patched, pytest.raises(KeyboardInterrupt):
                patched.setattr("starfault.track.fill_records", stop)
                apply_epss(state, http, raised, higher, NOW, set())
            assert state.load_epss_waiting(0.2) == {cid}
        assert apply_epss(state, http, raised, higher, NOW, set()).crossed == [cid]
        assert not state.load_epss_waiting()
        assert state.load_watch()[cid].epss_threshold == 0.2
        assert build_view(state, higher, TODAY).cves[0].epss_cross == raised.date
        # 已寫完關注紀錄，清理待補清單前中斷。
        state.save_epss_waiting({cid}, 0.2)
        assert apply_epss(state, http, raised, higher, NOW, set()).crossed == []
        assert not state.load_epss_waiting()
        assert apply_epss(state, http, raised, CFG, NOW, set()).crossed == []
    last = raised.date + timedelta(days=89)
    prune(state, CFG, last, set())
    assert not state.daily_days()
    entry = build_view(state, CFG, last).cves[0]
    assert entry.epss_cross == first.date
    assert entry.epss_observed is late
    assert not build_view(state, CFG, last + timedelta(days=1)).cves


@pytest.mark.parametrize("legacy_list", [False, True])
def test_epss_waiting_without_dates_uses_the_daily_row(tmp_path: Path, legacy_list: bool) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    record = cve(cid, published="2026-11-24T00:00:00Z", score=5.0)
    state.save_daily(
        Daily(date(2026, 11, 24), new={cid: Row(5.0, "medium", {"0.1": "2026-11-25"})})
    )
    waiting = [cid] if legacy_list else {"threshold": 0.1, "ids": [cid]}
    write_json(tmp_path / "epss_waiting.json", waiting)
    data = EpssData("v1", str(TODAY), {cid: (0.01, 0.2)})
    with Http(transport=FakeSources(records={cid: record}).transport()) as http:
        assert apply_epss(state, http, data, CFG, NOW, set()).crossed == [cid]
    assert state.load_watch()[cid].epss_cross == date(2026, 11, 25)
    assert not state.load_epss_waiting()


def test_epss_waiting_does_not_bypass_a_changed_threshold(tmp_path: Path) -> None:
    state = State(tmp_path)
    cid = "CVE-2026-94001"
    row = Row(5.0, "medium", {"0.1": "2026-11-25"})
    state.save_epss_waiting({cid}, 0.1, rows={cid: row})
    assert state.load_epss_waiting(0.1) == {cid}
    assert state.load_epss_waiting(0.05) == set()
    assert not state.load_epss_pending(0.2)


def test_days_before_since_are_not_recorded(tmp_path: Path) -> None:
    state = State(tmp_path)
    old = parse_record(cve("CVE-2026-94001", published="2026-10-20T00:00:00Z"))
    apply_records(state, [old], CFG, TODAY, set(), SINCE)
    assert state.daily_days() == []


def test_rescored_is_recorded_once(tmp_path: Path) -> None:
    state = State(tmp_path)
    pub = "2026-11-24T00:00:00Z"
    apply_records(
        state,
        [parse_record(cve("CVE-2026-94001", published=pub, score=None))],
        CFG,
        TODAY,
        set(),
        SINCE,
    )
    scored = parse_record(
        cve(
            "CVE-2026-94001",
            published=pub,
            updated="2026-11-25T02:00:00Z",
            score=None,
            adp_score=7.1,
        )
    )
    apply_records(state, [scored], CFG, TODAY, set(), SINCE)
    changed = parse_record(
        cve("CVE-2026-94001", published=pub, updated="2026-11-26T02:00:00Z", score=8.0)
    )
    apply_records(state, [changed], CFG, TODAY, set(), SINCE)
    assert state.load_daily(date(2026, 11, 25)).rescored == {"CVE-2026-94001": (7.1, "high")}
    assert state.load_daily(date(2026, 11, 26)).rescored == {}
    assert state.load_daily(date(2026, 11, 24)).new["CVE-2026-94001"].score == 8.0


def test_prune_keeps_kev_and_recent_events(tmp_path: Path) -> None:
    state = State(tmp_path)
    old = date(2026, 8, 1)
    for cve_id in ("CVE-2026-94001", "CVE-2026-94002", "CVE-2026-94003"):
        state.save_watch(
            Watch(parse_record(cve(cve_id, published="2026-07-01T00:00:00Z")), critical=old)
        )
    w = state.load_watch()["CVE-2026-94003"]
    w.epss_cross = TODAY - timedelta(days=90)
    state.save_watch(w)
    w = Watch(parse_record(cve("CVE-2026-94004", published="2026-07-01T00:00:00Z")))
    w.epss_cross = TODAY - timedelta(days=91)
    state.save_watch(w)
    state.save_daily(state.load_daily(TODAY - timedelta(days=90)))
    state.save_daily(state.load_daily(TODAY - timedelta(days=89)))
    removed = prune(state, CFG, TODAY, {"CVE-2026-94002"})
    assert removed == 2
    assert set(state.load_watch()) == {"CVE-2026-94002", "CVE-2026-94003"}
    assert state.daily_days() == [TODAY - timedelta(days=89)]


def test_prune_epss_keeps_thirty_days(tmp_path: Path) -> None:
    state = State(tmp_path)
    for age in (29, 30):
        state.save_epss_day(TODAY - timedelta(days=age), {"CVE-2026-94001": (0.1, 0.5)})
    state.prune_epss(TODAY)
    assert state.epss_days() == [TODAY - timedelta(days=29)]


def test_kev_update_detects_new_and_removed(tmp_path: Path) -> None:
    state = State(tmp_path)
    a, b = kev_item("CVE-2026-94001"), kev_item("CVE-2026-94002", added="2026-11-25")
    assert update_kev(state, parse_catalog(kev_feed([a])), TODAY).baseline
    update = update_kev(state, parse_catalog(kev_feed([a, b], "2026.11.25")), TODAY)
    assert update.new == ["CVE-2026-94002"] and update.changed
    # CISA 移除的項目不再推播。
    update = update_kev(state, parse_catalog(kev_feed([a], "2026.11.26")), TODAY)
    assert update.kev.pending == {}
    unchanged = update_kev(state, parse_catalog(kev_feed([a], "2026.11.26")), TODAY)
    assert not unchanged.changed


def test_fill_records_respects_budget_and_stops_on_failures(tmp_path: Path) -> None:
    state = State(tmp_path)
    fake = FakeSources(records={f"CVE-2026-9400{i}": cve(f"CVE-2026-9400{i}") for i in range(5)})
    with Http(transport=fake.transport()) as http:
        assert fill_records(state, http, [f"CVE-2026-9400{i}" for i in range(5)], CFG, NOW, 3) == (
            3,
            0,
        )
    ids = ["CVE-2026-94100", "CVE-2026-94101", "CVE-2026-94102", "CVE-2026-94103"]
    fake.status = {cvelist.record_url(i): 500 for i in ids}
    with Http(transport=fake.transport(), sleep=lambda _: None) as http:
        assert fill_records(state, http, ids, CFG, NOW, 10) == (0, 3)
    # 403 是個別紀錄的問題，不代表服務無法使用。
    fake.status = {cvelist.record_url(i): 403 for i in ids}
    with Http(transport=fake.transport()) as http:
        assert fill_records(state, http, ids, CFG, NOW, 10) == (0, 4)


def test_fill_records_counts_missing_records_and_skips_bad_ones(tmp_path: Path) -> None:
    state = State(tmp_path)
    fake = FakeSources()
    with Http(transport=fake.transport()) as http:
        assert fill_records(state, http, [f"CVE-2026-9410{i}" for i in range(5)], CFG, NOW, 2) == (
            0,
            0,
        )
    assert len(fake.requested) == 2
    # 格式錯誤的紀錄是個別問題，不會讓後面的紀錄停止抓取。
    bad = {f"CVE-2026-9420{i}": cve(f"CVE-2026-9420{i}", state="RESERVED") for i in range(4)}
    fake = FakeSources(records=bad | {"CVE-2026-94210": cve("CVE-2026-94210")})
    with Http(transport=fake.transport()) as http:
        assert fill_records(state, http, [*bad, "CVE-2026-94210"], CFG, NOW, 10) == (1, 4)


def test_fill_records_gives_a_record_without_an_update_time_the_time_it_was_read(
    tmp_path: Path,
) -> None:
    state = State(tmp_path)
    record = cve("CVE-2026-94401")
    del record["cveMetadata"]["dateUpdated"]
    fake = FakeSources(records={"CVE-2026-94401": record})
    with Http(transport=fake.transport()) as http:
        assert fill_records(state, http, ["CVE-2026-94401"], CFG, NOW, 10) == (1, 0)
    assert state.load_watch()["CVE-2026-94401"].record.updated == NOW


@pytest.mark.parametrize("kev", [False, True])
def test_fill_records_keeps_a_rejected_record_only_for_kev(tmp_path: Path, kev: bool) -> None:
    state = State(tmp_path)
    cve_id = "CVE-2026-94501"
    fake = FakeSources(records={cve_id: cve(cve_id, state="REJECTED")})
    with Http(transport=fake.transport()) as http:
        assert fill_records(state, http, [cve_id], CFG, NOW, 10, kev=kev) == (0, 0)
    assert [w.record.rejected for w in state.load_watch().values()] == [True] * kev


def test_fill_records_does_not_keep_the_record_of_another_cve(tmp_path: Path) -> None:
    state = State(tmp_path)
    fake = FakeSources(
        records={
            "CVE-2026-94301": cve("CVE-2026-94302", score=9.8),
            "CVE-2026-94303": cve("CVE-2026-94303"),
        }
    )
    with Http(transport=fake.transport()) as http:
        found = fill_records(state, http, ["CVE-2026-94301", "CVE-2026-94303"], CFG, NOW, 10)
    assert found == (1, 1)
    assert set(state.load_watch()) == {"CVE-2026-94303"}


def test_exposed_record_is_held_before_it_alerts(tmp_path: Path) -> None:
    """可能不是最新版本的紀錄：會加入關注清單或標記 Critical 的不套用，其他照常。"""
    state = State(tmp_path)
    published = "2026-11-25T00:00:00Z"
    critical = parse_record(cve("CVE-2026-94001", published=published, score=9.8))
    in_kev = parse_record(cve("CVE-2026-94002", published=published, score=5.0))
    plain = parse_record(cve("CVE-2026-94003", published=published, score=5.0))
    records = [critical, in_kev, plain]
    exposed = {r.id for r in records}
    result = apply_records(state, records, CFG, TODAY, {in_kev.id}, SINCE, exposed=exposed)
    assert result.held == [critical, in_kev]
    assert state.load_watch() == {}
    assert set(state.load_daily(date(2026, 11, 25)).new) == {plain.id}
    again = apply_records(state, result.held, CFG, TODAY, {in_kev.id}, SINCE)
    assert again.held == [] and set(state.load_watch()) == {critical.id, in_kev.id}
    assert set(state.load_daily(date(2026, 11, 25)).new) == exposed


@pytest.mark.parametrize("score", [9.8, 9.0])
def test_exposed_record_updates_a_cve_that_already_alerted(tmp_path: Path, score: float) -> None:
    """已經算進 Critical（分數在門檻以上，含剛好在門檻）的項目，更新時不必再確認。"""
    state = State(tmp_path)
    published = "2026-11-25T00:00:00Z"
    _apply(state, TODAY, published=published, score=score)
    newer = parse_record(
        cve("CVE-2026-94001", published=published, updated="2026-11-25T05:00:00Z", score=9.9)
    )
    result = apply_records(state, [newer], CFG, TODAY, set(), SINCE, exposed={newer.id})
    assert result.held == [] and state.load_watch()[newer.id].record == newer


def _unconfirmed(cve_id: str, *, score: float = 9.8, tried: int = 0) -> Unconfirmed:
    record = cve(
        cve_id, published="2026-11-24T00:00:00Z", updated="2026-11-25T00:00:00Z", score=score
    )
    return Unconfirmed(parse_record(record), date(2026, 11, 24), tried)


def test_confirm_applies_the_record_only_when_main_is_missing_or_older() -> None:
    newer, older, missing, unversioned, same = (f"CVE-2026-9440{i}" for i in range(5))
    fake = FakeSources(
        records={
            newer: cve(newer, updated="2026-11-26T00:00:00Z", score=5.0),
            older: cve(older, updated="2026-11-23T00:00:00Z", score=5.0),
            # main 的紀錄沒有 dateUpdated：它是目前的內容，以讀取的時間當作版本。
            unversioned: {"cveMetadata": {"cveId": unversioned, "state": "REJECTED"}},
            # 版本相同而內容不同時，以 main 的為準。
            same: cve(same, updated="2026-11-25T00:00:00Z", score=5.0),
        }
    )
    held = [_unconfirmed(i) for i in (newer, older, missing, unversioned, same)]
    with Http(transport=fake.transport()) as http:
        ready, waiting, ahead = confirm(http, held, 10, NOW)
    found = [(r.id, r.cvss.score if r.cvss else r.state) for r in ready]
    assert found == [
        (newer, 5.0),
        (older, 9.8),
        (missing, 9.8),
        (unversioned, "REJECTED"),
        (same, 5.0),
    ]
    assert waiting == []
    # 改用 main 的紀錄時記下它的版本。
    assert ahead == {
        newer: datetime(2026, 11, 26, tzinfo=UTC),
        unversioned: NOW,
        same: datetime(2026, 11, 25, tzinfo=UTC),
    }
    assert ready[3].updated == NOW


def test_confirm_keeps_what_main_cannot_answer() -> None:
    ids = [f"CVE-2026-9450{i}" for i in range(7)]
    # 內容是別筆 CVE、403 都是個別紀錄的問題，不算進服務連續無法使用的次數。
    fake = FakeSources(records={ids[0]: cve(ids[1])})
    fake.status = {cvelist.record_url(ids[1]): 403}
    fake.status |= {cvelist.record_url(i): 500 for i in ids[2:5]}
    with Http(transport=fake.transport(), sleep=lambda _: None) as http:
        ready, waiting, _ = confirm(http, [_unconfirmed(i) for i in ids], 10, NOW)
    assert ready == []
    assert [(u.record.id, u.tried) for u in waiting] == [(i, 1) for i in ids[:5]] + [
        (i, 0) for i in ids[5:]
    ]
    assert not {cvelist.record_url(i) for i in ids[5:]} & set(fake.requested)


def test_confirm_stops_only_after_consecutive_connection_failures() -> None:
    ids = [f"CVE-2026-9470{i}" for i in range(6)]
    failing = [ids[0], ids[1], ids[3], ids[4]]
    fake = FakeSources(status={cvelist.record_url(i): 500 for i in failing})
    with Http(transport=fake.transport(), sleep=lambda _: None) as http:
        ready, waiting, _ = confirm(http, [_unconfirmed(i) for i in ids], 10, NOW)
    assert [r.id for r in ready] == [ids[2], ids[5]]
    assert [(u.record.id, u.tried) for u in waiting] == [(i, 1) for i in failing]


def test_confirm_tries_fresh_and_higher_scored_records_first() -> None:
    a, b, c, d = (f"CVE-2026-9460{i}" for i in range(4))
    held = [
        _unconfirmed(a, tried=2),
        _unconfirmed(b, score=9.0),
        _unconfirmed(c, score=9.9),
        _unconfirmed(d, tried=1),
    ]
    fake = FakeSources()
    with Http(transport=fake.transport()) as http:
        ready, waiting, _ = confirm(http, held, 3, NOW)
    assert [r.id for r in ready] == [c, b, d]
    assert [(u.record.id, u.tried) for u in waiting] == [(a, 2)]


def test_epss_cross_is_deferred_when_record_is_missing(tmp_path: Path) -> None:
    state = State(tmp_path)
    apply_records(
        state,
        [parse_record(cve("CVE-2026-94001", published="2026-11-25T00:00:00Z", score=5.0))],
        CFG,
        TODAY,
        set(),
        SINCE,
    )
    data = EpssData("v1", "2026-11-25T12:00:00Z", {"CVE-2026-94001": (0.3, 0.99)})
    fake = FakeSources()
    with Http(transport=fake.transport()) as http:
        result = apply_epss(state, http, data, CFG, NOW, set())
    assert result.crossed == [] and result.deferred == 1
    fake.records["CVE-2026-94001"] = cve(
        "CVE-2026-94001", published="2026-11-25T00:00:00Z", score=5.0
    )
    with Http(transport=fake.transport()) as http:
        result = apply_epss(state, http, data, CFG, NOW, set())
    assert result.crossed == ["CVE-2026-94001"]


def test_epss_window_boundary(tmp_path: Path) -> None:
    state = State(tmp_path)
    # EPSS 日期 11-25，30 天內是台灣 10-27 到 11-25。
    for cve_id, pub in [
        ("CVE-2026-94001", "2026-10-26T16:00:00Z"),
        ("CVE-2026-94002", "2026-10-26T15:59:00Z"),
    ]:
        record = parse_record(cve(cve_id, published=pub, score=5.0))
        apply_records(state, [record], CFG, date(2026, 10, 27), set(), date(2026, 10, 1))
    data = EpssData(
        "v1", "2026-11-25T12:00:00Z", {"CVE-2026-94001": (0.1, 0.9), "CVE-2026-94002": (0.5, 0.99)}
    )
    fake = FakeSources(
        records={
            "CVE-2026-94001": cve("CVE-2026-94001", published="2026-10-26T16:00:00Z", score=5.0),
            "CVE-2026-94002": cve("CVE-2026-94002", published="2026-10-26T15:59:00Z", score=5.0),
        }
    )
    with Http(transport=fake.transport()) as http:
        result = apply_epss(state, http, data, CFG, NOW, set())
    # 門檻含等號；發布超過 epss_window_days 天的不看。
    assert result.crossed == ["CVE-2026-94001"]


def _apply(
    state: State, today: date, *, published: str = "2026-11-10T00:00:00Z", **kw: Any
) -> None:
    record = parse_record(cve("CVE-2026-94001", published=published, **kw))
    apply_records(state, [record], CFG, today, set(), SINCE)


def test_critical_counts_from_the_day_cvss_reaches_the_threshold(tmp_path: Path) -> None:
    state = State(tmp_path)
    _apply(state, date(2026, 11, 10), score=None)
    _apply(state, TODAY, updated="2026-11-26T02:00:00Z", score=9.8)
    w = state.load_watch()["CVE-2026-94001"]
    assert (w.cvss_cross, w.critical) == (TODAY, TODAY)
    # 之後的更新沿用第一次達到門檻的日期。
    _apply(state, TODAY + timedelta(days=1), updated="2026-11-27T02:00:00Z", score=10.0)
    assert state.load_watch()["CVE-2026-94001"].cvss_cross == TODAY


def test_raised_score_counts_from_the_day_it_crosses(tmp_path: Path) -> None:
    state = State(tmp_path)
    _apply(state, date(2026, 11, 10), score=7.5)
    _apply(state, TODAY, updated="2026-11-26T02:00:00Z", score=9.1)
    assert state.load_watch()["CVE-2026-94001"].cvss_cross == TODAY


def test_cvss_cross_window_boundaries(tmp_path: Path) -> None:
    state = State(tmp_path)
    _apply(state, date(2026, 11, 10), score=None)
    # backfill 讀到的舊版本：dateUpdated 是第 7 天，還在期間內。
    _apply(state, TODAY, updated="2026-11-20T02:00:00Z", score=9.0)
    assert state.load_watch()["CVE-2026-94001"].critical == TODAY
    other = State(tmp_path / "other")
    _apply(other, date(2026, 11, 10), score=None)
    # 第 8 天：不符合。
    _apply(other, TODAY, updated="2026-11-19T02:00:00Z", score=9.0)
    assert other.load_watch() == {}


def test_cvss_cross_is_not_recorded_without_a_daily_row(tmp_path: Path) -> None:
    state = State(tmp_path)
    # since 之前發布，daily/ 沒有這列，看不出之前的分數。
    pub = "2026-10-20T00:00:00Z"
    _apply(state, date(2026, 11, 20), published=pub, score=None)
    _apply(state, TODAY, published=pub, updated="2026-11-26T02:00:00Z", score=9.8)
    assert state.load_watch() == {}


def test_cvss_cross_is_not_recorded_once_critical(tmp_path: Path) -> None:
    state = State(tmp_path)
    _apply(state, date(2026, 11, 10), score=9.8)
    _apply(state, date(2026, 11, 11), updated="2026-11-11T02:00:00Z", score=8.0)
    _apply(state, TODAY, updated="2026-11-26T02:00:00Z", score=9.8)
    w = state.load_watch()["CVE-2026-94001"]
    assert (w.cvss_cross, w.critical) == (None, date(2026, 11, 10))
    assert "cvss_cross" not in w.to_json()


def test_cvss_cross_needs_a_row_that_rises_to_the_threshold(tmp_path: Path) -> None:
    cve_id = "CVE-2026-94001"
    # 發布 10 天後才讀到，已是 9.1：之後改成 9.8 不算跨過。
    state = State(tmp_path / "above")
    _apply(state, date(2026, 11, 20), score=9.1)
    _apply(state, TODAY, updated="2026-11-26T02:00:00Z", score=9.8)
    assert state.load_watch() == {}
    # 5.0 改成 6.0 沒有達到門檻。
    state = State(tmp_path / "below")
    old = parse_record(cve(cve_id, published="2026-11-10T00:00:00Z", score=5.0))
    new = parse_record(
        cve(cve_id, published="2026-11-10T00:00:00Z", updated="2026-11-26T02:00:00Z", score=6.0)
    )
    apply_records(state, [old], CFG, date(2026, 11, 20), {cve_id}, SINCE)
    apply_records(state, [new], CFG, TODAY, {cve_id}, SINCE)
    assert state.load_watch()[cve_id].cvss_cross is None
    # 同一筆更新把發布日改到 since 之前：列移除，但先前的分數看得到，照樣記錄。
    state = State(tmp_path / "moved")
    _apply(state, date(2026, 11, 20), score=5.0)
    _apply(
        state, TODAY, published="2026-10-20T00:00:00Z", updated="2026-11-26T02:00:00Z", score=9.8
    )
    w = state.load_watch()[cve_id]
    assert (w.cvss_cross, w.critical) == (TODAY, TODAY)
    assert state.load_daily(date(2026, 11, 10)).new == {}


def test_critical_since_follows_a_later_publish_date(tmp_path: Path) -> None:
    state = State(tmp_path)
    _apply(state, date(2026, 11, 10), score=None)
    _apply(state, date(2026, 11, 20), updated="2026-11-20T02:00:00Z", score=9.8)
    _apply(
        state, TODAY, published="2026-11-25T00:00:00Z", updated="2026-11-26T02:00:00Z", score=9.8
    )
    e = build_view(state, CFG, TODAY).get("CVE-2026-94001")
    assert e is not None and e.record is not None
    assert e.critical_since == date(2026, 11, 25)
    assert qualifies_critical(e.record, CFG, date(2026, 12, 1), e.cvss_cross)

"""hourly 的 KEV 流程：快照、待推播、即時推播。"""

from __future__ import annotations

import json
import logging
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from starfault import cli
from starfault import epss as epss_source
from starfault import kev as kev_source
from starfault.jsonio import write_json
from starfault.records import parse_record
from starfault.state import State
from starfault.view import build_view, latest_epss
from tests.builders import (
    FIXTURES,
    SITE_URL,
    config_text,
    cve,
    epss_csv,
    kev_feed,
    kev_item,
    make_config,
)
from tests.conftest import Run
from tests.fakes import FakeSources

NOW = datetime(2026, 11, 25, 1, 30, tzinfo=UTC)
NIGHT = datetime(2026, 11, 25, 22, 30, tzinfo=UTC)
A = kev_item("CVE-2026-90001", added="2026-11-20", due="2026-11-23")
B = kev_item("CVE-2026-90002", added="2026-11-21", due="2026-12-05", triage="No")
C = kev_item(
    "CVE-2026-90003",
    added="2026-11-25",
    due="2026-11-28",
    ransomware="Known",
    vendor="Sorell",
    product="Sorell Hypervisor",
    name="Sorell Hypervisor Server-Side Request Forgery Vulnerability",
)


def _setup(fake: FakeSources) -> None:
    fake.kev = kev_feed([A, B], version="2026.11.24")
    for item in (A, B, C):
        fake.records[item["cveID"]] = cve(item["cveID"], score=8.6, title=None)


def _add_c(fake: FakeSources) -> None:
    fake.kev = kev_feed([A, B, C], version="2026.11.25")


def _state(workdir: Path) -> State:
    return State(workdir / "state")


def test_first_run_is_a_baseline_without_alerts(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _setup(fake)
    assert run("kev", now=NOW) == 0
    assert run("push", now=NOW) == 0
    assert fake.sent == []
    kev = _state(workdir).load_kev()
    assert kev is not None and set(kev.entries) == {"CVE-2026-90001", "CVE-2026-90002"}
    assert kev.pending == {}
    # KEV 的完整紀錄一併抓取，給詳細頁用。
    assert set(_state(workdir).load_watch()) == {"CVE-2026-90001", "CVE-2026-90002"}


def test_new_kev_is_alerted_once(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _setup(fake)
    run("kev", now=NOW)
    _add_c(fake)
    fake.epss = epss_csv({"CVE-2020-90001": (0.5, 0.9)}, "2026-11-24")
    assert run("kev", now=NOW) == 0
    assert run("push", now=NOW) == 0
    assert len(fake.sent) == 1
    msg = fake.sent[0]
    assert msg.silent is False
    assert msg.text.splitlines() == [
        "<b>KEV 新增：CVE-2026-90003</b>",
        "Sorell Hypervisor Server-Side Request Forgery Vulnerability",
        "CVSS 8.6（High）・尚無 EPSS",
        "期限 2026-11-28（3 天）・需鑑識・勒索軟體",
    ]
    assert msg.buttons == [
        {"text": "詳細頁", "url": f"{SITE_URL}#/cve/CVE-2026-90003"},
        {"text": "CISA KEV", "url": kev_source.CATALOG_URL},
    ]
    assert msg.thread is None
    # 同一次的資料重跑兩個指令都不會再發。
    assert run("kev", now=NOW) == 0
    assert run("push", now=NOW) == 0
    assert len(fake.sent) == 1
    notified = _state(workdir).load_notified()
    assert list(notified) == ["CVE-2026-90003"] and "kev" in notified["CVE-2026-90003"]


def test_kev_alert_shows_the_epss_score_of_a_cve_added_today(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """列入 KEV 之前不在關注清單的 CVE 沒有保存過分數：kev 讀取 EPSS 補上。"""
    _setup(fake)
    scores = {"CVE-2026-90001": (0.5, 0.9), "CVE-2026-90003": (0.94, 0.999)}
    fake.epss = epss_csv(scores, "2026-11-24")
    assert [run(step, now=NOW) for step in ("kev", "epss")] == [0, 0]
    state = _state(workdir)
    assert set(state.load_epss_day(date(2026, 11, 24))) == {"CVE-2026-90001"}
    _add_c(fake)
    fake.requested.clear()
    assert [run(step, now=NOW) for step in ("kev", "push")] == [0, 0]
    assert "EPSS 94%" in fake.sent[0].text and "尚無 EPSS" not in fake.sent[0].text
    assert fake.requested.count(epss_source.CSV_URL) == 1
    # 沒有新增時不讀取。
    fake.requested.clear()
    assert run("kev", now=NOW) == 0
    assert epss_source.CSV_URL not in fake.requested


def test_epss_read_for_a_new_kev_cve_keeps_the_other_scores(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """EPSS 檔比 epss 指令處理過的新：補上的分數記在它的日期，其他 CVE 沿用處理過的那天。"""
    _setup(fake)
    fake.epss = epss_csv({"CVE-2026-90001": (0.5, 0.9)}, "2026-11-24")
    assert [run(step, now=NOW) for step in ("kev", "epss")] == [0, 0]
    _add_c(fake)
    scores = {"CVE-2026-90001": (0.6, 0.9), "CVE-2026-90003": (0.94, 0.999)}
    fake.epss = epss_csv(scores, "2026-11-25")
    assert run("kev", now=NOW) == 0
    state = _state(workdir)
    assert state.load_epss_day(date(2026, 11, 25)) == {"CVE-2026-90003": (0.94, 0.999)}
    found = latest_epss(state)
    assert (found["CVE-2026-90001"].s, found["CVE-2026-90001"].date) == (0.5, date(2026, 11, 24))
    assert (found["CVE-2026-90003"].s, found["CVE-2026-90003"].date) == (0.94, date(2026, 11, 25))
    # epss 處理過 25 日之後，那天的檔案是完整的。
    assert run("epss", now=NOW) == 0
    assert latest_epss(state)["CVE-2026-90001"].s == 0.6
    # 處理過的那天沒有分數的 CVE，不沿用更早的分數。
    fake.epss = epss_csv({"CVE-2026-90003": (0.9, 0.99)}, "2026-11-26")
    assert run("epss", now=datetime(2026, 11, 26, 22, 30, tzinfo=UTC)) == 0
    assert set(latest_epss(state)) == {"CVE-2026-90003"}


@pytest.mark.parametrize("failure", ["unavailable", "not gzip", "no score"])
def test_kev_alert_is_sent_without_epss_when_it_cannot_be_read(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    caplog: pytest.LogCaptureFixture,
    failure: str,
) -> None:
    _setup(fake)
    assert run("kev", now=NOW) == 0
    _add_c(fake)
    if failure == "unavailable":
        fake.status[epss_source.CSV_URL] = 503
    elif failure == "not gzip":
        fake.epss = b"<html>"
    else:
        fake.epss = epss_csv({"CVE-2026-90001": (0.5, 0.9)}, "2026-11-25")
    assert [run(step, now=NOW) for step in ("kev", "push")] == [0, 0]
    read = failure == "no score"
    # 沒讀到時不知道有沒有分數，不寫「尚無 EPSS」。
    scores = "CVSS 8.6（High）・尚無 EPSS" if read else "CVSS 8.6（High）"
    assert fake.sent[0].text.splitlines()[2] == scores
    assert ("讀不到新增項目的 EPSS" in caplog.text) == (not read)
    state = _state(workdir)
    kev = state.load_kev()
    assert kev is not None and kev.epss_due == (set() if read else {"CVE-2026-90003"})
    assert state.epss_days() == []


@pytest.mark.parametrize("first_run", ["epss unreadable", "kev stopped early"])
def test_kev_epss_is_read_again_until_it_succeeds(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    monkeypatch: pytest.MonkeyPatch,
    first_run: str,
) -> None:
    """新增那次沒有讀到 EPSS，推播也沒有發成功：下一次 kev 再讀，重試的推播顯示分數。"""
    _setup(fake)
    assert run("kev", now=NOW) == 0
    _add_c(fake)
    if first_run == "epss unreadable":
        fake.epss = b"<html>"
        fake.telegram_fail = True
        assert [run(step, now=NOW) for step in ("kev", "push")] == [0, 1]
    else:
        # 步驟逾時：快照已經寫入，還沒讀 EPSS；workflow 略過這次的推播。
        def stop(*args: object) -> None:
            raise KeyboardInterrupt

        with monkeypatch.context() as patched:
            patched.setattr(cli, "_fetch_kev_epss", stop)
            assert run("kev", now=NOW) == cli.EXIT_INTERRUPTED
    state = _state(workdir)
    kev = state.load_kev()
    assert kev is not None and list(kev.pending) == ["CVE-2026-90003"]
    assert kev.epss_due == {"CVE-2026-90003"}
    fake.telegram_fail = False
    fake.epss = epss_csv({"CVE-2026-90003": (0.94, 0.999)}, "2026-11-24")
    later = datetime(2026, 11, 25, 1, 53, tzinfo=UTC)
    assert [run(step, now=later) for step in ("kev", "push")] == [0, 0]
    assert fake.sent[-1].text.splitlines()[2] == "CVSS 8.6（High）・EPSS 94%"
    assert "epss_due" not in json.loads((state.root / "kev.json").read_text(encoding="utf-8"))
    # 讀過之後不再讀取。
    fake.requested.clear()
    assert run("kev", now=later) == 0
    assert epss_source.CSV_URL not in fake.requested


def test_kev_epss_already_saved_is_not_read_again(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """新增那次讀取失敗，之後 epss 保存了它的分數：kev 不必再讀。"""
    _setup(fake)
    assert run("kev", now=NOW) == 0
    _add_c(fake)
    fake.status[epss_source.CSV_URL] = 503
    assert run("kev", now=NOW) == 0
    fake.status.clear()
    fake.epss = epss_csv({"CVE-2026-90003": (0.94, 0.999)}, "2026-11-25")
    assert run("epss", now=NOW) == 0
    fake.requested.clear()
    assert run("kev", now=NOW) == 0
    kev = _state(workdir).load_kev()
    assert kev is not None and kev.epss_due == set()
    assert epss_source.CSV_URL not in fake.requested


def test_cve_removed_from_kev_is_not_kept_for_epss(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    _setup(fake)
    assert run("kev", now=NOW) == 0
    _add_c(fake)
    fake.status[epss_source.CSV_URL] = 503
    assert run("kev", now=NOW) == 0
    fake.kev = kev_feed([A, B], version="2026.11.26")
    assert run("kev", now=NOW) == 0
    kev = _state(workdir).load_kev()
    assert kev is not None and kev.epss_due == set()


def test_workflow_rerun_from_older_checkout_does_not_resend(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """重跑時快照還是舊的（例如 commit 失敗），已通知清單仍擋下重複發送。"""
    _setup(fake)
    run("kev", now=NOW)
    old_kev = (workdir / "state" / "kev.json").read_text()
    _add_c(fake)
    run("kev", now=NOW)
    run("push", now=NOW)
    (workdir / "state" / "kev.json").write_text(old_kev)
    run("kev", now=NOW)
    run("push", now=NOW)
    assert len(fake.sent) == 1


def test_without_telegram_alerts_are_kept_for_later(
    run: Run, fake: FakeSources, workdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup(fake)
    run("kev", now=NOW)
    _add_c(fake)
    run("kev", now=NOW)
    assert run("push", now=NOW) == 0
    assert fake.sent == []
    kev = _state(workdir).load_kev()
    assert kev is not None and list(kev.pending) == ["CVE-2026-90003"]
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "t")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "1")
    assert run("push", now=NOW) == 0
    assert len(fake.sent) == 1


def test_send_failure_keeps_the_alert_pending(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _setup(fake)
    run("kev", now=NOW)
    _add_c(fake)
    run("kev", now=NOW)
    # 發送當下還沒有記為已通知：job 在發送途中被終止時，下次照樣重發。
    at_send: list[object] = []
    fake.on_telegram = lambda: at_send.append(_state(workdir).load_notified())
    fake.telegram_fail = True
    assert run("push", now=NOW) == 1
    assert _state(workdir).load_notified() == {}
    kev = _state(workdir).load_kev()
    assert kev is not None and list(kev.pending) == ["CVE-2026-90003"]
    fake.telegram_fail = False
    assert run("push", now=NOW) == 0
    assert len(fake.sent) == 1
    assert at_send and all(n == {} for n in at_send)
    assert "kev" in _state(workdir).load_notified()["CVE-2026-90003"]


def test_pending_alerts_expire_after_a_week(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    _setup(fake)
    run("kev", now=NOW)
    _add_c(fake)
    run("kev", now=NOW)
    later = datetime(2026, 12, 2, 1, 30, tzinfo=UTC)
    assert run("kev", now=later) == 0
    assert run("push", now=later) == 0
    assert fake.sent == []


def test_feed_failure_fails_the_job_and_marks_source(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    fake.status[kev_source.FEED_URL] = 500
    assert run("kev", now=NOW) == 1
    assert _state(workdir).load_sources()["kev"] == {"at": None, "ok": False}
    fake.status.clear()
    fake.kev = b"{}"
    assert run("kev", now=NOW) == 1


def test_thread_id_is_sent(
    run: Run, fake: FakeSources, telegram: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup(fake)
    run("kev", now=NOW)
    _add_c(fake)
    run("kev", now=NOW)
    monkeypatch.setenv("TELEGRAM_THREAD_ID", " 7 ")
    assert run("push", now=NOW) == 0
    assert fake.sent[0].thread == 7


@pytest.mark.parametrize("value", ["abc", "0", "-3", "7.0"])
def test_invalid_thread_id_sends_nothing(
    run: Run, fake: FakeSources, telegram: None, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    _setup(fake)
    run("kev", now=NOW)
    _add_c(fake)
    run("kev", now=NOW)
    monkeypatch.setenv("TELEGRAM_THREAD_ID", value)
    assert run("push", now=NOW) == 2
    assert run("digest", now=NOW) == 2
    assert fake.sent == []


@pytest.mark.parametrize("encoding", ["cp950", "utf-16"])
def test_files_in_another_encoding_are_usage_errors(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, encoding: str
) -> None:
    """清單或設定檔不是 UTF-8：結束碼 2，不發送。"""
    _setup(fake)
    run("kev", now=NOW)
    _add_c(fake)
    run("kev", now=NOW)
    listed = '[[product]]\nname = "印表機"\nmatch = ["hps"]\n'
    (workdir / "watchlist.toml").write_bytes(listed.encode(encoding))
    assert [run(step, now=NOW) for step in ("push", "digest")] == [2, 2]
    (workdir / "watchlist.toml").unlink()
    text = (workdir / "config.toml").read_text(encoding="utf-8")
    (workdir / "config.toml").write_bytes(text.encode(encoding, errors="replace"))
    assert [run(step, now=NOW) for step in ("kev", "push")] == [2, 2]
    assert fake.sent == []


@pytest.mark.parametrize("fails", [False, True], ids=["sent", "telegram-fails"])
def test_subscribe_pushes_only_kev_that_hit(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, fails: bool
) -> None:
    (workdir / "config.toml").write_text(config_text(subscribe=True))
    _setup(fake)
    run("kev", now=NOW)
    hit = kev_item("CVE-2026-90009", added="2026-11-25", vendor="Quillstore", product="Quillstore")
    fake.kev = kev_feed([A, B, C, hit], version="2026.11.25")
    fake.records["CVE-2026-90009"] = cve(
        "CVE-2026-90009", vendor="Quillstore", product="Quillstore"
    )
    run("kev", now=NOW)
    fake.telegram_fail = fails
    # 失敗也不丟出：只有命中時才發送，失敗的結束碼會透露有命中。
    assert run("push", now=NOW, watchlist=FIXTURES / "watchlist.toml") == 0
    sent = [s.text for s in fake.sent]
    assert (len(sent), "CVE-2026-90009" in "".join(sent)) == ((0, False) if fails else (1, True))
    # 沒命中的 C 也標記為已處理，狀態檔和全發時一樣。
    state = _state(workdir)
    assert state.load_notified().keys() == {"CVE-2026-90003", "CVE-2026-90009"}
    kev = state.load_kev()
    assert kev is not None and kev.pending == {}


LATE = "CVE-2026-90009"
WATCHLIST = FIXTURES / "watchlist.toml"


def _push_before_the_record(
    run: Run, fake: FakeSources, workdir: Path, *, subscribe: bool, product: str
) -> None:
    """LATE 列入 KEV 時取不到 CVE 紀錄；product 是 KEV 欄位的產品。"""
    config = config_text(subscribe=subscribe)
    (workdir / "config.toml").write_text(config, encoding="utf-8")
    _setup(fake)
    assert run("kev", now=NOW) == 0
    late = kev_item(LATE, added="2026-11-25", vendor=product, product=product)
    fake.kev = kev_feed([A, B, late], version="2026.11.25")
    assert [run(step, now=NOW, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
    kev = _state(workdir).load_kev()
    assert kev is not None and (kev.pending, kev.record_due) == ({}, {LATE})


def _record_due(workdir: Path) -> set[str]:
    kev = _state(workdir).load_kev()
    assert kev is not None
    return kev.record_due


@pytest.mark.parametrize("subscribe", [True, False], ids=["subscribe", "send-all"])
def test_kev_is_matched_again_once_its_record_arrives(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, subscribe: bool
) -> None:
    """KEV 的欄位沒有命中，之後取得的 CVE 紀錄命中：再發一則，只發一次。"""
    _push_before_the_record(run, fake, workdir, subscribe=subscribe, product="Sorell")
    assert len(fake.sent) == (0 if subscribe else 1)
    # 還是取不到：留著。
    assert [run(step, now=NOW, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
    assert _record_due(workdir) == {LATE}
    fake.sent.clear()
    fake.records[LATE] = cve(LATE, vendor="Quillstore", product="Quillstore")
    notified = _state(workdir).load_notified()
    for _ in range(2):
        assert [run(step, now=NIGHT, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
        assert [m.text.splitlines()[0] for m in fake.sent] == [f"<b>KEV 新增：{LATE}</b>"]
        assert _record_due(workdir) == set()
    assert "命中你的技術棧：Quillstore" in fake.sent[0].text
    # 推播時間不變，每日摘要的筆數不重複計算。
    assert _state(workdir).load_notified() == notified


@pytest.mark.parametrize("product", ["Quillstore", "Sorell"], ids=["same-hit", "no-hit"])
def test_kev_is_not_sent_again_when_its_record_adds_no_hit(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, product: str
) -> None:
    _push_before_the_record(run, fake, workdir, subscribe=True, product=product)
    sent = len(fake.sent)
    assert sent == (1 if product == "Quillstore" else 0)
    fake.records[LATE] = cve(LATE, vendor=product, product=product)
    assert [run(step, now=NIGHT, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
    assert len(fake.sent) == sent and _record_due(workdir) == set()


def test_kev_waiting_for_its_record_is_kept_without_telegram_and_dropped_with_the_entry(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _push_before_the_record(run, fake, workdir, subscribe=True, product="Sorell")
    fake.records[LATE] = cve(LATE, vendor="Quillstore", product="Quillstore")
    with monkeypatch.context() as patched:
        patched.delenv("TELEGRAM_BOT_TOKEN")
        steps = [run(step, now=NIGHT, watchlist=WATCHLIST) for step in ("kev", "push")]
        assert steps == [0, 0] and _record_due(workdir) == {LATE}
    fake.kev = kev_feed([A, B], version="2026.11.26")
    assert [run(step, now=NIGHT, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
    assert _record_due(workdir) == set() and fake.sent == []


@pytest.mark.parametrize("subscribe", [True, False], ids=["subscribe", "send-all"])
def test_kev_push_stopped_before_a_write_does_not_lose_the_later_match(
    run: Run,
    fake: FakeSources,
    workdir: Path,
    telegram: None,
    monkeypatch: pytest.MonkeyPatch,
    subscribe: bool,
) -> None:
    """推播時還沒有紀錄，在任一次寫入之前停止；下一次 kev 就取得紀錄，仍然發出命中的那一則。"""
    config = config_text(subscribe=subscribe)
    (workdir / "config.toml").write_text(config, encoding="utf-8")
    _setup(fake)
    assert run("kev", now=NOW) == 0
    late = kev_item(LATE, added="2026-11-25", vendor="Sorell", product="Sorell")
    fake.kev = kev_feed([A, B, late], version="2026.11.25")
    assert run("kev", now=NOW) == 0
    before = {p: p.read_bytes() for p in (workdir / "state").rglob("*.json")}
    record = cve(LATE, vendor="Quillstore", product="Quillstore")
    stop = 0
    while True:
        stop += 1
        for path in (workdir / "state").rglob("*.json"):
            path.unlink()
        for path, data in before.items():
            path.write_bytes(data)
        fake.sent.clear()
        fake.records.pop(LATE, None)
        left = stop

        def stopping(path: Path, obj: object) -> None:
            nonlocal left
            left -= 1
            if left == 0:
                raise KeyboardInterrupt
            write_json(path, obj)

        with monkeypatch.context() as patched:
            patched.setattr("starfault.state.write_json", stopping)
            code = run("push", now=NOW, watchlist=WATCHLIST)
        fake.records[LATE] = record
        assert [run(step, now=NIGHT, watchlist=WATCHLIST) for step in ("kev", "push")] == [0, 0]
        hits = [m for m in fake.sent if "命中你的技術棧：Quillstore" in m.text]
        assert len(hits) == 1, f"在第 {stop} 次寫入之前停止"
        assert _record_due(workdir) == set()
        if code == 0:
            break
        assert code == cli.EXIT_INTERRUPTED
    assert stop == 4


def test_subscribe_push_stopped_midway_sends_nothing_more(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """訂閱模式的推播在發送途中被中斷：其餘待推播的項目不再發送，照樣寫入狀態檔。"""
    (workdir / "config.toml").write_text(config_text(subscribe=True))
    _setup(fake)
    run("kev", now=NOW)
    hits = [
        kev_item(f"CVE-2026-9000{n}", added="2026-11-25", vendor="Quillstore", product="Quillstore")
        for n in (8, 9)
    ]
    fake.kev = kev_feed([A, B, C, *hits], version="2026.11.25")
    for item in hits:
        fake.records[item["cveID"]] = cve(item["cveID"], vendor="Quillstore", product="Quillstore")
    run("kev", now=NOW)

    def stop() -> None:
        raise KeyboardInterrupt

    fake.on_telegram = stop
    assert run("push", now=NOW, watchlist=FIXTURES / "watchlist.toml") == cli.EXIT_INTERRUPTED
    assert len([url for url in fake.requested if "api.telegram.org" in url]) == 1
    state = _state(workdir)
    assert state.load_notified().keys() == {"CVE-2026-90003", "CVE-2026-90008", "CVE-2026-90009"}
    kev = state.load_kev()
    assert kev is not None and kev.pending == {}


@pytest.mark.parametrize(
    ("locale", "line"),
    [
        ("zh-TW", "命中你的技術棧：Quillstore（文件庫）、Quill Mirror"),
        ("en", "Matches your stack: Quillstore (文件庫), Quill Mirror"),
    ],
)
def test_stack_hit_is_added_to_kev_alert(
    run: Run, fake: FakeSources, workdir: Path, telegram: None, locale: str, line: str
) -> None:
    (workdir / "config.toml").write_text(config_text(locale=locale))
    _setup(fake)
    run("kev", now=NOW)
    hit = kev_item("CVE-2026-90009", added="2026-11-25", vendor="Quillstore", product="Quillstore")
    fake.kev = kev_feed([A, B, hit], version="2026.11.25")
    fake.records["CVE-2026-90009"] = cve(
        "CVE-2026-90009", vendor="Quillstore", product="Quillstore"
    )
    run("kev", now=NOW)
    watchlist = workdir / "watchlist.toml"
    watchlist.write_text(
        (FIXTURES / "watchlist.toml").read_text(encoding="utf-8")
        + '[[product]]\nname = "Quill Mirror"\nmatch = ["quillstore"]\n',
        encoding="utf-8",
    )
    assert run("push", now=NOW, watchlist=watchlist) == 0
    assert fake.sent[0].text.splitlines()[-1] == line
    # 狀態檔不記技術棧。
    state_text = "".join(p.read_text() for p in (workdir / "state").rglob("*.json"))
    assert "文件庫" not in state_text
    assert json.loads((workdir / "state" / "notified.json").read_text()) == {
        "CVE-2026-90009": {"kev": "2026-11-25T01:30:00Z"}
    }


REJECTED = cve("CVE-2026-90003", state="REJECTED", updated="2026-11-25T20:00:00Z")


def _reject_c(run: Run, fake: FakeSources) -> None:
    """C 發布當天是 9.8，列入 KEV 並推播之後被撤回。"""
    _setup(fake)
    assert run("kev", now=NOW) == 0
    record = cve("CVE-2026-90003", published="2026-11-25T03:00:00Z", score=9.8)
    fake.records["CVE-2026-90003"] = record
    fake.eod[date(2026, 11, 24)] = []
    fake.hourly[(date(2026, 11, 25), 5)] = [record]
    later = NOW.replace(hour=5)
    assert run("cve", now=later) == 0
    _add_c(fake)
    assert [run(step, now=later) for step in ("kev", "push")] == [0, 0]
    fake.hourly[(date(2026, 11, 25), 22)] = fake.eod[date(2026, 11, 25)] = [REJECTED]
    assert run("cve", now=NIGHT) == 0


def test_rejected_kev_cve_keeps_only_its_kev_fields(
    run: Run, fake: FakeSources, workdir: Path, telegram: None
) -> None:
    """撤回之後，關注清單只留撤回的紀錄：KEV 頁照列，但不再當成 Critical。"""
    _reject_c(run, fake)
    state = _state(workdir)
    assert state.load_watch()["CVE-2026-90003"].record == parse_record(REJECTED)
    view = build_view(state, make_config(), date(2026, 11, 26))
    entry = view.get("CVE-2026-90003")
    assert entry is not None and (entry.record, entry.watch, entry.reasons(make_config())) == (
        None,
        None,
        ["kev"],
    )
    assert entry.title == C["vulnerabilityName"]
    assert run("digest", now=NIGHT) == 0
    assert [m.text.splitlines()[0] for m in fake.sent] == ["<b>KEV 新增：CVE-2026-90003</b>"]


def test_rejected_kev_cve_is_not_restored_by_an_older_record(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """撤回之後才讀到撤回前的版本，這時沒有其他版本紀錄可以比對。"""
    _reject_c(run, fake)
    state = _state(workdir)
    assert state.load_seen() == {}
    stale = cve(
        "CVE-2026-90003",
        published="2026-11-25T03:00:00Z",
        updated="2026-11-25T10:00:00Z",
        score=9.8,
    )
    fake.eod[date(2026, 11, 25)] = [stale]
    fake.hourly[(date(2026, 11, 26), 22)] = []
    assert run("cve", "--backfill-days", "1", now=NIGHT.replace(day=26)) == 0
    assert state.load_watch()["CVE-2026-90003"].record.rejected
    assert state.load_daily(date(2026, 11, 25)).new == {}


def test_rejected_kev_cve_is_tracked_again_when_it_is_republished(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    _reject_c(run, fake)
    again = cve(
        "CVE-2026-90003",
        published="2026-11-25T03:00:00Z",
        updated="2026-11-26T08:00:00Z",
        score=9.1,
    )
    fake.hourly[(date(2026, 11, 26), 22)] = [again]
    assert run("cve", now=NIGHT.replace(day=26)) == 0
    w = _state(workdir).load_watch()["CVE-2026-90003"]
    assert w.record == parse_record(again) and w.critical == date(2026, 11, 27)


def test_rejected_cve_is_dropped_once_it_leaves_kev(
    run: Run, fake: FakeSources, workdir: Path
) -> None:
    """撤回那天的檔案都讀完之後才離開 KEV：之後不會再讀到撤回的紀錄。"""
    _reject_c(run, fake)
    state = _state(workdir)
    fake.hourly[(date(2026, 11, 26), 1)] = []
    assert run("cve", now=NOW.replace(day=26)) == 0
    assert state.load_cvelist()[0] == date(2026, 11, 25)
    fake.kev = kev_feed([A, B], version="2026.11.26")
    fake.hourly[(date(2026, 11, 26), 22)] = []
    assert [run(step, now=NIGHT.replace(day=26)) for step in ("kev", "cve")] == [0, 0]
    assert set(state.load_watch()) == {"CVE-2026-90001", "CVE-2026-90002"}


def test_kev_cve_rejected_before_its_record_was_read_is_requested_once(
    run: Run, fake: FakeSources, workdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """列入 KEV 時單筆紀錄已經撤回：留下撤回的紀錄，之後不再請求，也不算有完整紀錄。"""
    _setup(fake)
    assert run("kev", now=NOW) == 0
    fake.records["CVE-2026-90003"] = REJECTED
    _add_c(fake)
    with caplog.at_level(logging.INFO, logger="starfault"):
        assert run("kev", now=NOW) == 0
    assert "取得 0 筆、失敗 0 筆，還有 1 筆沒有完整紀錄" in caplog.text
    assert _state(workdir).load_watch()["CVE-2026-90003"].record.rejected
    fake.requested.clear()
    assert run("kev", now=NOW) == 0
    assert [u for u in fake.requested if "/cves/" in u] == []

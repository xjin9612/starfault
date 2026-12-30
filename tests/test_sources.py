"""KEV、EPSS、cvelistV5 的讀取。fixtures 是真實資料的節錄。"""

from __future__ import annotations

import gzip
import io
import json
import logging
import struct
import zipfile
from datetime import UTC, date, datetime
from typing import Any

import httpx
import pytest

from starfault import cvelist, epss, kev
from starfault.epss import EpssFormatError
from starfault.http import FetchError, Http, NotFoundError, UnavailableError
from starfault.kev import KevFormatError
from starfault.records import RecordError, parse_record
from tests.builders import FIXTURES, cve, delta_zip, kev_feed, kev_item
from tests.fakes import FakeSources

NOW = datetime(2026, 11, 25, 7, 30, tzinfo=UTC)


def test_kev_real_feed_fields() -> None:
    catalog = kev.parse_catalog((FIXTURES / "kev" / "kev.json").read_bytes())
    assert catalog.version == "2026.11.25"
    e = catalog.entries["CVE-2026-103406"]
    assert e.added == date(2026, 11, 25) and e.due == date(2026, 11, 28)
    assert e.triage is True and e.ransomware is False
    assert e.cwes == ("CWE-78",)
    assert e.vendor == "Hewlett Packard Enterprise (HPE)"
    # 2026-06-25 以前列入的項目 forensicTriage 都是 "No"。
    old = catalog.entries["CVE-2021-40539"]
    assert old.triage is False and old.ransomware is True
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-103406" in e.note_urls()


def test_kev_missing_triage_defaults_to_false_with_one_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    feed = kev_feed(
        [kev_item("CVE-2026-90001", triage=None), kev_item("CVE-2026-90002", triage=None)]
    )
    with caplog.at_level(logging.WARNING):
        catalog = kev.parse_catalog(feed)
    assert not catalog.entries["CVE-2026-90001"].triage
    assert [r.message for r in caplog.records] == [
        "KEV：2 筆沒有可辨識的 forensicTriage，當作不需鑑識"
    ]


def test_kev_boolean_triage_and_unknown_fields_are_accepted() -> None:
    item = kev_item("CVE-2026-90001", triage=True) | {"someNewField": 1}
    assert kev.parse_catalog(kev_feed([item])).entries["CVE-2026-90001"].triage


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("catalogVersion"),
        lambda d: d.pop("vulnerabilities"),
        lambda d: d["vulnerabilities"][0].pop("cveID"),
        lambda d: d["vulnerabilities"][0].pop("dateAdded"),
        lambda d: d["vulnerabilities"][0].update(dueDate="soon"),
        lambda d: d.update(vulnerabilities=[], count=0),
        lambda d: d.update(count=2),
    ],
)
def test_kev_missing_required_fields_raise(mutate: object) -> None:
    data = json.loads(kev_feed([kev_item("CVE-2026-90001")]))
    mutate(data)  # type: ignore[operator]
    with pytest.raises(KevFormatError):
        kev.parse_catalog(json.dumps(data).encode())


def test_kev_not_json_raises() -> None:
    with pytest.raises(KevFormatError):
        kev.parse_catalog(b"<html>maintenance</html>")


def test_epss_real_file_header_and_filter() -> None:
    raw = (FIXTURES / "epss" / "epss_scores-2026-11-25.csv.gz").read_bytes()
    data = epss.parse_csv(raw, {"CVE-2021-40539", "CVE-2014-3566"}.__contains__)
    assert data.model == "v2026.06.15"
    assert data.score_date == "2026-11-25T12:00:23Z"
    assert data.date == date(2026, 11, 25)
    assert data.scores == {"CVE-2021-40539": (0.9896, 0.9996), "CVE-2014-3566": (0.99999, 1.0)}


def test_epss_ids_are_uppercased() -> None:
    raw = gzip.compress(
        b"#model_version:v1,score_date:2026-11-25T00:00:00Z\ncve,epss,percentile\n"
        b"cve-2026-90001,0.2,0.7\n"
    )
    assert epss.parse_csv(raw).scores == {"CVE-2026-90001": (0.2, 0.7)}


def test_epss_requires_a_valid_score_even_when_filter_keeps_nothing() -> None:
    header = b"#model_version:v1,score_date:2026-11-25T00:00:00Z\ncve,epss,percentile\n"
    invalid = b"CVE-2026-90001,NaN,0.5\nCVE-2026-90002,bad,1\nCVE-2026-90003,1,2\n"
    with pytest.raises(EpssFormatError):
        epss.parse_csv(gzip.compress(header + invalid), lambda _: False)
    valid = gzip.compress(header + invalid + b"CVE-2026-90004,0,1\n")
    assert epss.parse_csv(valid, lambda _: False).scores == {}


def test_epss_rejects_invalid_ids_before_counting_valid_rows() -> None:
    header = b"#model_version:v1,score_date:2026-11-25T00:00:00Z\ncve,epss,percentile\n"
    bad = b",0.7,0.8\nCVE-2026-123,0.1,0.9\nBAD-ID,0.2,0.3\n"
    with pytest.raises(EpssFormatError):
        epss.parse_csv(gzip.compress(header + bad), lambda _: False)
    raw = gzip.compress(header + bad + b"cve-2026-1234,0.3,0.8\n" + bad)
    assert epss.parse_csv(raw).scores == {"CVE-2026-1234": (0.3, 0.8)}


def test_epss_rows_outside_unit_range_are_skipped() -> None:
    raw = gzip.compress(
        b"#model_version:v1,score_date:2026-11-25T00:00:00Z\n"
        b"cve,epss,percentile\n"
        b"CVE-2026-90001,nan,0.5\n"
        b"CVE-2026-90002,inf,0.5\n"
        b"CVE-2026-90003,0.2,1.5\n"
        b"CVE-2026-90004,-0.1,0.5\n"
        b"CVE-2026-90005,0.2,0.7\n"
    )
    assert epss.parse_csv(raw).scores == {"CVE-2026-90005": (0.2, 0.7)}


@pytest.mark.parametrize(
    "raw",
    [
        b"not gzip",
        gzip.compress(b"cve,epss,percentile\nCVE-2026-90001,0.1,0.5\n"),
        gzip.compress(b"#model_version:v1,score_date:soon\ncve,epss,percentile\n"),
        gzip.compress(b"#model_version:v1,score_date:2026-11-25T00:00:00Z\ncve,score\n"),
        gzip.compress(b"#model_version:v1,score_date:2026-11-25T00:00:00Z\ncve,epss,percentile\n"),
        # gzip 檔頭正確、壓縮資料損毀。
        gzip.compress(b"x" * 100)[:10] + b"\xff" + gzip.compress(b"x" * 100)[11:],
    ],
    ids=["not-gzip", "no-header", "bad-date", "bad-columns", "no-rows", "corrupt"],
)
def test_epss_bad_files_raise(raw: bytes) -> None:
    with pytest.raises(EpssFormatError):
        epss.parse_csv(raw)


def test_cvelist_zip_skips_invalid_records_and_counts_rejected() -> None:
    raw = delta_zip(
        [
            cve("CVE-2026-90001"),
            cve("CVE-2026-90002", state="REJECTED"),
            {"cveMetadata": {"cveId": "bad"}},
        ]
    )
    batch = cvelist.parse_zip(raw)
    assert set(batch.records) == {"CVE-2026-90001", "CVE-2026-90002"}
    assert batch.invalid == 1 and batch.rejected == 1


def test_cvelist_zip_counts_oversized_and_corrupt_members_as_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cvelist, "MAX_MEMBER_BYTES", 2000)
    big = cve("CVE-2026-90002", desc="x" * 3000)
    raw = bytearray(delta_zip([cve("CVE-2026-90001"), big, cve("CVE-2026-90003")]))
    # 破壞第三筆的壓縮資料：zip 仍可開啟，只有這筆讀不出來。
    name = b"deltaCves/CVE-2026-90003.json"
    start = raw.index(name) + len(name)
    raw[start + 5 : start + 15] = b"\xff" * 10
    batch = cvelist.parse_zip(bytes(raw))
    assert set(batch.records) == {"CVE-2026-90001"}
    assert batch.invalid == 2


def _zip(members: dict[str, str], compression: int = zipfile.ZIP_STORED) -> bytearray:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        for name, text in members.items():
            z.writestr(name, text)
    return bytearray(buf.getvalue())


def _members() -> dict[str, str]:
    """第一筆給各測試破壞，第二筆正常。"""
    return {f"deltaCves/{i}.json": json.dumps(cve(i)) for i in ("CVE-2026-90001", "CVE-2026-90002")}


def _damaged_zip(damage: str) -> bytes:
    """第一個成員的標頭在 local file header 與 central directory 各有一份。"""
    if damage == "nested":
        return bytes(_zip(_members() | {"deltaCves/CVE-2026-90001.json": "[" * 200_000}))
    compression = {"bzip2": zipfile.ZIP_BZIP2, "zstd": zipfile.ZIP_ZSTANDARD}
    raw = _zip(_members(), compression.get(damage, zipfile.ZIP_STORED))
    local, central = raw.index(b"PK\x03\x04"), raw.index(b"PK\x01\x02")
    if damage == "encrypted":
        for offset in (local + 6, central + 8):
            struct.pack_into("<H", raw, offset, struct.unpack_from("<H", raw, offset)[0] | 1)
    elif damage == "unsupported":
        for offset in (local + 8, central + 10):
            struct.pack_into("<H", raw, offset, 9)
    elif damage in compression:
        name, extra = struct.unpack_from("<HH", raw, local + 26)
        start = local + 30 + name + extra
        raw[start + 4 : start + 40] = bytes(b ^ 0xFF for b in raw[start + 4 : start + 40])
    else:
        struct.pack_into("<H", raw, central + 6, 99)
    return bytes(raw)


@pytest.mark.parametrize("damage", ["encrypted", "unsupported", "bzip2", "zstd", "nested"])
def test_cvelist_zip_member_that_cannot_be_read_is_invalid(damage: str) -> None:
    """加密、不支援的壓縮法、bzip2 與 zstd 資料損毀、巢狀太深的 JSON：只略過那一筆。"""
    batch = cvelist.parse_zip(_damaged_zip(damage))
    assert set(batch.records) == {"CVE-2026-90002"} and batch.invalid == 1


def test_cvelist_zip_in_a_newer_format_is_not_readable() -> None:
    with pytest.raises(cvelist.DeltaFormatError):
        cvelist.parse_zip(_damaged_zip("version"))


def test_fetch_record_with_deeply_nested_json_is_a_record_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"[" * 200_000)

    with Http(transport=httpx.MockTransport(handler)) as http, pytest.raises(RecordError):
        cvelist.fetch_record(http, "CVE-2026-90001", NOW)


@pytest.mark.parametrize(
    "raw",
    [b"<html>rate limited</html>", delta_zip([cve("CVE-2026-90001")])[:50]],
    ids=["html", "truncated"],
)
def test_cvelist_not_a_zip_is_a_fetch_error(raw: bytes) -> None:
    day = date(2026, 11, 24)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=raw)

    with Http(transport=httpx.MockTransport(handler)) as http, pytest.raises(FetchError) as info:
        cvelist.fetch_eod(http, day)
    assert cvelist.eod_url(day) in str(info.value)


def test_batch_keeps_the_newest_version_whatever_the_order() -> None:
    cve_id = "CVE-2026-94001"
    older = parse_record(cve(cve_id, updated="2026-11-24T05:00:00Z"))
    newer = parse_record(cve(cve_id, updated="2026-11-24T10:00:00Z"))
    for first, second in ((older, newer), (newer, older)):
        batch = cvelist.Batch({cve_id: first})
        batch.add(cvelist.Batch({cve_id: second}))
        assert batch.records[cve_id] is newer
    # 沒有 dateUpdated 的紀錄無法比較，留後加入的。
    unversioned = parse_record({"cveMetadata": {"cveId": cve_id, "state": "REJECTED"}})
    for first, second in ((newer, unversioned), (unversioned, newer)):
        batch = cvelist.Batch({cve_id: first})
        batch.add(cvelist.Batch({cve_id: second}))
        assert batch.records[cve_id] is second


def test_cvelist_urls() -> None:
    assert cvelist.eod_url(date(2026, 11, 24)) == (
        "https://github.com/CVEProject/cvelistV5/releases/download/"
        "cve_2026-11-24_at_end_of_day/2026-11-24_delta_CVEs_at_end_of_day.zip"
    )
    assert cvelist.hourly_url(date(2026, 11, 25), 7).endswith(
        "cve_2026-11-25_0700Z/2026-11-25_delta_CVEs_at_0700Z.zip"
    )
    assert cvelist.record_url("CVE-2021-44228").endswith("/cves/2021/44xxx/CVE-2021-44228.json")
    assert cvelist.record_url("CVE-2002-0367").endswith("/cves/2002/0xxx/CVE-2002-0367.json")


def test_latest_hourly_walks_back_to_the_newest_release() -> None:
    day = date(2026, 11, 25)
    fake = FakeSources(hourly={(day, 5): [cve("CVE-2026-90001")]})
    with Http(transport=fake.transport()) as http:
        batch = cvelist.fetch_latest_hourly(http, datetime(2026, 11, 25, 7, 30, tzinfo=UTC))
    assert batch is not None and list(batch.records) == ["CVE-2026-90001"]
    assert [u.rsplit("_", 1)[1] for u in fake.requested] == ["0700Z.zip", "0600Z.zip", "0500Z.zip"]


def test_utc_days_use_end_of_day_then_latest_hourly(caplog: pytest.LogCaptureFixture) -> None:
    old = cve("CVE-2026-90001", score=5.0)
    newer = cve("CVE-2026-90001", score=9.1)
    fake = FakeSources(
        eod={date(2026, 11, 24): [old]},
        hourly={
            (date(2026, 11, 25), 1): [newer],
            (date(2026, 11, 23), 23): [cve("CVE-2026-90002")],
        },
    )
    now = datetime(2026, 11, 25, 2, tzinfo=UTC)
    with Http(transport=fake.transport()) as http, caplog.at_level(logging.INFO):
        batch = cvelist.fetch_utc_days(
            http, [date(2026, 11, 25), date(2026, 11, 24), date(2026, 11, 23)], now
        )
    # 後讀到的版本取代先讀到的；end_of_day 還沒發布時改讀最後的 hourly。
    cvss = batch.records["CVE-2026-90001"].cvss
    assert cvss is not None and cvss.score == 9.1
    assert "CVE-2026-90002" in batch.records
    notes = [r.getMessage() for r in caplog.records if "還沒發布" in r.getMessage()]
    assert notes == ["CVE：2026-11-23 的 end_of_day 還沒發布，改讀當天最後的 hourly"]


@pytest.mark.parametrize("unreadable", ["403", "not a zip"])
def test_utc_days_use_the_last_hourly_when_the_end_of_day_cannot_be_read(unreadable: str) -> None:
    """end_of_day 存在但讀不了：改讀那天最後的 hourly；也讀不到時，昨天的丟出，更早的略過。"""
    days = [date(2026, 11, d) for d in (22, 23, 24)]
    fake = FakeSources(hourly={(days[1], 23): [cve("CVE-2026-90002")]})
    for day in days:
        if unreadable == "403":
            fake.status[cvelist.eod_url(day)] = 403
        else:
            fake.raw[cvelist.eod_url(day)] = b"<html>error</html>"
    now = datetime(2026, 11, 25, 2, tzinfo=UTC)
    with Http(transport=fake.transport()) as http:
        batch = cvelist.fetch_utc_days(http, days[:2], now)
        assert list(batch.records) == ["CVE-2026-90002"]
        with pytest.raises(FetchError, match="2026-11-24_delta_CVEs_at_end_of_day"):
            cvelist.fetch_utc_days(http, days, now)


def _undated(cve_id: str, state: str) -> dict[str, Any]:
    record = cve(cve_id, published="2026-11-20T03:00:00Z", state=state)
    del record["cveMetadata"]["dateUpdated"]
    return record


@pytest.mark.parametrize("state", ["PUBLISHED", "REJECTED"])
def test_delta_record_without_an_update_time_gets_the_time_the_file_covers(state: str) -> None:
    dated, undated = "CVE-2026-90001", "CVE-2026-90002"
    records = [cve(dated, updated="2026-11-24T05:00:00Z"), _undated(undated, state)]
    fake = FakeSources(eod={date(2026, 11, 24): records}, hourly={(NOW.date(), 6): records})
    with Http(transport=fake.transport()) as http:
        eod = cvelist.fetch_eod(http, date(2026, 11, 24))
        hourly = cvelist.fetch_latest_hourly(http, NOW)
    assert eod is not None and hourly is not None
    assert eod.records[undated].updated == datetime(2026, 11, 25, tzinfo=UTC)
    assert hourly.records[undated].updated == datetime(2026, 11, 25, 6, tzinfo=UTC)
    for batch in (eod, hourly):
        assert batch.records[dated].updated == datetime(2026, 11, 24, 5, tzinfo=UTC)


@pytest.mark.parametrize("state", ["PUBLISHED", "REJECTED"])
def test_fetched_record_without_an_update_time_gets_the_time_it_was_read(state: str) -> None:
    dated, undated = "CVE-2026-90001", "CVE-2026-90002"
    fake = FakeSources(
        records={
            dated: cve(dated, updated="2026-11-24T05:00:00Z"),
            undated: _undated(undated, state),
        }
    )
    with Http(transport=fake.transport()) as http:
        versions = [cvelist.fetch_record(http, i, NOW) for i in (dated, undated)]
    assert [r and r.updated for r in versions] == [datetime(2026, 11, 24, 5, tzinfo=UTC), NOW]


def test_fetch_record_missing_returns_none() -> None:
    with Http(transport=FakeSources().transport()) as http:
        assert cvelist.fetch_record(http, "CVE-2026-90001", NOW) is None


def test_fetch_record_rejects_the_record_of_another_cve() -> None:
    fake = FakeSources(records={"CVE-2026-90001": cve("CVE-2026-90002")})
    with (
        Http(transport=fake.transport()) as http,
        pytest.raises(RecordError, match="CVE-2026-90001：內容是 CVE-2026-90002 的紀錄"),
    ):
        cvelist.fetch_record(http, "CVE-2026-90001", NOW)


def test_fetch_record_error_names_the_cve_once() -> None:
    fake = FakeSources(records={"CVE-2026-90001": cve("CVE-2026-90001", state="RESERVED")})
    with Http(transport=fake.transport()) as http, pytest.raises(RecordError) as info:
        cvelist.fetch_record(http, "CVE-2026-90001", NOW)
    assert str(info.value).count("CVE-2026-90001") == 1


def test_http_retries_server_errors_then_fails() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(503)

    sleeps: list[float] = []
    transport = httpx.MockTransport(handler)
    with (
        Http(transport=transport, sleep=sleeps.append) as http,
        pytest.raises(FetchError, match="503"),
    ):
        http.get("https://example.test/x")
    assert len(calls) == 3 and sleeps == [2, 4]


def test_http_not_found_is_not_retried() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(404)

    with Http(transport=httpx.MockTransport(handler)) as http, pytest.raises(NotFoundError):
        http.get("https://example.test/x")
    assert len(calls) == 1


def _counting(responses: list[httpx.Response | Exception]) -> tuple[httpx.MockTransport, list[int]]:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        item = responses[min(len(calls), len(responses)) - 1]
        if isinstance(item, Exception):
            raise item
        return item

    return httpx.MockTransport(handler), calls


@pytest.mark.parametrize(
    "first",
    [httpx.ConnectError("refused"), httpx.Response(503)],
    ids=["connect-error", "503"],
)
def test_http_retry_then_success(first: httpx.Response | Exception) -> None:
    transport, calls = _counting([first, first, httpx.Response(200, content=b"ok")])
    sleeps: list[float] = []
    with Http(transport=transport, sleep=sleeps.append) as http:
        assert http.get("https://example.test/x") == b"ok"
    assert len(calls) == 3 and sleeps == [2, 4]


@pytest.mark.parametrize("status", [403, 429])
def test_http_client_errors_are_not_retried(status: int) -> None:
    transport, calls = _counting([httpx.Response(status)])
    with Http(transport=transport) as http, pytest.raises(FetchError, match=str(status)):
        http.get("https://example.test/x")
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("response", "unavailable"),
    [
        (httpx.ConnectError("refused"), True),
        (httpx.Response(500), True),
        (httpx.Response(429), True),
        (httpx.Response(403), False),
        (httpx.Response(499), False),
    ],
    ids=["connect-error", "500", "429", "403", "499"],
)
def test_http_tells_an_unavailable_service_from_other_failures(
    response: httpx.Response | Exception, unavailable: bool
) -> None:
    transport, _ = _counting([response])
    with (
        Http(transport=transport, sleep=lambda _: None) as http,
        pytest.raises(FetchError) as info,
    ):
        http.get("https://example.test/x")
    assert isinstance(info.value, UnavailableError) == unavailable


def test_http_other_errors_become_fetch_errors() -> None:
    def loop(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": str(request.url)})

    with Http(transport=httpx.MockTransport(loop)) as http, pytest.raises(FetchError) as info:
        http.get("https://example.test/x")
    assert "TooManyRedirects" in str(info.value)

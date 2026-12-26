"""測試資料：設定檔，以及虛構的 CVE 紀錄、KEV 目錄、EPSS CSV。

廠商、產品與 CVE 編號都是虛構的。
"""

from __future__ import annotations

import gzip
import io
import json
import re
import shutil
import zipfile
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from starfault import notify
from starfault.config import Config, load_config, parse_config
from starfault.state import State

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
TEST_CONFIG = FIXTURES / "config.toml"
SITE_URL = "https://example.test/starfault/"
BOT_TOKEN = "123456:TEST-TOKEN"


def config_text(**values: Any) -> str:
    """tests/fixtures/config.toml 換上指定的值，網址固定為 SITE_URL。

    鍵名在檔案裡重複時，寫成「區段__鍵」，例如 watchlist__cvss。
    """
    text = TEST_CONFIG.read_text(encoding="utf-8")
    values = {"url": SITE_URL} | values
    for name, value in values.items():
        section, _, key = name.rpartition("__")
        literal = repr(value) if isinstance(value, float) else json.dumps(value, ensure_ascii=False)
        start = text.index(f"[{section}]") if section else 0
        head, body = text[:start], text[start:]
        line = f"{key} = {literal}".replace("\\", "\\\\")
        body, count = re.subn(rf"(?m)^{key} = .*$", line, body, count=1)
        assert count == 1, name
        text = head + body
    return text


def make_config(**values: Any) -> Config:
    return parse_config(config_text(**values))


def cve(
    cve_id: str,
    *,
    published: str = "2026-11-24T03:00:00Z",
    updated: str | None = None,
    title: str | None = "Example flaw",
    desc: str = "An example vulnerability allows remote attackers to do harm.",
    score: float | None = 7.5,
    version: str = "3.1",
    adp_score: float | None = None,
    affected: Sequence[dict[str, Any]] = (),
    vendor: str = "Quarrel Labs",
    product: str = "Harbor SSO",
    versions: Sequence[dict[str, Any]] = (
        {"version": "0", "lessThan": "2.4.1", "status": "affected"},
    ),
    cpes: Sequence[str] = (),
    adp_affected: Sequence[dict[str, Any]] = (),
    cwe: str | None = "CWE-287",
    state: str = "PUBLISHED",
) -> dict[str, Any]:
    """CVE JSON 5 紀錄。score 是 CNA 的分數，adp_score 是 CISA ADP 的 v3.1 分數。"""
    meta = {
        "cveId": cve_id,
        "state": state,
        "datePublished": published,
        "dateUpdated": updated or published,
    }
    if state == "REJECTED":
        del meta["datePublished"]
        return {"dataType": "CVE_RECORD", "cveMetadata": meta, "containers": {"cna": {}}}
    metrics = []
    if score is not None:
        key = {"4.0": "cvssV4_0", "3.1": "cvssV3_1", "3.0": "cvssV3_0"}[version]
        metrics.append(
            {key: {"baseScore": score, "vectorString": f"CVSS:{version}/AV:N", "version": version}}
        )
    cna: dict[str, Any] = {
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": metrics,
        "affected": list(affected)
        or [{"vendor": vendor, "product": product, "versions": list(versions), "cpes": list(cpes)}],
        "references": [{"url": f"https://example.com/advisories/{cve_id}", "tags": ["patch"]}],
        "problemTypes": (
            [{"descriptions": [{"cweId": cwe, "description": f"{cwe} Example", "lang": "en"}]}]
            if cwe
            else []
        ),
    }
    if title:
        cna["title"] = title
    containers: dict[str, Any] = {"cna": cna}
    adp: dict[str, Any] = {"providerMetadata": {"shortName": "CISA-ADP"}}
    if adp_score is not None:
        adp["metrics"] = [{"cvssV3_1": {"baseScore": adp_score, "vectorString": "CVSS:3.1/AV:N"}}]
    if adp_affected:
        adp["affected"] = list(adp_affected)
    if len(adp) > 1:
        containers["adp"] = [adp]
    return {"dataType": "CVE_RECORD", "cveMetadata": meta, "containers": containers}


def kev_item(
    cve_id: str,
    *,
    added: str = "2026-11-24",
    due: str = "2026-11-27",
    vendor: str = "Halden Networks",
    product: str = "EdgeGate VPN",
    name: str = "Halden Networks EdgeGate VPN Authentication Bypass Vulnerability",
    triage: Any = "Yes",
    ransomware: str = "Unknown",
) -> dict[str, Any]:
    item = {
        "cveID": cve_id,
        "vendorProject": vendor,
        "product": product,
        "vulnerabilityName": name,
        "dateAdded": added,
        "shortDescription": f"{vendor} {product} contains a vulnerability.",
        "requiredAction": "Apply mitigations per vendor instructions.",
        "dueDate": due,
        "knownRansomwareCampaignUse": ransomware,
        "notes": f"https://example.com/{cve_id} ; https://nvd.nist.gov/vuln/detail/{cve_id}",
        "cwes": ["CWE-287"],
    }
    if triage is not None:
        item["forensicTriage"] = triage
    return item


def kev_feed(items: Sequence[dict[str, Any]], version: str = "2026.11.24") -> bytes:
    data = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": version,
        "dateReleased": f"{version.replace('.', '-')}T14:00:00.000Z",
        "count": len(items),
        "vulnerabilities": list(items),
    }
    return json.dumps(data).encode()


def epss_csv(scores: dict[str, tuple[float, float]], score_date: str = "2026-11-24") -> bytes:
    lines = [f"#model_version:v2026.06.15,score_date:{score_date}T12:00:00Z", "cve,epss,percentile"]
    lines += [f"{i},{s},{p}" for i, (s, p) in sorted(scores.items())]
    return gzip.compress(("\n".join(lines) + "\n").encode())


def delta_zip(records: Sequence[dict[str, Any]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for r in records:
            z.writestr(f"deltaCves/{r['cveMetadata']['cveId']}.json", json.dumps(r))
    return buf.getvalue()


def hourly_commit_paths() -> list[str]:
    """hourly workflow 裡有變動才 commit 的狀態檔路徑，其他變動不保存。"""
    text = (REPO_ROOT / ".github" / "workflows" / "hourly.yml").read_text(encoding="utf-8")
    checks = [line for line in text.splitlines() if "git diff --cached --quiet" in line]
    assert len(checks) == 1
    return checks[0].split(" -- ")[1].removesuffix("; then").split()


def fixture_record(cve_id: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / "cvelist" / f"{cve_id}.json").read_text())
    return data


def waiting(root: Path, now: datetime) -> set[str]:
    """root 的 config.toml 與 state/ 下，now 執行的每日摘要輪到比對技術棧的 CVE。"""
    cfg = load_config(root / "config.toml")
    today = now.astimezone(cfg.site.timezone).date()
    return set(notify.stack_turns(State(root / "state"), cfg, today)[0])


def drop_versions(root: Path) -> None:
    """把 root 的狀態檔改成沒有記錄版本、各日讀取進度與 matched 的格式。

    每日列只有四欄。digest.last_day 以前的日子裡，還沒比對的列記在那天的 late，未評分時比對過、
    之後補上分數的 CVE 記在 rescored 那天的 late。digest.json 沒有 daily_format，cvelist.json
    沒有 hours 與 start，沒有 seen/。
    """
    digest_path = root / "digest.json"
    digest = json.loads(digest_path.read_text(encoding="utf-8")) if digest_path.is_file() else {}
    last = digest.pop("last_day", "")
    files = {
        path: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((root / "daily").glob("*.json"))
    }
    scored_on = {row[0]: data["date"] for data in files.values() for row in data["rescored"]}
    late: dict[str, set[str]] = {}
    for data in files.values():
        for row in data["new"]:
            cve_id: str = row[0]
            score, matched = row[1], row[5] if len(row) > 5 else None
            if matched is None:
                late.setdefault(data["date"], set()).add(cve_id)
            elif matched == -1.0 and score is not None and cve_id in scored_on:
                late.setdefault(scored_on[cve_id], set()).add(cve_id)
        data["new"] = [row[:4] for row in data["new"]]
    for data in files.values():
        if data["date"] <= last and data["date"] in late:
            data["late"] = sorted(late[data["date"]])
    for path, data in files.items():
        path.write_text(json.dumps(data), encoding="utf-8")
    if last:
        digest_path.write_text(json.dumps({"last_day": last}), encoding="utf-8")
    else:
        digest_path.unlink(missing_ok=True)
    path = root / "cvelist.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["hours"]
    data.pop("start", None)
    path.write_text(json.dumps(data), encoding="utf-8")
    shutil.rmtree(root / "seen", ignore_errors=True)

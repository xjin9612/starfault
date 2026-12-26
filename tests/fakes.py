"""模擬三個資料來源與 Telegram 的 transport。"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from functools import partial
from typing import Any

import httpx

from starfault import cvelist, epss, kev
from tests.builders import delta_zip


@dataclass
class Sent:
    text: str
    silent: bool
    buttons: list[dict[str, str]]
    thread: int | None


@dataclass
class FakeSources:
    """模擬 KEV、EPSS、cvelistV5 與 Telegram。沒有設定的網址回應 404。"""

    kev: bytes | None = None
    epss: bytes | None = None
    eod: dict[date, list[dict[str, Any]]] = field(default_factory=dict)
    hourly: dict[tuple[date, int], list[dict[str, Any]]] = field(default_factory=dict)
    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    status: dict[str, int] = field(default_factory=dict)
    # 網址 → 照原樣回應的內容，優先於上面各項。
    raw: dict[str, bytes] = field(default_factory=dict)
    telegram_fail: bool = False
    # 收到 Telegram 請求時呼叫，用來檢查發送當下的狀態檔。
    on_telegram: Callable[[], None] | None = None
    sent: list[Sent] = field(default_factory=list)
    requested: list[str] = field(default_factory=list)

    def _routes(self) -> dict[str, Callable[[], bytes]]:
        """網址 → 產生內容的函式。"""
        routes: dict[str, Callable[[], bytes]] = {}
        if self.kev is not None:
            routes[kev.FEED_URL] = partial(bytes, self.kev)
        if self.epss is not None:
            routes[epss.CSV_URL] = partial(bytes, self.epss)
        for day, recs in self.eod.items():
            routes[cvelist.eod_url(day)] = partial(delta_zip, recs)
        for (day, hour), recs in self.hourly.items():
            routes[cvelist.hourly_url(day, hour)] = partial(delta_zip, recs)
        for cve_id, rec in self.records.items():
            routes[cvelist.record_url(cve_id)] = json.dumps(rec).encode
        for url, body in self.raw.items():
            routes[url] = partial(bytes, body)
        return routes

    def handler(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requested.append(url)
        if request.url.host == "api.telegram.org":
            if self.on_telegram:
                self.on_telegram()
            if self.telegram_fail:
                return httpx.Response(400, json={"ok": False, "description": "Bad Request"})
            body = json.loads(request.content)
            markup = body.get("reply_markup", {}).get("inline_keyboard", [[]])[0]
            self.sent.append(
                Sent(
                    body["text"],
                    body["disable_notification"],
                    markup,
                    body.get("message_thread_id"),
                )
            )
            return httpx.Response(200, json={"ok": True})
        if url in self.status:
            return httpx.Response(self.status[url])
        body_bytes = self._routes().get(url)
        if body_bytes is None:
            return httpx.Response(404)
        return httpx.Response(200, content=body_bytes())

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

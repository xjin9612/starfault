"""scripts/serve.py：web/ 的原始檔優先，index.html 與 data/ 讀建置產物。"""

from __future__ import annotations

import threading
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from scripts.serve import make_server


@pytest.fixture
def base(tmp_path: Path) -> Iterator[str]:
    site, web = tmp_path / "site", tmp_path / "web"
    for d, name in [(site, "built"), (web, "source")]:
        (d / "data").mkdir(parents=True)
        (d / "app.js").write_text(name, encoding="utf-8")
        (d / "index.html").write_text(name, encoding="utf-8")
    (site / "data" / "meta.json").write_text("built", encoding="utf-8")
    (site / "only-built.js").write_text("built", encoding="utf-8")
    server = make_server(site, web, 0, "127.0.0.1")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def _get(url: str) -> str:
    with urllib.request.urlopen(url) as r:
        assert r.headers["Cache-Control"] == "no-cache"
        return str(r.read().decode())


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/app.js", "source"),
        # 建置後的 index.html 在 css、js 網址帶內容 hash，原始檔改了仍要讀到新的
        ("/app.js?v=0123456789", "source"),
        ("/", "built"),
        ("/index.html", "built"),
        ("/data/meta.json", "built"),
        ("/only-built.js", "built"),
    ],
)
def test_web_files_come_from_source(base: str, path: str, expected: str) -> None:
    assert _get(base + path) == expected

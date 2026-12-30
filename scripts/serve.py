"""本機預覽網站：web/ 裡的檔案直接讀原始檔，存檔後重新整理就看得到。

index.html、data/ 等建置產物從 --site 讀；改了 web/index.html 或 Python 端要重跑 `starfault site`。

    uv run python -m scripts.serve [--site _site] [--port 8000]
"""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, web: Path, **kwargs: Any) -> None:
        self.web = web
        super().__init__(*args, **kwargs)

    def translate_path(self, path: str) -> str:
        built = super().translate_path(path)
        rel = Path(built).relative_to(self.directory)
        # index.html 由 site 填入設定，web/ 裡的是範本
        if rel.parts and rel.name != "index.html" and (self.web / rel).is_file():
            return str(self.web / rel)
        return built

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-cache")
        super().end_headers()


def make_server(site: Path, web: Path, port: int, bind: str) -> ThreadingHTTPServer:
    handler = partial(Handler, directory=str(site), web=web)
    return ThreadingHTTPServer((bind, port), handler)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("--site", type=Path, default=ROOT / "_site", help="starfault site 的輸出目錄")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--bind", default="127.0.0.1")
    args = p.parse_args(argv)
    server = make_server(args.site.resolve(), ROOT / "web", args.port, args.bind)
    print(f"http://{args.bind}:{server.server_port}")
    server.serve_forever()


if __name__ == "__main__":
    main()

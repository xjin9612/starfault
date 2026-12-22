"""產生網站的輸出目錄：先在旁邊的暫存目錄建好，再整個換掉。"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

# 產生的網站根目錄放這個空檔。只有空目錄或有這個檔的目錄會被整個換掉。
MARKER = ".starfault-site"


class SiteDirError(Exception):
    """輸出位置不能使用；沒有刪除或寫入任何檔案。"""


def _overlaps(a: Path, b: Path) -> bool:
    a, b = a.resolve(), b.resolve()
    return a == b or a in b.parents or b in a.parents


def _check(out: Path, sources: Sequence[Path]) -> None:
    for src in sources:
        if _overlaps(out, src):
            raise SiteDirError(f"輸出目錄 {out} 不可與 {src} 重疊")
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise SiteDirError(f"輸出位置 {out} 不是目錄")
    if out.is_dir() and any(out.iterdir()) and not (out / MARKER).is_file():
        raise SiteDirError(
            f"輸出目錄 {out} 不是空的，也不是 starfault 產生的網站（沒有 {MARKER}），不清空"
        )


@contextmanager
def replacing(out: Path, sources: Sequence[Path]) -> Iterator[Path]:
    """提供暫存目錄，區塊正常結束時取代 out；丟出例外時 out 維持原樣。

    out 必須不存在、是空目錄或先前產生的網站，且不可與 sources 重疊，否則丟出 SiteDirError。
    """
    _check(out, sources)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{out.name}-", dir=out.parent))
    try:
        yield tmp
        (tmp / MARKER).touch()
        # mkdtemp 建立的目錄只有擁有者能讀。
        tmp.chmod(0o755)
        _replace(out, tmp)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _replace(out: Path, new: Path) -> None:
    """把 new 改名成 out。舊的 out 刪不掉時留下 .<out 名稱>-*-old。"""
    if not out.exists():
        new.rename(out)
        return
    backup = new.with_name(new.name + "-old")
    out.rename(backup)
    try:
        new.rename(out)
    except BaseException:
        backup.rename(out)
        raise
    shutil.rmtree(backup, ignore_errors=True)

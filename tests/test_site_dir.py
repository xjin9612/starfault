"""site_dir.py：輸出目錄的檢查與替換。"""

from __future__ import annotations

import shutil
import stat
from pathlib import Path
from typing import Any

import pytest

from starfault.site_dir import MARKER, SiteDirError, replacing


def snapshot(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def build(out: Path, text: str = "new") -> None:
    with replacing(out, []) as tmp:
        (tmp / "index.html").write_text(text, encoding="utf-8")


@pytest.fixture
def previous(tmp_path: Path) -> Path:
    out = tmp_path / "out"
    build(out, "old")
    (out / "stale.txt").write_text("x", encoding="utf-8")
    return out


def names(root: Path) -> list[str]:
    return sorted(p.name for p in root.iterdir())


def test_previous_site_and_empty_directory_are_replaced(tmp_path: Path, previous: Path) -> None:
    build(previous)
    assert snapshot(previous) == {"index.html": b"new", MARKER: b""}
    (tmp_path / "empty").mkdir()
    build(tmp_path / "empty")
    assert names(tmp_path) == ["empty", "out"]
    assert stat.S_IMODE(previous.stat().st_mode) == 0o755


@pytest.mark.parametrize("marker", [None, ".other-site"])
def test_other_directories_are_refused(tmp_path: Path, marker: str | None) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_text("x", encoding="utf-8")
    if marker:
        (out / marker).touch()
    before = snapshot(out)
    with pytest.raises(SiteDirError, match="不清空"):
        build(out)
    assert snapshot(out) == before and names(tmp_path) == ["out"]


def test_files_and_symlinks_are_refused(tmp_path: Path, previous: Path) -> None:
    (tmp_path / "link").symlink_to(previous, target_is_directory=True)
    (tmp_path / "file").write_text("x", encoding="utf-8")
    before = snapshot(previous)
    for name in ("link", "file"):
        with pytest.raises(SiteDirError, match="不是目錄"):
            build(tmp_path / name)
    assert snapshot(previous) == before


@pytest.mark.parametrize("error", [RuntimeError("boom"), KeyboardInterrupt()])
def test_failed_build_keeps_the_previous_site(
    tmp_path: Path, previous: Path, error: BaseException
) -> None:
    before = snapshot(previous)
    with pytest.raises(type(error)), replacing(previous, []) as tmp:
        (tmp / "index.html").write_text("half", encoding="utf-8")
        raise error
    assert snapshot(previous) == before and names(tmp_path) == ["out"]


def test_failed_rename_restores_the_previous_site(
    tmp_path: Path, previous: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = snapshot(previous)
    rename = Path.rename
    calls = 0

    def flaky(self: Path, target: Any) -> Path:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("rename failed")
        return rename(self, target)

    monkeypatch.setattr(Path, "rename", flaky)
    with pytest.raises(OSError, match="rename failed"):
        build(previous)
    assert snapshot(previous) == before and names(tmp_path) == ["out"]


def test_undeletable_old_site_does_not_fail_the_build(
    previous: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def busy(path: Any, ignore_errors: bool = False, **kwargs: Any) -> None:
        if not ignore_errors:
            raise OSError("busy")

    monkeypatch.setattr(shutil, "rmtree", busy)
    build(previous)
    assert snapshot(previous) == {"index.html": b"new", MARKER: b""}


@pytest.mark.parametrize("out", ["src", "src/sub", "."])
def test_output_must_not_overlap_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, out: str
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "src" / "sub").mkdir(parents=True)
    for d in (".", "src", "src/sub"):
        (tmp_path / d / MARKER).touch()
    before = snapshot(tmp_path)
    with pytest.raises(SiteDirError, match="重疊"), replacing(Path(out), [Path("src")]):
        pass
    assert snapshot(tmp_path) == before

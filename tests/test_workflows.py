"""workflow 的 commit 與網站上傳步驟。"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.builders import hourly_commit_paths

WORKFLOWS = Path(__file__).parent.parent / ".github" / "workflows"


@pytest.mark.parametrize("workflow", ["daily.yml", "hourly.yml"])
def test_push_tolerates_files_written_after_commit(workflow: str) -> None:
    """逾時的步驟在 commit 之後才寫完檔案時，沒有 --autostash 的 git pull --rebase 會失敗。"""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    pulls = [line for line in text.splitlines() if "git pull" in line]
    assert pulls
    assert all("--rebase --autostash" in line for line in pulls)


@pytest.mark.parametrize("workflow", ["daily.yml", "hourly.yml"])
def test_site_is_marked_uploaded_only_after_the_upload_succeeds(workflow: str) -> None:
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    steps = text.split("\n      - ")
    uploads = [s for s in steps if "actions/upload-pages-artifact@" in s and "\n        if:" in s]
    marks = [s for s in steps if "uploaded=true" in s and "\n        if:" in s]
    assert len(uploads) == len(marks) == 1
    assert uploads[0].startswith("id: upload_site\n")
    assert "steps.upload_site.outcome == 'success'" in marks[0]


def test_hourly_commits_what_the_next_run_cannot_read_again() -> None:
    """待確認的紀錄沒有 commit 時，下一次從頭確認同一批，輪不到排在後面的。

    向 main 確認到的版本沒有 commit 時，之後讀到的舊檔會蓋過它。
    """
    assert hourly_commit_paths() == [
        "state/kev.json",
        "state/notified.json",
        "state/unconfirmed.json",
        "state/confirmed.json",
        "state/watch",
    ]


def test_every_workflow_pins_the_same_uv_version() -> None:
    """Dependabot 不會更新 setup-uv 的 version，升級時要每一處手動改。"""
    pins = [
        line.split(":", 1)[1].strip()
        for path in sorted(WORKFLOWS.glob("*.yml"))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith('version: "')
    ]
    assert len(pins) == 5 and len(set(pins)) == 1
    docs = (WORKFLOWS.parents[1] / "docs" / "DEVELOPMENT.md").read_text(encoding="utf-8")
    assert "`version`（共五處）" in docs

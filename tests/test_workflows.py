"""workflow 的 commit 步驟。"""

from __future__ import annotations

from pathlib import Path

import pytest

WORKFLOWS = Path(__file__).parent.parent / ".github" / "workflows"


@pytest.mark.parametrize("workflow", ["daily.yml", "hourly.yml"])
def test_push_tolerates_files_written_after_commit(workflow: str) -> None:
    """逾時的步驟在 commit 之後才寫完檔案時，沒有 --autostash 的 git pull --rebase 會失敗。"""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    pulls = [line for line in text.splitlines() if "git pull" in line]
    assert pulls
    assert all("--rebase --autostash" in line for line in pulls)

"""workflow 的 commit 與網站上傳步驟。"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from starfault.config import load_config
from tests.builders import REPO_ROOT, config_text, hourly_commit_paths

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
    marks = [s for s in steps if "uploaded=" in s and "\n        if:" in s]
    assert len(uploads) == len(marks) == 1
    assert uploads[0].startswith("id: upload_site\n")
    assert "steps.upload_site.outcome == 'success'" in marks[0]


@pytest.mark.parametrize(
    ("workflow", "source"),
    [
        ("daily.yml", "needs.daily.outputs.site || needs.site.outputs.site"),
        ("hourly.yml", "needs.hourly.outputs.site"),
    ],
)
def test_each_attempt_deploys_the_site_it_uploaded(workflow: str, source: str) -> None:
    """重跑失敗的 job 時會再上傳一次：同一次執行裡兩個檔案同名時，deploy-pages 會失敗。"""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    uploads = re.findall(
        r"actions/upload-pages-artifact@.*\n(?:        if: .*\n)?((?: {8,}.*\n)+)", text
    )
    assert uploads
    assert all("          name: github-pages-${{ github.run_attempt }}\n" in u for u in uploads)
    names = re.findall(r'echo "uploaded=(.*?)"', text)
    assert names == ["github-pages-$GITHUB_RUN_ATTEMPT"] * len(uploads)
    [deployed] = re.findall(
        r"actions/deploy-pages@.*\n        with:\n +artifact_name: (.*)\n", text
    )
    assert deployed == f"${{{{ {source} }}}}"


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


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"], ids=["plain", "bom"])
def test_locale_step_reads_the_config_the_program_accepts(tmp_path: Path, bom: bytes) -> None:
    """「讀取語言」步驟與程式讀同一個 config.toml：開頭有 BOM 時也讀得到。"""
    pattern = re.compile(r"run: python3 -c '(.+)' >> \"\$GITHUB_OUTPUT\"")
    commands = [
        found[1]
        for path in sorted(WORKFLOWS.glob("*.yml"))
        for line in path.read_text(encoding="utf-8").splitlines()
        if "tomllib" in line and (found := pattern.search(line))
    ]
    assert len(commands) == 3 and len(set(commands)) == 1
    (tmp_path / "config.toml").write_bytes(bom + config_text(locale="en").encode())
    assert load_config(tmp_path / "config.toml").site.locale == "en"
    done = subprocess.run(
        [sys.executable, "-c", commands[0]], cwd=tmp_path, capture_output=True, text=True
    )
    assert (done.returncode, done.stdout) == (0, "locale=en\n"), done.stderr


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


@pytest.mark.parametrize("workflow", ["daily.yml", "hourly.yml"])
def test_steps_with_a_timeout_replace_the_shell_with_the_program(workflow: str) -> None:
    """沒有 exec 時，逾時的步驟留下的程式會和後面的步驟同時改狀態檔。"""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    steps = [
        step
        for step in text.split("\n      - ")
        if "timeout-minutes:" in step and "python -m starfault" in step
    ]
    commands = [
        line.strip().removeprefix("run: ")
        for step in steps
        for line in step.splitlines()
        if "python -m starfault" in line
    ]
    assert len(commands) >= 3 and all(c.startswith("exec uv run ") for c in commands)


@pytest.mark.parametrize("sent", [signal.SIGINT, signal.SIGTERM])
def test_program_stops_when_the_runner_cancels_its_step(
    tmp_path: Path, sent: signal.Signals
) -> None:
    """runner 把步驟寫成腳本檔執行，取消時對 shell 送 SIGINT，再送 SIGTERM。"""
    started = tmp_path / "pid"
    program = tmp_path / "slow.py"
    program.write_text(
        "import os, sys, time\n"
        "from pathlib import Path\n"
        "Path(sys.argv[1]).write_text(str(os.getpid()))\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )
    script = tmp_path / "step.sh"
    script.write_text(f"exec uv run --no-sync python {program} {started}\n", encoding="utf-8")
    shell = subprocess.Popen(
        ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", str(script)],
        cwd=REPO_ROOT,
        start_new_session=True,
        # 子行程會繼承「忽略 SIGINT」的狀態，例如從某些背景 shell 執行 pytest 時。
        preexec_fn=lambda: signal.signal(sent, signal.SIG_DFL),
    )
    try:
        deadline = time.monotonic() + 30
        while not (started.is_file() and started.read_text(encoding="utf-8")):
            assert time.monotonic() < deadline and shell.poll() is None
            time.sleep(0.05)
        pid = int(started.read_text(encoding="utf-8"))
        shell.send_signal(sent)
        shell.wait(timeout=30)
        while _alive(pid):
            assert time.monotonic() < deadline
            time.sleep(0.05)
    finally:
        if shell.poll() is None:
            shell.kill()


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True

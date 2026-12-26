from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from starfault.config import ConfigError, load_config, parse_config
from tests.builders import REPO_ROOT, config_text


def test_repo_config_loads() -> None:
    cfg = load_config(REPO_ROOT / "config.toml")
    assert cfg.thresholds.epss == 0.10
    assert cfg.thresholds.cvss == 9.0
    assert cfg.thresholds.epss_window_days == 30
    assert cfg.thresholds.calibrating_until is None
    assert cfg.translation.target == "zh-TW"
    assert cfg.translation.models == ("gemini-3.5-flash-lite", "gemini-3.5-flash")
    assert cfg.watchlist.cvss == 7.0
    assert cfg.site.timezone.key == "Asia/Taipei"
    assert cfg.family.starstrata == "https://xjin9612.github.io/starstrata/"
    assert cfg.family.starcore == "https://xjin9612.github.io/starcore/"


def test_site_url_gets_trailing_slash() -> None:
    cfg = parse_config(config_text(url="https://example.test/sf"))
    assert cfg.site.url == "https://example.test/sf/"


def test_family_urls_get_trailing_slash_or_stay_empty() -> None:
    cfg = parse_config(config_text(starstrata__url="https://s.example/strata", starcore__url=""))
    assert cfg.family.starstrata == "https://s.example/strata/"
    assert cfg.family.starcore == ""


def calibrating_config(value: str) -> str:
    """repo 的 config.toml 在 [thresholds] 末尾加上 calibrating_until。"""
    line = f'calibrating_until = "{value}"\n'
    return config_text().replace("\n[translation]", f"{line}\n[translation]", 1)


def test_calibrating_until_parses() -> None:
    cfg = parse_config(calibrating_config("2026-12-04"))
    assert cfg.thresholds.calibrating_until == date(2026, 12, 4)


@pytest.mark.parametrize("value", ["12/02", "20261202", "2026-W49-3"])
def test_calibrating_until_rejects_other_formats(value: str) -> None:
    with pytest.raises(ConfigError, match=r"thresholds\.calibrating_until"):
        parse_config(calibrating_config(value))


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ({"thresholds__epss": 1.5}, "thresholds.epss"),
        ({"thresholds__cvss": 0.0}, "thresholds.cvss"),
        ({"watchlist__cvss": 11.0}, "watchlist.cvss"),
        ({"epss_window_days": 0}, "thresholds.epss_window_days"),
        ({"locale": "ja"}, "site.locale"),
        ({"timezone": "Mars/Base"}, "site.timezone"),
        ({"url": "http://example.test/"}, "site.url"),
        ({"target": "繁中"}, "translation.target"),
        ({"provider": "openai"}, "translation.provider"),
        ({"model": "Gemini Pro"}, "translation.model"),
        ({"provider": "anthropic"}, "translation.fallback_models"),
        ({"max_per_run": -1}, "translation.max_per_run"),
        ({"subscribe": "yes"}, "watchlist.subscribe"),
        ({"subscribe": 1}, "watchlist.subscribe"),
    ],
)
def test_invalid_values_are_rejected(values: dict[str, object], message: str) -> None:
    with pytest.raises(ConfigError, match=message.replace(".", r"\.")):
        parse_config(config_text(**values))


@pytest.mark.parametrize(
    ("key", "inside", "outside"),
    [
        ("thresholds__epss", [0.0001, 1.0], [0.0, 1.0001]),
        ("thresholds__cvss", [0.1, 10.0], [0.09, 10.1]),
        ("epss_window_days", [1, 90], [0, 91]),
        ("watchlist__cvss", [0.0, 10.0], [-0.1, 10.1]),
        ("batch_size", [1, 100], [0, 101]),
        ("max_per_run", [0, 5000], [-1, 5001]),
        ("request_interval_seconds", [0.0], [-0.1, float("inf"), 10**400]),
    ],
)
def test_range_boundaries(key: str, inside: list[object], outside: list[object]) -> None:
    for value in inside:
        parse_config(config_text(**{key: value}))
    for value in outside:
        with pytest.raises(ConfigError, match=key.rpartition("__")[2]):
            parse_config(config_text(**{key: value}))


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("url", "https://"),
        ("url", "https:///path"),
        ("site__url", "https://example.test/?a=1"),
        ("site__url", "https://example.test/#/"),
        ("site__url", 'https://example.test/"x'),
        ("site__url", "https://example.test/a b"),
        ("starstrata__url", "http://s.example/"),
        ("starcore__url", "https://c.example/?x"),
    ],
)
def test_loose_formats_are_rejected(key: str, value: str) -> None:
    with pytest.raises(ConfigError, match=key.replace("__", r"\.")):
        parse_config(config_text(**{key: value}))


def test_unknown_keys_and_sections_are_rejected() -> None:
    with pytest.raises(ConfigError, match=r"\[site\]: 未知的設定 extra"):
        parse_config(config_text() + "\n[site.extra]\n")
    with pytest.raises(ConfigError, match="未知的區段 other"):
        parse_config(config_text() + "\n[other]\nx = 1\n")


def test_missing_file_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="無法讀取設定檔"):
        load_config(tmp_path / "missing.toml")


@pytest.mark.parametrize("encoding", ["cp950", "utf-16"])
def test_file_in_another_encoding_is_a_config_error(tmp_path: Path, encoding: str) -> None:
    path = tmp_path / "config.toml"
    path.write_bytes(config_text().encode(encoding, errors="replace"))
    with pytest.raises(ConfigError, match="不是 UTF-8 編碼"):
        load_config(path)


def test_utf8_file_with_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_bytes(config_text().encode("utf-8-sig"))
    assert load_config(path) == parse_config(config_text())

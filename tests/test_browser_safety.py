from __future__ import annotations

import ast
import asyncio
import base64
import gzip
import importlib
import json
import os
import shutil
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from browser import session, state
from browser.oauth_flow import is_oauth_callback_url
from browser import runtime_loop
from browser.runtime_loop import BrowserResources

REPO_ROOT = Path(__file__).resolve().parents[1]


def _valid_state() -> dict:
    return {
        "cookies": [
            {
                "name": "session",
                "value": "secret",
                "domain": ".example.invalid",
                "path": "/",
            }
        ],
        "origins": [
            {
                "origin": "https://example.invalid",
                "localStorage": [{"name": "token", "value": "value"}],
            }
        ],
    }


def test_cookie_header_to_playwright_normalizes_duplicate_names() -> None:
    from browser.session import _cookie_header_to_playwright

    cookies = _cookie_header_to_playwright(
        "session=old; cf_clearance=stale; cf_clearance=fresh; $Version=1",
        "https://muyuan.do",
    )

    assert cookies == [
        {"name": "session", "value": "old", "domain": "muyuan.do", "path": "/"},
        {"name": "cf_clearance", "value": "fresh", "domain": "muyuan.do", "path": "/"},
    ]


def test_geoip_download_survives_github_api_rate_limit(tmp_path, monkeypatch) -> None:
    """releases API 被 rate limit 时仍要能拿到 GeoIP 数据库。

    CI 共享出口实测 `403 Client Error: rate limit exceeded for
    api.github.com/repos/P3TERX/GeoLite.mmdb/releases`，整批 Camoufox 站点的报错
    却是「Camoufox 启动失败」，看起来像浏览器或网络问题。直链不经过 API，
    必须优先生效，并且 API 失败不能把直链的成功结果吞掉。
    """
    from browser import geoip_cache

    target = tmp_path / "GeoLite2-City.mmdb"
    monkeypatch.setattr(geoip_cache, "_mmdb_path", lambda: target)
    monkeypatch.setattr(
        geoip_cache, "_database_is_valid",
        lambda path: path.is_file() and path.read_bytes() == b"valid-mmdb-bytes",
    )
    requested: list[str] = []

    def fake_webdl(url, *, desc="", buffer=None):
        requested.append(url)
        if "api.github.com" in url:
            raise RuntimeError("403 Client Error: rate limit exceeded")
        buffer.write(b"valid-mmdb-bytes")

    def rate_limited_asset():
        raise RuntimeError("403 Client Error: rate limit exceeded")

    monkeypatch.setitem(
        __import__("sys").modules, "camoufox.locale",
        SimpleNamespace(
            MMDB_REPO="P3TERX/GeoLite.mmdb",
            MaxMindDownloader=lambda _repo: SimpleNamespace(get_asset=rate_limited_asset),
            geoip_allowed=lambda: None,
        ),
    )
    monkeypatch.setitem(
        __import__("sys").modules, "camoufox.pkgman", SimpleNamespace(webdl=fake_webdl),
    )

    assert geoip_cache.ensure_geoip_database() == "downloaded"
    assert target.read_bytes() == b"valid-mmdb-bytes"
    assert requested == [
        "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb"
    ]


def test_geoip_download_falls_back_to_api_asset_when_direct_url_is_unusable(
    tmp_path, monkeypatch
) -> None:
    """直链不可用时仍要退回 API 资产地址，别把可用的老路径一并废掉。"""
    from browser import geoip_cache

    target = tmp_path / "GeoLite2-City.mmdb"
    monkeypatch.setattr(geoip_cache, "_mmdb_path", lambda: target)
    monkeypatch.setattr(
        geoip_cache, "_database_is_valid",
        lambda path: path.is_file() and path.read_bytes() == b"valid-mmdb-bytes",
    )
    requested: list[str] = []

    def fake_webdl(url, *, desc="", buffer=None):
        requested.append(url)
        if "/releases/latest/download/" in url:
            raise RuntimeError("404")
        buffer.write(b"valid-mmdb-bytes")

    monkeypatch.setitem(
        __import__("sys").modules, "camoufox.locale",
        SimpleNamespace(
            MMDB_REPO="P3TERX/GeoLite.mmdb",
            MaxMindDownloader=lambda _repo: SimpleNamespace(
                get_asset=lambda: "https://example.invalid/GeoLite2-City.mmdb"
            ),
            geoip_allowed=lambda: None,
        ),
    )
    monkeypatch.setitem(
        __import__("sys").modules, "camoufox.pkgman", SimpleNamespace(webdl=fake_webdl),
    )

    assert geoip_cache.ensure_geoip_database() == "downloaded"
    assert requested[-1] == "https://example.invalid/GeoLite2-City.mmdb"


def test_geoip_database_is_repaired_and_written_atomically(tmp_path, monkeypatch) -> None:
    """并发启动读到半成品 mmdb 会让浏览器启动失败，必须锁 + 原子替换。

    Camoufox 只用 exists() 判断是否下载，且直接写最终路径；批量签到组间并发时，
    后启动的进程会读到仍在写入的 65MB 文件，报「Is this a valid MaxMind DB file?」。
    """
    from browser import geoip_cache

    target = tmp_path / "GeoLite2-City.mmdb"
    monkeypatch.setattr(geoip_cache, "_mmdb_path", lambda: target)

    # 已损坏的旧缓存必须被删除重下，而不是继续交给 geoip2 打开。
    target.write_bytes(b"truncated-garbage")
    observed_during_download: list[bool] = []

    def fake_webdl(_url, *, desc="", buffer=None):
        # 下载进行中：最终路径要么不存在，要么仍是上一份完整文件，
        # 绝不能是这次正在写入的半成品。
        observed_during_download.append(target.exists())
        assert buffer is not None
        buffer.write(b"valid-mmdb-bytes")

    monkeypatch.setattr(
        geoip_cache,
        "_database_is_valid",
        lambda path: path.is_file() and path.read_bytes() == b"valid-mmdb-bytes",
    )
    monkeypatch.setitem(
        __import__("sys").modules,
        "camoufox.locale",
        SimpleNamespace(
            MMDB_REPO="repo",
            MaxMindDownloader=lambda _repo: SimpleNamespace(get_asset=lambda: "https://x.invalid/db"),
            geoip_allowed=lambda: None,
        ),
    )
    monkeypatch.setitem(
        __import__("sys").modules,
        "camoufox.pkgman",
        SimpleNamespace(webdl=fake_webdl),
    )

    assert geoip_cache.ensure_geoip_database() == "repaired"
    assert target.read_bytes() == b"valid-mmdb-bytes"
    assert observed_during_download == [False], "下载期间最终路径不得出现半成品"
    # 临时分片必须清理干净。
    assert list(tmp_path.glob("*.part")) == []
    # 锁文件不得残留，否则后续启动会一直等锁。
    assert list(tmp_path.glob("*.lock")) == []

    # 已完整时走快路径，不再重复下载。
    calls = len(observed_during_download)
    assert geoip_cache.ensure_geoip_database() == "ready"
    assert len(observed_during_download) == calls


def test_geoip_lock_timeout_reports_failure_instead_of_reading_partial_file(
    tmp_path, monkeypatch
) -> None:
    """拿不到锁时不能放行半成品：宁可报失败，也不要让浏览器读坏文件。"""
    from browser import geoip_cache

    target = tmp_path / "GeoLite2-City.mmdb"
    monkeypatch.setattr(geoip_cache, "_mmdb_path", lambda: target)
    monkeypatch.setattr(geoip_cache, "_database_is_valid", lambda _path: False)

    # 预先占住锁，模拟另一进程正在下载。
    (tmp_path / "GeoLite2-City.mmdb.lock").write_bytes(b"")

    assert geoip_cache.ensure_geoip_database(timeout=0.3) == "failed"


@pytest.fixture
def camoufox_launch_case(monkeypatch):
    from unittest.mock import AsyncMock, Mock

    from browser import bypass, driver_patch, geoip_cache

    context = SimpleNamespace(add_init_script=AsyncMock())
    browser = SimpleNamespace(
        contexts=[context], close=AsyncMock(), new_context=AsyncMock(return_value=context),
    )
    attempts = []
    failures = []

    def create(**options):
        failure = failures.pop(0) if failures else None
        manager = SimpleNamespace(
            start=AsyncMock(return_value=browser, side_effect=failure),
            __aexit__=AsyncMock(),
        )
        attempts.append((options, manager))
        return manager

    monkeypatch.delenv("CHECKIN_BROWSER", raising=False)
    monkeypatch.setattr(bypass, "_check_camoufox", lambda: None)
    monkeypatch.setattr(bypass, "_patch_camoufox_fingerprint_compatibility", lambda: None)
    monkeypatch.setattr(bypass, "AsyncCamoufox", create, raising=False)
    monkeypatch.setattr(geoip_cache, "ensure_geoip_database", lambda: "ready")
    monkeypatch.setattr(driver_patch, "patch_firefox_page_error", lambda: "already")
    return SimpleNamespace(
        module=bypass, browser=browser, context=context, attempts=attempts, failures=failures, log=Mock()
    )


@pytest.fixture
def edge_launch_case(monkeypatch):
    from unittest.mock import AsyncMock, Mock

    from browser import bypass
    from playwright import async_api

    context = SimpleNamespace(close=AsyncMock(), add_init_script=AsyncMock())
    raw_browser = SimpleNamespace(
        new_context=AsyncMock(return_value=context), close=AsyncMock(), contexts=[context],
    )
    chromium = SimpleNamespace(launch=AsyncMock(return_value=raw_browser))
    manager = SimpleNamespace(
        start=AsyncMock(return_value=SimpleNamespace(chromium=chromium)), __aexit__=AsyncMock(),
    )
    create = Mock(return_value=manager)
    monkeypatch.setenv("CHECKIN_BROWSER", "edge")
    monkeypatch.delenv("CHECKIN_BROWSER_PATH", raising=False)
    monkeypatch.delenv("CHECKIN_EDGE_HTTP1", raising=False)
    monkeypatch.delenv("CHECKIN_EDGE_AUTOMATION", raising=False)
    monkeypatch.delenv("CHECKIN_BROWSER_LOCALE", raising=False)
    monkeypatch.setenv("CHECKIN_EDGE_NATIVE", "0")
    monkeypatch.setattr(async_api, "async_playwright", create)
    monkeypatch.setattr(bypass, "_edge_executable_path", lambda: None)
    # Edge 分支不应依赖 Camoufox 或执行其指纹/驱动补丁。
    monkeypatch.setattr(bypass, "CAMOUFOX_AVAILABLE", False)
    monkeypatch.setattr(bypass, "_check_camoufox", Mock(side_effect=AssertionError("Camoufox used")))
    monkeypatch.setattr(
        bypass, "_patch_camoufox_fingerprint_compatibility",
        Mock(side_effect=AssertionError("fingerprint patch used")),
    )
    return SimpleNamespace(
        module=bypass, context=context, raw_browser=raw_browser, chromium=chromium,
        manager=manager, create=create, log=Mock(),
    )


@pytest.mark.parametrize("selected", ["edge", "msedge", " MSEdge "])
@pytest.mark.parametrize("headless", [True, False])
def test_edge_selection_and_standard_options(edge_launch_case, monkeypatch, selected, headless) -> None:
    case = edge_launch_case
    monkeypatch.setenv("CHECKIN_BROWSER", selected)

    async def scenario():
        browser, context = await case.module.launch_camoufox(
            headless=headless, proxy="http://test-user:test-password@proxy.invalid:8080",
            timeout=65432, locale="zh-CN", log=case.log,
        )
        assert context is case.context
        assert browser.contexts == [context]
        case.manager.__aexit__.assert_not_awaited()
        await runtime_loop.safe_close_browser(browser)
        await browser.close()

    asyncio.run(scenario())
    case.chromium.launch.assert_awaited_once_with(
        channel="msedge", headless=headless, timeout=65432,
        proxy={"server": "http://proxy.invalid:8080", "username": "test-user", "password": "test-password"},
        args=["--disable-blink-features=AutomationControlled"],
        ignore_default_args=["--enable-automation"],
    )
    case.raw_browser.new_context.assert_awaited_once_with(locale="zh-CN", no_viewport=True)
    case.context.add_init_script.assert_not_awaited()
    case.raw_browser.close.assert_awaited_once_with()
    case.manager.__aexit__.assert_awaited_once_with(None, None, None)
    assert case.log.call_count == 2
    assert "test-password" not in str(case.log.call_args_list)


def test_browser_locale_override_is_applied_without_fingerprint_changes(edge_launch_case, monkeypatch) -> None:
    case = edge_launch_case
    monkeypatch.setenv("CHECKIN_BROWSER_LOCALE", "zh-CN")

    async def scenario():
        browser, _ = await case.module.launch_camoufox(locale="en-US")
        await browser.close()

    asyncio.run(scenario())
    case.raw_browser.new_context.assert_awaited_once_with(locale="zh-CN", no_viewport=True)
    case.context.add_init_script.assert_not_awaited()


def test_engine_for_url_routes_embedded_turnstile_sites_to_camoufox(monkeypatch) -> None:
    """托管挑战与站点内嵌 Turnstile 对引擎的偏好相反，必须按站点分流。

    linux.do 的 Cloudflare 托管挑战在 runner 上只有 Chromium 能过；而 k40/100xlabs
    内嵌的 Turnstile widget 在 Chromium 上点击后恒定停在 click_unconfirmed，
    Camoufox 无需点击即自动签发。
    """
    from browser import bypass

    monkeypatch.setenv("CHECKIN_BROWSER", "edge")
    monkeypatch.setenv(
        "CHECKIN_BROWSER_ENGINES",
        "k40.shengqainbang.cn=camoufox, sub.100xlabs.space=Camoufox ,broken,=edge,host=x",
    )
    assert bypass.engine_for_url("https://k40.shengqainbang.cn") == "camoufox"
    # 子域也必须命中规则，否则每次跳转后引擎会摇摆。
    assert bypass.engine_for_url("https://sub.k40.shengqainbang.cn/login") == "camoufox"
    assert bypass.engine_for_url("https://sub.100xlabs.space") == "camoufox"
    # 未命中规则回退到 CHECKIN_BROWSER。
    assert bypass.engine_for_url("https://linux.do") == "edge"
    assert bypass.engine_for_url("") == "edge"
    # 不是其它域名的后缀匹配（避免 evil-k40.shengqainbang.cn.evil.com 之类被误命中）。
    assert bypass.engine_for_url("https://notk40.shengqainbang.cn.evil.com") == "edge"


def test_edge_hides_automation_marker_that_blocks_embedded_turnstile(edge_launch_case, monkeypatch) -> None:
    """navigator.webdriver=true 是浏览器自报「被自动化驱动」，不是指纹。

    Playwright 默认注入的 --enable-automation 会让该属性为 true；站点内嵌的 Turnstile
    widget 因此恒定落到 click_unconfirmed，账密登录拿不到令牌。默认必须隐藏，且不得
    改动指纹、代理或 TLS 校验。
    """
    case = edge_launch_case

    async def scenario():
        browser, _ = await case.module.launch_camoufox(headless=True, log=case.log)
        await browser.close()

    asyncio.run(scenario())
    options = case.chromium.launch.await_args.kwargs
    assert options["args"] == ["--disable-blink-features=AutomationControlled"]
    assert options["ignore_default_args"] == ["--enable-automation"]
    assert "user_agent" not in options
    assert "ignore_https_errors" not in options
    hints = [str(call.args[0]) for call in case.log.call_args_list]
    assert any("navigator.webdriver" in hint for hint in hints)
    assert any("未改指纹" in hint for hint in hints)


def test_edge_automation_marker_hiding_can_be_disabled_for_diagnosis(
    edge_launch_case, monkeypatch,
) -> None:
    case = edge_launch_case
    monkeypatch.setenv("CHECKIN_EDGE_AUTOMATION", "0")

    async def scenario():
        browser, _ = await case.module.launch_camoufox(headless=True, log=case.log)
        await browser.close()

    asyncio.run(scenario())
    options = case.chromium.launch.await_args.kwargs
    assert "args" not in options
    assert "ignore_default_args" not in options
    assert "navigator.webdriver" not in str(case.log.call_args_list)
def test_edge_http1_transport_is_explicit_and_preserves_proxy_tls(edge_launch_case, monkeypatch) -> None:
    case = edge_launch_case
    monkeypatch.setenv("CHECKIN_EDGE_HTTP1", "1")

    async def scenario():
        browser, _ = await case.module.launch_camoufox(proxy="http://proxy.invalid:8080", log=case.log)
        await browser.close()

    asyncio.run(scenario())
    options = case.chromium.launch.await_args.kwargs
    assert options["args"] == ["--disable-http2", "--disable-blink-features=AutomationControlled"]
    assert options["proxy"] == {"server": "http://proxy.invalid:8080"}
    assert options["ignore_default_args"] == ["--enable-automation"]
    assert "ignore_https_errors" not in options
    assert case.log.call_count == 3


def test_native_edge_hides_automation_marker_unless_disabled(edge_launch_case, monkeypatch, tmp_path):
    from unittest.mock import AsyncMock, Mock
    from config import paths

    case = edge_launch_case
    monkeypatch.setenv("CHECKIN_EDGE_NATIVE", "1")
    monkeypatch.setattr(case.module, "_edge_executable_path", lambda: "C:/Local Edge/msedge.exe")
    monkeypatch.setattr(paths, "CACHE_DIR", tmp_path)
    profile = SimpleNamespace(name=str(tmp_path / "isolated-profile"), cleanup=Mock())
    monkeypatch.setattr(case.module.tempfile, "TemporaryDirectory", Mock(return_value=profile))
    process = SimpleNamespace(returncode=0, wait=AsyncMock(return_value=0), terminate=Mock(), kill=Mock())
    spawn = AsyncMock(return_value=process)
    monkeypatch.setattr(case.module.asyncio, "create_subprocess_exec", spawn)
    response = Mock()
    response.__enter__ = Mock(return_value=SimpleNamespace(status=200))
    response.__exit__ = Mock(return_value=False)
    opener = SimpleNamespace(open=Mock(return_value=response))
    monkeypatch.setattr(case.module.urllib.request, "build_opener", Mock(return_value=opener))
    case.chromium.connect_over_cdp = AsyncMock(return_value=case.raw_browser)
    case.raw_browser.new_browser_cdp_session = AsyncMock(
        return_value=SimpleNamespace(send=AsyncMock(), detach=AsyncMock()),
    )

    async def scenario():
        browser, _ = await case.module.launch_camoufox(headless=False, log=case.log)
        await browser.close()

    asyncio.run(scenario())
    assert "--disable-blink-features=AutomationControlled" in spawn.await_args.args

    monkeypatch.setenv("CHECKIN_EDGE_AUTOMATION", "off")
    asyncio.run(scenario())
    assert "--disable-blink-features=AutomationControlled" not in spawn.await_args.args
def test_native_edge_uses_isolated_profile_and_local_cdp_not_driver_launch(edge_launch_case, monkeypatch, tmp_path):
    from unittest.mock import AsyncMock, Mock
    from config import paths

    case = edge_launch_case
    monkeypatch.setenv("CHECKIN_EDGE_NATIVE", "1")
    monkeypatch.setenv("CHECKIN_EDGE_HTTP1", "1")
    monkeypatch.setattr(case.module, "_edge_executable_path", lambda: "C:/Local Edge/msedge.exe")
    monkeypatch.setattr(paths, "CACHE_DIR", tmp_path)
    profile = SimpleNamespace(name=str(tmp_path / "isolated-profile"), cleanup=Mock())
    monkeypatch.setattr(case.module.tempfile, "TemporaryDirectory", Mock(return_value=profile))
    # Windows Edge 启动器成功退出后，实际浏览器仍能在端口就绪。
    process = SimpleNamespace(returncode=0, wait=AsyncMock(return_value=0), terminate=Mock(), kill=Mock())
    spawn = AsyncMock(return_value=process)
    monkeypatch.setattr(case.module.asyncio, "create_subprocess_exec", spawn)
    response = Mock()
    response.__enter__ = Mock(return_value=SimpleNamespace(status=200))
    response.__exit__ = Mock(return_value=False)
    opener = SimpleNamespace(open=Mock(return_value=response))
    monkeypatch.setattr(case.module.urllib.request, "build_opener", Mock(return_value=opener))
    case.chromium.connect_over_cdp = AsyncMock(return_value=case.raw_browser)
    cdp = SimpleNamespace(send=AsyncMock(), detach=AsyncMock())
    case.raw_browser.new_browser_cdp_session = AsyncMock(return_value=cdp)

    async def scenario():
        browser, context = await case.module.launch_camoufox(
            headless=False, proxy="http://proxy.invalid:8080", locale="zh-CN", log=case.log,
        )
        assert context is case.context
        await browser.close()
        await browser.close()

    asyncio.run(scenario())
    case.chromium.launch.assert_not_called()
    case.raw_browser.new_context.assert_not_called()
    endpoint = case.chromium.connect_over_cdp.await_args.args[0]
    assert endpoint.startswith("http://127.0.0.1:")
    args = spawn.await_args.args
    assert "--user-data-dir=" + profile.name in args
    assert "--proxy-server=http://proxy.invalid:8080" in args
    assert "--disable-http2" in args
    assert "--remote-debugging-address=127.0.0.1" in args
    assert ("--edge-skip-compat-layer-relaunch" in args) is (case.module.sys.platform == "win32")
    assert "--disable-blink-features=AutomationControlled" in args
    assert not any("enable-automation" in arg for arg in args)
    cdp.send.assert_awaited_once_with("Browser.close")
    profile.cleanup.assert_called_once()
    case.manager.__aexit__.assert_awaited_once()


@pytest.mark.parametrize("headless,path,error", [
    (True, "C:/edge.exe", ValueError),
    (False, None, FileNotFoundError),
])
def test_native_edge_rejects_unavailable_mode_without_starting_driver(
    edge_launch_case, monkeypatch, headless, path, error,
):
    case = edge_launch_case
    monkeypatch.setenv("CHECKIN_EDGE_NATIVE", "1")
    monkeypatch.setattr(case.module, "_edge_executable_path", lambda: path)
    with pytest.raises(error):
        asyncio.run(case.module.launch_camoufox(headless=headless))
    case.manager.start.assert_not_called()
    case.chromium.launch.assert_not_called()


def test_local_headful_edge_defaults_to_native_mode_with_proxy_compatibility(edge_launch_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = edge_launch_case
    monkeypatch.delenv("CHECKIN_EDGE_NATIVE", raising=False)
    monkeypatch.setattr(case.module.sys, "platform", "win32")
    monkeypatch.setattr(case.module, "_edge_executable_path", lambda: "C:/edge.exe")

    async def native(_playwright, browser, **kwargs):
        browser._browser = case.raw_browser
        assert kwargs["http1"] is True
        assert kwargs["proxy"] == {"server": "http://proxy.invalid:8080"}
        return case.context

    helper = AsyncMock(side_effect=native)
    monkeypatch.setattr(case.module, "_native_edge_context", helper)

    async def scenario():
        browser, _ = await case.module.launch_camoufox(headless=False, proxy="http://proxy.invalid:8080")
        await browser.close()

    asyncio.run(scenario())
    helper.assert_awaited_once()
    case.chromium.launch.assert_not_called()


def test_native_edge_rejects_authenticated_proxy_before_creating_profile(edge_launch_case, monkeypatch):
    from unittest.mock import Mock

    case = edge_launch_case
    profile = Mock()
    monkeypatch.setattr(case.module.tempfile, "TemporaryDirectory", profile)
    browser = case.module._EdgeBrowser(case.manager)
    with pytest.raises(ValueError, match="不会忽略代理认证"):
        asyncio.run(case.module._native_edge_context(
            object(), browser, path="C:/edge.exe", proxy={"server": "http://proxy.invalid", "username": "test"},
            locale="zh-CN", timeout=1000, http1=False,
        ))
    profile.assert_not_called()


def test_edge_explicit_executable_is_used_without_channel(edge_launch_case, monkeypatch) -> None:
    case = edge_launch_case
    monkeypatch.setattr(case.module, "_edge_executable_path", lambda: "C:/Custom Edge/msedge.exe")

    async def scenario():
        browser, _ = await case.module.launch_camoufox(proxy=None, timeout=120000)
        await BrowserResources(browser=browser).close()

    asyncio.run(scenario())
    case.chromium.launch.assert_awaited_once_with(
        executable_path="C:/Custom Edge/msedge.exe", headless=True, timeout=120000,
        args=["--disable-blink-features=AutomationControlled"],
        ignore_default_args=["--enable-automation"],
    )
    case.manager.__aexit__.assert_awaited_once()


@pytest.mark.parametrize("stage", ["start", "launch", "context"])
@pytest.mark.parametrize("cancelled", [False, True])
def test_edge_startup_failure_always_exits_manager(edge_launch_case, stage, cancelled) -> None:
    case = edge_launch_case
    failure = asyncio.CancelledError() if cancelled else RuntimeError("mock startup failure")
    operation = {
        "start": case.manager.start, "launch": case.chromium.launch,
        "context": case.raw_browser.new_context,
    }[stage]
    operation.side_effect = failure
    with pytest.raises(type(failure)) as caught:
        asyncio.run(case.module.launch_camoufox())
    assert caught.value is failure
    case.manager.__aexit__.assert_awaited_once_with(None, None, None)
    if stage == "context":
        case.raw_browser.close.assert_awaited_once()
    else:
        case.raw_browser.close.assert_not_awaited()


@pytest.mark.parametrize("failure", [RuntimeError("mock close failure"), asyncio.CancelledError()])
def test_edge_close_failure_still_exits_manager(edge_launch_case, failure) -> None:
    case = edge_launch_case
    case.raw_browser.close.side_effect = failure

    async def scenario():
        browser, _ = await case.module.launch_camoufox()
        with pytest.raises(type(failure)):
            await browser.close()
        await browser.close()

    asyncio.run(scenario())
    case.raw_browser.close.assert_awaited_once()
    case.manager.__aexit__.assert_awaited_once()


def test_edge_close_timeout_still_exits_manager(edge_launch_case, monkeypatch) -> None:
    case = edge_launch_case
    monkeypatch.setattr(runtime_loop, "BROWSER_CLOSE_TIMEOUT_SECONDS", 0.01)

    async def hang():
        await asyncio.Future()

    case.raw_browser.close.side_effect = hang

    async def scenario():
        browser, _ = await case.module.launch_camoufox()
        await runtime_loop.safe_close_browser(browser)

    asyncio.run(scenario())
    case.manager.__aexit__.assert_awaited_once()


def test_edge_close_cancellation_can_finish_manager_later(edge_launch_case) -> None:
    case = edge_launch_case
    release = asyncio.Event()

    async def wait_for_release(*_args):
        await release.wait()

    case.manager.__aexit__.side_effect = wait_for_release

    async def scenario():
        browser, _ = await case.module.launch_camoufox()
        pending = asyncio.create_task(browser.close())
        await asyncio.sleep(0)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        release.set()
        await browser.close()

    asyncio.run(scenario())
    case.manager.__aexit__.assert_awaited_once()


def test_edge_service_close_preserves_existing_lifecycle(edge_launch_case) -> None:
    from browser.service import BrowserService

    case = edge_launch_case

    async def scenario():
        service = BrowserService(base_url="https://example.invalid", headless=False)
        await service._ensure_started(reason="mock")
        assert service._context is case.context
        assert service.started
        await service.aclose(persist=False)
        await service.aclose(persist=False)
        assert not service.started

    asyncio.run(scenario())
    case.chromium.launch.assert_awaited_once_with(
        channel="msedge", headless=False, timeout=60000,
        args=["--disable-blink-features=AutomationControlled"],
        ignore_default_args=["--enable-automation"],
    )
    case.context.close.assert_awaited_once()
    case.raw_browser.close.assert_awaited_once()
    case.manager.__aexit__.assert_awaited_once()


def test_edge_executable_explicit_path_has_priority(tmp_path, monkeypatch) -> None:
    from browser import bypass

    executable = tmp_path / "Custom Edge" / "msedge.exe"
    executable.parent.mkdir()
    executable.touch()
    monkeypatch.setenv("CHECKIN_BROWSER_PATH", str(executable))
    assert bypass._edge_executable_path() == str(executable)


def test_edge_executable_expands_environment_path(tmp_path, monkeypatch) -> None:
    from browser import bypass

    executable = tmp_path / "msedge.exe"
    executable.touch()
    monkeypatch.setenv("EDGE_TEST_ROOT", str(tmp_path))
    variable = "%EDGE_TEST_ROOT%" if os.name == "nt" else "$EDGE_TEST_ROOT"
    monkeypatch.setenv("CHECKIN_BROWSER_PATH", f"{variable}/msedge.exe")
    assert bypass._edge_executable_path() == str(executable)


@pytest.mark.parametrize("kind", ["missing", "directory"])
def test_edge_executable_invalid_explicit_path_is_not_silently_replaced(tmp_path, monkeypatch, kind) -> None:
    from browser import bypass

    monkeypatch.setenv("CHECKIN_BROWSER_PATH", str(tmp_path if kind == "directory" else tmp_path / "missing.exe"))
    with pytest.raises(FileNotFoundError, match="CHECKIN_BROWSER_PATH"):
        bypass._edge_executable_path()


@pytest.mark.parametrize("root_name", ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"])
def test_edge_executable_windows_common_locations(tmp_path, monkeypatch, root_name) -> None:
    from browser import bypass

    monkeypatch.setattr(bypass.sys, "platform", "win32")
    monkeypatch.delenv("CHECKIN_BROWSER_PATH", raising=False)
    for name in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        monkeypatch.setenv(name, str(tmp_path / name))
    executable = tmp_path / root_name / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    executable.parent.mkdir(parents=True)
    executable.touch()
    assert bypass._edge_executable_path() == str(executable)


def test_edge_executable_missing_uses_msedge_channel(tmp_path, monkeypatch) -> None:
    from browser import bypass

    monkeypatch.setattr(bypass.sys, "platform", "win32")
    monkeypatch.delenv("CHECKIN_BROWSER_PATH", raising=False)
    for name in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        monkeypatch.setenv(name, str(tmp_path / name))
    assert bypass._edge_executable_path() is None


@pytest.mark.parametrize("selected", [None, "", "camoufox", " CAMOUFOX "])
def test_browser_default_and_explicit_camoufox_are_unchanged(camoufox_launch_case, monkeypatch, selected) -> None:
    case = camoufox_launch_case
    if selected is not None:
        monkeypatch.setenv("CHECKIN_BROWSER", selected)
    monkeypatch.setenv("CHECKIN_BROWSER_PATH", "ignored-edge-path.exe")
    result = asyncio.run(case.module.launch_camoufox(geoip=False))
    assert result == (case.browser, case.context)
    options = dict(case.attempts[0][0])
    screen = options.pop("screen", None)
    assert options == {
        "headless": True, "humanize": False, "geoip": False, "locale": "en-US",
        "timeout": 30000, "os": "macos", "config": {"forceScopeAccess": True}, "addons": [],
        "disable_coop": True, "block_webrtc": True,
    }
    assert screen is not None
    assert (screen.min_width, screen.min_height, screen.max_width, screen.max_height) == (
        1280, 800, 1920, 1200,
    )
    case.context.add_init_script.assert_awaited_once()


@pytest.mark.parametrize("stage", ["humanize", "init_script"])
def test_camoufox_post_start_failure_closes_browser_and_manager(camoufox_launch_case, monkeypatch, stage) -> None:
    case = camoufox_launch_case
    failure = RuntimeError(stage)
    if stage == "humanize":
        monkeypatch.setattr(case.module, "set_cf_humanize", lambda *_args: (_ for _ in ()).throw(failure))
    else:
        case.context.add_init_script.side_effect = failure
    with pytest.raises(RuntimeError, match=stage):
        asyncio.run(case.module.launch_camoufox(geoip=False))
    case.browser.close.assert_awaited_once()
    case.attempts[0][1].__aexit__.assert_awaited_once()


def test_browser_unknown_selection_fails_before_launch(camoufox_launch_case, monkeypatch) -> None:
    case = camoufox_launch_case
    monkeypatch.setenv("CHECKIN_BROWSER", "chrome")
    with pytest.raises(ValueError, match="CHECKIN_BROWSER"):
        asyncio.run(case.module.launch_camoufox())
    assert case.attempts == []


def test_edge_extra_camoufox_options_fail_before_start(edge_launch_case) -> None:
    case = edge_launch_case
    with pytest.raises(ValueError, match="Camoufox"):
        asyncio.run(case.module.launch_camoufox(config={"forceScopeAccess": True}))
    case.create.assert_not_called()


class InvalidIP(Exception):
    """与 Camoufox 的异常名称/消息一致，单测无需访问任何 IP 查询站点。"""


def test_camoufox_geoip_failure_retries_without_dropping_proxy(camoufox_launch_case) -> None:
    case = camoufox_launch_case
    failure = InvalidIP("Failed to get IP address: proxy authentication failed")
    case.failures.append(failure)
    result = asyncio.run(case.module.launch_camoufox(
        headless=True, proxy="http://test-user:test-password@proxy.invalid:8080", log=case.log,
    ))
    assert result == (case.browser, case.context)
    assert len(case.attempts) == 2
    first, manager = case.attempts[0]
    second, _ = case.attempts[1]
    assert first["geoip"] is True and second["geoip"] is False
    assert second["block_webrtc"] is True
    assert second["proxy"] == first["proxy"] == {
        "server": "http://proxy.invalid:8080", "username": "test-user", "password": "test-password",
    }
    for key in ("headless", "humanize", "locale", "timeout", "os", "config"):
        assert second[key] == first[key]
    manager.__aexit__.assert_awaited_once()
    case.log.assert_called_once()
    assert "test-password" not in str(case.log.call_args)
    assert "test-user" not in str(case.log.call_args)
    case.context.add_init_script.assert_awaited_once()


@pytest.mark.parametrize("humanize", [True, False, 1.5])
def test_camoufox_global_humanize_is_always_off(camoufox_launch_case, humanize) -> None:
    """全局拟人轨迹会把普通点击前的定位扩展成长轨迹：启动层始终关闭，偏好只记在 context。"""
    from browser import turnstile

    case = camoufox_launch_case
    case.failures.append(InvalidIP("Failed to get IP address: lookup blocked"))
    asyncio.run(case.module.launch_camoufox(
        headless=True, humanize=humanize, log=case.log,
        config={"humanize": True, "humanize:maxTime": 9.0, "forceScopeAccess": True},
    ))
    assert len(case.attempts) == 2
    for options, _ in case.attempts:
        assert options["humanize"] is False
        assert not any(str(key).startswith("humanize") for key in options["config"])
        assert options["config"]["forceScopeAccess"] is True
    assert turnstile.cf_humanize_enabled(SimpleNamespace(context=case.context)) is bool(humanize)


def test_camoufox_filters_properties_unsupported_by_runtime(monkeypatch) -> None:
    """浏览器包属性落后于 Python 指纹库时，启动配置应丢弃未知字段。"""
    from browser import bypass
    from camoufox import utils as camoufox_utils

    monkeypatch.setattr(bypass, "_CAMOUFOX_COMPATIBILITY_PATCHED", False)
    monkeypatch.setattr(camoufox_utils, "_load_properties", lambda path=None: {"supported"})
    monkeypatch.setattr(
        camoufox_utils,
        "from_browserforge",
        lambda _fingerprint, _ff_version=None: {"supported": 1, "unsupported": 2},
    )
    validated = []

    def validate(config, path=None):
        validated.append(dict(config))
        if set(config) - {"supported"}:
            raise ValueError("unknown user property")

    monkeypatch.setattr(camoufox_utils, "validate_config", validate)
    bypass._patch_camoufox_fingerprint_compatibility()
    generated = camoufox_utils.from_browserforge(None)
    assert generated == {"supported": 1}
    camoufox_utils.validate_config(generated)
    assert camoufox_utils.validate_config is validate
    config = {"supported": 1, "unsupported": 2}
    with pytest.raises(ValueError, match="unknown user property"):
        camoufox_utils.validate_config(config)
    assert config == {"supported": 1, "unsupported": 2}
    assert validated == [{"supported": 1}, {"supported": 1, "unsupported": 2}]


def test_cf_humanize_preference_is_absent_by_default() -> None:
    from browser import turnstile

    assert turnstile.cf_humanize_enabled(SimpleNamespace()) is False
    assert turnstile.cf_humanize_enabled(SimpleNamespace(context=object())) is False


def test_camoufox_fallback_does_not_reuse_mutated_fingerprint(camoufox_launch_case, monkeypatch) -> None:
    case = camoufox_launch_case
    create = case.module.AsyncCamoufox
    seen = []

    def mutate_config(**options):
        seen.append(dict(options["config"]))
        options["config"]["navigator.userAgent"] = "partially-generated"
        return create(**options)

    monkeypatch.setattr(case.module, "AsyncCamoufox", mutate_config)
    case.failures.append(InvalidIP("Failed to get IP address"))
    original = {"forceScopeAccess": True}
    asyncio.run(case.module.launch_camoufox(config=original, log=case.log))
    assert seen == [{"forceScopeAccess": True}, {"forceScopeAccess": True}]
    assert original == {"forceScopeAccess": True}


def test_camoufox_success_does_not_disable_geoip(camoufox_launch_case) -> None:
    case = camoufox_launch_case
    asyncio.run(case.module.launch_camoufox(log=case.log))
    assert len(case.attempts) == 1
    assert case.attempts[0][0]["geoip"] is True
    case.attempts[0][1].__aexit__.assert_not_awaited()
    case.log.assert_not_called()


@pytest.mark.parametrize(("failure", "geoip"), [
    (InvalidIP("Invalid IP address: invalid"), True),
    (RuntimeError("Failed to get IP address"), True),
    (InvalidIP("Failed to get IP address"), False),
    (InvalidIP("Failed to get IP address"), "203.0.113.1"),
    (FileNotFoundError("browser missing"), True),
])
def test_camoufox_non_optional_errors_are_not_retried(camoufox_launch_case, failure, geoip) -> None:
    case = camoufox_launch_case
    case.failures.append(failure)
    with pytest.raises(type(failure)) as caught:
        asyncio.run(case.module.launch_camoufox(geoip=geoip, log=case.log))
    assert caught.value is failure
    assert len(case.attempts) == 1
    case.attempts[0][1].__aexit__.assert_awaited_once()
    case.log.assert_not_called()


def test_camoufox_geoip_fallback_is_bounded_and_cleans_both_failures(camoufox_launch_case) -> None:
    case = camoufox_launch_case
    final_error = RuntimeError("browser launch failed")
    case.failures.extend([InvalidIP("Failed to get IP address"), final_error])
    with pytest.raises(RuntimeError) as caught:
        asyncio.run(case.module.launch_camoufox(log=case.log))
    assert caught.value is final_error
    assert len(case.attempts) == 2
    for _, manager in case.attempts:
        manager.__aexit__.assert_awaited_once()


def test_camoufox_cancellation_is_cleaned_up_not_retried(camoufox_launch_case) -> None:
    case = camoufox_launch_case
    case.failures.append(asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(case.module.launch_camoufox(log=case.log))
    assert len(case.attempts) == 1
    case.attempts[0][1].__aexit__.assert_awaited_once()
    case.log.assert_not_called()


@pytest.mark.parametrize(("error", "reason", "fetch_hint"), [
    (InvalidIP("Failed to get IP address"), "network_error", False),
    (TimeoutError("Timeout 120000ms exceeded"), "network_error", False),
    (RuntimeError("Connection closed while reading from the driver"), "network_error", False),
    (FileNotFoundError("camoufox executable missing"), "need_config", True),
    (ValueError("invalid launch argument"), "need_config", False),
])
def test_browser_launch_failure_classification(error, reason, fetch_hint) -> None:
    from browser.service import _launch_error

    outcome = _launch_error(error).to_outcome()
    assert outcome.reason == reason
    assert ("camoufox fetch" in outcome.message) is fetch_hint


@pytest.mark.parametrize(("text", "transport", "driver"), [
    # 出口 IP/代理把连接重置、拒绝、读一半断开：传输层错误，非驱动崩溃。
    ("Page.goto: NS_ERROR_NET_RESET", True, False),
    ("Page.goto: NS_ERROR_CONNECTION_REFUSED", True, False),
    ("Page.goto: NS_ERROR_NET_TIMEOUT", True, False),
    ("Page.goto: NS_ERROR_UNKNOWN_HOST", True, False),
    ("net::ERR_CONNECTION_RESET at https://x.invalid", True, False),
    ("ECONNRESET", True, False),
    # 驱动断开是另一类：既命中驱动词表，就不能再被当成「换代理」的传输层错误。
    ("Connection closed while reading from the driver", False, True),
    ("Target closed", False, True),
    # 正常导航中断/其它错误都不属于这两类。
    ("interrupted by another navigation to \"https://x/\"", False, False),
    ("Execution context was destroyed", False, False),
])
def test_network_transport_error_is_distinct_from_driver_crash(text, transport, driver) -> None:
    """传输层连接失败（NS_ERROR_*/net::ERR_*）必须与驱动崩溃分开归类。

    NS_ERROR_NET_RESET 这类错误驱动还活着，只是这一跳没连通，值得换代理/重试；
    旧实现里它既不被 is_driver_closed_error 认识、也没有别的归类，冒泡到引擎后
    只会显示成一句无从下手的「script 执行异常：NS_ERROR_NET_RESET」。
    """
    assert runtime_loop.is_network_transport_error(text) is transport
    assert runtime_loop.is_driver_closed_error(text) is driver


def test_brief_navigation_error_drops_playwright_call_log() -> None:
    """只保留 Playwright 异常首行的错误码，丢掉多行 Call log。"""
    raw = (
        "Page.goto: NS_ERROR_NET_RESET\n"
        "Call log:\n"
        '  - navigating to "https://k40.example.invalid/check-in", waiting until "commit"\n'
    )
    assert runtime_loop.brief_navigation_error(raw) == "NS_ERROR_NET_RESET"
    # 没有 "Xxx:" 前缀时原样保留首行。
    assert runtime_loop.brief_navigation_error("ECONNRESET\nCall log:\n  - x") == "ECONNRESET"


class _GotoPage:
    """只实现 goto 的假页面：按需抛错或返回，记录被访问的 URL。

    ``fail_times`` 为 None 时按 ``error`` 每次都抛；给整数时只对前 N 次抛错，之后返回
    成功，用来验证传输层错误的退避重试。
    """

    def __init__(self, error: Exception | None = None, fail_times: int | None = None) -> None:
        self._error = error
        self._fail_times = fail_times
        self.urls: list[str] = []

    async def goto(self, url: str, **_kwargs):
        self.urls.append(url)
        if self._error is not None and (self._fail_times is None or len(self.urls) <= self._fail_times):
            raise self._error
        return SimpleNamespace(status=200)


def test_lease_goto_translates_transport_reset_into_retryable_transient(monkeypatch) -> None:
    """NS_ERROR_NET_RESET 退避重试用尽后翻译成可重试 TransientError，不外泄 call log。"""
    import browser.service as service_mod
    from browser.service import GOTO_TRANSPORT_RETRIES, BrowserLease, BrowserService
    from core.errors import TransientError

    async def _instant(_seconds):  # 消除退避延迟，只验证行为
        return None

    monkeypatch.setattr(service_mod.asyncio, "sleep", _instant)
    service = BrowserService(base_url="https://k40.example.invalid")
    lease = BrowserLease(service)
    page = _GotoPage(
        RuntimeError(
            "Page.goto: NS_ERROR_NET_RESET\n"
            "Call log:\n"
            '  - navigating to "https://k40.example.invalid/check-in", waiting until "commit"\n'
        )
    )
    with pytest.raises(TransientError) as caught:
        asyncio.run(lease.goto("/check-in", page=page))
    outcome = caught.value.to_outcome()
    assert outcome.reason == "network_error" and outcome.retryable
    assert "NS_ERROR_NET_RESET" in caught.value.message
    assert "更换代理节点" in caught.value.message
    # 用户可见的结论里绝不能出现 Playwright 的 Call log 堆栈。
    assert "Call log" not in caught.value.message
    # 抛错前确实按配置重试过（首次 + GOTO_TRANSPORT_RETRIES 次）。
    assert len(page.urls) == GOTO_TRANSPORT_RETRIES + 1


def test_lease_goto_retries_transport_reset_then_succeeds(monkeypatch) -> None:
    """瞬时 RST：退避重试后连上就正常返回，不让一次链路抖动毁掉整轮登录/签到。"""
    import browser.service as service_mod
    from browser.service import BrowserLease, BrowserService

    async def _instant(_seconds):
        return None

    monkeypatch.setattr(service_mod.asyncio, "sleep", _instant)
    service = BrowserService(base_url="https://k40.example.invalid")
    lease = BrowserLease(service)
    page = _GotoPage(RuntimeError("Page.goto: NS_ERROR_NET_RESET\nCall log:\n  - x\n"), fail_times=2)
    resp = asyncio.run(lease.goto("/check-in", page=page))
    assert resp is not None and resp.status == 200
    assert len(page.urls) == 3  # 首次失败 + 2 次重试，最后成功


def test_lease_goto_still_swallows_timeout_and_reraises_navigation_interrupt() -> None:
    """既有行为不回归：超时仍返回 None，导航中断等非传输层错误仍原样抛出。"""
    from browser.service import BrowserLease, BrowserService

    service = BrowserService(base_url="https://x.invalid")
    lease = BrowserLease(service)

    class _Timeout(Exception):
        pass

    _Timeout.__name__ = "TimeoutError"
    timeout_page = _GotoPage(_Timeout("Timeout 60000ms exceeded"))
    assert asyncio.run(lease.goto("/", page=timeout_page)) is None

    interrupt_page = _GotoPage(RuntimeError('interrupted by another navigation to "https://x/"'))
    with pytest.raises(RuntimeError, match="interrupted by another navigation"):
        asyncio.run(lease.goto("/", page=interrupt_page))


def test_network_transport_outcome_is_retryable_and_call_log_free() -> None:
    """引擎兜底：冒泡上来的传输层错误归为可重试 network_error，且不含 call log。"""
    from browser.service import is_network_transport_crash, network_transport_outcome

    exc = RuntimeError(
        "Page.goto: NS_ERROR_NET_RESET\nCall log:\n  - navigating to \"https://x/\"\n"
    )
    assert is_network_transport_crash(exc) is True
    # 驱动崩溃优先级更高：混入驱动词时不归到传输层（避免抢走「驱动崩溃」文案）。
    assert is_network_transport_crash(
        RuntimeError("Connection closed while reading from the driver: ECONNRESET")
    ) is False
    outcome = network_transport_outcome(exc).to_outcome()
    assert outcome.reason == "network_error" and outcome.retryable
    assert "Call log" not in outcome.message
    assert "NS_ERROR_NET_RESET" in outcome.message


def test_browser_service_retries_timeouts_and_keeps_typed_errors(monkeypatch) -> None:
    from unittest.mock import AsyncMock

    from browser import bypass
    from browser.service import BrowserService
    from core.errors import TaskError, TransientError, VerificationRequired

    launch = AsyncMock(side_effect=TimeoutError("Timeout 60000ms exceeded"))
    monkeypatch.setattr(bypass, "launch_camoufox", launch)
    service = BrowserService(base_url="https://example.invalid", headless=True)
    with pytest.raises(TransientError):
        asyncio.run(service._ensure_started(reason="test"))
    assert [call.kwargs["timeout"] for call in launch.await_args_list] == [60000, 120000]
    assert all(call.kwargs["log"] == service._emit for call in launch.await_args_list)
    assert not service.started

    original = VerificationRequired("needs verification")
    launch.reset_mock(side_effect=True)
    launch.side_effect = original
    with pytest.raises(TaskError) as caught:
        asyncio.run(service._ensure_started(reason="test"))
    assert caught.value is original
    assert launch.await_count == 1


def test_browser_service_retries_driver_crash_on_launch(monkeypatch) -> None:
    """启动时驱动断连必须重试，不能零重试判成「站点不可达」。

    CI 实测（run #52）：一轮里最先启动浏览器的账号报 "Connection closed while
    reading from the driver"，旧判据只认 Timeout，于是首次失败就直接抛错，
    AnyRouter/AgentRouter 被误杀成站点问题。
    """
    from unittest.mock import AsyncMock

    from browser import bypass, service as service_module
    from browser.service import BrowserService
    from core.errors import TransientError

    monkeypatch.setattr(service_module, "LAUNCH_RETRY_BACKOFF_SECONDS", 0)

    # 第一次驱动断连，第二次成功：必须在同一次 _ensure_started 内恢复。
    launch = AsyncMock(side_effect=[
        RuntimeError("Browser.new_context: Connection closed while reading from the driver"),
        (SimpleNamespace(name="browser"), SimpleNamespace(name="context")),
    ])
    monkeypatch.setattr(bypass, "launch_camoufox", launch)
    messages: list[str] = []
    service = BrowserService(
        base_url="https://example.invalid", headless=True, log=messages.append
    )
    asyncio.run(service._ensure_started(reason="test"))

    assert service.started
    assert [call.kwargs["timeout"] for call in launch.await_args_list] == [60000, 120000]
    assert any("驱动启动时断开" in message for message in messages)

    # 两次都断连时，仍收敛成可重试的 TransientError，且不会无限重试。
    launch.reset_mock(side_effect=True)
    launch.side_effect = RuntimeError("Connection closed while reading from the driver")
    service = BrowserService(base_url="https://example.invalid", headless=True)
    with pytest.raises(TransientError):
        asyncio.run(service._ensure_started(reason="test"))
    assert launch.await_count == len(service_module.LAUNCH_TIMEOUTS_MS)
    assert not service.started


def test_driver_patch_never_exposes_a_truncated_bundle(tmp_path, monkeypatch) -> None:
    """补丁写入必须原子：并发启动时读到半截 coreBundle.js 会让驱动进程直接退出。

    旧实现用 Path.write_text 就地改写这个 3.3MB 共享文件（先截断再写）。批量签到
    最多 8 个子进程同时启动浏览器，后启动的进程会加载到被截断的驱动文件，Python
    侧只看到 "Connection closed while reading from the driver" —— 与「缺 location
    崩溃」表现一致，极难区分。
    """
    from browser import driver_patch

    bundle = tmp_path / "coreBundle.js"
    original = "var pad='x'.repeat(5000);\nvar u = pageError.location.url;\n"
    bundle.write_text(original, encoding="utf-8")

    seen: list[str] = []
    real_replace = os.replace

    def _spy_replace(src, dst, *args, **kwargs):
        # 替换前后各看一次目标文件：任何时刻都必须是完整的旧内容或完整的新内容。
        seen.append(bundle.read_text(encoding="utf-8"))
        result = real_replace(src, dst, *args, **kwargs)
        seen.append(bundle.read_text(encoding="utf-8"))
        return result

    monkeypatch.setattr(driver_patch.os, "replace", _spy_replace)
    assert driver_patch.patch_firefox_page_error(bundle) == "patched"

    assert seen, "补丁必须经由 os.replace 原子改名，而不是就地写入"
    assert seen[0] == original, "替换前目标文件必须仍是完整旧内容"
    patched = bundle.read_text(encoding="utf-8")
    assert seen[-1] == patched
    # 任一观察点都不能是截断内容。
    for snapshot in seen:
        assert snapshot in (original, patched)
    assert "pageError.location.url" not in patched
    assert "(pageError.location||{}).url" in patched


def test_driver_patch_is_correct_under_concurrent_processes(tmp_path) -> None:
    """多进程同时打补丁后，文件必须完整且已修补（并发是 CI 的常态）。"""
    from browser import driver_patch

    bundle = tmp_path / "coreBundle.js"
    # 放大文件，让「截断窗口」在无原子替换时足以被并发读者观察到。
    body = "\n".join(f"var v{i} = pageError.location.url;" for i in range(2000))
    bundle.write_text("var pad='y'.repeat(200000);\n" + body + "\n", encoding="utf-8")
    expected = driver_patch._apply(bundle.read_text(encoding="utf-8"))

    script = textwrap.dedent(
        """
        import sys
        from pathlib import Path
        sys.path.insert(0, sys.argv[1])
        from browser.driver_patch import patch_firefox_page_error
        target = Path(sys.argv[2])
        status = patch_firefox_page_error(target)
        # 补完后自检：读到的内容不能是半截（必须不含未修补写法且长度稳定）。
        text = target.read_text(encoding='utf-8')
        print(status, len(text))
        """
    ).strip()
    script_path = tmp_path / "worker.py"
    script_path.write_text(script, encoding="utf-8")

    processes = [
        subprocess.Popen(
            [sys.executable, str(script_path), str(REPO_ROOT), str(bundle)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
        )
        for _ in range(6)
    ]
    outputs = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=120)
        assert process.returncode == 0, stderr
        outputs.append(stdout.strip())

    final = bundle.read_text(encoding="utf-8")
    assert final == expected, "并发补丁后文件必须与单进程结果一致且完整"
    # 每个进程要么自己补成功，要么看到别人已补完；都必须读到完整长度。
    for line in outputs:
        status, length = line.split()
        assert status in ("patched", "already"), line
        assert int(length) == len(expected), line


def test_firefox_driver_page_error_patch_is_correct_and_idempotent(tmp_path) -> None:
    """驱动读 pageError.location.url 会让 Node 进程崩溃，必须改写为安全形式。

    崩溃发生在驱动进程（Python 端只看到 "Connection closed while reading from
    the driver"），且由 Firefox 的 _onUncaughtError 主动触发，与是否注册
    pageerror 监听无关，因此只能补驱动。
    """
    from browser.driver_patch import patch_firefox_page_error

    bundle = tmp_path / "coreBundle.js"
    bundle.write_text(
        "function a(pageError, page){ return {\n"
        "  url: pageError.location.url,\n"
        "  line: pageError.location.lineNumber,\n"
        "  column: pageError.location.columnNumber\n"
        "}; }\n",
        encoding="utf-8",
    )

    assert patch_firefox_page_error(bundle) == "patched"
    patched = bundle.read_text(encoding="utf-8")
    assert "pageError.location.url" not in patched
    assert "(pageError.location||{}).url" in patched

    # 补丁后的表达式必须是合法 JS，且对缺失 location 返回安全默认值。
    node = shutil.which("node")
    if node:
        probe = tmp_path / "probe.js"
        probe.write_text(
            patched + "\nconst r=a({}, null);\n"
            "if(r.url!==''||r.line!==0||r.column!==0) throw new Error('bad defaults');\n"
            "const r2=a({location:{url:'u',lineNumber:7,columnNumber:9}}, null);\n"
            "if(r2.url!=='u'||r2.line!==7||r2.column!==9) throw new Error('bad passthrough');\n"
            "console.log('ok');\n",
            encoding="utf-8",
        )
        completed = subprocess.run(
            [node, str(probe)], capture_output=True, text=True, timeout=60
        )
        assert completed.returncode == 0, completed.stderr
        assert "ok" in completed.stdout

    # 幂等：重复调用不得再改动文件。
    assert patch_firefox_page_error(bundle) == "already"
    assert bundle.read_text(encoding="utf-8") == patched

    # 找不到文件时安静返回，不能影响浏览器启动。
    assert patch_firefox_page_error(tmp_path / "missing.js") == "unavailable"


def test_resource_close_timeouts_do_not_block_business_result(monkeypatch) -> None:
    class HangingPage:
        async def close(self) -> None:
            await asyncio.sleep(60)

    class HangingBrowser:
        async def close(self) -> None:
            await asyncio.sleep(60)

    monkeypatch.setattr(runtime_loop, "PAGE_CLOSE_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(runtime_loop, "BROWSER_CLOSE_TIMEOUT_SECONDS", 0.01)

    async def scenario() -> None:
        resources = BrowserResources(browser=HangingBrowser(), page=HangingPage())
        await resources.close()

    asyncio.run(asyncio.wait_for(scenario(), timeout=1))


def _trusted_linuxdo_capture_probe() -> dict:
    return {
        "authenticated": True, "anonymous": False, "status": 200, "format": "json",
        "same_endpoint": True, "challenged": False,
    }


def test_oauth_capture_auto_finishes_only_with_authenticated_cookie(monkeypatch) -> None:
    from unittest.mock import AsyncMock

    class FakePage:
        url = "https://linux.do"

        async def goto(self, *_args, **_kwargs) -> None:
            return None

        async def title(self) -> str:
            return "Linux.do"

        async def evaluate(self, script):
            assert script == session.oauth_providers.LINUXDO_SESSION_PROBE_SCRIPT
            return _trusted_linuxdo_capture_probe()

        async def close(self) -> None:
            return None

    class FakeContext:
        def __init__(self) -> None:
            self.page = FakePage()

        async def new_page(self):
            return self.page

        async def cookies(self):
            return [{"name": "_t", "value": "token", "domain": ".linux.do", "path": "/"}]

        async def storage_state(self):
            return {"cookies": await self.cookies(), "origins": []}

    class FakeBrowser:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    browser = FakeBrowser()
    context = FakeContext()

    async def launch(**_kwargs):
        return browser, context

    async def wait_forever() -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(session.bypass, "launch_camoufox", launch)
    monkeypatch.setattr(session.bypass, "has_cloudflare_challenge", AsyncMock(return_value=False))

    result = asyncio.run(session.capture_oauth_state("linuxdo", wait_for_close=wait_forever))

    assert result["ok"] is True
    assert state.decode_state(result["state"])["cookies"][0]["name"] == "_t"
    assert browser.closed is True


def test_oauth_capture_rejects_anonymous_provider_cookie(monkeypatch) -> None:
    class FakePage:
        url = "https://linux.do"

        async def goto(self, *_args, **_kwargs) -> None:
            return None

        async def close(self) -> None:
            return None

    class FakeContext:
        async def new_page(self):
            return FakePage()

        async def cookies(self):
            return [{"name": "_forum_session", "value": "anonymous", "domain": ".linux.do"}]

        async def storage_state(self):
            raise AssertionError("匿名状态不应被导出")

    class FakeBrowser:
        async def close(self) -> None:
            return None

    async def launch(**_kwargs):
        return FakeBrowser(), FakeContext()

    async def finish_now() -> None:
        return None

    original_sleep = asyncio.sleep

    async def fast_sleep(_delay: float) -> None:
        await original_sleep(0)

    monkeypatch.setattr(session.bypass, "launch_camoufox", launch)
    monkeypatch.setattr(session.asyncio, "sleep", fast_sleep)

    result = asyncio.run(session.capture_oauth_state("linuxdo", wait_for_close=finish_now))

    assert result["ok"] is False
    assert result["state"] == ""
    assert "尚未获得服务端确认" in result["message"]
    assert "不会覆盖原登录态" in result["message"]


@pytest.fixture
def oauth_capture_case(monkeypatch):
    from unittest.mock import AsyncMock

    cookies = [{"name": "_t", "value": "test-token", "domain": "linux.do", "path": "/"}]
    page = SimpleNamespace(
        url="https://linux.do/", goto=AsyncMock(), title=AsyncMock(return_value="Linux DO"), close=AsyncMock(),
        evaluate=AsyncMock(return_value=_trusted_linuxdo_capture_probe()),
    )
    context = SimpleNamespace(
        new_page=AsyncMock(return_value=page), cookies=AsyncMock(return_value=cookies),
        storage_state=AsyncMock(return_value={"cookies": cookies, "origins": []}), close=AsyncMock(),
    )
    browser = SimpleNamespace(close=AsyncMock())
    launch = AsyncMock(return_value=(browser, context))
    guard = AsyncMock()
    monkeypatch.setattr(session.bypass, "launch_camoufox", launch)
    monkeypatch.setattr(session.popups, "setup_popup_guard", guard)
    monkeypatch.setattr(session.bypass, "has_cloudflare_challenge", AsyncMock(return_value=False))
    return SimpleNamespace(page=page, context=context, browser=browser, launch=launch, guard=guard, messages=[])


def test_oauth_capture_retries_cold_launch_and_reports_loading_stages(oauth_capture_case):
    case = oauth_capture_case
    case.launch.side_effect = [TimeoutError("slow cold launch"), (case.browser, case.context)]
    result = asyncio.run(session.capture_oauth_state(
        "linuxdo", proxy="http://127.0.0.1:7897", log=case.messages.append
    ))
    assert result["ok"] is True
    assert [call.kwargs["timeout"] for call in case.launch.await_args_list] == [60000, 120000]
    assert all(call.kwargs["proxy"] == "http://127.0.0.1:7897" for call in case.launch.await_args_list)
    assert all(call.kwargs["headless"] is False for call in case.launch.await_args_list)
    assert all(callable(call.kwargs["log"]) for call in case.launch.await_args_list)
    case.page.goto.assert_awaited_once_with("https://linux.do", wait_until="commit", timeout=30000)
    case.guard.assert_not_awaited()  # 不关闭 provider 登录/验证弹窗。
    assert any("浏览器已启动" in msg for msg in case.messages)
    assert any("正在打开" in msg for msg in case.messages)
    assert any("人机验证" in msg for msg in case.messages)
    case.context.storage_state.assert_awaited_once()
    case.page.close.assert_awaited_once()
    case.context.close.assert_awaited_once()
    case.browser.close.assert_awaited_once()


def test_oauth_capture_launch_timeout_is_not_reported_as_missing_browser(oauth_capture_case):
    from core.errors import TransientError

    case = oauth_capture_case
    case.launch.side_effect = TimeoutError("slow cold launch")
    with pytest.raises(TransientError) as excinfo:
        asyncio.run(session.capture_oauth_state("linuxdo", log=case.messages.append))
    assert case.launch.await_count == 2
    assert "camoufox fetch" not in excinfo.value.message
    assert excinfo.value.data["stage"] == "browser_launch"


def test_oauth_capture_navigation_failure_does_not_wait_or_export(oauth_capture_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_capture_case
    navigate = AsyncMock(return_value=False)
    finish = AsyncMock()
    monkeypatch.setattr(session, "_safe_goto", navigate)
    with pytest.raises(session.BrowserSessionError, match="无法打开.*代理设置"):
        asyncio.run(session.capture_oauth_state("linuxdo", wait_for_close=finish))
    finish.assert_not_awaited()
    case.context.storage_state.assert_not_awaited()
    case.browser.close.assert_awaited_once()


@pytest.mark.parametrize("error", [TimeoutError("capture timeout"), RuntimeError("capture cancelled")])
def test_oauth_capture_wait_failure_closes_without_export(oauth_capture_case, monkeypatch, error):
    from unittest.mock import AsyncMock

    case = oauth_capture_case
    case.context.cookies.return_value = []
    original_sleep = asyncio.sleep

    async def fast_sleep(_delay):
        await original_sleep(0)

    monkeypatch.setattr(session.asyncio, "sleep", fast_sleep)
    with pytest.raises(type(error)) as excinfo:
        asyncio.run(session.capture_oauth_state("linuxdo", wait_for_close=AsyncMock(side_effect=error)))
    assert excinfo.value is error
    case.context.storage_state.assert_not_awaited()
    case.page.close.assert_awaited_once()
    case.context.close.assert_awaited_once()
    case.browser.close.assert_awaited_once()


@pytest.mark.parametrize("probe,expected", [
    ({"authenticated": False, "anonymous": True, "status": 404, "format": "empty",
      "same_endpoint": True, "challenged": False}, "anonymous"),
    ({"authenticated": False, "status": 0, "format": "network_error"}, "network_error"),
    ({**_trusted_linuxdo_capture_probe(), "challenged": True}, "challenge"),
    ({**_trusted_linuxdo_capture_probe(), "status": 429}, "rate_limited"),
    ({**_trusted_linuxdo_capture_probe(), "status": 503}, "server_error"),
    ({**_trusted_linuxdo_capture_probe(), "status": "200"}, "unexpected_response"),
    ({**_trusted_linuxdo_capture_probe(), "status": True}, "unexpected_response"),
    ({**_trusted_linuxdo_capture_probe(), "authenticated": 1}, "unexpected_response"),
    ({**_trusted_linuxdo_capture_probe(), "same_endpoint": False}, "unexpected_response"),
    ({**_trusted_linuxdo_capture_probe(), "same_endpoint": None}, "unexpected_response"),
    ({**_trusted_linuxdo_capture_probe(), "challenged": None}, "unexpected_response"),
    ({**_trusted_linuxdo_capture_probe(), "format": "html"}, "unexpected_response"),
    ({"authenticated": True}, "unexpected_response"),
    (None, "unexpected_response"),
])
def test_linuxdo_capture_unconfirmed_cookie_never_exports(oauth_capture_case, probe, expected):
    case = oauth_capture_case
    case.page.evaluate.return_value = probe
    original_snapshot = json.loads(json.dumps(case.context.storage_state.return_value))

    result = asyncio.run(session.capture_oauth_state(
        "linuxdo", log=case.messages.append, wait_for_close=lambda: None,
    ))

    assert result["ok"] is False
    assert result["state"] == ""
    assert "尚未获得服务端确认" in result["message"]
    assert "不会覆盖原登录态" in result["message"]
    assert any(f"（{expected}）" in message for message in case.messages)
    case.page.evaluate.assert_awaited_once_with(session.oauth_providers.LINUXDO_SESSION_PROBE_SCRIPT)
    case.context.storage_state.assert_not_awaited()
    assert case.context.storage_state.return_value == original_snapshot
    case.page.close.assert_awaited_once()
    case.context.close.assert_awaited_once()
    case.browser.close.assert_awaited_once()


@pytest.mark.parametrize("url", [
    "http://linux.do/", "https://connect.linux.do/", "https://linux.do.evil.invalid/",
    "https://github.com/", "https://linux.do:444/", "https://user@linux.do/", "about:blank",
])
def test_linuxdo_capture_probe_requires_exact_forum_origin(oauth_capture_case, url):
    case = oauth_capture_case
    case.page.url = url
    assert asyncio.run(session._linuxdo_capture_confirmation(case.page)) == "wrong_origin"
    case.page.evaluate.assert_not_awaited()


@pytest.mark.parametrize("url", ["https://linux.do/latest", "https://linux.do:443/"])
def test_linuxdo_capture_probe_accepts_forum_origin(oauth_capture_case, url):
    case = oauth_capture_case
    case.page.url = url
    assert asyncio.run(session._linuxdo_capture_confirmation(case.page)) == "authenticated"
    case.page.evaluate.assert_awaited_once_with(session.oauth_providers.LINUXDO_SESSION_PROBE_SCRIPT)


@pytest.mark.parametrize("stage", ["before_probe", "after_probe"])
def test_linuxdo_capture_checks_current_challenge_before_and_after_probe(oauth_capture_case, monkeypatch, stage):
    from unittest.mock import AsyncMock

    case = oauth_capture_case
    challenge = AsyncMock(side_effect=[True] if stage == "before_probe" else [False, True])
    monkeypatch.setattr(session.bypass, "has_cloudflare_challenge", challenge)
    result = asyncio.run(session.capture_oauth_state("linuxdo", wait_for_close=lambda: None))
    assert result["ok"] is False
    assert result["state"] == ""
    case.context.storage_state.assert_not_awaited()
    assert case.page.evaluate.await_count == (0 if stage == "before_probe" else 1)


@pytest.mark.parametrize("url,title,expected", [
    ("https://github.com/", "GitHub", "wrong_origin"),
    ("https://linux.do/sessions/two-factor", "Linux DO", "challenge"),
    ("https://linux.do/session/2fa", "Linux DO", "challenge"),
    ("https://linux.do/u/synthetic-user/preferences/second-factor", "Linux DO", "challenge"),
    ("https://linux.do/", "Just a moment...", "challenge"),
])
def test_linuxdo_capture_rejects_page_changed_during_probe(oauth_capture_case, url, title, expected):
    case = oauth_capture_case

    async def navigate_during_probe(_script):
        case.page.url = url
        case.page.title.return_value = title
        return _trusted_linuxdo_capture_probe()

    case.page.evaluate.side_effect = navigate_during_probe
    assert asyncio.run(session._linuxdo_capture_confirmation(case.page)) == expected
    case.context.storage_state.assert_not_awaited()


@pytest.mark.parametrize("path", ["/session/2fa", "/u/synthetic-user/preferences/second-factor"])
def test_linuxdo_capture_rejects_discourse_two_factor_pages(oauth_capture_case, path):
    case = oauth_capture_case
    case.page.url = "https://linux.do" + path
    result = asyncio.run(session.capture_oauth_state("linuxdo", wait_for_close=lambda: None))
    assert result["ok"] is False
    assert result["state"] == ""
    case.page.evaluate.assert_not_awaited()
    case.context.storage_state.assert_not_awaited()


def test_linuxdo_capture_discussion_of_second_factor_is_not_a_challenge(oauth_capture_case):
    case = oauth_capture_case
    case.page.url = "https://linux.do/t/second-factor/123"
    case.page.title.return_value = "How to configure second-factor"
    result = asyncio.run(session.capture_oauth_state("linuxdo", wait_for_close=lambda: None))
    assert result["ok"] is True
    case.page.evaluate.assert_awaited_once()


def test_linuxdo_capture_probe_timeout_and_navigation_error_are_safe(oauth_capture_case):
    case = oauth_capture_case
    cancelled = []

    async def hanging_probe(_script):
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.append(True)

    case.page.evaluate.side_effect = hanging_probe
    reason = asyncio.run(session._linuxdo_capture_confirmation(case.page, timeout=0.01))
    assert reason == "timeout"
    assert cancelled == [True]
    case.page.evaluate.side_effect = RuntimeError("synthetic-navigation-token-secret")
    assert asyncio.run(session._linuxdo_capture_confirmation(case.page)) == "network_error"


def test_linuxdo_capture_waits_for_server_then_exports_current_snapshot(oauth_capture_case, monkeypatch):
    case = oauth_capture_case
    probe_times = []
    clock = [0.0]
    sleep_delays = []
    original_sleep = asyncio.sleep
    old_snapshot = case.context.storage_state.return_value
    confirmed_snapshot = {
        "cookies": [{"name": "_t", "value": "confirmed-session", "domain": "linux.do", "path": "/"}],
        "origins": [],
    }

    async def probe(_script):
        probe_times.append(clock[0])
        case.page.close.assert_not_awaited()
        case.browser.close.assert_not_awaited()
        case.context.storage_state.assert_not_awaited()
        if len(probe_times) == 1:
            return {"authenticated": False, "anonymous": True, "status": 404, "format": "empty",
                    "same_endpoint": True, "challenged": False}
        case.context.cookies.return_value = confirmed_snapshot["cookies"]
        case.context.storage_state.return_value = confirmed_snapshot
        return _trusted_linuxdo_capture_probe()

    async def fast_sleep(delay):
        sleep_delays.append(delay)
        clock[0] += delay
        await original_sleep(0)

    async def keep_open():
        await asyncio.Event().wait()

    case.page.evaluate.side_effect = probe
    monkeypatch.setattr(session, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(session.asyncio, "sleep", fast_sleep)
    result = asyncio.run(session.capture_oauth_state(
        "linuxdo", log=case.messages.append, wait_for_close=keep_open,
    ))

    assert result["ok"] is True
    assert "服务端确认" in result["message"]
    assert state.decode_state(result["state"]) == confirmed_snapshot
    assert old_snapshot["cookies"][0]["value"] == "test-token"
    assert len(probe_times) == 2
    assert probe_times[1] - probe_times[0] >= 2
    assert sleep_delays
    assert any("Cookie 已出现，等待服务端确认" in message for message in case.messages)
    assert any("会话已获服务端确认，正在导出" in message for message in case.messages)
    case.context.storage_state.assert_awaited_once()
    case.browser.close.assert_awaited_once()


@pytest.mark.parametrize("confirmed", [False, True])
def test_linuxdo_capture_finish_during_probe_requires_server_confirmation(oauth_capture_case, confirmed):
    case = oauth_capture_case

    async def scenario():
        finish = asyncio.Event()
        finish_observed = asyncio.Event()

        async def finish_capture():
            await finish.wait()
            finish_observed.set()

        async def probe(_script):
            case.browser.close.assert_not_awaited()
            finish.set()
            await finish_observed.wait()
            return {**_trusted_linuxdo_capture_probe(), "authenticated": confirmed}

        case.page.evaluate.side_effect = probe
        return await session.capture_oauth_state("linuxdo", wait_for_close=finish_capture)

    result = asyncio.run(scenario())
    assert result["ok"] is confirmed
    assert bool(result["state"]) is confirmed
    assert case.context.storage_state.await_count == int(confirmed)
    case.page.evaluate.assert_awaited_once()
    case.browser.close.assert_awaited_once()


def test_linuxdo_capture_sync_finish_can_confirm(oauth_capture_case):
    case = oauth_capture_case
    result = asyncio.run(session.capture_oauth_state("linuxdo", wait_for_close=lambda: None))
    assert result["ok"] is True
    case.page.evaluate.assert_awaited_once_with(session.oauth_providers.LINUXDO_SESSION_PROBE_SCRIPT)
    case.context.storage_state.assert_awaited_once()


@pytest.mark.parametrize("during", ["probe", "snapshot"])
def test_linuxdo_capture_deleted_cookie_never_reports_success(oauth_capture_case, during):
    case = oauth_capture_case

    async def probe(_script):
        if during == "probe":
            case.context.cookies.return_value = []
        else:
            case.context.storage_state.return_value = {"cookies": [], "origins": []}
        return _trusted_linuxdo_capture_probe()

    case.page.evaluate.side_effect = probe
    result = asyncio.run(session.capture_oauth_state(
        "linuxdo", log=case.messages.append, wait_for_close=lambda: None,
    ))
    assert result["ok"] is False
    assert result["state"] == ""
    assert "不会覆盖原登录态" in result["message"]
    assert not any("捕获成功" in message for message in case.messages)
    assert case.context.storage_state.await_count == int(during == "snapshot")


def test_linuxdo_capture_diagnostics_never_include_untrusted_probe_fields(oauth_capture_case):
    case = oauth_capture_case
    case.page.evaluate.return_value = {
        "authenticated": False, "status": 200, "format": "synthetic-format-secret",
        "body": "synthetic-body-secret", "token": "synthetic-token-secret", "user_id": 99999999,
        "reason": "synthetic-reason-secret",
    }
    result = asyncio.run(session.capture_oauth_state(
        "linuxdo", log=case.messages.append, wait_for_close=lambda: None,
    ))
    diagnostics = json.dumps([result, case.messages], ensure_ascii=False)
    assert "synthetic-" not in diagnostics
    assert "99999999" not in diagnostics
    assert "unexpected_response" in diagnostics
    case.context.storage_state.assert_not_awaited()


def test_linuxdo_capture_cancellation_releases_resources(oauth_capture_case):
    case = oauth_capture_case
    probe_cancelled = []

    async def scenario():
        started = asyncio.Event()

        async def probe(_script):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                probe_cancelled.append(True)

        async def keep_open():
            await asyncio.Event().wait()

        case.page.evaluate.side_effect = probe
        capture = asyncio.create_task(session.capture_oauth_state("linuxdo", wait_for_close=keep_open))
        await started.wait()
        capture.cancel()
        with pytest.raises(asyncio.CancelledError):
            await capture

    asyncio.run(scenario())
    assert probe_cancelled == [True]
    case.context.storage_state.assert_not_awaited()
    case.page.close.assert_awaited_once()
    case.context.close.assert_awaited_once()
    case.browser.close.assert_awaited_once()


def _via_github_shared_state() -> str:
    """共享快照里同时存在 GitHub 身份与一条过期的论坛 Cookie。"""
    return state.encode_state({
        "cookies": [
            {"name": "user_session", "value": "gh-session", "domain": ".github.com", "path": "/"},
            {"name": "_t", "value": "stale-forum-cookie", "domain": ".linux.do", "path": "/"},
        ],
        "origins": [],
    })


@pytest.fixture
def linuxdo_via_github_case(monkeypatch):
    from unittest.mock import AsyncMock

    forum_cookies = [{"name": "_t", "value": "fresh-forum-token", "domain": "linux.do", "path": "/"}]
    page = SimpleNamespace(
        url="https://linux.do/login", title=AsyncMock(return_value="Linux DO"), close=AsyncMock(),
        evaluate=AsyncMock(return_value=_trusted_linuxdo_capture_probe()),
    )
    entry = SimpleNamespace(click=AsyncMock())
    page.wait_for_selector = AsyncMock(return_value=entry)
    page.query_selector = AsyncMock(return_value=None)
    context = SimpleNamespace(
        new_page=AsyncMock(return_value=page), cookies=AsyncMock(return_value=forum_cookies),
        storage_state=AsyncMock(return_value={"cookies": forum_cookies, "origins": []}),
        add_cookies=AsyncMock(), close=AsyncMock(),
    )
    browser = SimpleNamespace(close=AsyncMock())
    launch = AsyncMock(return_value=(browser, context))
    monkeypatch.setattr(session.bypass, "launch_camoufox", launch)
    monkeypatch.setattr(session.bypass, "solve_cloudflare", AsyncMock(return_value=True))
    monkeypatch.setattr(session.bypass, "has_cloudflare_challenge", AsyncMock(return_value=False))
    monkeypatch.setattr(session, "_safe_goto", AsyncMock(return_value=True))
    monkeypatch.setattr(session.popups, "setup_popup_guard", AsyncMock())
    return SimpleNamespace(
        page=page, context=context, browser=browser, launch=launch, entry=entry, messages=[],
    )


def test_oauth_capture_linuxdo_via_github_installs_only_github_cookies(linuxdo_via_github_case):
    case = linuxdo_via_github_case

    result = asyncio.run(session.capture_oauth_state(
        "linuxdo", log=case.messages.append, github_state=_via_github_shared_state(),
    ))

    assert result["ok"] is True
    installed = case.context.add_cookies.await_args_list[0].args[0]
    assert [cookie["name"] for cookie in installed] == ["user_session"], \
        "共享快照里的论坛身份不能跟着一起装进本次捕获"
    case.entry.click.assert_awaited_once()
    assert any("GitHub" in message for message in case.messages)


def test_oauth_capture_linuxdo_via_github_needs_github_cookie(monkeypatch):
    from unittest.mock import AsyncMock

    launch = AsyncMock()
    monkeypatch.setattr(session.bypass, "launch_camoufox", launch)
    only_forum = state.encode_state({
        "cookies": [{"name": "_t", "value": "forum-only", "domain": ".linux.do", "path": "/"}],
        "origins": [],
    })

    with pytest.raises(session.BrowserSessionError, match="不含 GitHub 认证 Cookie"):
        asyncio.run(session.capture_oauth_state("linuxdo", github_state=only_forum))
    launch.assert_not_awaited()


def test_oauth_capture_linuxdo_via_github_reports_missing_entry(linuxdo_via_github_case):
    from unittest.mock import AsyncMock

    case = linuxdo_via_github_case
    case.page.wait_for_selector = AsyncMock(return_value=None)

    with pytest.raises(session.BrowserSessionError, match="未找到 GitHub 登录入口"):
        asyncio.run(session.capture_oauth_state(
            "linuxdo", github_state=_via_github_shared_state(),
        ))
    case.context.storage_state.assert_not_awaited()


def test_oauth_capture_linuxdo_via_github_reports_expired_github_session(linuxdo_via_github_case):
    from unittest.mock import AsyncMock

    case = linuxdo_via_github_case
    case.context.cookies = AsyncMock(return_value=[])
    case.page.url = "https://github.com/login"

    with pytest.raises(session.BrowserSessionError, match="GitHub 共享登录态已失效"):
        asyncio.run(session.capture_oauth_state(
            "linuxdo", github_state=_via_github_shared_state(),
        ))
    case.context.storage_state.assert_not_awaited()


def test_oauth_capture_linuxdo_via_github_clicks_authorize_then_exports(
    linuxdo_via_github_case, monkeypatch,
):
    from unittest.mock import AsyncMock

    case = linuxdo_via_github_case
    forum = [{"name": "_t", "value": "fresh-forum-token", "domain": "linux.do", "path": "/"}]
    polls = {"count": 0}

    async def cookies():
        polls["count"] += 1
        return [] if polls["count"] == 1 else forum

    case.context.cookies = AsyncMock(side_effect=cookies)
    case.page.url = "https://github.com/login/oauth/authorize?client_id=synthetic"
    async def return_to_forum(**_kwargs):
        case.page.url = "https://linux.do/"

    authorize = SimpleNamespace(is_visible=AsyncMock(return_value=True), click=AsyncMock(side_effect=return_to_forum))
    case.page.query_selector = AsyncMock(return_value=authorize)
    original_sleep = asyncio.sleep

    async def fast_sleep(_delay):
        await original_sleep(0)

    monkeypatch.setattr(session.asyncio, "sleep", fast_sleep)

    result = asyncio.run(session.capture_oauth_state(
        "linuxdo", log=case.messages.append, github_state=_via_github_shared_state(),
    ))

    assert result["ok"] is True
    authorize.click.assert_awaited_once()
    assert any("Authorize" in message for message in case.messages)


def test_oauth_capture_ignores_github_state_for_other_provider(linuxdo_via_github_case):
    case = linuxdo_via_github_case

    result = asyncio.run(session.capture_oauth_state(
        "github", github_state=_via_github_shared_state(), wait_for_close=lambda: None,
    ))

    assert result["ok"] is False
    case.entry.click.assert_not_awaited()
    case.context.add_cookies.assert_not_awaited()


@pytest.mark.parametrize("verdict", ["anonymous", "unknown", "challenge", "two_factor"])
def test_linuxdo_capture_via_github_requires_server_confirmation(linuxdo_via_github_case, monkeypatch, verdict):
    from unittest.mock import AsyncMock

    case = linuxdo_via_github_case
    if verdict == "anonymous":
        case.page.evaluate.return_value = {
            "authenticated": False, "anonymous": True, "status": 404, "format": "empty",
            "same_endpoint": True, "challenged": False,
        }
    elif verdict == "unknown":
        case.page.evaluate.return_value = {"authenticated": False, "status": 0, "format": "network_error"}
    elif verdict == "challenge":
        monkeypatch.setattr(session.bypass, "has_cloudflare_challenge", AsyncMock(return_value=True))
    else:
        case.page.url = "https://linux.do/session/2fa"
    original_login = session._linuxdo_login_via_github
    original_sleep = asyncio.sleep

    async def bounded_login(page, context, log):
        return await original_login(page, context, log, timeout=0.08)

    async def fast_sleep(delay):
        await original_sleep(min(delay, 0.005))

    monkeypatch.setattr(session, "_linuxdo_login_via_github", bounded_login)
    monkeypatch.setattr(session.asyncio, "sleep", fast_sleep)
    result = asyncio.run(session.capture_oauth_state(
        "linuxdo", github_state=_via_github_shared_state(), log=case.messages.append,
    ))
    assert result["ok"] is False
    assert result["state"] == ""
    assert "服务端确认" in result["message"]
    assert case.page.evaluate.await_count == (0 if verdict in {"challenge", "two_factor"} else 1)
    case.context.storage_state.assert_not_awaited()
    case.browser.close.assert_awaited_once()


def test_linuxdo_capture_via_github_waits_for_confirmed_response(linuxdo_via_github_case):
    case = linuxdo_via_github_case
    times = []

    async def probe(_script):
        times.append(time.monotonic())
        case.browser.close.assert_not_awaited()
        case.context.storage_state.assert_not_awaited()
        if len(times) == 1:
            return {"authenticated": False, "status": 0, "format": "network_error"}
        return _trusted_linuxdo_capture_probe()

    case.page.evaluate.side_effect = probe
    result = asyncio.run(session.capture_oauth_state("linuxdo", github_state=_via_github_shared_state()))
    assert result["ok"] is True
    assert len(times) == 2
    assert times[1] - times[0] >= 2
    case.context.storage_state.assert_awaited_once()


def test_linuxdo_capture_via_github_does_not_ignore_initial_challenge(linuxdo_via_github_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = linuxdo_via_github_case
    monkeypatch.setattr(session.bypass, "solve_cloudflare", AsyncMock(return_value=False))
    with pytest.raises(session.BrowserSessionError, match="人机验证未通过"):
        asyncio.run(session.capture_oauth_state("linuxdo", github_state=_via_github_shared_state()))
    case.entry.click.assert_not_awaited()
    case.page.evaluate.assert_not_awaited()
    case.context.storage_state.assert_not_awaited()
    case.browser.close.assert_awaited_once()


@pytest.fixture
def github_capture_case(monkeypatch):
    from unittest.mock import AsyncMock

    cookies = [{"name": "user_session", "value": "gh-session", "domain": ".github.com", "path": "/"}]
    page = SimpleNamespace(
        url="https://github.com/home", title=AsyncMock(return_value="GitHub"), close=AsyncMock()
    )
    context = SimpleNamespace(
        new_page=AsyncMock(return_value=page), cookies=AsyncMock(return_value=cookies),
        storage_state=AsyncMock(return_value={"cookies": cookies, "origins": []}), close=AsyncMock(),
    )
    browser = SimpleNamespace(close=AsyncMock())
    monkeypatch.setattr(session.bypass, "launch_camoufox", AsyncMock(return_value=(browser, context)))
    monkeypatch.setattr(session, "_safe_goto", AsyncMock(return_value=True))
    monkeypatch.setattr(session.popups, "setup_popup_guard", AsyncMock())
    return SimpleNamespace(page=page, context=context, browser=browser, messages=[])


def test_oauth_capture_rejects_state_captured_on_two_factor_page(github_capture_case):
    """实测故障：捕获停在 /sessions/two-factor/mobile，快照存下来后被 GitHub 判为无效。"""
    case = github_capture_case
    case.page.url = "https://github.com/sessions/two-factor/mobile?redirect=true&sign_in_method=password"

    result = asyncio.run(session.capture_oauth_state("github", log=case.messages.append))

    assert result["ok"] is False
    assert result["state"] == ""
    assert "两步验证" in result["message"]
    case.context.storage_state.assert_not_awaited()


def test_oauth_capture_rejects_state_whose_title_still_shows_verification_url(github_capture_case):
    case = github_capture_case
    case.page.title.return_value = (
        "Loading https://github.com/sessions/two-factor/mobile?redirect=true&sign_in_method=password"
    )

    result = asyncio.run(session.capture_oauth_state("github", log=case.messages.append))

    assert result["ok"] is False
    assert "/sessions/two-factor" in result["message"]
    case.context.storage_state.assert_not_awaited()


def test_oauth_capture_accepts_github_state_once_verification_finished(github_capture_case):
    case = github_capture_case

    result = asyncio.run(session.capture_oauth_state("github", log=case.messages.append))

    assert result["ok"] is True
    assert result["username"] == "GitHub"
    case.context.storage_state.assert_awaited_once()


def test_oauth_authorize_url_carries_site_redirect_uri():
    """实测故障：授权链接缺 redirect_uri，linux.do 回 unauthorized_client。

    看起来像「站点 OAuth 应用被吊销」，实际只是请求没带回调地址。回调必须是
    站点自己的 /api/oauth/<provider>，不能是 provider 域名。
    """
    from urllib.parse import parse_qs, urlsplit

    from browser.oauth_providers import get_oauth_provider

    for key in ("linuxdo", "github"):
        provider = get_oauth_provider(key)
        url = provider.build_authorize_url("client-abc", "state-xyz", base_url="https://agentrouter.org")
        query = parse_qs(urlsplit(url).query, keep_blank_values=True)

        assert query["redirect_uri"] == [f"https://agentrouter.org/api/oauth/{key}"]
        assert query["client_id"] == ["client-abc"]
        assert query["state"] == ["state-xyz"]
        assert query["response_type"] == ["code"]


def test_oauth_authorize_url_omits_redirect_uri_when_base_url_unknown():
    from urllib.parse import parse_qs, urlsplit

    from browser.oauth_providers import get_oauth_provider

    url = get_oauth_provider("linuxdo").build_authorize_url("client-abc", "state-xyz")
    assert "redirect_uri" not in parse_qs(urlsplit(url).query)


def test_oauth_recovery_accepts_our_own_authorize_url_with_redirect_uri(oauth_recovery_case):
    from browser.oauth_providers import get_oauth_provider

    case = oauth_recovery_case
    attempt = case.module._OAuthAttempt(
        "https://agentrouter.org", get_oauth_provider("linuxdo"), True,
    )
    ours = attempt.provider.build_authorize_url(
        "client-abc", "state-xyz", base_url="https://agentrouter.org",
    )

    assert attempt.is_authorize_url(ours) is True


@pytest.mark.parametrize("text, expected", [
    ("unauthorized_client", ""),
    ("Error: unauthorized_client", ""),
    ("invalid_client", ""),
    ("invalid_scope", ""),
    ("The redirect URI included is not valid.", "重定向地址不匹配"),
    ("The OAuth2 client does not exist.", "应用不存在"),
    ("Requested scope is not allowed.", "授权范围不符"),
])
def test_provider_error_hint_ignores_the_error_code_itself(text, expected):
    """错误码本身不是成因证据。

    `unauthorized_client` 曾经因为含 "client" 被映射成「应用标识无效」，
    把「回调地址不匹配」误报成「应用被吊销」，导致排查方向完全错误。
    """
    from unittest.mock import AsyncMock

    from browser.oauth_flow import _provider_error_hint

    node = SimpleNamespace(
        is_visible=AsyncMock(return_value=True), inner_text=AsyncMock(return_value=text),
    )
    page = SimpleNamespace(query_selector_all=AsyncMock(return_value=[node]))

    assert asyncio.run(_provider_error_hint(page)) == expected


@pytest.mark.parametrize("page_url, should_forward", [
    ("https://agentrouter.org/oauth/linuxdo?code=abc123&state=st1", True),
    ("https://agentrouter.org/api/oauth/linuxdo?code=abc123&state=st1", False),
    ("https://agentrouter.org/oauth/linuxdo?state=st1", False),
    ("https://agentrouter.org/oauth/linuxdo?code=abc123", False),
    ("https://evil.invalid/oauth/linuxdo?code=abc&state=st", False),
])
def test_oauth_callback_on_frontend_route_is_forwarded_to_api(page_url, should_forward):
    """站点可能把前端路由也注册成回调，授权码于是停在前端页面。

    真正用 code 换 token 的是后端 ``/api/oauth/<provider>``；不转交就永远等不到
    服务端确认，表现为「已回跳但未确认新会话」。只转交当前地址里的 code/state，
    且只在同源、参数齐全、路径不是接口本身时才做。
    """
    from unittest.mock import AsyncMock

    from login.oauth import _forward_callback_to_api

    page = SimpleNamespace(url=page_url, goto=AsyncMock())
    ctx = SimpleNamespace(
        base_url="https://agentrouter.org", args={"provider": "linuxdo"}, log=lambda _m: None,
    )

    from browser.oauth_flow import OAuthCallbackHandoff
    handoff = OAuthCallbackHandoff()
    handoff.page, handoff.url, handoff.provider, handoff.valid = page, page_url, "linuxdo", True
    assert asyncio.run(_forward_callback_to_api(ctx, page, handoff=handoff, deadline=time.monotonic() + 3)) is should_forward
    if should_forward:
        page.goto.assert_awaited_once()
        target = page.goto.await_args.args[0]
        assert "/api/oauth/linuxdo?code=abc123&state=st1" in target
    else:
        page.goto.assert_not_awaited()


@pytest.mark.parametrize("top,nested,uid,expected_token,expected_id", [
    ("", "nested-token", 42, "nested-token", "42"),
    ("same-token", "same-token", 42, "same-token", "42"),
    ("top-token", "other-token", 42, "", ""),
])
def test_oauth_storage_candidate_keeps_nested_identity(top, nested, uid, expected_token, expected_id):
    from browser.storage_scope import storage_login_candidate

    snapshot = {"origins": [{"origin": "https://site.invalid", "localStorage": [
        {"name": "auth_token", "value": top},
        {"name": "user", "value": json.dumps({"access_token": nested, "id": uid})},
    ]}, {"origin": "https://foreign.invalid", "localStorage": [
        {"name": "user", "value": json.dumps({"token": "foreign", "id": 99})},
    ]}]}
    result = storage_login_candidate(snapshot, base_url="https://site.invalid")
    assert result["access_token"] == expected_token
    assert result["identity"].get("user_id", "") == expected_id
    assert result["conflict"] is bool(top and top != nested)


@pytest.mark.parametrize("status,text,verdict", [
    (200, '{"success":true,"data":{"id":42}}', "ok"),
    (401, '{"success":false}', "rejected"),
    (429, '{}', "unknown"), (503, '{}', "unknown"),
    (200, '<html>challenge</html>', "unknown"),
])
def test_oauth_confirmation_executes_js_and_classifies_status(status, text, verdict):
    from login.oauth import _CONFIRM_LOGIN_JS

    script = "const fs=require('fs'); const x=JSON.parse(fs.readFileSync(0,'utf8'));" + """
    global.document={cookie:''};
    global.localStorage={getItem:k=>({auth_token:'same-token',user:JSON.stringify({token:'same-token',id:42})})[k]||null};
    global.fetch=async (url,opts)=>{if(opts.headers['New-Api-User']!=='42')throw Error('missing identity');
      return {ok:x.status===200,status:x.status,text:async()=>x.text};};
    (async()=>{const fn=eval('('+x.script+')');console.log(JSON.stringify(await fn(['https://site.invalid','/api/user/self','stale',100])));})();
    """
    import playwright
    node = shutil.which("node") or str(Path(playwright.__file__).parent / "driver" / "node.exe")
    result = subprocess.run([node, "-e", script], input=json.dumps({"script": _CONFIRM_LOGIN_JS, "status": status, "text": text}),
                            text=True, capture_output=True, check=True)
    payload = json.loads(result.stdout)
    assert payload["status"] == verdict
    if verdict == "ok":
        assert payload["identity"] == {"user_id": "42"}


def _popup_guard_init_result(*, origin="https://anyrouter.top", loading=False, login_modal=False, repeat=False):
    """按 add_init_script 语义求值，不能像 page.evaluate 一样代为调用函数。"""
    from unittest.mock import AsyncMock
    from browser import popups

    node = shutil.which("node")
    if not node:
        try:
            from playwright._impl._driver import compute_driver_executable
            node = compute_driver_executable()[0]
        except ImportError:
            pytest.skip("Node.js 运行时不可用")
    if not Path(node).is_file():
        pytest.skip("Node.js 运行时不可用")
    page = SimpleNamespace(add_init_script=AsyncMock())
    asyncio.run(popups.setup_popup_guard(page, allowed_origin="https://anyrouter.top"))
    script = page.add_init_script.await_args.args[0]
    harness = r"""
const vm = require('node:vm');
const input = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const timers = new Map(), observers = [], listeners = {};
let visible = false, closed = 0, nextTimer = 0;
const rect = () => ({width: 100, height: 100});
const field = {isConnected: true, getBoundingClientRect: rect};
const button = {isConnected: true, getBoundingClientRect: rect,
  click() { closed += 1; visible = false; }};
const modal = {isConnected: true, getBoundingClientRect: rect,
  querySelector(selector) {
    if (selector === 'form.semi-form' && input.login_modal) return field;
    return selector === 'button.semi-modal-close' ? button : null;
  }, querySelectorAll() { return []; }};
const root = {querySelectorAll(selector) {
  return selector === 'div[role="dialog"][aria-modal="true"]' ? [modal] : [];
}};
const context = {
  window: {getComputedStyle(el) {
    return {display: 'block', visibility: 'visible', opacity: el === modal && !visible ? '0' : '1'};
  }},
  location: {origin: input.origin},
  document: {body: root, documentElement: root, readyState: input.loading ? 'loading' : 'complete',
    querySelectorAll() { return []; }, addEventListener(event, callback) { listeners[event] = callback; }},
  MutationObserver: class {
    constructor(callback) { this.callback = callback; }
    observe() { observers.push(this); }
  },
  setTimeout(callback) { const id = ++nextTimer; timers.set(id, callback); return id; },
  clearTimeout(id) { timers.delete(id); }
};
const init = new vm.Script(input.script);
init.runInNewContext(context);
if (input.repeat) init.runInNewContext(context);
if (listeners.DOMContentLoaded) listeners.DOMContentLoaded();
const flush = () => { while (timers.size) {
  const callbacks = [...timers.values()]; timers.clear(); for (const callback of callbacks) callback();
}};
flush();
visible = true;
for (const observer of observers) observer.callback([]);
flush();
process.stdout.write(JSON.stringify({installed: context.window.__popupGuardInstalled === true,
  observers: observers.length, closed}));
"""
    payload = {"script": script, "origin": origin, "loading": loading,
               "login_modal": login_modal, "repeat": repeat}
    result = subprocess.run([str(node), "-e", harness], input=json.dumps(payload),
                            capture_output=True, text=True, encoding="utf-8", timeout=10)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize("loading", [False, True])
def test_popup_guard_init_script_executes_and_closes_late_notice(loading):
    assert _popup_guard_init_result(loading=loading) == {"installed": True, "observers": 1, "closed": 1}


def test_popup_guard_init_script_preserves_login_modal():
    assert _popup_guard_init_result(login_modal=True) == {"installed": True, "observers": 1, "closed": 0}


def test_popup_guard_init_script_ignores_oauth_provider_origin():
    assert _popup_guard_init_result(origin="https://connect.linux.do") == {
        "installed": False, "observers": 0, "closed": 0,
    }


def test_popup_guard_init_script_is_idempotent():
    assert _popup_guard_init_result(repeat=True) == {"installed": True, "observers": 1, "closed": 1}


@pytest.mark.parametrize("query", ["code=x&state=wrong", "code=x&state=expected&state=expected", "code=x", "code=x&code=y&state=expected"])
def test_oauth_attempt_rejects_unbound_callback(query):
    from browser.oauth_flow import _OAuthAttempt
    from browser.oauth_providers import get_oauth_provider

    attempt = _OAuthAttempt("https://site.invalid", get_oauth_provider("linuxdo"), True)
    page = SimpleNamespace(url="https://site.invalid/login")
    attempt.watch(page)
    attempt.armed = True
    authorize = attempt.provider.build_authorize_url("client", "expected", base_url="https://site.invalid")
    attempt.observe(page, authorize, event=True)
    page.url = "https://site.invalid/api/oauth/linuxdo?" + query
    attempt.observe(page, page.url, event=True)
    result = {"landed_back": attempt.landed(page)}
    attempt.evidence(result)
    assert not result["landed_back"] and not result["fresh_authorization"]
    assert result["error"] == "oauth_callback_mismatch"


def test_oauth_frontend_callback_observed_spa_consumption_keeps_chain_valid():
    from browser.oauth_flow import _OAuthAttempt
    from browser.oauth_providers import get_oauth_provider
    attempt = _OAuthAttempt("https://site.invalid", get_oauth_provider("linuxdo"), True)
    page = SimpleNamespace(url="https://site.invalid/login")
    attempt.watch(page)
    attempt.armed = True
    attempt.observe(page, attempt.provider.build_authorize_url("client", "state", redirect_uri="https://site.invalid/oauth/linuxdo"), event=True)
    page.url = "https://site.invalid/oauth/linuxdo?code=code&state=state"
    attempt.observe(page, page.url, event=True)
    attempt.observe(page, "https://site.invalid/api/oauth/linuxdo?code=code&state=state", event=True, request=True)
    assert attempt.landed(page) and attempt.handoff.consumed
    assert not attempt.callback_invalid


@pytest.mark.parametrize("body", ['{"code":"code","state":"state"}', 'code=code&state=state'])
def test_oauth_spa_post_consumption_is_observed_before_handoff(body):
    from browser.oauth_flow import _OAuthAttempt
    from browser.oauth_providers import get_oauth_provider
    page = _OAuthNavigationPage("https://site.invalid/login")
    attempt = _OAuthAttempt("https://site.invalid", get_oauth_provider("linuxdo"), True)
    attempt.watch(page)
    attempt.armed = True
    page.navigate(attempt.provider.build_authorize_url("client", "state", redirect_uri="https://site.invalid/oauth/linuxdo"))
    page.navigate("https://site.invalid/oauth/linuxdo?code=code&state=state")
    request = SimpleNamespace(url="https://site.invalid/api/oauth/linuxdo", frame=page.main_frame,
                              is_navigation_request=lambda: False, method="POST", post_data=body)
    attempt.observe_request(request)
    assert attempt.handoff.consumed and not attempt.callback_invalid
    attempt.close()


@pytest.mark.parametrize("status", ["pending", "verifying", "click_unconfirmed"])
def test_oauth_cf_inflight_never_recovers_authorization(oauth_recovery_case, status):
    case = oauth_recovery_case
    from browser.oauth_flow import _OAuthAttempt, _recover_oauth_navigation
    from browser.oauth_providers import get_oauth_provider
    attempt = _OAuthAttempt("https://site.invalid", get_oauth_provider("linuxdo"), True)
    attempt.watch(case.page)
    attempt.armed = True
    url = attempt.provider.build_authorize_url("client", "state", base_url="https://site.invalid")
    case.page.url = url
    attempt.observe(case.page, url, event=True)
    result = {"cf_diagnostics": {"status": status, "preserve_page": True, "retry_allowed": False}}
    got = asyncio.run(_recover_oauth_navigation(case.page, attempt, result, time.monotonic() + 100, lambda _: None, cloudflare=True))
    assert got is None
    case.page.goto.assert_not_awaited()


def test_browser_persist_uses_confirmed_generation_identity_and_clears_it():
    from unittest.mock import AsyncMock
    from browser.service import BrowserService
    saved = []
    service = BrowserService(base_url="https://site.invalid", persist=saved.append)
    service._started = True
    service._context = SimpleNamespace(storage_state=AsyncMock(return_value={"cookies": [], "origins": [
        {"origin": "https://site.invalid", "localStorage": [{"name": "auth_token", "value": "test-token"}]}
    ]}))
    identity = {"user_id": "77", "access_token": "must-not-be-metadata"}
    service.mark_authenticated(auth_scope="site-scope", identity=identity)
    identity["user_id"] = "old-user"
    asyncio.run(service._persist_session())
    assert saved[0].auth_scope == "site-scope"
    assert saved[0].identity == {"user_id": "77"}
    assert "77" not in repr(saved[0]) and "test-token" not in repr(saved[0])
    service._begin_generation()
    service.mark_authenticated()
    asyncio.run(service._persist_session())
    assert saved[1].auth_scope == "" and saved[1].identity is None


def test_browser_export_does_not_mix_journal_with_changed_identity():
    from browser.service import BrowserService
    saved = []
    service = BrowserService(base_url="https://site.invalid", persist=saved.append)
    service._started = True
    async def snapshot():
        service.mark_authenticated(auth_scope="new-scope", identity={"user_id": "88"})
        return {"cookies": [], "origins": [{"origin": "https://site.invalid", "localStorage": [
            {"name": "user", "value": json.dumps({"id": 88, "token": "new-token"})}
        ]}]}
    service._context = SimpleNamespace(storage_state=snapshot)
    service.mark_authenticated(auth_scope="old-scope", identity={"user_id": "77"})
    asyncio.run(service._persist_session())
    assert saved == [], "导出期间变更身份不能将新快照与旧journal混写"


def test_oauth_redirect_fallback_creates_new_attempt_and_keeps_deadline(oauth_navigation_case, monkeypatch):
    from unittest.mock import AsyncMock
    from browser.oauth_providers import get_oauth_provider
    case = oauth_navigation_case
    case.entry.return_value = None
    provider = get_oauth_provider("linuxdo")
    monkeypatch.setattr(type(provider), "redirect_candidates", lambda _self, base: (base + "/first", base + "/second"))
    states = AsyncMock(side_effect=[("state-one", ""), ("state-two", "")])
    monkeypatch.setattr(case.module, "fetch_oauth_state", states)
    attempts = []
    deadlines = []
    async def finish(_page, _base, _provider, result, *_args, **kwargs):
        attempts.append(kwargs["attempt"])
        deadlines.append(kwargs["deadline"])
        result.update(landed_back=len(attempts) == 2, provider_error="unauthorized_client" if len(attempts) == 1 else "")
        return result
    monkeypatch.setattr(case.module, "finish_oauth_authorization", finish)
    deadline = time.monotonic() + 2
    result = asyncio.run(case.module.trigger_oauth(case.page, "https://site.invalid", "linuxdo", require_fresh=True, deadline=deadline))
    assert result["landed_back"] and result.get("error") != "oauth_navigation_failed"
    assert len(attempts) == 2 and attempts[0] is not attempts[1]
    assert deadlines == [deadline, deadline] and states.await_count == 2
    assert "state-one" not in str(result) and "state-two" not in str(result)


def test_oauth_callback_forward_uses_opener_after_popup_closed_once():
    from unittest.mock import AsyncMock
    from browser.oauth_flow import OAuthCallbackHandoff
    from login.oauth import _forward_callback_to_api
    popup = SimpleNamespace(is_closed=lambda: True)
    opener = SimpleNamespace(goto=AsyncMock())
    logs = []
    ctx = SimpleNamespace(base_url="https://site.invalid", log=logs.append)
    handoff = OAuthCallbackHandoff()
    handoff.page, handoff.url, handoff.provider, handoff.valid = popup, "https://site.invalid/oauth/github?code=private-code&state=private-state", "github", True
    async def run():
        assert await _forward_callback_to_api(ctx, opener, handoff=handoff, deadline=time.monotonic() + 0.5)
        assert not await _forward_callback_to_api(ctx, opener, handoff=handoff, deadline=time.monotonic() + 0.5)
    asyncio.run(run())
    opener.goto.assert_awaited_once()
    assert opener.goto.await_args.kwargs["wait_until"] == "commit"
    assert 0 < opener.goto.await_args.kwargs["timeout"] <= 500
    assert "private-code" not in str(logs) and "private-state" not in str(logs)


def test_state_roundtrip_and_schema_validation() -> None:
    encoded = state.encode_state(_valid_state())
    assert state.decode_state(encoded) == _valid_state()

    with pytest.raises(state.BrowserStateError):
        state.encode_state({"cookies": [{"name": 1, "value": "x"}]})
    with pytest.raises(state.BrowserStateError):
        state.decode_state("not base64!")
    with pytest.raises(state.BrowserStateError):
        state.decode_state(base64.b64encode(b"not-gzip").decode("ascii"))

    oversized = _valid_state()
    oversized["origins"][0]["localStorage"][0]["value"] = "x" * (4 * 1024 * 1024)
    packed = gzip.compress(json.dumps(oversized).encode("utf-8"), compresslevel=9)
    with pytest.raises(state.BrowserStateError, match="解压后数据过大"):
        state.decode_state(base64.b64encode(packed).decode("ascii"))


class _StorageRestoreRoute:
    def __init__(self, url, frame, *, navigation=True):
        self.request = SimpleNamespace(
            url=url, frame=frame, is_navigation_request=lambda: navigation,
        )
        self.response = None
        self.aborted = False

    async def fulfill(self, **response):
        self.response = response

    async def abort(self):
        self.aborted = True

    async def continue_(self):
        raise AssertionError("恢复页不应放行真实网络")

    async def fallback(self):
        raise AssertionError("恢复页不应退回 context 路由")


class _StorageRestorePage:
    def __init__(self, context):
        self.context = context
        self.main_frame = object()
        self.url = "about:blank"
        self.handler = None
        self.closed = False
        self.calls = []
        self.documents = []
        self.evaluations = []

    async def _step(self, stage):
        self.calls.append(stage)
        self.context.started.setdefault(stage, asyncio.Event()).set()
        if stage in self.context.hangs:
            await asyncio.Event().wait()
        if stage in self.context.failures:
            raise self.context.failures[stage]

    async def route(self, pattern, handler):
        assert pattern == "**/*"
        self.handler = handler
        await self._step("route")

    async def goto(self, url, **kwargs):
        await self._step("goto")
        self.url = url
        if self.handler is not None:
            assert kwargs["wait_until"] == "domcontentloaded"
            assert kwargs["timeout"] > 0
            document = _StorageRestoreRoute(url, self.main_frame)
            await self.handler(document)
            assert document.response is not None and not document.aborted
            self.documents.append(document)
        for script in self.context.existing_init_scripts:
            await script(self)

    async def evaluate(self, script, payload):
        await self._step("evaluate")
        assert "location.origin !== origin" in script
        assert "Object.entries(pairs)" in script
        assert "localStorage.setItem(key, value)" in script
        origin = self.url.rstrip("/")
        if origin != payload["origin"]:
            raise RuntimeError("storage restore origin mismatch")
        self.evaluations.append((script, payload))
        self.context.local_storage.setdefault(origin, {}).update(payload["pairs"])

    async def unroute(self, pattern, handler):
        assert pattern == "**/*" and handler is self.handler
        await self._step("unroute")
        self.handler = None

    async def close(self, *, run_before_unload=False):
        assert not run_before_unload
        await self._step("close")
        self.closed = True


class _StorageRestoreContext:
    def __init__(self):
        self.cookie_calls = []
        self.pages = []
        self.local_storage = {}
        self.existing_init_scripts = []
        self.failures = {}
        self.hangs = set()
        self.started = {}

    async def add_cookies(self, cookies):
        self.cookie_calls.append(cookies)

    async def add_init_script(self, _script):
        raise AssertionError("恢复快照不得注册永久 init_script")

    async def route(self, *_args):
        raise AssertionError("恢复快照不得改动 context 路由")

    async def new_page(self):
        page = _StorageRestorePage(self)
        self.pages.append(page)
        return page


def test_restore_storage_state_isolates_local_storage_by_origin() -> None:
    cookies = _valid_state()["cookies"]
    storage_state = {
        "cookies": cookies,
        "origins": [
            {
                "origin": "https://one.invalid",
                "localStorage": [
                    {"name": "shared", "value": "one"},
                    {"name": "only_one", "value": "1"},
                ],
            },
            {
                "origin": "https://two.invalid",
                "localStorage": [
                    {"name": "shared", "value": "two"},
                    {"name": "only_two", "value": "2"},
                ],
            },
            {
                "origin": "https://one.invalid",
                "localStorage": [{"name": "shared", "value": "one-new"}],
            },
            {"origin": "", "localStorage": [{"name": "ignored", "value": "x"}]},
            {"origin": "https://empty.invalid", "localStorage": [{"name": "", "value": "x"}]},
        ],
    }
    context = _StorageRestoreContext()

    asyncio.run(state.restore_storage_state(context, storage_state))

    assert context.cookie_calls == [cookies]
    assert context.local_storage == {
        "https://one.invalid": {"shared": "one-new", "only_one": "1"},
        "https://two.invalid": {"shared": "two", "only_two": "2"},
    }
    assert len(context.pages) == 1
    page = context.pages[0]
    assert page.closed and page.handler is None
    assert len(page.evaluations) == 2
    for script, payload in page.evaluations:
        assert payload["pairs"] == context.local_storage[payload["origin"]]
        assert "only_one" not in script and "only_two" not in script
    assert [doc.request.url for doc in page.documents] == [
        "https://one.invalid/", "https://two.invalid/",
    ]


def test_restore_storage_state_does_not_replay_after_login_navigation_or_new_page() -> None:
    origin = "https://example.invalid"
    old = {
        "access_token": "old-at", "refresh_token": "old-rt",
        "expires_at": "100", "refresh_token_stash": "old-stash",
    }
    fresh = {
        "access_token": "new-at", "refresh_token": "new-rt",
        "expires_at": "200", "refresh_token_stash": "new-stash",
    }
    snapshot = {
        "cookies": [],
        "origins": [{"origin": origin, "localStorage": [
            {"name": key, "value": value} for key, value in old.items()
        ]}],
    }

    async def scenario():
        context = _StorageRestoreContext()
        context.local_storage[origin] = {"theme": "dark"}
        business_page = await context.new_page()
        await state.restore_storage_state(context, snapshot)
        assert context.local_storage[origin] == {"theme": "dark", **old}
        assert business_page.calls == [] and not business_page.closed
        assert all(not page.evaluations for page in context.pages[:1])

        # 模拟账密登录刷新 AT / RT / expiry / stash，再导航及新建业务页。
        context.local_storage[origin].update(fresh)
        await business_page.goto(origin + "/")
        new_page = await context.new_page()
        await new_page.goto(origin + "/")
        assert context.local_storage[origin] == {"theme": "dark", **fresh}
        assert len(context.pages[1].evaluations) == 1

        new_context = _StorageRestoreContext()
        await state.restore_storage_state(new_context, snapshot)
        assert new_context.local_storage[origin] == old
        assert new_context.pages[0].closed

        # 单次指每次显式调用一次；不通过永久 bootstrap marker 跳过后续恢复。
        await state.restore_storage_state(context, snapshot)
        assert context.local_storage[origin] == {"theme": "dark", **old}
        assert context.pages[-1].closed

    asyncio.run(scenario())


def test_restore_storage_state_preserves_service_snapshot_deduplication() -> None:
    from browser.service import BrowserService

    async def scenario():
        context = _StorageRestoreContext()
        service = BrowserService(base_url="https://example.invalid")
        service._context = context
        encoded = state.encode_state(_valid_state())
        assert await service._restore(encoded)
        context.local_storage[service.base_url]["token"] = "fresh"
        assert not await service._restore(encoded)
        assert not await service._restore("  " + encoded + "  ")
        assert len(context.pages) == 1
        assert context.local_storage[service.base_url]["token"] == "fresh"

    asyncio.run(scenario())


def test_restore_storage_state_service_retries_failed_snapshot() -> None:
    from browser.service import BrowserService

    async def scenario():
        context = _StorageRestoreContext()
        context.failures["evaluate"] = RuntimeError("synthetic storage failure")
        service = BrowserService(base_url="https://example.invalid")
        service._context = context
        encoded = state.encode_state(_valid_state())
        with pytest.raises(RuntimeError, match="synthetic storage failure"):
            await service._restore(encoded)
        assert not service._restored
        assert context.pages[0].closed
        context.failures.clear()
        assert await service._restore(encoded)
        assert len(context.pages) == 2

    asyncio.run(scenario())


def test_restore_storage_state_catch_all_rejects_non_document_network() -> None:
    context = _StorageRestoreContext()
    attempted = []

    async def existing_context_script(page):
        # context 已有 init_script 不能假设不会在临时页运行。
        for url, frame, navigation in [
            ("https://evil.invalid/", page.main_frame, True),
            ("https://example.invalid.evil.invalid/", page.main_frame, True),
            ("http://example.invalid/", page.main_frame, True),
            ("https://example.invalid:8443/", page.main_frame, True),
            ("https://example.invalid/api", page.main_frame, True),
            ("https://example.invalid/", page.main_frame, False),
            ("https://example.invalid/", object(), True),
        ]:
            request = _StorageRestoreRoute(url, frame, navigation=navigation)
            await page.handler(request)
            attempted.append(request)
            assert request.aborted and request.response is None

    context.existing_init_scripts.append(existing_context_script)
    asyncio.run(state.restore_storage_state(context, _valid_state()))
    assert len(attempted) == 7
    document = context.pages[0].documents[0]
    assert document.response["status"] == 200
    assert document.response["content_type"] == "text/html"
    assert "<script" not in document.response["body"]
    headers = document.response["headers"]
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert "script-src 'none'" in headers["Content-Security-Policy"]
    assert "connect-src 'none'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("origin", [
    "ftp://example.invalid", "file:///tmp", "data:text/html,hello", "about:blank",
    "//example.invalid", "https://user:password@example.invalid",
    "https://user@example.invalid", "https://example.invalid/path",
    "https://example.invalid?secret=value", "https://example.invalid?",
    "https://example.invalid#fragment", "https://example.invalid#",
    "https://example.invalid:70000", "https://example.invalid:invalid",
    "https://exa mple.invalid", "https://example.invalid\\evil.invalid",
    "https://example.invalid\n.evil.invalid", "https://[not-an-ipv6]", "https://",
    "", None, 42,
])
def test_restore_storage_state_skips_invalid_origins_without_navigation(origin) -> None:
    context = _StorageRestoreContext()
    logs = []
    snapshot = {"cookies": [], "origins": [{
        "origin": origin, "localStorage": [{"name": "token", "value": "unused"}],
    }]}
    asyncio.run(state.restore_storage_state(context, snapshot, log=logs.append))
    assert context.pages == [] and context.local_storage == {}
    assert logs == ["登录态 localStorage 已跳过 1 个无效 origin"]


@pytest.mark.parametrize("origin, normalized", [
    (" https://Example.INVALID/ ", "https://example.invalid"),
    ("HTTPS://example.invalid:443", "https://example.invalid"),
    ("http://localhost:80/", "http://localhost"),
    ("http://localhost:8000", "http://localhost:8000"),
    ("https://example.invalid:8443/", "https://example.invalid:8443"),
    ("https://[::1]:443/", "https://[::1]"),
    ("https://例子.invalid", "https://xn--fsqu00a.invalid"),
])
def test_restore_storage_state_normalizes_compatible_origins(origin, normalized) -> None:
    context = _StorageRestoreContext()
    snapshot = {"cookies": [], "origins": [{
        "origin": origin, "localStorage": [{"name": "token", "value": "restored"}],
    }]}
    asyncio.run(state.restore_storage_state(context, snapshot))
    assert context.local_storage == {normalized: {"token": "restored"}}
    assert context.pages[0].documents[0].request.url == normalized + "/"


def test_restore_storage_state_rejects_redirect_before_writing_storage() -> None:
    context = _StorageRestoreContext()

    async def redirect(page):
        page.url = "https://other.invalid/"

    context.existing_init_scripts.append(redirect)
    with pytest.raises(RuntimeError, match="origin mismatch"):
        asyncio.run(state.restore_storage_state(context, _valid_state()))
    assert context.local_storage == {}
    assert context.pages[0].closed and context.pages[0].handler is None


@pytest.mark.parametrize("stage", ["route", "goto", "evaluate"])
def test_restore_storage_state_failures_remove_route_and_close_page(stage) -> None:
    context = _StorageRestoreContext()
    failure = RuntimeError("synthetic restore failure")
    context.failures[stage] = failure
    with pytest.raises(RuntimeError) as raised:
        asyncio.run(state.restore_storage_state(context, _valid_state()))
    assert raised.value is failure
    page = context.pages[0]
    assert page.calls[-2:] == ["unroute", "close"]
    assert page.closed and page.handler is None


@pytest.mark.parametrize("stage", ["route", "goto", "evaluate"])
def test_restore_storage_state_cancellation_cleans_page(stage) -> None:
    async def scenario():
        context = _StorageRestoreContext()
        context.hangs.add(stage)
        context.started[stage] = asyncio.Event()
        task = asyncio.create_task(state.restore_storage_state(context, _valid_state()))
        await asyncio.wait_for(context.started[stage].wait(), timeout=1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        page = context.pages[0]
        assert page.closed and page.handler is None
        assert page.calls[-2:] == ["unroute", "close"]
        assert len(asyncio.all_tasks()) == 1

    asyncio.run(scenario())


def test_restore_storage_state_second_cancellation_does_not_skip_close(monkeypatch) -> None:
    monkeypatch.setattr(state, "_STORAGE_CLEANUP_TIMEOUT_SECONDS", 0.01)

    async def scenario():
        context = _StorageRestoreContext()
        context.hangs.update({"evaluate", "unroute"})
        context.started = {stage: asyncio.Event() for stage in context.hangs}
        task = asyncio.create_task(state.restore_storage_state(context, _valid_state()))
        await asyncio.wait_for(context.started["evaluate"].wait(), timeout=1)
        task.cancel()
        await asyncio.wait_for(context.started["unroute"].wait(), timeout=1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert context.pages[0].closed
        assert context.pages[0].calls[-2:] == ["unroute", "close"]
        assert len(asyncio.all_tasks()) == 1

    asyncio.run(scenario())


@pytest.mark.parametrize("stage", ["unroute", "close"])
@pytest.mark.parametrize("hang", [False, True])
def test_restore_storage_state_cleanup_is_bounded_and_best_effort(monkeypatch, stage, hang) -> None:
    monkeypatch.setattr(state, "_STORAGE_CLEANUP_TIMEOUT_SECONDS", 0.01)
    context = _StorageRestoreContext()
    if hang:
        context.hangs.add(stage)
    else:
        context.failures[stage] = RuntimeError("synthetic cleanup failure")

    async def scenario():
        await asyncio.wait_for(state.restore_storage_state(context, _valid_state()), timeout=1)
        assert len(asyncio.all_tasks()) == 1

    asyncio.run(scenario())
    assert context.local_storage == {"https://example.invalid": {"token": "value"}}
    assert context.pages[0].calls[-2:] == ["unroute", "close"]


def test_restore_storage_state_cleanup_failure_does_not_mask_restore_error() -> None:
    context = _StorageRestoreContext()
    failure = ValueError("synthetic storage write failure")
    context.failures = {
        "evaluate": failure,
        "unroute": RuntimeError("synthetic unroute failure"),
        "close": RuntimeError("synthetic close failure"),
    }
    with pytest.raises(ValueError) as raised:
        asyncio.run(state.restore_storage_state(context, _valid_state()))
    assert raised.value is failure
    assert context.pages[0].calls[-2:] == ["unroute", "close"]


def test_restore_storage_state_timeout_cleans_page(monkeypatch) -> None:
    monkeypatch.setattr(state, "_STORAGE_RESTORE_TIMEOUT_SECONDS", 0.01)
    context = _StorageRestoreContext()
    context.hangs.add("goto")
    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(state.restore_storage_state(context, _valid_state()))
    assert context.pages[0].closed and context.pages[0].handler is None


def test_restore_storage_state_never_falls_back_to_permanent_script() -> None:
    class OldContextFake:
        async def add_init_script(self, _script):
            raise AssertionError("不得为不完整 fake 退回永久脚本")

    snapshot = _valid_state()
    snapshot["cookies"] = []
    with pytest.raises(AttributeError, match="new_page"):
        asyncio.run(state.restore_storage_state(OldContextFake(), snapshot))


def test_restore_storage_state_accepts_empty_state() -> None:
    class FakeContext:
        async def add_cookies(self, _cookies) -> None:
            raise AssertionError("空 cookies 不应调用 add_cookies")

        async def add_init_script(self, _script) -> None:
            raise AssertionError("空 origins 不应调用 add_init_script")

        async def new_page(self):
            raise AssertionError("空 origins 不应创建临时页")

    asyncio.run(state.restore_storage_state(FakeContext(), {"cookies": [], "origins": []}))
    asyncio.run(state.restore_storage_state(FakeContext(), None))


def test_browser_session_error_carries_structured_status() -> None:
    error = session.BrowserSessionError(
        "文案可以任意修改",
        status="need_config",
        detail={"source": "state"},
    )

    assert str(error) == "文案可以任意修改"
    assert error.status == "need_config"
    assert error.detail == {"source": "state"}


def _module_attribute_uses(alias_to_module: dict[str, str]) -> dict[str, set[str]]:
    """静态收集仓库里 `<alias>.<attr>` 形式的跨模块属性引用。"""
    uses: dict[str, set[str]] = {module: set() for module in alias_to_module.values()}
    for path in sorted(REPO_ROOT.glob("**/*.py")):
        # 当前仓库本身可能位于 .worktrees/ 下，只过滤仓库内部的嵌套目录。
        if {".worktrees", "tests", ".venv", "venv"}.intersection(path.relative_to(REPO_ROOT).parts):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        local_aliases = {
            alias.asname or alias.name.rsplit(".", 1)[-1]: module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
            for module in [alias_to_module.get(alias.name)]
            if module is not None
        }
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id in local_aliases
            ):
                uses[local_aliases[node.value.id]].add(node.attr)
    return uses


def test_split_browser_modules_keep_every_referenced_symbol() -> None:
    """拆分后的兼容门面必须覆盖全仓引用，包括 `_safe_close_page` 这类私有清理入口。

    这条测试防的是一整类回归：模块拆分时漏了 re-export，调用点直到真正跑浏览器
    才在 finally 里抛 AttributeError，把成功结果覆盖成异常并泄漏浏览器进程。
    """
    alias_to_module = {
        "session": "browser.session",
        "runtime_loop": "browser.runtime_loop",
        "waf": "browser.waf",
        "oauth_flow": "browser.oauth_flow",
        "site_messages": "browser.site_messages",
        "storage_scope": "browser.storage_scope",
        "popups": "browser.popups",
        "bypass": "browser.bypass",
    }
    uses = _module_attribute_uses(alias_to_module)
    assert uses["browser.session"], "静态扫描必须至少发现既有的 session.* 调用"

    missing: list[str] = []
    for module_name, attributes in uses.items():
        module = importlib.import_module(module_name)
        missing.extend(
            f"{module_name}.{attribute}" for attribute in sorted(attributes) if not hasattr(module, attribute)
        )
    assert not missing, f"以下符号在拆分后已不可访问：{missing}"


def test_browser_resources_close_is_complete_and_idempotent() -> None:
    calls: list[str] = []

    class FailingPage:
        async def close(self) -> None:
            calls.append("page")
            raise RuntimeError("page already closed")

    class FakeBrowser:
        async def close(self) -> None:
            calls.append("browser")

    resources = BrowserResources(browser=FakeBrowser(), page=FailingPage())

    asyncio.run(resources.close())
    asyncio.run(resources.close())

    assert calls == ["page", "browser"]
    assert resources.page is None
    assert resources.browser is None


def test_run_sync_inside_running_event_loop() -> None:
    async def outer() -> str:
        return session.run_sync(asyncio.sleep(0, result="ok"))

    assert asyncio.run(outer()) == "ok"


def test_run_sync_propagates_nested_exception() -> None:
    async def fail() -> None:
        raise RuntimeError("boom")

    async def outer() -> None:
        with pytest.raises(RuntimeError, match="boom"):
            session.run_sync(fail())

    asyncio.run(outer())


def test_oauth_callback_url_requires_exact_origin() -> None:
    base_url = "https://site.invalid"

    assert is_oauth_callback_url("https://site.invalid/api/oauth/linuxdo?code=ok", base_url)
    assert is_oauth_callback_url("https://site.invalid:443/console", base_url)
    assert not is_oauth_callback_url("https://evil-site.invalid/api/oauth/linuxdo?code=ok", base_url)
    assert not is_oauth_callback_url("https://sub.site.invalid/api/oauth/linuxdo?code=ok", base_url)
    assert not is_oauth_callback_url("http://site.invalid/api/oauth/linuxdo?code=ok", base_url)
    assert not is_oauth_callback_url("https://site.invalid:8443/api/oauth/linuxdo?code=ok", base_url)
    assert not is_oauth_callback_url("https://site.invalid/login?next=code", base_url)


def test_oauth_callback_accepts_business_page_landing() -> None:
    """同源业务页就是有效回跳终点，不能强求 /console、/oauth 或 code=。

    有的站点 callback 成功后直接 302 到业务页并去掉 code：实测 ABR 福利站落在
    `/checkin`，旧判据把这次成功回跳报成「OAuth 未跳回站点，停在 <站点地址>」，
    进而误判为登录失败。
    """
    base_url = "https://checkin.new-api.abrdns.com"

    assert is_oauth_callback_url("https://checkin.new-api.abrdns.com/checkin", base_url)
    assert is_oauth_callback_url("https://checkin.new-api.abrdns.com/", base_url)
    # 仍停在本站登录入口说明授权没走完，不算回跳
    assert not is_oauth_callback_url(
        "https://checkin.new-api.abrdns.com/auth/linuxdo/login", base_url
    )
    # 但带 code 的 /auth/... 正是标准 callback
    assert is_oauth_callback_url(
        "https://checkin.new-api.abrdns.com/auth/linuxdo/callback?code=abc", base_url
    )
    # 跨源（仍在 provider 授权页）永远不算回跳
    assert not is_oauth_callback_url(
        "https://connect.linux.do/oauth2/authorize?client_id=x", base_url
    )


def test_site_success_message_extracts_agentrouter_toast() -> None:
    assert session._site_success_message(["dom: 登录成功，今日奖励已发放"]) == "登录成功，今日奖励已发放"
    assert session._site_success_message(["dom: 今日已签到", "dom: 登录失败，请重试"]) == ""


def test_attach_site_errors_separates_success_toast_from_errors() -> None:
    target: dict = {}

    session._attach_site_errors(
        target,
        ["dom: 登录成功，今日奖励已发放", "response: HTTP 429 https://example.invalid/api/user"],
    )

    assert target["site_success_message"] == "登录成功，今日奖励已发放"
    assert target["site_errors"] == ["response: HTTP 429 https://example.invalid/api/user"]
    assert "登录成功" not in target["site_error"]


def test_wait_for_site_success_message_captures_delayed_toast() -> None:
    class FakePage:
        def __init__(self) -> None:
            self.calls = 0

        async def evaluate(self, _script: str) -> list[str]:
            self.calls += 1
            return [] if self.calls == 1 else ["登录成功，获得每日额度"]

    page = FakePage()
    target: dict = {}
    message = asyncio.run(
        session._wait_for_site_success_message(
            page,
            {"items": [], "tasks": []},
            target,
            timeout_ms=500,
        )
    )

    assert message == "登录成功，获得每日额度"
    assert target["site_success_message"] == message
    assert page.calls == 2


def test_oauth_result_uses_success_toast_when_quota_is_unchanged() -> None:
    result = session._oauth_checkin_result(
        1_000_000,
        1_000_000,
        {"landed_back": True, "site_success_message": "登录成功，今日奖励已发放"},
    )

    assert result["status"] == "success"
    assert result["message"] == "签到成功（站点弹窗：登录成功，今日奖励已发放）。"


def test_oauth_result_without_success_toast_remains_already_done() -> None:
    result = session._oauth_checkin_result(1_000_000, 1_000_000, {"landed_back": True})

    assert result["status"] == "already_done"


def test_cloudflare_midway_does_not_veto_a_landed_oauth() -> None:
    """实测 AgentRouter：授权页先弹 CF 挑战、ClickSolver 报「未能通过」，
    但随后授权成功、跳回站点并弹出「签到成功，新增额度已到账」。
    cloudflare 只说明「过程中弹过验证」，人都跳回来了不能再否决结论。
    """
    link = {
        "landed_back": True,
        "cloudflare": True,
        "site_success_message": "签到成功，新增额度已到账",
    }
    result = session._oauth_checkin_result(None, 199_805_975, link)

    assert result["status"] == "success"
    assert "重新捕获登录态" not in result["message"]


def test_need_human_and_waf_still_veto_oauth() -> None:
    """真正没完成的两种情形必须继续否决：停在第三方登录页、WAF 持续拦截。"""
    assert not session._oauth_landed({"landed_back": True, "need_human": True})
    assert not session._oauth_landed({"landed_back": True, "waf_blocked": True})
    assert not session._oauth_landed({"landed_back": False})
    assert session._oauth_landed({"landed_back": True, "cloudflare": True})


def test_provider_login_page_beats_quota_read_failure_in_conclusion() -> None:
    """relogin 站点登录前必然读不到额度，这条最弱的线索不能盖住真实原因。

    实测 AgentRouter(G)：日志写着「停在 github 登录页」，结论却只有一句
    「无法读取额度，登录态可能已失效」——用户看不出该重新捕获哪个登录态。
    """
    link = {
        "landed_back": False,
        "need_human": True,
        "provider": "github",
        "provider_session_present": True,
    }
    result = session._oauth_checkin_result(None, None, link)

    assert result["status"] == "need_login"
    assert "无法读取额度" not in result["message"]
    assert "github" in result["message"]
    assert "重新捕获" in result["message"]
    # Cookie 还在却被拒 → 会话过期，重新捕获确实有用。
    assert "过期" in result["message"] or "吊销" in result["message"]


def test_provider_cookie_missing_points_at_state_loading_not_recapture() -> None:
    """认证 Cookie 压根没进浏览器时，症状一样但该查加载链路，不是反复重新捕获。"""
    link = {
        "landed_back": False,
        "need_human": True,
        "provider": "github",
        "provider_session_present": False,
    }
    result = session._oauth_checkin_result(None, None, link)

    assert result["status"] == "need_login"
    assert "没有 github 的认证 Cookie" in result["message"]


def test_waf_block_is_not_reported_as_missing_callback() -> None:
    """WAF 持续拦截时即使额度读到了，也必须给出「换出口 IP」而不是「重新捕获登录态」。"""
    result = session._oauth_checkin_result(1_000_000, 1_000_000, {"landed_back": False, "waf_blocked": True})

    assert result["status"] == "need_verification"
    assert "代理" in result["message"]


def test_landed_oauth_without_quota_is_not_reported_as_already_done() -> None:
    """跳回站点但前后都读不到额度，不能当成「今日已发放」。"""
    result = session._oauth_checkin_result(None, None, {"landed_back": True})

    assert result["status"] == "need_login"
    assert "读不到额度" in result["message"]


def test_oauth_error_maps_provider_login_page_to_need_login_not_verification() -> None:
    """停在 provider 登录页（need_human）= 登录态失效，必须报 need_login。

    实测 AgentRouter(G)：GitHub 会话被服务端拒绝，浏览器停在 github 登录页，link
    只带 need_human。旧实现把 need_human 与 cloudflare 并列都判成 need_verification，
    于是结论是「被 Cloudflare 人机验证拦下，请换 IP」——而真正该做的是重新捕获
    GitHub 登录态。换 IP 对已失效的会话毫无作用，用户会反复空转。
    """
    from login.oauth import _oauth_error

    error = _oauth_error("github", "default", {
        "landed_back": False,
        "need_human": True,
        "provider": "github",
        "provider_session_present": True,
    })

    assert error.reason == "need_login"
    assert "重新捕获" in error.message
    assert "过期" in error.message or "吊销" in error.message


def test_oauth_error_distinguishes_loaded_session_rejected_by_provider() -> None:
    """共享态装载过、但被提供商判成匿名，不能说成「没装进浏览器」。

    实测 linux.do：失效的 _t 会在登录页响应里被服务端删掉，事后 `context.cookies()`
    只能看到「没有」。旧提示据此指向装载链路，而真正该做的是重新捕获。
    重登在导航前记下 `provider_session_loaded`，据此把结论改成服务端判定失效。
    """
    from login.oauth import _oauth_error, _with_loaded_session

    link = _with_loaded_session(
        {"landed_back": False, "need_human": True, "human_reason": "login"}, True,
    )

    assert link["provider_session_present"] is True
    assert link["provider_session_loaded"] is True
    error = _oauth_error("linuxdo", "default", link)
    assert error.reason == "need_login"
    assert "重新捕获" in error.message
    assert "未成功加载" not in error.message

    # 装载前确实没有 Cookie 时才保留原来的「装载失败」提示。
    missing = _oauth_error("linuxdo", "default", _with_loaded_session(
        {"landed_back": False, "need_human": True, "human_reason": "login"}, False,
    ))
    assert "未成功加载" in missing.message

    # oauth 流程自己写过导航后的观察（此时 Cookie 已被服务端删掉）：不能因为这个键
    # 已存在就放弃补「装载前有 Cookie」这一半证据。
    observed = _oauth_error("linuxdo", "default", _with_loaded_session(
        {"landed_back": False, "need_human": True, "human_reason": "login",
         "provider_session_present": False}, True,
    ))
    assert "未成功加载" not in observed.message
    assert "重新捕获" in observed.message

    # 其他阶段（例如 callback 超时）与装载无关，不得被改写归因。
    untouched = _with_loaded_session({"landed_back": False, "timeout_stage": "callback"}, True)
    assert "provider_session_loaded" not in untouched


def test_oauth_error_maps_pure_cloudflare_to_need_verification() -> None:
    """真 CF 挑战未过应提示验证阶段，不能直接推断 IP 信誉。"""
    from login.oauth import _oauth_error

    error = _oauth_error("linuxdo", "default", {
        "landed_back": False,
        "cloudflare": True,
        "provider": "linuxdo",
    })

    assert error.reason == "need_verification"
    assert "阶段" in error.message
    assert "IP 被" not in error.message


@pytest.mark.parametrize("page_reason", ["page_empty", "page_query_failed", "probe_failed", "probe_timeout"])
def test_oauth_unknown_page_does_not_imply_session_expiry_or_confirmed_challenge(page_reason) -> None:
    from login.oauth import _oauth_error

    error = _oauth_error("linuxdo", "default", {
        "landed_back": False,
        "cloudflare": True,
        "cf_diagnostics": {
            "stage": "provider_cf", "timeout_stage": "page_wait", "reason": "timeout",
            "page_state": "unknown", "page_state_reason": page_reason, "challenge_observed": False,
        },
    })

    assert error.reason == "need_verification", "只改诊断，不放宽未确认授权的失败门槛"
    assert "页面状态尚未确认" in error.message
    assert "重新捕获" not in error.message
    assert "Cloudflare 验证尚未通过" not in error.message
    assert error.data["oauth"]["cf_diagnostics"]["page_state_reason"] == page_reason
    assert error.data["oauth"]["cf_diagnostics"]["challenge_observed"] is False


def test_oauth_observed_challenge_is_not_lost_when_last_page_state_is_unknown() -> None:
    from login.oauth import _oauth_error

    error = _oauth_error("linuxdo", "default", {
        "landed_back": False,
        "cloudflare": True,
        "cf_diagnostics": {
            "stage": "provider_cf", "page_state": "unknown", "page_state_reason": "page_empty",
            "challenge_observed": True,
        },
    })

    assert error.reason == "need_verification"
    assert "Cloudflare 验证尚未通过" in error.message
    assert error.data["oauth"]["cf_diagnostics"]["challenge_observed"] is True


def test_oauth_page_observation_diagnostics_reject_unknown_values() -> None:
    from login.oauth import _oauth_error

    error = _oauth_error("linuxdo", "default", {
        "cloudflare": True,
        "cf_diagnostics": {
            "stage": "provider_cf", "page_state": "https://example.invalid/?code=synthetic-private",
            "page_state_reason": "syntheticprivatevalue", "challenge_observed": "false",
            "raw_url": "https://example.invalid/?state=synthetic-private",
        },
    })

    diagnostics = error.data["oauth"]["cf_diagnostics"]
    assert diagnostics == {"stage": "provider_cf"}
    assert "synthetic" not in str(error.data)
    assert "synthetic" not in error.message


def test_oauth_error_prioritizes_provider_login_over_cloudflare() -> None:
    """need_human 与 cloudflare 同时置位时以 need_human 为准：会话失效是确定信号。

    OAuth 链路里过程中出现过 CF 挑战会顺带置 cloudflare，但只要最终停在了 provider
    自己的登录页（need_human），根因就是登录态失效，重新捕获才是正解；不能被过程中
    的 CF 噪声带偏成「换 IP」。
    """
    from login.oauth import _oauth_error

    error = _oauth_error("github", "default", {
        "landed_back": False,
        "need_human": True,
        "cloudflare": True,
        "provider": "github",
        "provider_session_present": True,
    })

    assert error.reason == "need_login"


def test_restore_storage_state_falls_back_to_per_cookie_when_batch_is_rejected() -> None:
    """整批写入被拒时逐条重试：一条不合规的 cookie 不能带走整个会话。"""

    class FakeContext:
        def __init__(self) -> None:
            self.accepted: list[dict] = []
            self.batch_calls = 0

        async def add_cookies(self, cookies: list[dict]) -> None:
            if len(cookies) > 1:
                self.batch_calls += 1
                raise ValueError("invalid cookie in batch")
            cookie = cookies[0]
            if cookie["name"].startswith("__Host-"):
                raise ValueError("__Host- prefix rejected")
            self.accepted.append(cookie)

        async def add_init_script(self, script: str) -> None:
            raise AssertionError("本用例没有 origins，不应注入脚本")

    context = FakeContext()
    logs: list[str] = []
    storage_state = {
        "cookies": [
            {"name": "user_session", "value": "v", "domain": "github.com", "path": "/"},
            {"name": "__Host-user_session_same_site", "value": "v", "domain": "github.com", "path": "/"},
            {"name": "logged_in", "value": "yes", "domain": ".github.com", "path": "/"},
        ],
        "origins": [],
    }

    asyncio.run(state.restore_storage_state(context, storage_state, log=logs.append))

    assert context.batch_calls == 1
    assert [cookie["name"] for cookie in context.accepted] == ["user_session", "logged_in"]
    assert logs and "__Host-user_session_same_site" in logs[0]


def test_restore_storage_state_cookie_fallback_still_restores_local_storage() -> None:
    class PartialCookieContext(_StorageRestoreContext):
        async def add_cookies(self, cookies):
            if len(cookies) > 1 or cookies[0]["name"] == "invalid":
                raise ValueError("synthetic cookie rejection")
            await super().add_cookies(cookies)

    context = PartialCookieContext()
    snapshot = _valid_state()
    snapshot["cookies"].append({
        "name": "invalid", "value": "unused", "domain": "example.invalid", "path": "/",
    })
    asyncio.run(state.restore_storage_state(context, snapshot))
    assert context.cookie_calls == [[snapshot["cookies"][0]]]
    assert context.local_storage == {"https://example.invalid": {"token": "value"}}
    assert context.pages[0].closed and context.pages[0].handler is None


def test_restore_storage_state_raises_when_every_cookie_is_rejected() -> None:
    """一条都写不进去时必须抛出：静默继续只会在第三方登录页上白等一分钟。"""

    class FakeContext:
        async def add_cookies(self, _cookies: list[dict]) -> None:
            raise ValueError("nope")

    with pytest.raises(ValueError):
        asyncio.run(
            state.restore_storage_state(
                FakeContext(),
                {"cookies": [{"name": "a", "value": "b", "domain": "x.invalid", "path": "/"}]},
            )
        )


def test_revive_expired_cookies_drops_local_expiry_only() -> None:
    """本地过期的认证 Cookie 只去掉 expires，不改名值；服务端仍是真伪裁判。

    Playwright 对 expires 已过的 Cookie 静默丢弃（add_cookies 返回成功但上下文里
    读不到），OAuth 流程会据此误判「共享登录态未成功加载」；而快照里的 GitHub
    user_session 实测服务端仍认。未过期与会话 Cookie（expires<=0）必须原样保留。
    """
    now = 1_700_000_000.0
    expired = {
        "name": "user_session", "value": "v", "domain": "github.com", "path": "/",
        "expires": now - 1, "httpOnly": True, "secure": True, "sameSite": "Lax",
    }
    future = {"name": "logged_in", "value": "v", "domain": ".github.com", "path": "/", "expires": now + 60}
    session = {"name": "_t", "value": "v", "domain": ".linux.do", "path": "/", "expires": -1}
    no_expiry = {"name": "csrf", "value": "v", "domain": ".linux.do", "path": "/"}
    booleanish = {"name": "flag", "value": "v", "domain": ".linux.do", "path": "/", "expires": True}
    expired_non_auth = {
        "name": "csrf", "value": "v", "domain": ".linux.do", "path": "/", "expires": now - 2,
    }
    expired_third_party = {
        "name": "user_session", "value": "v", "domain": "accounts.example.invalid", "path": "/",
        "expires": now - 3,
    }

    original = [expired, future, session, no_expiry, booleanish, expired_non_auth, expired_third_party]
    cookies, revived = state.revive_expired_cookies(original, now=now)

    assert revived == ["user_session"]
    assert cookies[0] == {key: value for key, value in expired.items() if key != "expires"}
    assert cookies[1:] == [future, session, no_expiry, booleanish, expired_non_auth, expired_third_party]
    # 输入不被原地修改：快照 dict 可能还要复用（decode/日志/重试）。
    assert expired["expires"] == now - 1


def test_restore_storage_state_revives_expired_cookies_with_log() -> None:
    class FakeContext:
        def __init__(self) -> None:
            self.added: list[list[dict]] = []

        async def add_cookies(self, cookies: list[dict]) -> None:
            self.added.append(cookies)

        async def add_init_script(self, _script: str) -> None:
            raise AssertionError("本用例没有 origins，不应注入脚本")

        async def new_page(self):
            raise AssertionError("本用例没有 origins，不应创建临时页")

    context = FakeContext()
    logs: list[str] = []
    snapshot = {
        "cookies": [
            {"name": "user_session", "value": "v", "domain": "github.com", "path": "/", "expires": 1.0},
            {"name": "logged_in", "value": "v", "domain": ".github.com", "path": "/", "expires": 4_000_000_000.0},
        ],
        "origins": [],
    }

    asyncio.run(state.restore_storage_state(context, snapshot, log=logs.append))

    added = context.added[0]
    assert "expires" not in added[0] and added[0]["name"] == "user_session"
    assert added[1] == snapshot["cookies"][1]
    assert logs and "user_session" in logs[0] and "本地过期时间已过" in logs[0]
    # 快照本身保持原样。
    assert snapshot["cookies"][0]["expires"] == 1.0


def test_site_error_noise_is_dropped() -> None:
    """公告接口失败、JSHandle@object、CF beacon 等与签到成败无关，
    留着只会把真正的失败原因挤出「站点原始错误」（实测挤掉了一次成功结论）。
    """
    collector: dict = {"items": [], "tasks": []}
    session._add_site_error(collector, "console.error", "获取公告失败: Error")
    session._add_site_error(collector, "console.error", "JSHandle@object")
    session._add_site_error(collector, "console.error",
                            "Cross-Origin Request Blocked: ... static.cloudflareinsights.com/beacon.min.js ...")
    session._add_site_error(collector, "console.warning",
                            'Storage access automatically granted for origin “https://connect.linux.do”')
    # 第三方授权页跑的是 GitHub 自己的前端，它的兼容性告警与本次签到无关。
    session._add_site_error(
        collector,
        "console.warning",
        '[JavaScript Warning: "Ignoring unsupported entryTypes: layout-shift." '
        '{file: "https://github.githubassets.com/assets/chunk-33450.js" line: 1}]',
    )
    assert collector["items"] == []

    session._add_site_error(collector, "response", "HTTP 403 https://s.invalid/api/user/checkin body=账号已封禁")
    assert len(collector["items"]) == 1


def test_landed_oauth_drops_pre_login_errors() -> None:
    """OAuth 已跳回站点时，登录前必然出现的 401 不该再被报成「站点原始错误」。"""
    link: dict = {"landed_back": True, "site_error": "旧的 401", "site_errors": ["旧的 401"]}
    session._attach_oauth_completion_messages(
        link,
        [
            "response: HTTP 401 https://s.invalid/api/user/self body=未登录",
            "dom: 签到成功，新增额度已到账",
        ],
    )
    assert "site_error" not in link and "site_errors" not in link
    assert link["site_success_message"] == "签到成功，新增额度已到账"


def test_unfinished_oauth_keeps_raw_errors_for_diagnosis() -> None:
    """没跳回站点时相反：必须保留原始错误，否则失败无从排查。"""
    link: dict = {"landed_back": False}
    session._attach_oauth_completion_messages(
        link, ["response: HTTP 500 https://s.invalid/api/oauth/state body=boom"]
    )
    assert "HTTP 500" in link["site_error"]


# ── refresh_token 快照兜底 ───────────────────────────────────────────────────
# 背景（实测时序）：access_token 过期时 sub2api 前端收到 401 会清空 localStorage
# 再跳登录页，而 add_init_script 每次导航又重新注入，两者约每 2 秒来回竞争。
# 只读“活”存储会随机拿到空值，误报 refresh_token not found 并退化成开浏览器
# 重登。解码后的登录态快照是静态的，不受该竞争影响，必须作为兜底来源。

def _state_with_refresh(origin: str = "https://site.invalid", value: str = "rt_abc123") -> dict:
    return {
        "cookies": [],
        "origins": [
            {
                "origin": origin,
                "localStorage": [
                    {"name": "auth_token", "value": "jwt"},
                    {"name": "refresh_token", "value": value},
                ],
            }
        ],
    }


def test_storage_refresh_token_reads_from_snapshot() -> None:
    assert session.storage_refresh_token(_state_with_refresh()) == "rt_abc123"


def test_storage_refresh_token_survives_cleared_live_storage() -> None:
    """活存储被前端清空（origins 里没有 refresh_token）时返回空，需由调用方回落快照。"""
    cleared = {
        "cookies": [],
        "origins": [
            {
                "origin": "https://site.invalid",
                "localStorage": [{"name": "sub2api_site_usage_notice_v1", "value": "accepted"}],
            }
        ],
    }
    assert session.storage_refresh_token(cleared) == ""
    # 调用方的兜底表达式：活存储为空时取快照里的值
    snapshot = _state_with_refresh()
    assert (session.storage_refresh_token(cleared)
            or session.storage_refresh_token(snapshot)) == "rt_abc123"


def test_storage_refresh_token_handles_malformed_input() -> None:
    for bad in (None, {}, {"origins": None}, {"origins": [None]},
                {"origins": [{"localStorage": [None]}]},
                {"origins": [{"localStorage": [{"name": "refresh_token", "value": ""}]}]}):
        assert session.storage_refresh_token(bad) == ""


class _OAuthNavigationPage:
    """只发内存事件的假页面；任何测试都不启动浏览器或访问网络。"""

    def __init__(self, url="https://site.invalid/console"):
        from unittest.mock import AsyncMock

        self.url = url
        self.main_frame = SimpleNamespace(url=url, page=self)
        self.listeners = {}
        self.query_selector = AsyncMock(return_value=None)
        self.context = SimpleNamespace(cookies=AsyncMock(return_value=[]))
        self.goto = AsyncMock(side_effect=self._goto)
        self.closed = False
        self.close = AsyncMock(side_effect=self._close)

    def on(self, event, callback):
        self.listeners.setdefault(event, []).append(callback)

    def remove_listener(self, event, callback):
        self.listeners[event].remove(callback)

    def emit(self, event, value):
        for callback in list(self.listeners.get(event, [])):
            callback(value)

    def navigate(self, url):
        self.url = url
        self.main_frame.url = url
        self.emit("framenavigated", self.main_frame)

    def navigation_request(self, url, *, method="GET"):
        request = SimpleNamespace(url=url, frame=self.main_frame, method=method, is_navigation_request=lambda: True)
        self.emit("request", request)
        return request

    async def _goto(self, url, **_kwargs):
        self.navigate(url)

    async def wait_for_event(self, event, **_kwargs):
        future = asyncio.get_running_loop().create_future()

        def received(value):
            if not future.done():
                future.set_result(value)

        self.on(event, received)
        try:
            return await future
        finally:
            self.remove_listener(event, received)

    async def _close(self):
        self.closed = True

    def is_closed(self):
        return self.closed


@pytest.fixture
def oauth_navigation_case(monkeypatch):
    from unittest.mock import AsyncMock
    from browser import oauth_flow

    frontend_function = oauth_flow.click_site_oauth_entry
    page = _OAuthNavigationPage()
    entry = AsyncMock(return_value=page)
    client = AsyncMock(return_value=("public-client", True))
    solve = AsyncMock(return_value=True)
    messages = AsyncMock(return_value=[])
    monkeypatch.setattr(oauth_flow, "click_site_oauth_entry", entry)
    monkeypatch.setattr(oauth_flow, "fetch_oauth_client_id", client)
    monkeypatch.setattr(oauth_flow, "site_error_messages", messages)
    monkeypatch.setattr(oauth_flow, "is_waf_html", AsyncMock(return_value=False))
    monkeypatch.setattr(oauth_flow, "waf_is_blocked", lambda _page: False)
    monkeypatch.setattr(oauth_flow.bypass, "solve_cloudflare", solve)
    monkeypatch.setattr(oauth_flow.bypass, "has_cloudflare_challenge", AsyncMock(return_value=False))
    return SimpleNamespace(
        module=oauth_flow, page=page, entry=entry, client=client, solve=solve, messages=messages,
        frontend_function=frontend_function,
    )


@pytest.mark.parametrize("require_fresh", [True, False])
def test_oauth_old_business_page_requires_new_evidence_only_in_fresh_mode(oauth_navigation_case, require_fresh):
    case = oauth_navigation_case

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "linuxdo", require_fresh=require_fresh,
            deadline=asyncio.get_running_loop().time() + 0.03,
        )

    result = asyncio.run(scenario())
    assert result["landed_back"] is not require_fresh
    assert result["fresh_authorization"] is False
    assert result["fresh_evidence"] == {"provider_observed": False, "callback_observed": False}
    if require_fresh:
        assert result["error"] == "oauth_timeout"
        assert result["timeout_stage"] == "approval"
    case.client.assert_not_awaited()
    assert all(not listeners for listeners in case.page.listeners.values())


def test_oauth_initial_callback_url_is_not_a_fresh_callback(oauth_navigation_case):
    case = oauth_navigation_case
    case.page.navigate("https://site.invalid/api/oauth/linuxdo?code=old-code&state=old-state")

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "linuxdo", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 0.02,
        )

    result = asyncio.run(scenario())
    assert not result["landed_back"]
    assert not result["fresh_evidence"]["callback_observed"]


@pytest.mark.parametrize("popup", [False, True])
def test_oauth_observed_frontend_authorization_does_not_start_direct_second_chain(oauth_navigation_case, popup):
    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        active = case.page
        if popup:
            active = _OAuthNavigationPage("https://connect.linux.do/oauth2/authorize?state=secret-state")
            case.page.emit("popup", active)
        else:
            active.navigate("https://connect.linux.do/oauth2/authorize?state=secret-state")
        active.navigate("https://site.invalid/checkin")
        return None  # 入口函数没捕获最终页，事件证据仍必须阻止第二条链。

    case.entry.side_effect = frontend
    logs = []
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", logs.append, require_fresh=True,
    ))
    assert result["landed_back"] and result["fresh_authorization"]
    assert result["fresh_evidence"]["provider_observed"]
    case.client.assert_not_awaited()
    case.page.goto.assert_not_awaited()
    assert "secret-state" not in str(logs)
    assert "https://" not in str(logs)


@pytest.mark.parametrize("callback,accepted", [
    ("https://site.invalid/api/oauth/linuxdo?code=fresh&state=new", True),
    ("https://site.invalid/auth/linuxdo/callback?code=fresh", False),
    ("https://site.invalid/api/oauth/github?code=fresh&state=fresh", False),
    ("https://site.invalid.evil.test/api/oauth/linuxdo?code=fresh", False),
    ("https://evil-site.invalid/api/oauth/linuxdo?code=fresh", False),
    ("https://site.invalid:8443/api/oauth/linuxdo?code=fresh", False),
    ("http://site.invalid/api/oauth/linuxdo?code=fresh", False),
    ("https://site.invalid/api/oauth/linuxdo?state=only", False),
    ("https://user:secret@site.invalid/api/oauth/linuxdo?code=fresh", False),
])
def test_oauth_fresh_callback_only_requires_exact_origin_and_selected_provider(
    oauth_navigation_case, callback, accepted,
):
    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        case.page.navigation_request("https://connect.linux.do/oauth2/authorize?client_id=public&state=new&redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Flinuxdo")
        case.page.navigation_request(callback)
        case.page.navigate("https://site.invalid/checkin")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "linuxdo", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 0.02,
        )

    result = asyncio.run(scenario())
    assert result["landed_back"] is accepted
    assert result["fresh_evidence"]["callback_observed"] is accepted
    assert not result["fresh_evidence"]["provider_observed"]


@pytest.mark.parametrize("provider_url", [
    "https://evilgithub.com/login/oauth/authorize", "https://github.com.evil.test/login/oauth/authorize",
    "http://github.com/login/oauth/authorize", "https://github.com@evil.test/login/oauth/authorize",
])
def test_oauth_provider_lookalike_domain_cannot_establish_fresh_evidence(oauth_navigation_case, provider_url):
    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        case.page.navigate(provider_url)
        case.page.navigate("https://site.invalid/checkin")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 0.02,
        )

    result = asyncio.run(scenario())
    assert not result["landed_back"]
    assert not result["fresh_evidence"]["provider_observed"]
    assert result.get("page_kind") != "provider_authorization"


def test_oauth_pending_provider_request_does_not_turn_old_opener_into_callback(oauth_navigation_case):
    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        case.page.navigation_request("https://connect.linux.do/oauth2/authorize?state=new")
        return None

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "linuxdo", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 0.02,
        )

    result = asyncio.run(scenario())
    assert not result["landed_back"]
    case.client.assert_not_awaited()


def test_oauth_direct_flow_fetches_new_state_and_tracks_its_popup(oauth_navigation_case, monkeypatch):
    from unittest.mock import AsyncMock
    from urllib.parse import parse_qs, urlsplit

    case = oauth_navigation_case
    case.entry.return_value = None
    case.page.navigate("https://site.invalid/console?state=obsolete&code=obsolete")
    state_fetch = AsyncMock(return_value={"status": 200, "body": {"data": "new-site-state"}})
    monkeypatch.setattr(case.module, "api_get_json", state_fetch)

    async def authorize(url, **kwargs):
        assert parse_qs(urlsplit(url).query)["state"] == ["new-site-state"]
        assert 0 < kwargs["timeout"] <= 1000
        popup = _OAuthNavigationPage(url)
        case.page.emit("popup", popup)
        popup.navigate("https://site.invalid/api/oauth/linuxdo?code=new-code&state=new-site-state")
        popup.navigate("https://site.invalid/checkin")

    case.page.goto.side_effect = authorize

    async def scenario():
        deadline = asyncio.get_running_loop().time() + 1
        result = await case.module.trigger_oauth(
            case.page, "https://site.invalid", "linuxdo", require_fresh=True, deadline=deadline,
        )
        assert all(call.kwargs["deadline"] == deadline for call in case.solve.await_args_list)
        return result

    result = asyncio.run(scenario())
    assert result["landed_back"]
    case.page.goto.assert_awaited_once()
    state_fetch.assert_awaited_once_with(case.page, "https://site.invalid/api/oauth/state")
    assert "new-code" not in str(result)
    assert "new-site-state" not in str(result)


def test_oauth_approval_and_callback_share_the_original_deadline(oauth_navigation_case):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://github.com/login/oauth/authorize?state=private")
        return case.page

    button = SimpleNamespace(
        is_visible=AsyncMock(return_value=True),
        is_enabled=AsyncMock(return_value=True),
    )
    button.click = AsyncMock(side_effect=lambda **_kwargs: case.page.navigate("https://site.invalid/checkin"))
    case.page.query_selector.side_effect = lambda selector: button if selector.startswith("form") else None
    case.entry.side_effect = frontend

    async def scenario():
        deadline = asyncio.get_running_loop().time() + 1
        result = await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True, deadline=deadline,
        )
        assert all(call.kwargs["deadline"] == deadline for call in case.solve.await_args_list)
        assert 0 < button.click.await_args.kwargs["timeout"] <= 1000
        return result

    result = asyncio.run(scenario())
    assert result["landed_back"] and result["clicked"]
    button.click.assert_awaited_once()


@pytest.mark.parametrize("control_kind,action", [
    ("button", ""),  # action 省略时，表单默认提交到当前正式授权路径
    ("button", "/login/oauth/authorize?client_id=public"),
    ("input", "https://github.com/login/oauth/authorize?client_id=public"),
    ("button", "https://github.com/login/oauth/authorize?client_id=public&scope=user%3Aemail"),
])
def test_github_authorization_dom_variants_click_and_observe_callback(
    oauth_navigation_case, control_kind, action,
):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    control = SimpleNamespace(
        is_visible=AsyncMock(return_value=True),
        is_enabled=AsyncMock(return_value=True),
        evaluate=AsyncMock(return_value={"valid": True, "kind": control_kind, "action": action}),
        click=AsyncMock(side_effect=lambda **_kwargs: case.page.navigate(
            "https://site.invalid/api/oauth/github?code=fresh&state=fresh"
        )),
    )
    case.page.query_selector_all = AsyncMock(return_value=[control])

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://github.com/login/oauth/authorize?state=fresh&client_id=public&redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Fgithub")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["clicked"] and result["landed_back"], result
    control.click.assert_awaited_once()
    assert control.evaluate.await_count >= 1
    assert "https://github.com/login/oauth/authorize" not in str(result)


def test_github_account_selection_submit_requires_human_confirmation(oauth_navigation_case):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    candidate = SimpleNamespace(
        is_visible=AsyncMock(return_value=True),
        is_enabled=AsyncMock(return_value=True),
        evaluate=AsyncMock(return_value={"kind": "account_selection", "identity": "", "current": ""}),
        click=AsyncMock(),
    )
    case.page.query_selector_all = AsyncMock(return_value=[candidate])

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://github.com/login/account")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["need_human"] and result["human_reason"] == "account_selection"
    assert result["page_kind"] == "account_selection"
    candidate.click.assert_not_awaited()


def test_github_login_fields_are_classified_as_provider_login(oauth_navigation_case):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    marker = "input[name='login']"
    login_field = SimpleNamespace(is_visible=AsyncMock(return_value=True))
    case.page.query_selector.side_effect = lambda selector: login_field if selector == marker else None

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://github.com/login")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["need_human"] and result["human_reason"] == "login"
    assert result["page_kind"] == "provider_login"
    assert not result["clicked"]


def test_github_unavailable_authorization_candidate_returns_human_diagnostic(oauth_navigation_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    monkeypatch.setattr(case.module, "GITHUB_AUTHORIZATION_SETTLE_SECONDS", 0.0)
    control = SimpleNamespace(
        is_visible=AsyncMock(return_value=True),
        is_enabled=AsyncMock(return_value=False),
        evaluate=AsyncMock(return_value={"valid": True}),
        click=AsyncMock(),
    )
    case.page.query_selector_all = AsyncMock(side_effect=lambda selector: (
        [control] if selector == "button, input" else []
    ))

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://github.com/login/oauth/authorize?state=fresh&client_id=public&redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Fgithub")
        return case.page

    case.entry.side_effect = frontend
    logs = []

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", logs.append,
            require_fresh=True, deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["need_human"] and result["human_reason"] == "authorization_unavailable"
    assert result["page_kind"] == "provider_authorization"
    assert "GitHub 正式授权按钮持续不可用，需要人工处理" in str(logs)
    control.click.assert_not_awaited()


def test_github_exact_authorization_endpoint_without_recognized_control_is_diagnosed(
    oauth_navigation_case, monkeypatch,
):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    monkeypatch.setattr(case.module, "APPROVE_WAIT_SECONDS", 0.0)
    case.page.query_selector_all = AsyncMock(return_value=[])

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://github.com/login/oauth/authorize")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["page_kind"] == "provider_authorization"
    assert not result.get("clicked")
    assert result["timeout_stage"] == "approval"


def test_github_hidden_duplicate_authorization_control_does_not_abort_before_visible_control(
    oauth_navigation_case,
):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    visible_control = SimpleNamespace(
        is_visible=AsyncMock(side_effect=[False, True]),
        is_enabled=AsyncMock(return_value=True),
        evaluate=AsyncMock(return_value={"valid": True}),
        click=AsyncMock(side_effect=lambda **_kwargs: case.page.navigate(
            "https://site.invalid/api/oauth/github?code=fresh&state=fresh"
        )),
    )
    case.page.query_selector_all = AsyncMock(side_effect=lambda selector: (
        [visible_control] if selector == "button, input" else []
    ))

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://github.com/login/oauth/authorize?state=fresh&client_id=public&redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Fgithub")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["clicked"] and result["landed_back"], result
    visible_control.click.assert_awaited_once()


def test_github_temporarily_disabled_authorization_button_is_rechecked_before_failing(
    oauth_navigation_case,
):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    control = SimpleNamespace(
        is_visible=AsyncMock(return_value=True),
        is_enabled=AsyncMock(side_effect=[False, True]),
        evaluate=AsyncMock(return_value={"valid": True}),
        click=AsyncMock(side_effect=lambda **_kwargs: case.page.navigate(
            "https://site.invalid/api/oauth/github?code=fresh&state=fresh"
        )),
    )
    case.page.query_selector_all = AsyncMock(side_effect=lambda selector: (
        [control] if selector == "button, input" else []
    ))

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://github.com/login/oauth/authorize?state=fresh&client_id=public&redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Fgithub")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["clicked"] and result["landed_back"], result
    control.click.assert_awaited_once()


@pytest.mark.parametrize("popup", [False, True])
def test_github_authorization_page_times_out_in_approval_without_callback_wait(
    oauth_navigation_case, monkeypatch, popup,
):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    active = _OAuthNavigationPage("about:blank") if popup else case.page
    active.query_selector_all = AsyncMock(return_value=[])

    async def frontend(*_args, **_kwargs):
        if popup:
            case.page.emit("popup", active)
        active.navigate("https://github.com/login/oauth/authorize?client_id=public&state=private-state")
        return active

    case.entry.side_effect = frontend
    monkeypatch.setattr(case.module, "APPROVE_WAIT_SECONDS", 0.01)
    monkeypatch.setattr(case.module, "OAUTH_WAIT_SECONDS", 1.0)

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["clicked"] is False
    assert result["landed_back"] is False
    assert result["timeout_stage"] == "approval"
    assert result["page_kind"] == "provider_authorization"
    assert result["fresh_evidence"]["callback_observed"] is False
    assert result["navigation"]["state"] == "provider"
    assert result["navigation"]["provider_observed"] is True
    assert result["navigation"]["load_error"] == "none"
    assert result["navigation"]["recovery_attempted"] is False
    case.page.goto.assert_not_awaited()
    active.close.assert_not_awaited()


def test_oauth_cf_failure_keeps_structured_stage_diagnostics(oauth_navigation_case):
    case = oauth_navigation_case

    async def failed_cf(_page, **kwargs):
        kwargs["diagnostics"].update(
            stage="probe", target_kind="iframe", clicked=False, timeout_stage="locate", reason="target_not_found",
        )
        return False

    case.solve.side_effect = failed_cf
    result = asyncio.run(case.module.trigger_oauth(case.page, "https://site.invalid", "linuxdo", require_fresh=True))
    assert not result["landed_back"]
    assert result["cloudflare"]
    assert result["cf_diagnostics"] == {
        "stage": "provider_cf", "target_kind": "iframe", "clicked": False,
        "timeout_stage": "locate", "reason": "target_not_found",
    }
    case.page.query_selector.assert_not_awaited()


def test_oauth_unknown_page_logs_evidence_without_weakening_failure_gate(oauth_navigation_case):
    case = oauth_navigation_case

    async def unknown_page(_page, **kwargs):
        kwargs["diagnostics"].update(
            page_state="unknown", page_state_reason="page_query_failed", challenge_observed=False,
            reason="timeout", timeout_stage="page_wait",
        )
        return False

    case.solve.side_effect = unknown_page
    result = {"clicked": False, "landed_back": False}
    logs = []
    passed = asyncio.run(case.module._solve_oauth_cf(case.page, result, "provider_cf", None, logs.append))

    assert passed is False
    assert result["landed_back"] is False
    assert result["cloudflare"] is True, "保留既有阶段失败标志，不改变后续授权门槛"
    assert result["cf_diagnostics"]["challenge_observed"] is False
    assert any("页面状态尚未确认" in message for message in logs)
    assert all("Cloudflare 尚未通过" not in message for message in logs)
    case.page.query_selector.assert_not_awaited()


def test_oauth_popup_cf_stuck_moves_same_authorize_url_to_opener_once(oauth_navigation_case):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    authorize = "https://connect.linux.do/oauth2/authorize?client_id=public-client&state=secret-state"
    popup = _OAuthNavigationPage(authorize)
    popup.close = AsyncMock()

    async def frontend(*_args, **_kwargs):
        case.page.emit("popup", popup)
        return popup

    async def opener_goto(url, **_kwargs):
        case.page.navigate(url)
        case.page.navigate("https://site.invalid/api/oauth/linuxdo?code=fresh&state=secret-state")
        case.page.navigate("https://site.invalid/checkin")

    case.entry.side_effect = frontend
    case.page.goto.side_effect = opener_goto
    solved_pages = []

    async def solve(page, **_kwargs):
        solved_pages.append(page)
        return page is case.page  # 弹窗里不放行，主标签页放行

    case.solve.side_effect = solve
    logs = []
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", logs.append, require_fresh=True,
    ))

    assert result["landed_back"] and result["fresh_authorization"]
    assert solved_pages[0] is popup and solved_pages[1] is case.page
    popup.close.assert_awaited_once()
    case.page.goto.assert_awaited_once()
    assert case.page.goto.await_args.args[0] == authorize
    assert "secret-state" not in str(logs)


def test_oauth_main_tab_cf_stuck_does_not_reopen_authorization(oauth_navigation_case):
    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://connect.linux.do/oauth2/authorize?state=s")
        return case.page

    case.entry.side_effect = frontend
    case.solve.return_value = False
    result = asyncio.run(case.module.trigger_oauth(case.page, "https://site.invalid", "linuxdo", require_fresh=True))
    assert not result["landed_back"] and result["cloudflare"]
    assert case.solve.await_count == 1
    case.page.goto.assert_not_awaited()


@pytest.fixture
def oauth_recovery_case(oauth_navigation_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    case.clock = SimpleNamespace(now=case.module.time.monotonic())
    case.logs = []
    case.provider = "github"
    case.authorize = "https://github.com/login/oauth/authorize?client_id=public-client&state=private-state"
    case.popup = _OAuthNavigationPage("about:blank")
    case.popup.query_selector_all = AsyncMock(return_value=[])
    case.page.query_selector_all = AsyncMock(return_value=[])
    case.state_fetch = AsyncMock(side_effect=AssertionError("同链恢复不得申请新 state"))
    monkeypatch.setattr(case.module, "fetch_oauth_state", case.state_fetch)
    monkeypatch.setattr(case.module, "time", SimpleNamespace(monotonic=lambda: case.clock.now))

    async def sleep(seconds, deadline):
        remaining = deadline - case.clock.now
        if remaining <= 0:
            raise TimeoutError
        case.clock.now += min(seconds, remaining)
        await asyncio.sleep(0)

    async def frontend(*_args, **_kwargs):
        case.page.emit("popup", case.popup)
        case.popup.navigation_request(case.authorize)
        return case.popup

    async def run(budget=180):
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", case.provider, case.logs.append,
            require_fresh=True, deadline=case.clock.now + budget,
        )

    monkeypatch.setattr(case.module, "_oauth_sleep", sleep)
    case.entry.side_effect = frontend
    case.run = run
    return case


def test_oauth_blank_popup_recovers_same_observed_get_once(oauth_recovery_case):
    case = oauth_recovery_case

    async def recover(url, **kwargs):
        assert kwargs["wait_until"] == "commit"
        case.page.navigate(url)
        case.page.navigate("https://site.invalid/api/oauth/github?code=private-code&state=private-state")

    case.page.goto.side_effect = recover
    result = asyncio.run(case.run())
    assert result["landed_back"] and result["fresh_authorization"]
    assert result["navigation"]["recovery_attempted"] is True
    assert result["navigation"]["state"] == "site"
    case.popup.close.assert_awaited_once()
    case.page.goto.assert_awaited_once()
    assert case.page.goto.await_args.args[0] == case.authorize
    case.client.assert_not_awaited()
    case.state_fetch.assert_not_awaited()
    assert all(not listeners for page in (case.page, case.popup) for listeners in page.listeners.values())
    for secret in ("private-code", "private-state", "https://"):
        assert secret not in str(result) + str(case.logs)


@pytest.mark.parametrize("provider", ["github", "linuxdo"])
@pytest.mark.parametrize("failure,load_error", [
    ("exception", "network"), ("requestfailed", "network"), ("browser_error", "browser_error"),
])
def test_oauth_explicit_navigation_failure_is_not_cloudflare_and_recovery_is_bounded(
    oauth_recovery_case, provider, failure, load_error,
):
    from core.errors import TransientError
    from login.oauth import _oauth_error

    case = oauth_recovery_case
    case.provider = provider
    case.authorize = case.module.oauth_providers.get_oauth_provider(provider).build_authorize_url(
        "public-client", "private-state",
    )
    started = case.clock.now

    async def frontend(*_args, **_kwargs):
        case.page.emit("popup", case.popup)
        case.popup.navigate("chrome-error://chromewebdata/")
        request = case.popup.navigation_request(case.authorize)
        request.failure = "net::ERR_CONNECTION_RESET"
        case.popup.emit("requestfailed", request)
        return case.popup

    async def recover(url, **_kwargs):
        if failure == "exception":
            raise RuntimeError("NS_ERROR_NET_RESET " + url)
        case.page.navigate("chrome-error://chromewebdata/")
        if failure == "requestfailed":
            request = case.page.navigation_request(url)
            request.failure = "net::ERR_PROXY_CONNECTION_FAILED " + url
            case.page.emit("requestfailed", request)

    case.entry.side_effect = frontend
    case.page.goto.side_effect = recover
    result = asyncio.run(case.run())
    assert case.clock.now - started < 1
    assert result["error"] == "network_error"
    assert result["stage"] == result["page_kind"] == "provider_navigation"
    assert not result["landed_back"] and not result["fresh_authorization"]
    assert not result.get("cloudflare") and not result.get("need_human") and not result["clicked"]
    assert "timeout_stage" not in result and "timeout_kind" not in result
    assert result["remaining_seconds"] > 179
    assert result["navigation"]["state"] == "load_failed"
    assert result["navigation"]["load_error"] == load_error
    assert result["navigation"]["provider_observed"] is False
    assert result["navigation"]["recovery_attempted"] is True
    assert result["navigation"]["submission_observed"] is False
    assert case.module.oauth_failure_reason(result) == "network_error"
    assert case.module.oauth_checkin_result(None, None, result)["status"] == "network_error"
    error = _oauth_error(provider, "configured", result)
    assert isinstance(error, TransientError) and error.reason == "network_error"
    assert error.data["oauth"]["stage"] == "provider_navigation"
    assert error.data["oauth"]["navigation"] == result["navigation"]
    case.page.goto.assert_awaited_once()
    assert case.page.goto.await_args.args[0] == case.authorize
    case.popup.close.assert_awaited_once()
    case.solve.assert_not_awaited()
    case.state_fetch.assert_not_awaited()
    for secret in ("private-state", "public-client", "https://"):
        assert secret not in str(result) + str(case.logs) + str(error.data)


@pytest.mark.parametrize("outcome", ["callback", "requestfailed", "requestfinished"])
def test_oauth_recovered_failed_navigation_waits_for_inflight_get_before_finishing(
    oauth_recovery_case, monkeypatch, outcome,
):
    case = oauth_recovery_case
    original_sleep = case.module._oauth_sleep
    pending = []
    recovered_at = []

    async def recover(url, **_kwargs):
        case.page.navigate("chrome-error://chromewebdata/")
        failed = case.page.navigation_request(url)
        pending.append(case.page.navigation_request(url))
        case.page.navigate("chrome-error://chromewebdata/")  # 旧错误页迟到提交，也不能清掉新请求。
        failed.failure = "net::ERR_CONNECTION_RESET"
        case.page.emit("requestfailed", failed)
        case.page.emit("requestfinished", failed)  # 旧请求结束不能抹掉新 GET 的在途证据。
        recovered_at.append(case.clock.now)

    async def sleep(seconds, deadline):
        await original_sleep(seconds, deadline)
        if pending and case.clock.now - recovered_at[0] >= 0.5:
            request = pending.pop()
            if outcome == "callback":
                case.page.navigate(case.authorize)
                case.page.navigate("https://site.invalid/api/oauth/github?code=private-code&state=private-state")
                case.page.emit("requestfinished", request)
            else:
                request.failure = "net::ERR_CONNECTION_RESET"
                case.page.emit(outcome, request)

    case.page.goto.side_effect = recover
    monkeypatch.setattr(case.module, "_oauth_sleep", sleep)
    result = asyncio.run(case.run())
    assert result["landed_back"] is (outcome == "callback")
    assert result["fresh_authorization"] is (outcome == "callback")
    assert result["navigation"]["state"] == ("site" if outcome == "callback" else "load_failed")
    assert result["navigation"]["load_error"] == ("none" if outcome == "callback" else "network")
    assert result["navigation"]["recovery_attempted"] is True
    assert result.get("error") == (None if outcome == "callback" else "network_error")
    assert case.clock.now - recovered_at[0] == 0.5
    case.page.goto.assert_awaited_once()
    case.popup.close.assert_awaited_once()
    case.state_fetch.assert_not_awaited()


def test_oauth_recovered_slow_blank_navigation_still_waits_for_original_budget(oauth_recovery_case):
    case = oauth_recovery_case
    started = case.clock.now
    case.page.goto.side_effect = None
    case.page.goto.return_value = None  # GET 已发出但尚未提交，不能仅因恢复用尽而推断失败。
    result = asyncio.run(case.run(budget=40))
    assert case.clock.now - started == 40
    assert result["error"] == "oauth_timeout"
    assert result["timeout_kind"] == "overall"
    assert result["navigation"]["state"] == "uncommitted"
    assert result["navigation"]["load_error"] == "none"
    assert result["navigation"]["recovery_attempted"] is True
    assert not result["landed_back"] and not result.get("need_human")
    case.page.goto.assert_awaited_once()
    case.popup.close.assert_awaited_once()
    case.state_fetch.assert_not_awaited()


@pytest.mark.parametrize("lock", ["clicked", "intermediate", "submission"])
def test_oauth_recovered_load_failure_after_authorization_only_observes(oauth_recovery_case, monkeypatch, lock):
    from unittest.mock import AsyncMock

    case = oauth_recovery_case
    provider = case.module.oauth_providers.get_oauth_provider("github")
    button = SimpleNamespace(is_visible=AsyncMock(return_value=True), is_enabled=AsyncMock(return_value=True),
                             click=AsyncMock())

    async def submit(**_kwargs):
        case.page.navigate("chrome-error://chromewebdata/")
        raise TimeoutError("授权可能已经提交，只能观察")

    async def recover(url, **_kwargs):
        case.page.navigate(url)
        if lock == "submission":
            request = case.page.navigation_request(url, method="POST")
            case.page.navigate("chrome-error://chromewebdata/")
            request.failure = "net::ERR_CONNECTION_RESET"
            case.page.emit("requestfailed", request)
            raise RuntimeError("net::ERR_CONNECTION_RESET")

    button.click.side_effect = submit
    if lock == "intermediate":
        monkeypatch.setattr(provider, "intermediate_action", AsyncMock(return_value=("continue", button, False)))
    else:
        case.page.query_selector.side_effect = lambda selector: button if selector in provider.approve_selectors else None
    case.page.goto.side_effect = recover
    monkeypatch.setattr(case.module, "OAUTH_WAIT_SECONDS", 1)
    result = asyncio.run(case.run())
    assert result["error"] == "oauth_timeout" and result["timeout_stage"] == "callback"
    assert result["navigation"]["state"] == "load_failed"
    assert result["navigation"]["recovery_attempted"] is True
    assert result["navigation"]["submission_observed"] is (lock == "submission")
    assert result["clicked"] is (lock == "clicked")
    assert result.get("intermediate_clicked", False) is (lock == "intermediate")
    assert not result["landed_back"] and not result.get("need_human")
    assert button.click.await_count == int(lock != "submission")
    case.page.goto.assert_awaited_once()
    case.popup.close.assert_awaited_once()
    case.state_fetch.assert_not_awaited()


@pytest.mark.parametrize("mismatch", ["state", "provider"])
def test_oauth_recovery_callback_mismatch_is_not_reclassified_as_network_error(oauth_recovery_case, mismatch):
    case = oauth_recovery_case

    async def recover(url, **_kwargs):
        case.page.navigate(url)
        provider = "linuxdo" if mismatch == "provider" else "github"
        state = "different-state" if mismatch == "state" else "private-state"
        case.page.navigation_request(f"https://site.invalid/api/oauth/{provider}?code=private-code&state={state}")
        case.page.navigate("chrome-error://chromewebdata/")

    case.page.goto.side_effect = recover
    result = asyncio.run(case.run())
    assert result["error"] == ("oauth_callback_mismatch" if mismatch == "state" else "oauth_provider_mismatch")
    assert not result["landed_back"] and not result["fresh_authorization"]
    assert not result.get("need_human")
    case.page.goto.assert_awaited_once()
    case.popup.close.assert_awaited_once()
    case.state_fetch.assert_not_awaited()


@pytest.mark.parametrize("diagnostics", [
    {"preserve_page": True}, {"retry_allowed": False}, {"blocked": True},
    {"status": "pending"}, {"status": "verifying"}, {"status": "click_unconfirmed"},
    {"observation_status": "pending"}, {"observation_status": "verifying"},
    {"observation_status": "click_unconfirmed"},
])
def test_oauth_recovered_navigation_failure_respects_challenge_preserve_lock(oauth_recovery_case, diagnostics):
    case = oauth_recovery_case
    provider = case.module.oauth_providers.get_oauth_provider("github")
    attempt = case.module._OAuthAttempt("https://site.invalid", provider, True)
    attempt.watch(case.page)
    attempt.armed = True
    request = case.page.navigation_request(case.authorize)
    request.failure = "net::ERR_CONNECTION_RESET"
    case.page.emit("requestfailed", request)
    attempt.recovery_attempted = True
    result = {"clicked": False, "landed_back": False, "cf_diagnostics": diagnostics.copy()}
    try:
        result = asyncio.run(case.module.finish_oauth_authorization(
            case.page, "https://site.invalid", provider, result, case.logs.append,
            require_fresh=True, deadline=case.clock.now + 1, attempt=attempt,
        ))
        assert result["error"] == "oauth_timeout"
        assert result["navigation"]["state"] == "load_failed"
        assert result["cf_diagnostics"] == diagnostics
        case.page.goto.assert_not_awaited()
        case.popup.close.assert_not_awaited()
    finally:
        attempt.close()


@pytest.mark.parametrize("phase", ["initial", "approval"])
@pytest.mark.parametrize("popup", [False, True])
def test_oauth_cf_recovery_shares_one_budget_across_phases(oauth_recovery_case, monkeypatch, phase, popup):
    from unittest.mock import AsyncMock

    case = oauth_recovery_case
    if popup:
        case.popup.navigate(case.authorize)
    else:
        async def frontend(*_args, **_kwargs):
            case.page.navigate(case.authorize)
            return case.page
        case.entry.side_effect = frontend
    case.solve.side_effect = [False, True, False] if phase == "initial" else [True, False, False]
    # 入口页无 CF；provider 弹窗/恢复后的主标签页都有，第二次失败不得再重载。
    monkeypatch.setattr(case.module.bypass, "has_cloudflare_challenge", AsyncMock(
        side_effect=lambda page: page.url == case.authorize,
    ))
    result = asyncio.run(case.run())
    assert result["cloudflare"] and not result["landed_back"]
    assert result["cf_diagnostics"]["stage"] == "approval_cf"
    assert result["navigation"]["recovery_attempted"] is True
    assert case.solve.await_count == 3
    case.page.goto.assert_awaited_once()
    assert case.popup.close.await_count == int(popup)
    case.state_fetch.assert_not_awaited()
    assert case.page.goto.await_args.args[0] == case.authorize


def test_oauth_blank_recovery_spends_the_cf_recovery_budget(oauth_recovery_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_recovery_case
    case.solve.return_value = False
    monkeypatch.setattr(case.module.bypass, "has_cloudflare_challenge", AsyncMock(
        side_effect=lambda page: page.url == case.authorize,
    ))
    result = asyncio.run(case.run())
    assert result["cloudflare"] and not result["landed_back"]
    assert result["navigation"]["recovery_attempted"] is True
    case.solve.assert_awaited_once()
    case.page.goto.assert_awaited_once()
    case.popup.close.assert_awaited_once()


@pytest.mark.parametrize("intermediate", [False, True])
def test_oauth_blank_after_authentication_submit_never_replays(oauth_recovery_case, monkeypatch, intermediate):
    from unittest.mock import AsyncMock
    from browser.oauth_providers import get_oauth_provider

    case = oauth_recovery_case
    provider = get_oauth_provider("github")
    case.popup.navigate(case.authorize)
    button = SimpleNamespace(is_visible=AsyncMock(return_value=True), is_enabled=AsyncMock(return_value=True),
                             click=AsyncMock())

    async def submit(**_kwargs):
        case.popup.navigation_request(case.authorize, method="POST")
        case.popup.navigate("about:blank")
        raise TimeoutError("认证已经提交，导航尚未完成")

    button.click.side_effect = submit
    if intermediate:
        monkeypatch.setattr(provider, "intermediate_action", AsyncMock(return_value=("continue", button, False)))
    else:
        case.popup.query_selector.side_effect = lambda selector: button if selector in provider.approve_selectors else None
    monkeypatch.setattr(case.module, "OAUTH_WAIT_SECONDS", 1)
    result = asyncio.run(case.run())
    assert result["timeout_stage"] == "callback"
    assert result.get("intermediate_clicked", False) is intermediate
    assert result["clicked"] is not intermediate
    assert result["navigation"]["submission_observed"] is True
    assert result["navigation"]["recovery_attempted"] is False
    button.click.assert_awaited_once()
    case.popup.close.assert_not_awaited()
    case.page.goto.assert_not_awaited()
    case.state_fetch.assert_not_awaited()


def test_oauth_blank_popup_with_insufficient_budget_never_starts_recovery(oauth_recovery_case):
    case = oauth_recovery_case
    started = case.clock.now
    result = asyncio.run(case.run(budget=1))
    assert result["timeout_kind"] == "overall"
    assert case.clock.now - started <= 1
    assert result["navigation"]["state"] == "uncommitted"
    assert result["navigation"]["recovery_attempted"] is False
    case.page.goto.assert_not_awaited()
    case.popup.close.assert_not_awaited()
    case.solve.assert_not_awaited()


@pytest.mark.parametrize("authorize", [
    "https://github.com.evil.invalid/login/oauth/authorize?client_id=p&state=s",
    "https://content.github.com/login/oauth/authorize?client_id=p&state=s",
    "http://github.com/login/oauth/authorize?client_id=p&state=s",
    "https://github.com:8443/login/oauth/authorize?client_id=p&state=s",
    "https://user:private-token@github.com/login/oauth/authorize?client_id=p&state=s",
    "https://github.com/session?client_id=p&state=s",
    "https://github.com/login/oauth/authorize?state=s",
    "https://github.com/login/oauth/authorize?client_id=p",
    "https://github.com/login/oauth/authorize?client_id=p&state=s&state=other",
    "https://github.com/login/oauth/authorize?client_id=p&state=s#fragment",
    "https://github.com/login/oauth/authorize?client_id=p&state=s&response_type=token",
    "https://github.com/login/oauth/authorize?client_id=p&state=s&code=private-code",
    "https://github.com/login/oauth/authorize?client_id=p&state=s&redirect_uri=https://evil.invalid/callback",
])
def test_oauth_popup_recovery_rejects_unverifiable_authorize_url(oauth_recovery_case, authorize):
    from browser.oauth_providers import get_oauth_provider

    case = oauth_recovery_case
    attempt = case.module._OAuthAttempt("https://site.invalid", get_oauth_provider("github"), True)
    attempt.watch(case.page)
    attempt.armed = True
    case.page.emit("popup", case.popup)
    case.popup.navigation_request(authorize)
    try:
        recovered = asyncio.run(case.module._recover_oauth_navigation(
            case.popup, attempt, {}, case.clock.now + 180, case.logs.append,
        ))
        assert recovered is None and not attempt.recovery_attempted
        case.page.goto.assert_not_awaited()
        case.popup.close.assert_not_awaited()
    finally:
        attempt.close()


@pytest.mark.parametrize("lock", ["post", "callback", "mismatch", "ambiguous", "second_chain", "expired", "foreign_opener"])
def test_oauth_popup_recovery_checks_chain_identity_and_budget_before_actions(oauth_recovery_case, lock):
    from browser.oauth_providers import get_oauth_provider

    case = oauth_recovery_case
    attempt = case.module._OAuthAttempt("https://site.invalid", get_oauth_provider("github"), True)
    attempt.watch(case.page)
    attempt.armed = True
    case.page.emit("popup", case.popup)
    case.popup.navigation_request(case.authorize)
    deadline = case.clock.now + 180
    if lock == "post":
        case.popup.navigation_request(case.authorize, method="POST")
    elif lock in {"callback", "mismatch"}:
        provider = "github" if lock == "callback" else "linuxdo"
        case.popup.navigation_request(f"https://site.invalid/api/oauth/{provider}?code=private-code")
    elif lock == "ambiguous":
        case.popup.navigation_request(case.authorize.replace("private-state", "different-state"))
    elif lock == "second_chain":
        case.page.navigation_request(case.authorize.replace("private-state", "different-state"))
    elif lock == "expired":
        deadline = case.clock.now
    else:
        case.page.navigate("https://unrelated.invalid/login")
    try:
        recovered = asyncio.run(case.module._recover_oauth_navigation(
            case.popup, attempt, {}, deadline, case.logs.append,
        ))
        assert recovered is None and not attempt.recovery_attempted
        case.page.goto.assert_not_awaited()
        case.popup.close.assert_not_awaited()
    finally:
        attempt.close()


@pytest.mark.parametrize("during_close", [
    "callback", "post", "expired", "close_failed", "popup_state", "opener_state", "opener_ambiguous",
])
def test_oauth_popup_recovery_rechecks_after_close_and_never_retries(oauth_recovery_case, during_close):
    from browser.oauth_providers import get_oauth_provider

    case = oauth_recovery_case
    attempt = case.module._OAuthAttempt("https://site.invalid", get_oauth_provider("github"), True)
    attempt.watch(case.page)
    attempt.armed = True
    case.page.emit("popup", case.popup)
    case.popup.navigation_request(case.authorize)
    deadline = case.clock.now + 180

    async def close():
        if during_close == "callback":
            case.popup.navigation_request("https://site.invalid/api/oauth/github?code=private-code")
        elif during_close == "post":
            case.popup.navigation_request(case.authorize, method="POST")
        elif during_close in {"popup_state", "opener_state", "opener_ambiguous"}:
            changed = case.authorize.replace("private-state", "different-state")
            if during_close == "popup_state":
                case.popup.navigation_request(changed)
            else:
                if during_close == "opener_ambiguous":
                    case.page.navigation_request(case.authorize)
                case.page.navigation_request(changed)
        elif during_close == "expired":
            case.clock.now = deadline
        else:
            raise TimeoutError

    case.popup.close.side_effect = close

    async def scenario():
        for _ in range(2):
            assert await case.module._recover_oauth_navigation(
                case.popup, attempt, {}, deadline, case.logs.append,
            ) is None

    try:
        asyncio.run(scenario())
        assert attempt.recovery_attempted
        case.popup.close.assert_awaited_once()
        case.page.goto.assert_not_awaited()
    finally:
        attempt.close()


@pytest.mark.parametrize("related", [False, True])
def test_oauth_early_request_failure_only_binds_to_confirmed_popup(oauth_recovery_case, related):
    case = oauth_recovery_case
    context = _OAuthNavigationPage()
    case.page.context = context
    case.popup.context = context

    async def frontend(*_args, **_kwargs):
        request = SimpleNamespace(url=case.authorize, frame=case.popup.main_frame, method="GET",
                                  is_navigation_request=lambda: True, failure="net::ERR_CONNECTION_RESET")
        context.emit("request", request)
        context.emit("requestfailed", request)
        if related:
            case.page.emit("popup", case.popup)
            return case.popup
        return case.page

    case.entry.side_effect = frontend
    result = asyncio.run(case.run(budget=1))
    assert result["navigation"]["state"] == ("load_failed" if related else "site")
    assert result["navigation"]["load_error"] == ("network" if related else "none")
    assert result["navigation"]["provider_requested"] is related
    case.page.goto.assert_not_awaited()
    assert all(not listeners for listeners in context.listeners.values())
    assert "private-state" not in str(result) + str(case.logs)


@pytest.mark.parametrize("failure,expected", [
    ("net::ERR_CONNECTION_RESET", "load_failed"),
    ("net::ERR_ABORTED", "provider"),
    ("NS_BINDING_ABORTED", "provider"),
])
def test_oauth_navigation_failure_clears_only_after_new_commit(oauth_navigation_case, failure, expected):
    from browser.oauth_providers import get_oauth_provider

    case = oauth_navigation_case
    attempt = case.module._OAuthAttempt("https://site.invalid", get_oauth_provider("github"), True)
    attempt.watch(case.page)
    attempt.armed = True
    authorize = "https://github.com/login/oauth/authorize?client_id=p&state=s"
    try:
        case.page.navigate(authorize)
        request = case.page.navigation_request(authorize)
        request.failure = failure
        case.page.emit("requestfailed", request)
        assert attempt.navigation_state(case.page) == expected
        case.page.navigate(authorize)
        result = {}
        attempt.evidence(result)
        assert result["navigation"]["state"] == "provider"
        assert result["navigation"]["load_error"] == "none"
    finally:
        attempt.close()


def test_oauth_callback_page_still_under_cf_cannot_be_success(oauth_navigation_case):
    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        case.page.navigation_request("https://connect.linux.do/oauth2/authorize?client_id=public&state=new&redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Flinuxdo")
        case.page.navigate("https://site.invalid/api/oauth/linuxdo?code=new&state=new")
        case.page.navigate("https://site.invalid/checkin")
        return case.page

    case.entry.side_effect = frontend
    case.solve.side_effect = [True, False]
    result = asyncio.run(case.module.trigger_oauth(case.page, "https://site.invalid", "linuxdo", require_fresh=True))
    assert not result["landed_back"]
    assert result["cloudflare"]
    assert result["cf_diagnostics"]["stage"] == "callback_cf"


@pytest.mark.parametrize("stage", ["site_entry", "state", "provider_navigation", "provider_cf"])
def test_oauth_original_deadline_bounds_each_stalled_phase(oauth_navigation_case, monkeypatch, stage):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case

    async def stalled(*_args, **_kwargs):
        await asyncio.Event().wait()

    if stage == "site_entry":
        case.entry.side_effect = stalled
    elif stage == "provider_cf":
        case.solve.side_effect = stalled
    else:
        case.entry.return_value = None
        if stage == "state":
            monkeypatch.setattr(case.module, "api_get_json", stalled)
        else:
            monkeypatch.setattr(case.module, "fetch_oauth_state", AsyncMock(return_value=("new-state", "ok")))
            case.page.goto.side_effect = stalled

    async def scenario():
        return await asyncio.wait_for(case.module.trigger_oauth(
            case.page, "https://site.invalid", "linuxdo", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 0.02,
        ), timeout=1)

    result = asyncio.run(scenario())
    assert result["error"] == "oauth_timeout"
    assert result["timeout_stage"] == stage
    assert not result["landed_back"]
    if stage == "provider_cf":
        assert result["cloudflare"]
        assert result["cf_diagnostics"]["timeout_stage"] == stage


def test_oauth_expired_budget_performs_no_browser_actions(oauth_navigation_case):
    case = oauth_navigation_case
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", require_fresh=True, deadline=0,
    ))
    assert result["error"] == "oauth_timeout"
    assert not result["landed_back"]
    case.entry.assert_not_awaited()
    case.solve.assert_not_awaited()


def test_oauth_redacts_state_responses_and_collected_errors(oauth_navigation_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    response = {"status": 400, "body": {"error": "state=hidden-state token=hidden-token"}}
    monkeypatch.setattr(case.module, "api_get_json", AsyncMock(return_value=response))
    logs = []
    _state, diagnostic = asyncio.run(case.module.fetch_oauth_state(case.page, "https://site.invalid", logs.append))
    assert "hidden-state" not in diagnostic
    assert "hidden-token" not in diagnostic
    case.messages.return_value = [
        "error: https://site.invalid/callback?code=hidden-code&state=hidden-state Cookie: secret-cookie",
        'error: {"access_token":"secret-token"}',
    ]
    case.solve.return_value = False
    result = asyncio.run(case.module.trigger_oauth(case.page, "https://site.invalid", "linuxdo", logs.append))
    combined = str(result) + str(logs)
    for secret in ("hidden-code", "hidden-state", "hidden-token", "secret-cookie", "secret-token", "https://"):
        assert secret not in combined


def test_oauth_navigation_exception_never_logs_sensitive_driver_call_log(oauth_navigation_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    case.entry.return_value = None
    monkeypatch.setattr(case.module, "fetch_oauth_state", AsyncMock(return_value=("private-state", "ok")))
    case.page.goto.side_effect = RuntimeError(
        "Browser has been closed https://site.invalid/callback?code=private-code&state=private-state "
        "Cookie: private-cookie"
    )
    logs = []
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", logs.append, require_fresh=True,
    ))
    assert not result["landed_back"]
    assert result["driver_crashed"]
    case.page.goto.assert_awaited_once()
    for secret in ("private-code", "private-state", "private-cookie", "https://"):
        assert secret not in str(logs) + str(result)


def test_oauth_cancellation_propagates_and_removes_attempt_listeners(oauth_navigation_case):
    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        raise asyncio.CancelledError

    case.entry.side_effect = frontend
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(case.module.trigger_oauth(case.page, "https://site.invalid", "linuxdo", require_fresh=True))
    assert all(not listeners for listeners in case.page.listeners.values())


def test_oauth_click_that_navigates_then_raises_does_not_dispatch_again(oauth_navigation_case):
    from unittest.mock import AsyncMock
    from browser import oauth_providers

    case = oauth_navigation_case
    attempt = case.module._OAuthAttempt("https://site.invalid", oauth_providers.get_oauth_provider("linuxdo"), True)
    attempt.watch(case.page)
    attempt.armed = True

    async def click(**_kwargs):
        case.page.navigate("https://connect.linux.do/oauth2/authorize?state=new")
        raise RuntimeError("navigation interrupted")

    locator = SimpleNamespace(click=AsyncMock(side_effect=click), dispatch_event=AsyncMock())

    async def scenario():
        return await case.module.maybe_click_with_popup(
            case.page, locator, lambda _msg: None, attempt=attempt,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    assert asyncio.run(scenario()) is case.page
    locator.click.assert_awaited_once()
    locator.dispatch_event.assert_not_awaited()
    attempt.close()
    assert all(not listeners for listeners in case.page.listeners.values())


@pytest.fixture
def linuxdo_safety_case(monkeypatch):
    from unittest.mock import AsyncMock, Mock
    from scripts.tasks import linuxdo_browse

    page = _OAuthNavigationPage("https://linux.do/latest")
    lease = SimpleNamespace(
        new_page=AsyncMock(return_value=page), goto=AsyncMock(), dismiss_popups=AsyncMock(),
        mark_authenticated=Mock(), export_state=AsyncMock(), restore_state=AsyncMock(),
        screenshot=AsyncMock(return_value="offline-evidence.png"),
        oauth=AsyncMock(side_effect=AssertionError("论坛复用不能发起OAuth")),
    )
    manager = AsyncMock()
    manager.__aenter__.return_value = lease
    ctx = SimpleNamespace(
        credentials=SimpleNamespace(browser_state=linuxdo_browse.encode_state({
            "cookies": [{"name": "_t", "value": "test-forum-session", "domain": "linux.do", "path": "/"}],
            "origins": [],
        })),
        base_url="https://linux.do", args={"provider": "linuxdo"},
        account=SimpleNamespace(base_url="https://linux.do", login=SimpleNamespace(provider="linuxdo", account="default")),
        browser=SimpleNamespace(lease=Mock(return_value=manager)), deadline=None, log=Mock(),
        oauth_state=Mock(), remaining_seconds=lambda: 21,
        store=SimpleNamespace(get=Mock(return_value=None), put=Mock(return_value=True)),
    )
    solve = AsyncMock(return_value=SimpleNamespace(ok=False, reason="verifying", data={
        "status": "verifying", "stage": "observation", "preserve_page": True, "retry_allowed": False,
    }))
    probe = AsyncMock(return_value={"authenticated": True, "status": 200, "throttled": False})
    monkeypatch.setattr(linuxdo_browse.bypass.TurnstileBypass, "solve_result", solve)
    monkeypatch.setattr(linuxdo_browse, "_is_challenge", AsyncMock(return_value=True))
    monkeypatch.setattr(linuxdo_browse, "_safe_goto", AsyncMock())
    monkeypatch.setattr(linuxdo_browse, "_wait_loaded", AsyncMock(return_value=True))
    monkeypatch.setattr(linuxdo_browse, "_session_probe", probe)
    return SimpleNamespace(module=linuxdo_browse, ctx=ctx, page=page, lease=lease, solve=solve, probe=probe)


def test_linuxdo_cf_failure_keeps_shared_forum_state_and_actual_diagnostics(linuxdo_safety_case):
    from core.errors import VerificationRequired
    from core.manifest import LoginOption

    case = linuxdo_safety_case

    async def unresolved(_page, **kwargs):
        assert kwargs["deadline"] is not None
        assert 0 < kwargs["timeout"] <= 50
        assert kwargs["mode"] == "page_access"
        kwargs["diagnostics"].update(target_kind="iframe", clicked=False, reason="target_not_found")
        return SimpleNamespace(ok=False, reason="verifying", data={"status":"verifying", "stage":"observation", "preserve_page":True, "retry_allowed":False})

    case.solve.side_effect = unresolved
    with pytest.raises(VerificationRequired) as error:
        asyncio.run(case.module.login(case.ctx, LoginOption("oauth")))
    assert error.value.reason == "need_verification"
    assert error.value.data["cf_diagnostics"]["flow_stage"] == "session_cf"
    assert error.value.data["cf_diagnostics"]["reason"] == "target_not_found"
    case.probe.assert_not_awaited()
    case.lease.mark_authenticated.assert_not_called()
    case.lease.export_state.assert_not_awaited()
    case.lease.restore_state.assert_not_awaited()
    case.lease.oauth.assert_not_awaited()


def test_linuxdo_cf_budget_timeout_reports_current_stage_without_ip_assumption(linuxdo_safety_case):
    from core.errors import VerificationRequired
    from core.manifest import LoginOption

    case = linuxdo_safety_case
    case.ctx.deadline = SimpleNamespace(remaining=lambda: 20.02)

    async def stalled(*_args, **_kwargs):
        await asyncio.Event().wait()

    case.solve.side_effect = stalled

    async def scenario():
        with pytest.raises(VerificationRequired) as error:
            await asyncio.wait_for(case.module.login(case.ctx, LoginOption("oauth")), timeout=1)
        return error.value

    error = asyncio.run(scenario())
    assert error.reason == "need_verification"
    assert error.data["timeout_stage"] == "session_cf"
    assert error.data["cf_diagnostics"]["timeout_stage"] == "session_cf"
    assert "IP" not in error.message and "代理" not in error.message
    case.lease.mark_authenticated.assert_not_called()


def test_linuxdo_past_cleared_cf_does_not_mask_later_session_probe_timeout(linuxdo_safety_case):
    from core.errors import LoginRequired, TransientError, VerificationRequired
    from core.manifest import LoginOption

    case = linuxdo_safety_case
    # 留足进入探测协程的调度余量；20ms 在并发回归中可能先在导航阶段到期。
    case.ctx.deadline = SimpleNamespace(remaining=lambda: 20.2)
    case.solve.return_value = SimpleNamespace(ok=True, reason="", data={"status":"passed", "stage":"page_access"})

    async def stalled(*_args, **_kwargs):
        await asyncio.Event().wait()

    case.probe.side_effect = stalled
    # 页面挑战已通过，但接口没有返回答复：既非验证失败，也不能证明登录态失效。
    with pytest.raises(TransientError) as error:
        asyncio.run(case.module.login(case.ctx, LoginOption("oauth")))
    assert not isinstance(error.value, (LoginRequired, VerificationRequired))
    assert error.value.data["timeout_stage"] == "session_verification"
    assert "session_probe" not in error.value.data
    case.probe.assert_awaited_once()
    case.lease.mark_authenticated.assert_not_called()


def test_linuxdo_browse_cf_failure_never_records_daily_success(linuxdo_safety_case):
    case = linuxdo_safety_case
    case.ctx.args = {"post_count": 1, "min_read_seconds": 5, "max_read_seconds": 5}
    outcome = asyncio.run(case.module.run(case.ctx))
    assert not outcome.ok
    assert outcome.reason == "need_verification"
    assert outcome.data["posts_read"] == 0
    assert outcome.data["completed"] is False
    assert outcome.data["cf_diagnostics"]["flow_stage"] == "list_cf"
    case.ctx.store.put.assert_not_called()
    case.lease.mark_authenticated.assert_not_called()


def test_linuxdo_topic_cf_failure_does_not_reach_body_or_read_count(linuxdo_safety_case):
    from core.errors import VerificationRequired
    from unittest.mock import AsyncMock

    case = linuxdo_safety_case
    case.page.wait_for_selector = AsyncMock()

    async def scenario():
        deadline = asyncio.get_running_loop().time() + 0.5
        with pytest.raises(VerificationRequired) as error:
            await case.module._open_topic(
                case.lease, case.page, "https://linux.do/t/123", notes={"deadline": deadline, "log": case.ctx.log},
            )
        assert case.solve.await_args.kwargs["deadline"] == deadline
        return error.value

    error = asyncio.run(scenario())
    assert error.data["cf_diagnostics"]["flow_stage"] == "topic_cf"
    case.page.wait_for_selector.assert_not_awaited()


@pytest.mark.parametrize("belongs_to_opener", [True, False])
def test_oauth_fast_popup_callback_is_correlated_to_this_opener(oauth_navigation_case, belongs_to_opener):
    case = oauth_navigation_case
    context = _OAuthNavigationPage("about:blank")
    case.page.context = context

    async def frontend(*_args, **_kwargs):
        popup = _OAuthNavigationPage("https://site.invalid/checkin")
        popup.context = context
        context.emit("request", SimpleNamespace(
            url="https://connect.linux.do/oauth2/authorize?client_id=public&state=fast-state&redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Flinuxdo",
            frame=popup.main_frame, is_navigation_request=lambda: True,
        ))
        context.emit("request", SimpleNamespace(
            url="https://site.invalid/api/oauth/linuxdo?code=fast-code&state=fast-state",
            frame=popup.main_frame, is_navigation_request=lambda: True,
        ))
        if belongs_to_opener:
            case.page.emit("popup", popup)
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "linuxdo", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 0.02,
        )

    result = asyncio.run(scenario())
    assert result["landed_back"] is belongs_to_opener
    assert result["fresh_authorization"] is belongs_to_opener
    assert all(not listeners for listeners in context.listeners.values())
    assert "fast-code" not in str(result)


def test_oauth_fresh_frontend_reopens_login_without_old_query(oauth_navigation_case, monkeypatch):
    case = oauth_navigation_case
    monkeypatch.setattr(case.module, "click_site_oauth_entry", case.frontend_function)
    case.page.navigate("https://site.invalid/login?state=obsolete&code=obsolete")

    async def login_navigation(url, **_kwargs):
        assert url == "https://site.invalid/login"
        case.page.navigate("https://connect.linux.do/oauth2/authorize?state=new-state")
        case.page.navigate("https://site.invalid/checkin")

    case.page.goto.side_effect = login_navigation
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", require_fresh=True,
    ))
    assert result["landed_back"] and result["fresh_authorization"]
    case.page.goto.assert_awaited_once()
    case.client.assert_not_awaited()


def test_oauth_site_entry_cf_failure_does_not_fall_into_waf_or_second_chain(oauth_navigation_case):
    case = oauth_navigation_case
    case.module.bypass.has_cloudflare_challenge.return_value = True
    case.solve.return_value = False
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", require_fresh=True,
    ))
    assert result["cloudflare"] and not result["landed_back"]
    assert result["cf_diagnostics"]["stage"] == "site_entry_cf"
    assert not result.get("waf_blocked")
    case.entry.assert_not_awaited()
    case.client.assert_not_awaited()


def test_oauth_delayed_frontend_navigation_wins_over_failed_fallback_state(oauth_navigation_case, monkeypatch):
    case = oauth_navigation_case
    case.entry.return_value = None

    async def state_request(*_args, **_kwargs):
        case.page.navigate("https://connect.linux.do/oauth2/authorize?state=frontend-state")
        case.page.navigate("https://site.invalid/checkin")
        return "", "no response"

    monkeypatch.setattr(case.module, "fetch_oauth_state", state_request)
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", require_fresh=True,
    ))
    assert result["landed_back"] and result["fresh_authorization"]
    assert "state_error" not in result
    case.page.goto.assert_not_awaited()


def test_oauth_unfinished_provider_popup_cannot_turn_opener_refresh_into_return(oauth_navigation_case):
    case = oauth_navigation_case

    async def frontend(*_args, **_kwargs):
        popup = _OAuthNavigationPage("https://connect.linux.do/oauth2/authorize?state=pending")
        case.page.emit("popup", popup)
        case.page.navigate("https://site.invalid/console#unrelated-refresh")
        return case.page

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "linuxdo", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 0.02,
        )

    result = asyncio.run(scenario())
    assert result["fresh_evidence"]["provider_observed"]
    assert not result["landed_back"]
    assert not result["fresh_authorization"]


def test_oauth_closed_callback_popup_can_use_same_origin_opener_for_server_verification(oauth_navigation_case):
    case = oauth_navigation_case
    case.page.navigate("https://site.invalid/login")

    async def frontend(*_args, **_kwargs):
        popup = _OAuthNavigationPage("https://connect.linux.do/oauth2/authorize?state=fresh&client_id=public&redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Flinuxdo")
        case.page.emit("popup", popup)
        popup.navigation_request("https://site.invalid/api/oauth/linuxdo?code=fresh&state=fresh")
        popup.is_closed = lambda: True
        return popup

    case.entry.side_effect = frontend
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", require_fresh=True,
    ))
    assert result["landed_back"] and result["fresh_authorization"]
    assert result["fresh_evidence"]["callback_observed"]
    assert all(call.args[0] is case.page for call in case.solve.await_args_list)


def test_linuxdo_reappearing_cf_vetoes_authenticated_cookie_probe(linuxdo_safety_case):
    from core.errors import VerificationRequired
    from core.manifest import LoginOption

    case = linuxdo_safety_case
    case.solve.return_value = SimpleNamespace(ok=True, reason="", data={"status":"passed", "stage":"page_access"})
    with pytest.raises(VerificationRequired) as error:
        asyncio.run(case.module.login(case.ctx, LoginOption("oauth")))
    assert error.value.data["cf_diagnostics"]["reason"] == "challenge_reappeared"
    case.lease.mark_authenticated.assert_not_called()
    case.lease.export_state.assert_not_awaited()


def test_oauth_state_fetch_honors_expired_deadline_before_request(oauth_navigation_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_navigation_case
    fetch = AsyncMock()
    monkeypatch.setattr(case.module, "api_get_json", fetch)
    with pytest.raises(TimeoutError):
        asyncio.run(case.module.fetch_oauth_state(case.page, "https://site.invalid", deadline=0))
    fetch.assert_not_awaited()


def test_oauth_click_timeout_waits_briefly_for_late_navigation(oauth_navigation_case):
    """点击报超时但导航稍后才出现时，不再强制点击起第二条授权链；且不等导航。"""
    from unittest.mock import AsyncMock
    from browser import oauth_providers

    case = oauth_navigation_case
    attempt = case.module._OAuthAttempt("https://site.invalid", oauth_providers.get_oauth_provider("linuxdo"), True)
    attempt.watch(case.page)
    attempt.armed = True
    seen: list[dict] = []

    async def click(**kwargs):
        seen.append(kwargs)
        asyncio.get_running_loop().call_later(
            0.3, case.page.navigate, "https://connect.linux.do/oauth2/authorize?state=late",
        )
        raise TimeoutError("Timeout 7000ms exceeded")

    locator = SimpleNamespace(click=AsyncMock(side_effect=click), dispatch_event=AsyncMock())

    async def scenario():
        return await case.module.maybe_click_with_popup(
            case.page, locator, lambda _msg: None, attempt=attempt,
            deadline=asyncio.get_running_loop().time() + 5,
        )

    assert asyncio.run(scenario()) is case.page
    locator.click.assert_awaited_once()
    locator.dispatch_event.assert_not_awaited()
    assert seen[0].get("no_wait_after") is True
    attempt.close()


@pytest.mark.parametrize("code,reason", [
    ("unauthorized_client", "oauth_client_rejected"),
    ("invalid_client", "oauth_client_rejected"),
    ("access_denied", "oauth_denied"),
    ("temporarily_unavailable", "network_error"),
])
def test_oauth_provider_errors_stop_before_callback_timeout(oauth_navigation_case, code, reason):
    from unittest.mock import AsyncMock
    from login.oauth import _oauth_error

    case = oauth_navigation_case
    heading = SimpleNamespace(is_visible=AsyncMock(return_value=True), inner_text=AsyncMock(return_value=code))
    case.page.query_selector_all = AsyncMock(return_value=[heading])

    async def frontend(*_args, **_kwargs):
        case.page.navigate("https://connect.linux.do/oauth2/authorize?state=secret-state")
        return case.page

    case.entry.side_effect = frontend
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", require_fresh=True,
    ))
    assert result["provider_error"] == code
    assert result["stage"] == "provider_error"
    assert not result["landed_back"]
    assert "timeout_stage" not in result
    error = _oauth_error("linuxdo", "default", result)
    assert error.reason == reason
    assert error.data["oauth"]["provider_error"] == code
    assert "secret-state" not in str(result)
    case.client.assert_not_awaited()


def test_oauth_provider_error_probe_does_not_export_arbitrary_heading():
    from unittest.mock import AsyncMock
    from browser.oauth_flow import _provider_error_code

    page = SimpleNamespace(query_selector_all=AsyncMock(return_value=[SimpleNamespace(
        is_visible=AsyncMock(return_value=True), inner_text=AsyncMock(return_value="private-user access_token=secret"),
    )]))
    assert asyncio.run(_provider_error_code(page)) == ""


# --- GitHub 授权地址 client_id 无效（前端 status 未就绪 → client_id=undefined → 404）---

_GITHUB_PLACEHOLDER_AUTHORIZE = (
    "https://github.com/login/oauth/authorize?client_id=undefined&state=frontend-state&scope=user:email"
)


def _github_client_case(case, popup_url, *, title="Page not found · GitHub"):
    from unittest.mock import AsyncMock

    case.popup.title = AsyncMock(return_value=title)

    async def frontend(*_args, **_kwargs):
        case.page.emit("popup", case.popup)
        case.popup.navigation_request(popup_url)
        case.popup.navigate(popup_url)
        return case.popup

    case.entry.side_effect = frontend
    case.page.title = AsyncMock(return_value="Agent Router")


def test_github_placeholder_client_id_rebuilds_authorization_once(oauth_recovery_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_recovery_case
    _github_client_case(case, _GITHUB_PLACEHOLDER_AUTHORIZE)
    case.client.return_value = ("real-client", True)
    case.state_fetch = AsyncMock(return_value=("fresh-state", "status=200"))
    monkeypatch.setattr(case.module, "fetch_oauth_state", case.state_fetch)

    async def authorize(url, **_kwargs):
        case.page.navigate(url)
        # GitHub 已授权过该应用：直接回跳站点前端回调（无 redirect_uri，落 /oauth/github）。
        case.page.navigate("https://site.invalid/oauth/github?code=fresh-code&state=fresh-state")

    case.page.goto.side_effect = authorize
    result = asyncio.run(case.run())
    assert result["landed_back"] and result["fresh_authorization"], result
    assert result["navigation"]["recovery_attempted"] is True
    case.popup.close.assert_awaited_once()
    case.page.goto.assert_awaited_once()
    target = case.page.goto.await_args.args[0]
    assert "client_id=real-client" in target and "state=fresh-state" in target
    assert "redirect_uri" not in target and "undefined" not in target
    case.client.assert_awaited_once_with(case.page, "https://site.invalid", case.module.oauth_providers.get_oauth_provider("github"))
    assert case.state_fetch.await_args.kwargs["mode"] == "login"
    assert any("重建授权地址" in line for line in case.logs)
    for secret in ("fresh-code", "fresh-state", "frontend-state", "real-client"):
        assert secret not in str(result) + str(case.logs)


def test_github_not_found_with_site_client_id_fails_fast_without_timeout(oauth_recovery_case):
    from login.oauth import _oauth_error

    case = oauth_recovery_case
    _github_client_case(
        case, "https://github.com/login/oauth/authorize?client_id=public-client&state=frontend-state&scope=user:email",
    )
    started = case.clock.now
    result = asyncio.run(case.run())
    assert result["provider_error"] == "invalid_client"
    assert result["provider_error_hint"] == "应用不存在"
    assert result["page_kind"] == "provider_client_invalid"
    assert "timeout_stage" not in result and not result["landed_back"]
    assert case.clock.now - started < 10, "持续 404 必须快速失败，不能空转到 OAuth 超时"
    case.page.goto.assert_not_awaited()
    case.state_fetch.assert_not_awaited()
    error = _oauth_error("github", "default", result)
    assert error.reason == "oauth_client_rejected"
    assert "frontend-state" not in str(result) + str(case.logs)


def test_github_placeholder_client_id_state_failure_stops_with_state_error(oauth_recovery_case, monkeypatch):
    from unittest.mock import AsyncMock

    case = oauth_recovery_case
    _github_client_case(case, _GITHUB_PLACEHOLDER_AUTHORIZE)
    case.client.return_value = ("real-client", True)
    case.state_fetch = AsyncMock(return_value=("", "status=429，响应未包含有效 state"))
    monkeypatch.setattr(case.module, "fetch_oauth_state", case.state_fetch)
    started = case.clock.now
    result = asyncio.run(case.run())
    assert result["state_error"] and not result["landed_back"]
    assert "timeout_stage" not in result
    assert case.clock.now - started < 10
    case.page.goto.assert_not_awaited()


def test_github_placeholder_client_id_without_recovery_budget_reports_missing_client(oauth_recovery_case):
    case = oauth_recovery_case
    _github_client_case(case, _GITHUB_PLACEHOLDER_AUTHORIZE)
    result = asyncio.run(case.run(budget=20))
    assert result["client_id_missing"] is True
    assert result["page_kind"] == "provider_client_invalid"
    assert "timeout_stage" not in result
    case.client.assert_not_awaited()
    case.page.goto.assert_not_awaited()


def test_github_placeholder_client_id_is_never_bound_or_recovered_as_authorize_url():
    from browser.oauth_flow import _OAuthAttempt
    from browser.oauth_providers import get_oauth_provider

    attempt = _OAuthAttempt("https://site.invalid", get_oauth_provider("github"), True)
    assert not attempt.is_authorize_url(_GITHUB_PLACEHOLDER_AUTHORIZE)
    assert not attempt.is_authorize_url(_GITHUB_PLACEHOLDER_AUTHORIZE.replace("undefined", "null"))
    assert attempt.is_authorize_url(_GITHUB_PLACEHOLDER_AUTHORIZE.replace("undefined", "Ov23real"))


@pytest.mark.parametrize("url,broken", [
    ("https://github.com/login/oauth/authorize?client_id=undefined&state=s", True),
    ("https://github.com/login/oauth/authorize?client_id=null&state=s", True),
    ("https://github.com/login/oauth/authorize?client_id=&state=s", True),
    # 缺参数不是「前端占位值」：交给 GitHub 页面自身证据（404 标题）判定。
    ("https://github.com/login/oauth/authorize", False),
    ("https://github.com/login/oauth/authorize?state=s", False),
    ("https://github.com/login/oauth/authorize?client_id=Ov23real&state=s", False),
    ("https://github.com/login?client_id=undefined", False),
    ("https://evil.invalid/login/oauth/authorize?client_id=undefined", False),
])
def test_github_placeholder_client_id_detection_separates_missing_parameter(url, broken):
    from browser.oauth_flow import _authorize_client_id_broken
    from browser.oauth_providers import get_oauth_provider

    assert _authorize_client_id_broken(url, get_oauth_provider("github")) is broken


@pytest.mark.parametrize("provider_key", ["github", "linuxdo"])
def test_oauth_frontend_callback_without_redirect_binding_is_valid(provider_key):
    """New API 前端授权地址不带 redirect_uri，提供商回跳站点前端 /oauth/{key}。"""
    from browser.oauth_flow import _OAuthAttempt
    from browser.oauth_providers import get_oauth_provider

    provider = get_oauth_provider(provider_key)
    attempt = _OAuthAttempt("https://site.invalid", provider, True)
    page = SimpleNamespace(url="https://site.invalid/login")
    attempt.watch(page)
    attempt.armed = True
    attempt.observe(page, provider.build_authorize_url("client", "state"), event=True)
    assert attempt.binding == ("state", "client", "")
    assert attempt.callback_valid(f"https://site.invalid/oauth/{provider_key}?code=c&state=state")
    assert attempt.callback_valid(f"https://site.invalid/api/oauth/{provider_key}?code=c&state=state")
    assert not attempt.callback_valid(f"https://site.invalid/oauth/{provider_key}?code=c&state=other")
    assert not attempt.callback_valid(f"https://evil.invalid/oauth/{provider_key}?code=c&state=state")
    assert not attempt.callback_valid("https://site.invalid/console?code=c&state=state")
    other = "linuxdo" if provider_key == "github" else "github"
    assert not attempt.callback_valid(f"https://site.invalid/oauth/{other}?code=c&state=state")


class _FramelessRequest:
    """Playwright 新弹窗首跳：frame 尚未创建，访问 .frame 抛错。"""

    def __init__(self, url, *, redirected_from=None):
        self.url = url
        self.method = "GET"
        self.redirected_from = redirected_from

    @property
    def frame(self):
        raise RuntimeError("Frame for this navigation request is not available")

    def is_navigation_request(self):
        return True


def test_github_instant_popup_redirect_before_popup_event_keeps_state_binding(oauth_navigation_case):
    """已授权应用：authorize→/oauth/github 在弹窗事件前完成，仍须绑定 state 并接受回调。"""
    case = oauth_navigation_case
    context = SimpleNamespace(listeners={})
    context.on = lambda event, callback: context.listeners.setdefault(event, []).append(callback)
    context.remove_listener = lambda event, callback: context.listeners[event].remove(callback)
    case.page.context = context
    authorize = "https://github.com/login/oauth/authorize?client_id=real&state=instant-state&scope=user:email"
    callback = "https://site.invalid/oauth/github?code=instant-code&state=instant-state"

    async def frontend(*_args, **_kwargs):
        popup = _OAuthNavigationPage("about:blank")
        popup.context = context
        first = _FramelessRequest(authorize)
        for request in (first, _FramelessRequest(callback, redirected_from=first)):
            for listener in list(context.listeners.get("request", [])):
                listener(request)
        popup.navigate(callback)
        case.page.emit("popup", popup)
        return popup

    case.entry.side_effect = frontend

    async def scenario():
        return await case.module.trigger_oauth(
            case.page, "https://site.invalid", "github", require_fresh=True,
            deadline=asyncio.get_running_loop().time() + 1,
        )

    result = asyncio.run(scenario())
    assert result["landed_back"] and result["fresh_authorization"], result
    assert "error" not in result
    assert result["navigation"]["provider_requested"] is True
    assert all(not listeners for listeners in context.listeners.values())
    assert "instant-code" not in str(result) and "instant-state" not in str(result)


def test_frameless_requests_without_popup_are_never_attributed_to_opener(oauth_navigation_case):
    from browser.oauth_flow import _OAuthAttempt
    from browser.oauth_providers import get_oauth_provider

    attempt = _OAuthAttempt("https://site.invalid", get_oauth_provider("github"), True)
    page = _OAuthNavigationPage("https://site.invalid/login")
    attempt.watch(page)
    attempt.armed = True
    attempt.observe_request(_FramelessRequest("https://github.com/login/oauth/authorize?client_id=c&state=s"), pending=True)
    assert attempt.binding is None and not attempt.provider_requested
    assert len(attempt.frameless_requests) == 1
    attempt.close()
    assert attempt.frameless_requests == []


def _frontend_status_page(snapshots):
    from unittest.mock import AsyncMock

    return SimpleNamespace(evaluate=AsyncMock(side_effect=list(snapshots)))


@pytest.fixture
def frontend_status_clock(monkeypatch):
    from browser import oauth_flow

    clock = SimpleNamespace(now=1000.0)

    async def sleep(seconds, deadline):
        clock.now += max(0.0, seconds)
        await asyncio.sleep(0)

    monkeypatch.setattr(oauth_flow, "time", SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(oauth_flow, "_oauth_sleep", sleep)
    return clock


def test_frontend_oauth_status_waits_until_client_id_ready(frontend_status_clock):
    from browser import oauth_flow
    from browser.oauth_providers import get_oauth_provider

    absent = {"known": True, "present": False, "ready": False}
    page = _frontend_status_page([absent, absent, {"known": True, "present": True, "ready": True}])
    logs = []
    ready = asyncio.run(oauth_flow.wait_frontend_oauth_status(
        page, get_oauth_provider("github"), logs.append, deadline=frontend_status_clock.now + 100,
    ))
    assert ready is True
    assert page.evaluate.await_count == 3
    assert page.evaluate.await_args.args[1] == "github_client_id"
    assert frontend_status_clock.now - 1000.0 < 2


def test_frontend_oauth_status_ready_immediately_does_not_wait(frontend_status_clock):
    from browser import oauth_flow
    from browser.oauth_providers import get_oauth_provider

    page = _frontend_status_page([{"known": True, "present": True, "ready": True}])
    assert asyncio.run(oauth_flow.wait_frontend_oauth_status(page, get_oauth_provider("linuxdo"))) is True
    assert frontend_status_clock.now == 1000.0


def test_frontend_oauth_status_wait_is_bounded(frontend_status_clock):
    from unittest.mock import AsyncMock
    from browser import oauth_flow
    from browser.oauth_providers import get_oauth_provider

    page = SimpleNamespace(evaluate=AsyncMock(return_value={"known": True, "present": False, "ready": False}))
    ready = asyncio.run(oauth_flow.wait_frontend_oauth_status(
        page, get_oauth_provider("github"), deadline=frontend_status_clock.now + 100,
    ))
    assert ready is False
    assert frontend_status_clock.now - 1000.0 <= oauth_flow.FRONTEND_STATUS_WAIT_SECONDS + 0.5


@pytest.mark.parametrize("snapshot", [None, "x", {"known": False}, RuntimeError("no js")])
def test_frontend_oauth_status_unknown_page_does_not_wait(frontend_status_clock, snapshot):
    from unittest.mock import AsyncMock
    from browser import oauth_flow
    from browser.oauth_providers import get_oauth_provider

    page = SimpleNamespace(evaluate=AsyncMock(side_effect=[snapshot]))
    assert asyncio.run(oauth_flow.wait_frontend_oauth_status(page, get_oauth_provider("github"))) is None
    assert frontend_status_clock.now == 1000.0
    assert asyncio.run(oauth_flow.wait_frontend_oauth_status(SimpleNamespace(), get_oauth_provider("github"))) is None


def test_site_oauth_entry_waits_for_frontend_status_before_click(monkeypatch):
    from unittest.mock import AsyncMock
    from browser import oauth_flow
    from browser.oauth_providers import get_oauth_provider

    order = []
    locator = SimpleNamespace(count=AsyncMock(return_value=1), is_visible=AsyncMock(return_value=True))
    locator.first = locator
    page = SimpleNamespace(url="https://site.invalid/login", locator=lambda _selector: locator,
                           content=AsyncMock(return_value="<html><button>Login</button></html>"))

    async def wait(*_args, **_kwargs):
        order.append("wait")
        return True

    async def click(*_args, **_kwargs):
        order.append("click")
        return page

    monkeypatch.setattr(oauth_flow, "wait_frontend_oauth_status", wait)
    monkeypatch.setattr(oauth_flow, "maybe_click_with_popup", click)
    monkeypatch.setattr(oauth_flow, "waf_is_blocked", lambda _page: False)
    monkeypatch.setattr(oauth_flow, "wait_for_ready", AsyncMock())
    monkeypatch.setattr(oauth_flow.popups, "dismiss_popups", AsyncMock(return_value=0))
    monkeypatch.setattr(oauth_flow.bypass, "has_cloudflare_challenge", AsyncMock(return_value=False))
    result = asyncio.run(oauth_flow.click_site_oauth_entry(page, "https://site.invalid", get_oauth_provider("github")))
    assert result is page
    assert order == ["wait", "click"]


_OAUTH_V2_WAF = (
    '<html><script src="aliyunCaptcha/AliyunCaptcha.js"></script>'
    '<script>var CF_APP_WAF = {}; initCaptcha();</script><div id="traceid">private-trace</div></html>'
)


@pytest.mark.parametrize("solver_result", [False, True])
def test_oauth_initial_waf_stops_before_entry_client_and_state(oauth_navigation_case, monkeypatch, solver_result):
    from unittest.mock import AsyncMock
    from browser import waf

    case = oauth_navigation_case
    case.page.content = AsyncMock(return_value=_OAUTH_V2_WAF)
    solver = AsyncMock(return_value=solver_result)
    state = AsyncMock(return_value=("private-state", "ok"))
    monkeypatch.setattr(case.module, "is_waf_html", waf.is_waf_html)
    monkeypatch.setattr(case.module, "solve_waf", solver)
    monkeypatch.setattr(case.module, "fetch_oauth_state", state)
    logs = []
    deadline = time.monotonic() + 10
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", logs.append, require_fresh=True, deadline=deadline,
    ))
    assert result["waf_challenge"] and result["stage"] == "site_entry_waf"
    assert result["waf_diagnostics"] == {
        "stage": "site_entry_waf", "kind": "slider", "reason": "challenge_unresolved",
    }
    assert not result["landed_back"] and not result.get("waf_blocked")
    solver.assert_awaited_once()
    assert solver.await_args.kwargs["deadline"] == deadline
    case.entry.assert_not_awaited()
    case.client.assert_not_awaited()
    state.assert_not_awaited()
    case.page.goto.assert_not_awaited()
    assert "private-trace" not in str(result) + str(logs)


@pytest.mark.parametrize("target", ["/login", "/register", ""])
@pytest.mark.parametrize("navigation_error", [False, True])
def test_oauth_navigation_waf_stops_before_click_or_state(oauth_navigation_case, monkeypatch, target, navigation_error):
    from unittest.mock import AsyncMock, Mock
    from browser import waf

    case = oauth_navigation_case
    root = "https://site.invalid"

    async def navigate(url, **_kwargs):
        case.page.navigate(url)
        if navigation_error and url == root + target:
            raise RuntimeError("navigation interrupted")

    case.page.goto.side_effect = navigate
    case.page.content = AsyncMock(side_effect=lambda: _OAUTH_V2_WAF if case.page.url == root + target else "<html>Login</html>")
    locator = SimpleNamespace(count=AsyncMock(return_value=0))
    locator.first = locator
    case.page.locator = Mock(return_value=locator)
    state = AsyncMock(return_value=("private-state", "ok"))
    click = AsyncMock()
    solver = AsyncMock(return_value=False)
    monkeypatch.setattr(case.module, "is_waf_html", waf.is_waf_html)
    monkeypatch.setattr(case.module, "solve_waf", solver)
    monkeypatch.setattr(case.module, "click_site_oauth_entry", case.frontend_function)
    monkeypatch.setattr(case.module, "fetch_oauth_state", state)
    monkeypatch.setattr(case.module, "maybe_click_with_popup", click)
    monkeypatch.setattr(case.module, "wait_for_ready", AsyncMock(return_value=True))
    monkeypatch.setattr(case.module.popups, "dismiss_popups", AsyncMock(return_value=0))
    result = asyncio.run(case.module.trigger_oauth(case.page, root, "linuxdo", require_fresh=True))
    assert result["waf_challenge"] and result["stage"] == "site_entry_waf"
    assert not result.get("waf_blocked") and not result["landed_back"]
    assert case.page.goto.await_args.args[0] == root + target
    solver.assert_awaited_once()
    click.assert_not_awaited()
    case.client.assert_not_awaited()
    state.assert_not_awaited()


@pytest.mark.parametrize("navigation_error", [False, True])
def test_oauth_panel_navigation_waf_stops_further_entry_search(oauth_navigation_case, monkeypatch, navigation_error):
    from unittest.mock import AsyncMock
    from browser import waf

    case = oauth_navigation_case
    case.page.content = AsyncMock(return_value="<html>Login</html>")
    case.page.wait_for_load_state = AsyncMock()
    empty = SimpleNamespace(count=AsyncMock(return_value=0))
    empty.first = empty

    async def switch(**_kwargs):
        case.page.navigate("https://site.invalid/register")
        case.page.content.return_value = _OAUTH_V2_WAF
        if navigation_error:
            raise TimeoutError("navigation interrupted")

    toggle = SimpleNamespace(count=AsyncMock(return_value=1), is_visible=AsyncMock(return_value=True),
                             click=AsyncMock(side_effect=switch))
    toggle.first = toggle
    case.page.locator = lambda selector: toggle if selector in case.module.SITE_OAUTH_TOGGLE_SELECTORS else empty
    click = AsyncMock()
    monkeypatch.setattr(case.module, "is_waf_html", waf.is_waf_html)
    monkeypatch.setattr(case.module, "solve_waf", AsyncMock(return_value=False))
    monkeypatch.setattr(case.module, "click_site_oauth_entry", case.frontend_function)
    monkeypatch.setattr(case.module, "maybe_click_with_popup", click)
    monkeypatch.setattr(case.module, "wait_for_ready", AsyncMock(return_value=True))
    monkeypatch.setattr(case.module, "_oauth_sleep", AsyncMock())
    monkeypatch.setattr(case.module.popups, "dismiss_popups", AsyncMock(return_value=0))
    result = asyncio.run(case.module.trigger_oauth(case.page, "https://site.invalid", "linuxdo", require_fresh=True))
    assert result["waf_challenge"] and not result["landed_back"]
    toggle.click.assert_awaited_once()
    case.page.goto.assert_awaited_once()
    click.assert_not_awaited()
    case.client.assert_not_awaited()


@pytest.mark.parametrize("cleared", [False, True])
def test_oauth_callback_waf_preserves_handoff_for_server_confirmation(oauth_navigation_case, monkeypatch, cleared):
    from unittest.mock import AsyncMock
    from browser import waf

    case = oauth_navigation_case
    case.page.content = AsyncMock(return_value="<html>Login</html>")

    async def frontend(*_args, **_kwargs):
        case.page.navigation_request(
            "https://connect.linux.do/oauth2/authorize?client_id=public&state=new&"
            "redirect_uri=https%3A%2F%2Fsite.invalid%2Fapi%2Foauth%2Flinuxdo",
        )
        case.page.navigate("https://site.invalid/api/oauth/linuxdo?code=new&state=new")
        case.page.content.return_value = _OAUTH_V2_WAF
        return case.page

    async def solve(*_args, **_kwargs):
        if cleared:
            case.page.content.return_value = "<html>Account</html>"
        return True

    handoff = case.module.OAuthCallbackHandoff()
    solver = AsyncMock(side_effect=solve)
    case.entry.side_effect = frontend
    monkeypatch.setattr(case.module, "is_waf_html", waf.is_waf_html)
    monkeypatch.setattr(case.module, "solve_waf", solver)
    deadline = time.monotonic() + 10
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", require_fresh=True,
        deadline=deadline, callback_handoff=handoff,
    ))
    # 已有合法回调仍交给调用方确认服务端会话；WAF 本身不能截断 handoff。
    assert result["landed_back"] and result["fresh_authorization"]
    assert not result.get("waf_challenge") and not result.get("waf_blocked")
    assert result["stage"] == "landed"
    assert handoff.valid and handoff.page is case.page
    assert not handoff.forwarded and not handoff.consumed
    solver.assert_awaited_once()
    assert solver.await_args.kwargs["deadline"] == deadline
    case.client.assert_not_awaited()
    case.page.goto.assert_not_awaited()
    handoff.close()


def test_oauth_waf_timeout_keeps_verification_attribution(oauth_navigation_case, monkeypatch):
    from unittest.mock import AsyncMock
    from browser import waf
    from login.oauth import _oauth_error

    case = oauth_navigation_case
    case.page.content = AsyncMock(return_value=_OAUTH_V2_WAF)

    async def stalled(*_args, **_kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(case.module, "is_waf_html", waf.is_waf_html)
    monkeypatch.setattr(case.module, "solve_waf", stalled)
    result = asyncio.run(case.module.trigger_oauth(
        case.page, "https://site.invalid", "linuxdo", deadline=time.monotonic() + 0.03,
    ))
    assert result["waf_challenge"] and result["timeout_stage"] == "site_entry_waf"
    assert result["waf_diagnostics"]["reason"] == "deadline_exceeded"
    assert _oauth_error("linuxdo", "configured", result).reason == "need_verification"
    case.entry.assert_not_awaited()
    case.client.assert_not_awaited()



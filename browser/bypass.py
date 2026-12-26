#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""反检测与绕过引擎：Camoufox + Cloudflare + 阿里云 WAF + 滑块验证。

集成 Camoufox（反检测浏览器）+ playwright-captcha（验证码破解）+ 
阿里云 WAF cookie 获取（acw_tc/cdn_sec_tc/acw_sc__v2），绕过公益站
常见的反爬措施。

核心功能：
1. launch_camoufox：启动反检测浏览器，支持 headless/proxy/geo；全局拟人轨迹始终关闭。
2. get_cf_clearance：自动破解 Cloudflare Interstitial 拿 cf_clearance。
3. get_waf_cookies：预加载页面获取阿里云 WAF 三件套（acw_tc/cdn_sec_tc/acw_sc__v2）。
4. aliyun_captcha_solver：阿里云滑块拖拽（mouse 模拟，带人类化延迟和抖动）。

依赖：
- camoufox[geoip]：Firefox 反检测浏览器，绕过 webdriver 检测。
- playwright-captcha：Cloudflare/reCAPTCHA 破解（ClickSolver/SyncSolver）。
"""

from __future__ import annotations

import asyncio
import os
import random
import socket
import sys
import tempfile
import time
import urllib.request
from copy import deepcopy
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .turnstile import set_cf_humanize

try:
    from camoufox.async_api import AsyncCamoufox
    from playwright.async_api import Page, Browser, BrowserContext
    # 保留旧模块导出；CF 主流程不再调用追加独立预算的 ClickSolver。
    from playwright_captcha import (
        ClickSolver as ClickSolver, CaptchaType as CaptchaType, FrameworkType as FrameworkType,
    )
    CAMOUFOX_AVAILABLE = True
except ImportError as e:
    CAMOUFOX_AVAILABLE = False
    IMPORT_ERROR = str(e)
    # 占位类型，避免类型检查错误；旧测试/插件仍可能 monkeypatch 这些导出。
    Page = Any  # type: ignore
    Browser = Any  # type: ignore
    BrowserContext = Any  # type: ignore
    # playwright-captcha 是可选依赖，不能因为整组导入失败而让旧模块导出消失。
    # Cloudflare 主流程不再调用 ClickSolver；这里仅保留稳定的兼容接缝。
    ClickSolver = None  # type: ignore[assignment]
    CaptchaType = Any  # type: ignore[assignment]
    FrameworkType = Any  # type: ignore[assignment]


_CAMOUFOX_COMPATIBILITY_PATCHED = False


def _patch_camoufox_fingerprint_compatibility() -> None:
    """过滤当前浏览器二进制不支持的 BrowserForge 指纹属性。

    Camoufox 的 Python 包允许较新的 BrowserForge 生成更多指纹字段，但浏览器
    二进制的 ``properties.json`` 可能尚未包含这些字段。直接把它们送入
    ``launch_options`` 会在启动前抛出 ``UnknownProperty``，导致所有浏览器任务
    被误判为网络失败。按运行时属性清单过滤只丢弃不受支持的指纹字段，不改变
    认证、代理或验证码流程。
    """
    global _CAMOUFOX_COMPATIBILITY_PATCHED
    if _CAMOUFOX_COMPATIBILITY_PATCHED or not CAMOUFOX_AVAILABLE:
        return
    try:
        from camoufox import utils as camoufox_utils

        allowed = set(camoufox_utils._load_properties())
        original = camoufox_utils.from_browserforge
        original_validate = camoufox_utils.validate_config

        def compatible_from_browserforge(fingerprint: Any, ff_version: Any = None) -> dict[str, Any]:
            config = original(fingerprint, ff_version)
            return {key: value for key, value in config.items() if key in allowed}

        # 只过滤 BrowserForge 生成的指纹字段。validate_config 也会校验用户显式
        # 配置；全局删除未知字段会把拼写错误静默变成「成功启动」。
        camoufox_utils.from_browserforge = compatible_from_browserforge
        camoufox_utils.validate_config = original_validate
    except Exception:
        # 兼容补丁失败不掩盖真实启动错误；标准版本不需要额外处理。
        return
    _CAMOUFOX_COMPATIBILITY_PATCHED = True


_CAMOUFOX_WINDOW_FIT_PATCHED = False


def _patch_camoufox_window_fit() -> None:
    """把 Camoufox 指纹里比屏幕还大的窗口夹回屏幕内。

    BrowserForge 的 Screen 约束只检查 screen.width/height，不约束 outerWidth/outerHeight：
    生成的窗口尺寸（如 1728x1084）可以超过屏幕（960x540）。真实窗口不可能超出屏幕，
    这种失配是明显的自动化信号。
    """
    global _CAMOUFOX_WINDOW_FIT_PATCHED
    if _CAMOUFOX_WINDOW_FIT_PATCHED or not CAMOUFOX_AVAILABLE:
        return
    try:
        from camoufox import fingerprints as camoufox_fingerprints
        from camoufox import utils as camoufox_utils

        def fit_window_to_screen(fingerprint: Any) -> Any:
            try:
                sc = fingerprint.screen
                width = int(getattr(sc, "width", 0) or 0)
                height = int(getattr(sc, "height", 0) or 0)
                if width > 0 and int(getattr(sc, "outerWidth", 0) or 0) > width:
                    sc.outerWidth = width
                    sc.innerWidth = min(int(getattr(sc, "innerWidth", width) or width), width)
                    sc.clientWidth = min(int(getattr(sc, "clientWidth", sc.innerWidth) or 0), sc.innerWidth)
                    sc.screenX = 0
                if height > 0 and int(getattr(sc, "outerHeight", 0) or 0) > height:
                    sc.outerHeight = height
                    sc.innerHeight = min(int(getattr(sc, "innerHeight", height) or height), height)
                    sc.clientHeight = min(int(getattr(sc, "clientHeight", sc.innerHeight) or 0), sc.innerHeight)
                    sc.screenY = 0
            except Exception:
                pass
            return fingerprint

        original = camoufox_fingerprints.generate_fingerprint

        def generate_fingerprint(*args: Any, **kwargs: Any) -> Any:
            return fit_window_to_screen(original(*args, **kwargs))

        camoufox_fingerprints.generate_fingerprint = generate_fingerprint
        camoufox_utils.generate_fingerprint = generate_fingerprint
    except Exception:
        return
    _CAMOUFOX_WINDOW_FIT_PATCHED = True


def _check_camoufox() -> None:
    """检查 Camoufox 是否已安装，未安装则抛出友好错误提示。"""
    if not CAMOUFOX_AVAILABLE:
        raise RuntimeError(
            f"Camoufox 未安装或导入失败：{IMPORT_ERROR}\n\n"
            "请安装依赖：\n"
            "  pip install camoufox[geoip]>=0.4.11 curl-cffi>=0.7.3 playwright-captcha>=0.1.0\n"
            "  python -m camoufox fetch\n\n"
            "或使用 uv（推荐）：\n"
            "  cd checkin && uv sync && uv run python -m camoufox fetch"
        )


def _normalize_proxy(proxy: Any) -> dict[str, str] | None:
    """保留内部字典接口；字符串统一解析认证和 IPv6，不复述无效 URL。"""
    if not proxy:
        return None
    if isinstance(proxy, dict):
        return {key: value for key, value in proxy.items() if value not in (None, "")} or None
    if not isinstance(proxy, str) or not proxy.strip():
        return None
    from config.proxies import parse_proxy_url

    return parse_proxy_url(proxy, allow_bare=True).browser_proxy()


# ────────────────────────────── Camoufox 启动 ──────────────────────────────
def _geoip_lookup_failed(exc: BaseException) -> bool:
    """只识别自动出口 IP 探测失败，不把无效代理/显式 IP 等配置错误当成可降级错误。"""
    return type(exc).__name__ == "InvalidIP" and "failed to get ip address" in str(exc).lower()


class _CamoufoxBrowser:
    """在 raw Browser 外绑定 Camoufox manager，保留 Browser 属性接口。"""

    def __init__(self, browser: Any, manager: Any) -> None:
        self._browser = browser
        self._checkin_camoufox_manager = manager
        self._checkin_close_task: asyncio.Task[Any] | None = None
        self._close_finished = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._browser, name)

    def __eq__(self, other: object) -> bool:
        return self._browser is other or self._browser == other

    async def close(self, **kwargs: Any) -> None:
        if self._close_finished:
            return
        if self._checkin_close_task is None:
            close = getattr(self._browser, "close", None)
            self._checkin_close_task = asyncio.create_task(
                close(**kwargs) if callable(close) else asyncio.sleep(0)
            )
        browser_error: BaseException | None = None
        try:
            await _await_cleanup_task(self._checkin_close_task, timeout=3)
        except BaseException as exc:
            browser_error = exc
        manager_error: BaseException | None = None
        try:
            await _exit_camoufox_manager(self._checkin_camoufox_manager)
        except BaseException as exc:
            manager_error = exc
        exit_task = getattr(self._checkin_camoufox_manager, "_checkin_exit_task", None)
        self._close_finished = (
            self._checkin_close_task.done() and exit_task is not None and exit_task.done()
            and not exit_task.cancelled() and exit_task.exception() is None
        )
        if browser_error is not None:
            raise browser_error
        if manager_error is not None:
            raise manager_error


async def _await_cleanup_task(task: asyncio.Task[Any], *, timeout: float = 5) -> Any:
    """等待清理任务，但取消调用方不会取消底层清理。"""
    return await asyncio.wait_for(asyncio.shield(task), timeout=timeout)


async def _exit_camoufox_manager(manager: Any, exc: BaseException | None = None) -> None:
    """有界退出 Camoufox manager；重复调用复用同一个退出任务。"""
    task = getattr(manager, "_checkin_exit_task", None)
    if task is not None and task.done() and (task.cancelled() or task.exception() is not None):
        task = None
    if task is None:
        info = (None, None, None) if exc is None else (type(exc), exc, exc.__traceback__)
        task = asyncio.create_task(manager.__aexit__(*info))
        try:
            setattr(manager, "_checkin_exit_task", task)
        except Exception:
            pass
    await _await_cleanup_task(task)


async def _start_camoufox(options: dict[str, Any]) -> Any:
    """启动失败也释放 Playwright 驱动，避免 GeoIP 回退或启动重试留下子进程。"""
    # Camoufox 会就地填充 config；失败后的半成品指纹不能当成下一次的用户配置。
    manager = AsyncCamoufox(**{**options, "config": deepcopy(options.get("config"))})
    try:
        browser = await manager.start()
        # wrapper 始终委托 raw Browser 的属性/close，确保正常 close 也会退出
        # Camoufox manager；其等价性保留旧 mock 对 raw browser 的比较习惯。
        return _CamoufoxBrowser(browser, manager)
    except BaseException as exc:
        try:
            await _exit_camoufox_manager(manager, exc)
        except BaseException:
            pass
        raise


def _edge_executable_path() -> str | None:
    """显式路径优先，其次查找 Windows 常见安装位置，最后交给 msedge channel。"""
    configured = os.getenv("CHECKIN_BROWSER_PATH", "").strip()
    if configured:
        path = Path(os.path.expandvars(configured)).expanduser()
        if not path.is_file():
            raise FileNotFoundError("CHECKIN_BROWSER_PATH 指向的 Edge 可执行文件不存在")
        return str(path)
    if sys.platform == "win32":
        roots = (
            os.getenv("ProgramFiles(x86)") or r"C:\Program Files (x86)",
            os.getenv("ProgramFiles") or r"C:\Program Files",
            os.getenv("LOCALAPPDATA"),
        )
        for root in roots:
            if root:
                path = Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
                if path.is_file():
                    return str(path)
    return None


async def _close_native_edge(process: Any, profile: Any) -> None:
    """只关闭本次启动的独立 Edge 进程及其临时配置，不触碰用户浏览器。"""
    if process is not None and process.returncode is None:
        try:
            process.terminate()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(process.wait(), timeout=3)
        except TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await asyncio.wait_for(process.wait(), timeout=3)
    if profile is not None:
        try:
            await asyncio.to_thread(profile.cleanup)
        except OSError:
            pass  # Windows 可能尚在释放文件句柄，不强删用户数据。


class _EdgeBrowser:
    """保留 Browser 接口，同时把独立 Playwright 驱动纳入现有 close() 生命周期。"""

    def __init__(self, manager: Any) -> None:
        self._manager = manager
        self._browser: Any = None
        self._browser_close_task: asyncio.Task[Any] | None = None
        self._manager_exit_task: asyncio.Task[Any] | None = None
        self._native_cleanup_task: asyncio.Task[Any] | None = None
        self._native_process: Any = None
        self._native_profile: Any = None
        self._close_finished = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._browser, name)

    async def _wait_cleanup(self, task: asyncio.Task[Any], timeout: float) -> Any:
        # shield 防止调用方取消/超时把真正的清理任务取消；后续 close() 可继续等待。
        return await asyncio.wait_for(asyncio.shield(task), timeout=timeout)

    async def _close_raw_browser(self, **kwargs: Any) -> None:
        if self._native_process is not None:
            # connect_over_cdp 的 Browser.close() 只断开连接；需要显式关闭
            # 本次拥有的浏览器，不能让独立 profile 和窗口留在后台。
            try:
                session = await asyncio.wait_for(self._browser.new_browser_cdp_session(), timeout=3)
                try:
                    await asyncio.wait_for(session.send("Browser.close"), timeout=3)
                finally:
                    try:
                        await session.detach()
                    except Exception:
                        pass
            except Exception:
                pass
        await self._browser.close(**kwargs)

    async def close(self, **kwargs: Any) -> None:
        if self._close_finished:
            return
        if (
            self._browser_close_task is None
            or (self._browser_close_task.done() and self._browser_close_task.cancelled())
        ) and self._browser is not None:
            self._browser_close_task = asyncio.create_task(self._close_raw_browser(**kwargs))
        browser_error: BaseException | None = None
        manager_error: BaseException | None = None
        try:
            if self._browser_close_task is not None:
                await self._wait_cleanup(self._browser_close_task, timeout=3)
        except BaseException as exc:
            browser_error = exc
        # 本机 Browser.close CDP 指令完成后才能退出驱动，避免先断连接而遗留窗口。
        if (
            self._manager_exit_task is None
            or (self._manager_exit_task.done() and self._manager_exit_task.cancelled())
        ):
            self._manager_exit_task = asyncio.create_task(self._manager.__aexit__(None, None, None))
        try:
            await self._wait_cleanup(self._manager_exit_task, timeout=3)
        except BaseException as exc:
            manager_error = exc
        native_error: BaseException | None = None
        if self._native_process is not None or self._native_profile is not None:
            if self._native_cleanup_task is None or self._native_cleanup_task.cancelled():
                self._native_cleanup_task = asyncio.create_task(
                    _close_native_edge(self._native_process, self._native_profile)
                )
            try:
                await self._wait_cleanup(self._native_cleanup_task, timeout=7)
            except BaseException as exc:
                native_error = exc
        self._close_finished = (
            (self._browser_close_task is None or self._browser_close_task.done())
            and self._manager_exit_task.done() and not self._manager_exit_task.cancelled()
            and (self._native_cleanup_task is None or (self._native_cleanup_task.done()
                 and not self._native_cleanup_task.cancelled()))
        )
        if browser_error is not None:
            raise browser_error
        if manager_error is not None:
            raise manager_error
        if native_error is not None:
            raise native_error


async def _native_edge_context(playwright: Any, browser: _EdgeBrowser, *, path: str,
                               proxy: dict[str, str] | None, locale: str,
                               timeout: int, http1: bool) -> BrowserContext:
    """正常启动独立本机 Edge，再从本地 CDP 连接；不改写浏览器指纹或页面验证。"""
    if proxy and (proxy.get("username") or proxy.get("password")):
        raise ValueError("本机 Edge 模式暂不支持需要账密的代理；不会忽略代理认证")
    from config import paths

    paths.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    browser._native_profile = tempfile.TemporaryDirectory(prefix="edge-native-", dir=paths.CACHE_DIR)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    args = [path, "--user-data-dir=" + browser._native_profile.name,
            "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=" + str(port),
            "--no-first-run", "--no-default-browser-check", "--lang=" + locale]
    if sys.platform == "win32":
        # 避免 Windows Edge 兼容层再次派生并交接进程，保留本次启动进程的
        # 确切所有权，确保退出时只回收自己启动的浏览器。
        args.append("--edge-skip-compat-layer-relaunch")
    if http1:
        args.append("--disable-http2")
    if os.getenv("CHECKIN_EDGE_AUTOMATION", "").strip().lower() not in {"0", "false", "no", "off"}:
        # 与驱动启动路径一致：去除自动化标记，navigator.webdriver 恒为 false。
        args.append("--disable-blink-features=AutomationControlled")
    if proxy:
        args.append("--proxy-server=" + proxy["server"])
    args.append("about:blank")
    browser._native_process = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    endpoint = f"http://127.0.0.1:{port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def ready() -> bool:
        try:
            with opener.open(endpoint + "/json/version", timeout=0.5) as response:
                return response.status == 200
        except OSError:
            return False

    stop = asyncio.get_running_loop().time() + timeout / 1000
    while asyncio.get_running_loop().time() < stop:
        # Windows Edge 的启动器可能以 0 退出并交接给实际浏览器进程；
        # 成功退出不是启动失败，仍等待本次独立 profile 的本地连接。
        if browser._native_process.returncode not in (None, 0):
            raise RuntimeError("独立本机 Edge 在连接前异常退出")
        if await asyncio.to_thread(ready):
            remaining = max(1, int((stop - asyncio.get_running_loop().time()) * 1000))
            browser._browser = await playwright.chromium.connect_over_cdp(endpoint, timeout=remaining)
            if not browser._browser.contexts:
                raise RuntimeError("独立本机 Edge 未创建默认上下文")
            return browser._browser.contexts[0]
        await asyncio.sleep(0.1)
    raise TimeoutError("独立本机 Edge 启动连接超时")


async def _launch_edge(
    *, headless: bool, proxy: Any, locale: str, timeout: int, log: Any,
) -> tuple[Any, BrowserContext]:
    """显式使用本机 Edge；不套用 Firefox 指纹、错误屏蔽脚本或 TLS 例外。"""
    # 惰性导入：Edge 不依赖 Camoufox，默认路径也不会启动额外驱动。
    from playwright.async_api import async_playwright

    path = _edge_executable_path()
    proxy_dict = _normalize_proxy(proxy)
    native_setting = os.getenv("CHECKIN_EDGE_NATIVE", "").strip().lower()
    # 本地有头 Edge 默认正常启动；有认证的代理保留支持账密的驱动启动路径。
    native = (native_setting in {"1", "true", "yes", "on"} if native_setting else
              bool(sys.platform == "win32" and path and not headless
                   and not (proxy_dict and (proxy_dict.get("username") or proxy_dict.get("password")))))
    if native and headless:
        raise ValueError("CHECKIN_EDGE_NATIVE 仅支持有头本机 Edge；请设 CHECKIN_HEADLESS=0")
    if native and path is None:
        raise FileNotFoundError("本机 Edge 模式需要可用的 Edge 可执行文件")
    options: dict[str, Any] = {"headless": headless, "timeout": timeout}
    if path is not None:
        options["executable_path"] = path
    else:
        options["channel"] = "msedge"
    if proxy_dict:
        options["proxy"] = proxy_dict
    # 本机模式使用代理时默认启用兼容传输，可用 CHECKIN_EDGE_HTTP1=0 关闭。
    # 不移除代理、不忽略 TLS 错误、不改写验证或浏览器指纹。
    http1_setting = os.getenv("CHECKIN_EDGE_HTTP1", "").strip().lower()
    http1 = (http1_setting in {"1", "true", "yes", "on"} if http1_setting else
             native and bool(proxy_dict))
    # Playwright 默认带 --enable-automation，使 navigator.webdriver 为 true；
    # 真实浏览器的该属性恒为 false，所以这是浏览器自报「由自动化驱动」的标记而不是
    # 指纹。Cloudflare Turnstile 判定它的权重极高：留着它时，托管挑战要靠 runner
    # 自带的 Chrome 才过得去，而站点内嵌的 Turnstile widget 在点击后恒定落到
    # click_unconfirmed（输入已送达但控件不确认），账密登录永远拿不到令牌。
    # 只关掉这两个自动化标记，不改 UA、WebGL、Canvas、代理或 TLS 校验。
    automation_setting = os.getenv("CHECKIN_EDGE_AUTOMATION", "").strip().lower()
    hide_automation = automation_setting not in {"0", "false", "no", "off"}
    args: list[str] = []
    if http1:
        args.append("--disable-http2")
    if hide_automation:
        args.append("--disable-blink-features=AutomationControlled")
    if args:
        options["args"] = args
    if hide_automation:
        options["ignore_default_args"] = ["--enable-automation"]
    if callable(log):
        log("使用本机 Microsoft Edge（Playwright Chromium）")
        if http1:
            log("Edge 已启用 HTTP/1 传输兼容模式（保留原代理和 TLS 校验）")
        if hide_automation:
            log("Edge 已关闭自动化标记（navigator.webdriver=false，未改指纹/代理/TLS）")
    manager = async_playwright()
    browser = _EdgeBrowser(manager)
    try:
        playwright = await manager.start()
        if native:
            if callable(log):
                log("使用独立本机 Edge 配置（仅本地连接，不占用用户现有浏览器）")
            context = await _native_edge_context(
                playwright, browser, path=path, proxy=proxy_dict, locale=locale,
                timeout=timeout, http1=http1,
            )
        else:
            browser._browser = await playwright.chromium.launch(**options)
            context = await browser.new_context(locale=locale, no_viewport=True)
        # 与 Camoufox 路径一致：阿里云 ESA 对 XHR 下发的 acw_sc__v2 挑战不会被页面脚本执行，
        # 缺这层自愈时 CI 出口上 /api/oauth/<p> 与 /api/user/self 会持续拿到挑战页，
        # OAuth 已回跳却永远确认不了会话。只补 Cookie，不改指纹、代理或 TLS。
        _install_waf_healer(context)
        return browser, context
    except BaseException:
        # 包括 manager 启动、浏览器启动和 context 初始化的失败/取消。
        try:
            await browser.close()
        except Exception:
            pass
        raise


def engine_for_url(base_url: str, engine: str = "") -> str:
    """按站点决定浏览器引擎；显式 engine 优先，其次是 CHECKIN_BROWSER_ENGINES。

    ``CHECKIN_BROWSER_ENGINES`` 形如 ``k40.shengqainbang.cn=camoufox,sub.100xlabs.space=camoufox``，
    按主机名（含子域）匹配，命中即用该引擎，否则回退到 ``CHECKIN_BROWSER``。

    为什么需要按站点选择：linux.do 的 Cloudflare **托管挑战**在 runner 上只有
    Chromium 内核能过，而这些站点内嵌的 **Turnstile widget** 恰恰相反——实测
    Camoufox 无需点击即自动签发，Chromium 点击后恒定停在 click_unconfirmed，
    challenges.cloudflare.com 连 Cookie 都不下发。两类挑战对引擎的偏好不一致，
    只能按站点分流。
    """
    chosen = str(engine or "").strip().lower()
    if chosen:
        return chosen
    host = (urlsplit(str(base_url or "")).hostname or "").lower()
    rules = os.getenv("CHECKIN_BROWSER_ENGINES", "")
    if host and rules:
        for item in rules.split(","):
            if "=" not in item:
                continue
            pattern, value = item.split("=", 1)
            pattern = pattern.strip().lower().lstrip(".")
            value = value.strip().lower()
            if not pattern or value not in {"camoufox", "edge", "msedge"}:
                continue
            if host == pattern or host.endswith("." + pattern):
                return value
    return os.getenv("CHECKIN_BROWSER", "").strip().lower()


async def launch_camoufox(
    headless: bool = True,
    proxy: str | None = None,
    humanize: bool = True,
    geoip: bool = True,
    locale: str = "en-US",
    timeout: int = 30000,
    os_fingerprint: str = "macos",
    log: Any = None,
    engine: str | None = None,
    **kwargs: Any,
) -> tuple[Browser, BrowserContext]:
    """默认启动 Camoufox；引擎为 edge/msedge 时显式使用本机 Edge。

    engine 非空时优先于环境变量 CHECKIN_BROWSER；调用方可用 ``engine_for_url``
    按站点选择引擎（托管挑战与站点内嵌 Turnstile 对引擎的偏好并不一致）。

    Edge 支持 CHECKIN_BROWSER_PATH；Windows 本地有头模式默认使用独立本机配置，
    通过仅监听本机的 CDP 连接，支持正常验证后续存登录态。CHECKIN_EDGE_NATIVE=0
    可显式使用原驱动启动方式；无头/代理账密默认保持驱动方式。本机代理模式默认
    使用 HTTP/1 兼容传输，可用 CHECKIN_EDGE_HTTP1=0 关闭。
    humanize/geoip/os_fingerprint 为 Camoufox 专用，不会伪装 Edge 或改写其指纹。
    Edge 不接受额外 kwargs，避免静默丢弃配置或把 Firefox 参数传给 Chromium。

    Args:
        headless: 无头模式（CI 用 True，本地调试用 False）。
        proxy: 代理 URL（如 "http://user:pass@host:port"）。
        humanize: 是否允许 **Cloudflare 验证点击** 使用短暂的拟人移动。
            Camoufox 自带的全局 humanize 始终关闭：它会把每一次 mousemove（包括普通
            按钮点击前的定位）扩展成长轨迹，实测单次可达十几秒。普通点击一律直接落点；
            这个偏好只记在 context 上，由 ``turnstile.cf_move_steps`` 读取。
        geoip: 根据代理 IP 自动设置地理位置和时区；自动探测失败时保留代理并关闭 GeoIP 重试一次。
        log: 可选的运行日志回调；降级信息不包含代理凭据。
        locale: 浏览器语言（默认 en-US，CF/linux.do 对其更友好）。
        timeout: 启动超时（毫秒）。
        os_fingerprint: 强制操作系统指纹（默认 macos，避免 CI Windows
            下 navigator.platform 与 UA 不一致被风控识破）。
        **kwargs: 传给 AsyncCamoufox().start() 的额外参数（addons、viewport 等）。

    Returns:
        (browser, context) 元组。context 已配置好反检测参数。

    Raises:
        RuntimeError: Camoufox 未安装。
        Exception: 启动失败（如 camoufox 未安装、网络问题等）。
    """
    locale = os.getenv("CHECKIN_BROWSER_LOCALE", "").strip() or locale
    selected = (engine or os.getenv("CHECKIN_BROWSER", "")).strip().lower()
    if selected in {"edge", "msedge"}:
        if kwargs:
            raise ValueError("Edge 启动不支持额外 Camoufox 参数")
        browser, context = await _launch_edge(
            headless=headless, proxy=proxy, locale=locale, timeout=timeout, log=log,
        )
        _install_waf_healer(context)
        return browser, context
    if selected not in {"", "camoufox"}:
        raise ValueError("CHECKIN_BROWSER 仅支持 camoufox、edge 或 msedge")
    _check_camoufox()
    _patch_camoufox_fingerprint_compatibility()
    _patch_camoufox_window_fit()

    launch_options: dict[str, Any] = {
        "headless": headless,
        "humanize": False,
        "geoip": geoip,
        "locale": locale,
        "timeout": timeout,
        # 强制 OS 指纹：CI Windows 下用 macos 指纹避免 platform/UA 不一致
        "os": os_fingerprint,
        # forceScopeAccess：playwright-captcha 需要访问页面 JS 作用域
        "config": {"forceScopeAccess": True},
        "addons": kwargs.pop("addons", []),
        # Camoufox 文档：关闭 Cross-Origin-Opener-Policy 才能点击跨源 iframe 里的
        # Turnstile checkbox；不关闭时点击可能被隔离策略吞掉/控件复位。
        "disable_coop": True,
        # 实验：Turnstile 挑战页会在 iframe 里发起 WebRTC（控制台可见 ICE failed）。
        # geoip 的 WebRTC 伪造会把 host candidate 填成数据中心出口 IP，与真人浏览器的内网
        # IP 不一样；直接禁用 WebRTC，避免这条被当成代理信号。
        "block_webrtc": True,
    }

    proxy_dict = _normalize_proxy(proxy)
    if proxy_dict:
        # Camoufox 内部对 proxy 做 **proxy，必须是 dict（server/username/password）
        launch_options["proxy"] = proxy_dict

    # BrowserForge 的屏幕采样可能抽到 960x540 这类罕见尺寸（与 Apple M1、10 核等
    # 其它指纹独立组合）。给 screen 一个常见笔记本/桌面屏幕的约束区间。
    try:
        from browserforge.fingerprints import Screen

        launch_options.setdefault(
            "screen",
            Screen(min_width=1280, min_height=800, max_width=1920, max_height=1200),
        )
    except Exception:
        pass

    # 合并用户自定义参数；全局拟人轨迹不允许被额外参数或 config 重新打开。
    launch_options.update(kwargs)
    launch_options["humanize"] = False
    config = dict(launch_options.get("config") or {})
    for key in [key for key in config if str(key).split(":", 1)[0] == "humanize"]:
        config.pop(key, None)
    launch_options["config"] = config

    # geoip=True 时 Camoufox 会按需下载 65MB 的 GeoLite2-City.mmdb，但它只用
    # exists() 判断、且直接写最终路径。批量签到组间并发启动浏览器时，后启动的进程
    # 会读到仍在写入的半成品，报「Is this a valid MaxMind DB file?」。这里用文件锁
    # 加原子替换先把数据库准备好，并顺带修复此前已被写坏的缓存。
    if launch_options.get("geoip"):
        try:
            from .geoip_cache import ensure_geoip_database

            ensure_geoip_database(log=log)
        except Exception:
            pass

    # Firefox 驱动会因缺失 pageError.location 在 Node 侧崩溃（表现为随后的
    # "Connection closed while reading from the driver"）。该上报由 Firefox 的
    # _onUncaughtError 触发，与是否注册 pageerror 监听无关，页面内吞错脚本也晚于
    # 它，因此必须在启动前修补驱动本身。补丁幂等，失败不影响启动。
    try:
        from .driver_patch import patch_firefox_page_error

        patch_firefox_page_error()
    except Exception:
        pass

    # GeoIP 的公共 IP 查询不是浏览器运行的前提。CI/代理可能只拦住这些查询站点，
    # 不能把它误报成「浏览器未安装」，更不能偷偷移除代理改走直连。
    try:
        browser = await _start_camoufox(launch_options)
    except Exception as exc:
        if launch_options.get("geoip") is not True or not _geoip_lookup_failed(exc):
            raise
        message = "GeoIP 出口 IP 探测失败，保留原代理，关闭自动定位及 WebRTC 后重试浏览器启动"
        if callable(log):
            log(message)
        else:
            import sys

            print(f"[browser] {message}", file=sys.stderr, flush=True)
        browser = await _start_camoufox({**launch_options, "geoip": False, "block_webrtc": True})
    # 某些 Camoufox/Playwright 组合不会预创建 context；直接 browser.new_context()
    # 会发送默认 viewport.isMobile=false，而当前 Firefox 协议 schema 不接受该字段。
    try:
        context = browser.contexts[0] if browser.contexts else await browser.new_context(no_viewport=True)
        set_cf_humanize(context, humanize)

        # 不注册 context/pageerror 监听：Playwright Firefox 驱动在部分页面错误缺少
        # location.url 时会在 Node 侧崩溃（Cannot read properties of undefined）。同时在页面
        # 早期屏蔽未处理错误的默认上报，避免 Firefox 把这类错误继续转给 Playwright。
        await context.add_init_script(
            """(() => {
                const swallow = event => {
                    try { event.preventDefault(); } catch (_) {}
                    try { event.stopImmediatePropagation(); } catch (_) {}
                };
                try { window.addEventListener('error', swallow, true); } catch (_) {}
                try { window.addEventListener('unhandledrejection', swallow, true); } catch (_) {}
                try { window.onerror = () => true; } catch (_) {}
                try { window.onunhandledrejection = event => { try { event.preventDefault(); } catch (_) {} return true; }; } catch (_) {}
            })();"""
        )
    except BaseException:
        try:
            await browser.close()
        except BaseException:
            pass
        raise
    _install_waf_healer(context)
    return browser, context


def _install_waf_healer(context: Any) -> None:
    """阿里云 ESA ``acw_sc__v2`` 挑战自愈（见 ``waf.install_esa_healer``）；失败不影响启动。"""
    try:
        from .waf import install_esa_healer

        install_esa_healer(context)
    except Exception:
        pass


# ──────────────────────── Cloudflare 挑战求解 ───────────────────────────

# CF 挑战页特征。旧实现只认 "Just a moment" / "Checking your browser" 两条，
# 漏判新版 managed challenge（"Verifying you are human"）、JS/cookie 提示页、
# 以及内嵌 challenge-platform / cf-chl widget 的页面。漏判的后果比求解失败更糟：
# solve_cloudflare 会直接 return True，调用方误以为已通过，实际仍停在挑战页。
CF_TITLE_PATTERNS = (
    "just a moment",
    "attention required",
    "access denied",
    "please wait",
)
# 仅出现在「真正的挑战/拦截页」上的结构标记。挑战页会渲染 CF 自己的容器与表单，
# 正常页面即使受 Cloudflare 保护也不会有这些节点。
#
# 已移除 "_cf_chl" / "cf-chl-widget"：实测它们并非「拦截页专属」，而是 Cloudflare
# Turnstile widget 的通用标记——linux.do 论坛的**正常登录后页面**（title="LINUX DO"、
# 已渲染 topic-list、正文数百 KB）就内嵌了 cf-turnstile + cf-chl-widget，导致
# _is_cf_challenge 在 CF 早已放行、页面完全可用之后仍持续判为 interstitial，
# solve_cloudflare 永不返回 clear，最终把一次成功的会话误报成「人机验证未通过」。
# 真正的全屏挑战由标题（CF_TITLE_PATTERNS）、可见拦截文案（CF_CONTENT_PATTERNS）与
# cf_chl_opt 等仍在此的结构标记识别；widget 容器交给 CF_INTERACTIVE_PATTERNS 分类。
CF_STRUCTURAL_PATTERNS = (
    "cf-wrapper",
    "cf-error-details",
    "id=\"challenge-form\"",
    "id='challenge-form'",
    "cf-challenge-running",
    "cf_chl_opt",
    "cf-chl-bypass",
    "id=\"cf-challenge\"",
    "class=\"cf-challenge\"",
)
# 挑战页会对用户显示的可见文案。这些是人读得懂的拦截提示，正常页面不会出现。
#
# 已移除 "challenges.cloudflare.com" / "challenge-platform" / "cf-challenge" /
# "cf-chl"：它们同样出现在「受 Cloudflare 保护的正常页面」以及 Turnstile/hCaptcha
# widget 的常规脚本里。实测 Linux DO 授权页（title="authorize - linux do connect"，
# 无任何 CF 容器）仅因含 challenge-platform 就被判为挑战页，于是日志报「检测到
# Cloudflare 挑战」并白跑一轮 ClickSolver。结构性标记见 CF_STRUCTURAL_PATTERNS。
CF_CONTENT_PATTERNS = (
    "checking your browser",
    "verifying you are human",
    "verify you are human",
    "needs to review the security of your connection",
    "enable javascript and cookies to continue",
)

# 交互式 Turnstile widget 特征：这类挑战不会自动签发令牌，必须用真实鼠标点击
# 复选框（Cloudflare 校验事件的 isTrusted），ClickSolver 的 interstitial 策略无效。
# 含 "cf-chl-widget"：它是 Turnstile / managed-challenge 的 widget 容器，可能是拦截
# 页的挑战框，也可能是正常页内嵌的（已放行/隐藏）widget——具体是否拦截，由
# _challenge_state 结合「是否有可交互目标」与「真实页面内容是否已渲染」判定。
CF_INTERACTIVE_PATTERNS = (
    "cf-turnstile",
    "challenges.cloudflare.com/turnstile",
    "turnstile-container",
    "turnstile-wrapper",
    "cf-chl-widget",
)


async def _page_signals(page, diagnostics=None) -> tuple[str, str, bool]:
    """同一剩余预算内读标题和内容；任一读取失败均不能作为放行证据。"""
    from . import turnstile

    values = []
    valid = True
    for name in ("title", "content"):
        try:
            value = await turnstile._operation(getattr(page, name)(), "page_state", diagnostics)
            valid = valid and isinstance(value, str)
            values.append(value.lower() if isinstance(value, str) else "")
        except Exception:
            valid = False
            values.append("")
    return values[0], values[1], valid


class _PageEvidence(HTMLParser):
    """排除空 HTML、仅标题变化和脚本壳；不把它们误当已进入业务页面。"""

    def __init__(self) -> None:
        super().__init__()
        self.ignored = 0
        self.meaningful = False
        self.visible_text: list[str] = []
        self.visible_markup: list[str] = []
        self._visibility_stack: list[tuple[str, bool]] = []

    def handle_starttag(self, tag, attrs) -> None:
        if tag in {"head", "title", "script", "style", "template"}:
            self.ignored += 1
        if not self.ignored:
            parts = [tag.casefold()]
            for name, value in attrs:
                name = str(name).casefold()
                parts.append(name)
                if value is not None:
                    value = str(value).casefold()
                    parts.extend((f'{name}="{value}"', f"{name}='{value}'", value))
            self.visible_markup.append(" ".join(parts))
        attributes = dict(attrs)
        inherited = bool(self._visibility_stack and self._visibility_stack[-1][1])
        style = str(attributes.get("style") or "").replace(" ", "").casefold()
        marker = ' '.join(str(attributes.get(name) or '') for name in ('id', 'class', 'name'))
        hidden = inherited or 'hidden' in attributes or attributes.get('aria-hidden') == 'true' or (
            attributes.get('type') == 'hidden' or any(part in style for part in (
                'display:none', 'visibility:hidden', 'opacity:0')))
        widget = any(part in marker for part in ('cf-turnstile', 'turnstile-', 'cf-chl-widget', 'ck-ts-'))
        if tag not in {'input', 'img', 'br', 'hr', 'meta', 'link', 'area', 'source', 'wbr'}:
            self._visibility_stack.append((tag, hidden or widget))
        if not self.ignored and not hidden and not widget and tag in {
            'input', 'button', 'a', 'article', 'table', 'img', 'canvas'
        }:
            self.meaningful = True

    def handle_endtag(self, tag) -> None:
        if tag in {"head", "title", "script", "style", "template"}:
            self.ignored = max(0, self.ignored - 1)
        for index in range(len(self._visibility_stack) - 1, -1, -1):
            if self._visibility_stack[index][0] == tag:
                del self._visibility_stack[index:]
                break

    def handle_data(self, data) -> None:
        if not self.ignored and data.strip():
            hidden = bool(self._visibility_stack and self._visibility_stack[-1][1])
            if not hidden:
                self.visible_text.append(data)
            text = data.strip().casefold().strip('.…! ')
            shell = text in {'loading', 'please wait', 'verifying', 'verify you are human',
                             'checking your browser', '加载中', '正在加载', '验证中'}
            if not hidden and not shell:
                self.meaningful = True


def _page_evidence(content: str) -> _PageEvidence:
    parser = _PageEvidence()
    try:
        parser.feed(content)
    except Exception:
        pass
    return parser


def _has_page_evidence(content: str) -> bool:
    return _page_evidence(content).meaningful


def _visible_page_text(content: str) -> str:
    return " ".join(_page_evidence(content).visible_text).casefold()


def _visible_page_markup(content: str) -> str:
    return " ".join(_page_evidence(content).visible_markup).casefold()


def _is_cf_challenge(title_low: str, content_low: str) -> bool:
    """页面是否为 Cloudflare 挑战/拦截页。

    判据必须是「这是一张挑战页」，而不是「这页和 Cloudflare 有关」：受 CF 保护的
    正常页面同样会加载 challenge-platform 之类的脚本。结构标记检查原始 HTML，
    面向用户的拦截文案只检查可见文本，避免业务脚本/配置字符串触发误报。
    """
    if any(pattern in title_low for pattern in CF_TITLE_PATTERNS):
        return True
    visible_markup = _visible_page_markup(content_low)
    if any(pattern in visible_markup for pattern in CF_STRUCTURAL_PATTERNS):
        return True
    visible_low = _visible_page_text(content_low)
    return any(pattern in visible_low for pattern in CF_CONTENT_PATTERNS)


def _has_interactive_widget(content_low: str) -> bool:
    """页面是否内嵌需要人工点击的 Turnstile widget。"""
    return any(pattern in content_low for pattern in CF_INTERACTIVE_PATTERNS)


async def _challenge_state(page: Any, *, diagnostics=None) -> tuple[str, dict[str, Any]]:
    """每轮只完整 probe 一次；记录观察结果，但不改变放行或交互判定。"""
    from . import turnstile

    title, content, valid = await _page_signals(page, diagnostics)
    challenge_observed = _is_cf_challenge(title, content)
    if challenge_observed and diagnostics is not None:
        diagnostics.update(
            page_state="interstitial", page_state_reason="challenge_page", challenge_observed=True,
        )
    result = await turnstile.probe(page, diagnostics=diagnostics)

    def observed(state: str, reason: str) -> tuple[str, dict[str, Any]]:
        if diagnostics is not None:
            diagnostics.update(page_state=state, page_state_reason=reason)
            if state in {"interstitial", "interactive"}:
                diagnostics["challenge_observed"] = True
            else:
                diagnostics.setdefault("challenge_observed", False)
        return state, result

    if challenge_observed:
        # 仅 CF 挑战页的明确不可恢复拒绝：普通 error/expired/驱动错误不是拒绝。
        text = _visible_page_text(content)
        if any(marker in text for marker in ('sorry, you have been blocked',
                'you are unable to access', 'error code: 1020', 'access denied')) and (
                'cf-error-details' in _visible_page_markup(content)
                or 'cf-wrapper' in _visible_page_markup(content)):
            return observed('rejected', 'trusted_rejection')
        return observed("interstitial", "challenge_page")
    if not valid:
        turnstile._diagnose(diagnostics, reason="page_query_failed")
        return observed("unknown", "page_query_failed")
    # 页面访问和 widget token 是独立判据。正常论坛的非阻塞 widget 不要求求出 token。
    if _has_page_evidence(content) and result['reason'] != 'probe_failed':
        return observed('clear', 'page_rendered')
    if result.get('processing'):
        return observed('interactive', 'widget_verifying')
    if result.get("target") is not None:
        return observed("interactive", "challenge_target")
    # 没有可交互目标。真实站点内容已渲染、且没有可见的 CF 拦截信号（标题/文案/拦截结构
    # 已在上面排除）时判为放行：内嵌或已放行的 Turnstile widget 不拦截访问。
    # 关键：即便 probe 读不到 widget 状态也照此判断——linux.do 论坛正常页内嵌
    # challenges.cloudflare.com 的 Turnstile iframe，跨域 evaluate 常挂起（probe_timeout），
    # 但页面本身完全可用、会话已登录。否则会把这张页永远当成「挑战未通过」空等到超时，
    # 误报 need_verification。仅 probe_failed（驱动异常、状态不可知）才继续 fail-closed。
    if _has_page_evidence(content) and result["reason"] != "probe_failed":
        return observed("clear", "page_rendered")
    if result["reason"] in {"probe_failed", "probe_timeout"}:
        return observed("unknown", result["reason"])
    if _has_interactive_widget(content) or result["present"]:
        return observed("interactive", "challenge_widget")
    turnstile._diagnose(diagnostics, reason="page_empty")
    return observed("unknown", "page_empty")


async def has_cloudflare_challenge(page: Any) -> bool:
    """统一实时检测：普通标题、延迟 widget 和 shadow/frame 内复选框也可识别。"""
    state, _probe = await _challenge_state(page)
    return state != "clear"


async def _challenge_cleared(page: Any) -> bool:
    state, _checkbox = await _challenge_state(page)
    return state == "clear"


async def _wait_until_challenge_clears(page: Any, timeout_seconds: int, log) -> bool:
    """有界确认实际放行，取消不等待卡住的驱动清理。"""
    from . import turnstile

    context = turnstile._DEADLINE.set(turnstile._deadline(max(0, timeout_seconds)))

    async def observe():
        while not await _challenge_cleared(page):
            await turnstile._pause(page, 250, {}, stage="page_wait")
        return True

    try:
        return await turnstile._bounded(observe(), turnstile._remaining())
    except TimeoutError:
        return False
    finally:
        turnstile._DEADLINE.reset(context)


# 同一出口 IP 对同一站点连续这么多次「确认未通过」后熔断，后续调用立即返回 False。
#
# 为什么必须有：一次完整求解要走「被动等待 wait_seconds → 真实点击等令牌 → ClickSolver
# 5 次尝试 → 再点一次」，单轮可达 1~2 分钟。而 OAuth 流程里 solve_cloudflare 会被调用
# 四五次（授权页入口、点击后、轮询里的 "just a moment" 分支、回跳失败后的复查）。出口 IP
# 真被风控时每一次都注定失败，实测 AgentRouter(L) 因此耗尽 360 秒账号预算，最终报
# 「账号执行超时」——把一个本该是「需人机验证/换代理」的结论盖成了看不出原因的超时，
# 还连带拖垮同批次其它账号的时间预算。
#
# 与 waf.py 的 waf_circuit 同构：那里已经用同样的手段解决了阿里云 WAF 的重复求解问题。
CF_BLOCK_THRESHOLD = 2


async def _page_origin(page: Any) -> str:
    """取当前页面的 scheme://host，用于按站点隔离熔断状态（失败返回空串）。"""
    try:
        from urllib.parse import urlsplit

        parts = urlsplit(str(page.url or ""))
        return f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""
    except Exception:
        return ""


def cf_circuit(page: Any) -> dict[str, int]:
    """返回附着在 page 上、按 origin 记录连续失败次数的熔断状态。"""
    circuit = getattr(page, "_cf_circuit_state", None)
    if not isinstance(circuit, dict):
        circuit = {}
        try:
            setattr(page, "_cf_circuit_state", circuit)
        except Exception:
            # FakePage / __slots__ 页面对象拿不到属性：退化为「不熔断」，行为与旧版一致。
            return {}
    return circuit


def cf_is_blocked(page: Any, origin: str) -> bool:
    """该站点是否已达到连续验证失败阈值（不据此断言 IP 被封）。"""
    return int(cf_circuit(page).get(origin, 0)) >= CF_BLOCK_THRESHOLD


def cf_note_success(page: Any, origin: str) -> None:
    """求解成功：清零该站点的失败计数（IP 显然没被封）。"""
    circuit = cf_circuit(page)
    if origin in circuit:
        circuit.pop(origin, None)


def cf_note_failure(page: Any, origin: str, log: Any = None) -> None:
    """记录一次「确认未通过」，达到阈值即熔断并说明原因。"""
    circuit = cf_circuit(page)
    if circuit is None:
        return
    fails = int(circuit.get(origin, 0)) + 1
    circuit[origin] = fails
    if fails >= CF_BLOCK_THRESHOLD and callable(log):
        log(
            f"Cloudflare 挑战连续 {fails} 次明确拒绝，"
            "后续暂停重复求解以免耗尽任务预算；请检查验证页面和网络状态"
        )


async def _solve_cloudflare_once(page, log=None, wait_seconds: float = 60, *, deadline: float | None = None,
                                 diagnostics: dict[str, Any] | None = None,
                                 initial_state: tuple[str, dict[str, Any]] | None = None) -> bool:
    """保留私有旧接缝，不新建点击 Session 或 deadline。"""
    return await solve_cloudflare(page, log=log, wait_seconds=wait_seconds,
                                  deadline=deadline, diagnostics=diagnostics)


class TurnstileBypass:
    """生产 CF 入口；只消费真实挑战观察，不将超时升级成认证拒绝。"""

    def __init__(self, log: Any = None):
        self.log = log

    async def solve_result(self, page: Any, *, mode: str = 'page_access', timeout: float = 60,
                           deadline: float | None = None, diagnostics: dict[str, Any] | None = None):
        from . import turnstile

        result = await turnstile.solve_result(page, mode=mode, timeout_ms=float(timeout) * 1000,
                                               deadline=deadline, log=self.log, diagnostics=diagnostics)
        origin = await _page_origin(page)
        session = getattr(page, '_ck_cf_session', None)
        if not result.ok and result.status == 'timeout' and session is not None and 'timeout_final' not in session.announced:
            session.announced.add('timeout_final')
            turnstile._log(self.log, 'Cloudflare 挑战未能通过：原预算已耗尽，停止等待，不追加点击或重置')
        if result.ok:
            cf_note_success(page, origin)
        elif result.data.get('status') == 'rejected':
            # 同一 generation 重入只计一次受信明确拒绝，不按每次调用重复熔断。
            rejected = getattr(page, '_ck_cf_rejected_generations', None)
            if rejected is None:
                rejected = set()
                setattr(page, '_ck_cf_rejected_generations', rejected)
            key = result.data.get('generation')
            if key not in rejected:
                rejected.add(key)
                cf_note_failure(page, origin, self.log)
        return result

    async def solve(self, page: Any, *, timeout: float = 60, **kwargs: Any) -> bool:
        return bool((await self.solve_result(page, timeout=timeout, **kwargs)).ok)


async def solve_cloudflare(page, log=None, wait_seconds: float = 60, *, deadline: float | None = None,
                           diagnostics: dict[str, Any] | None = None) -> bool:
    """旧 bool API 的薄兼容；生产调用 TurnstileBypass.solve_result。"""
    result = await TurnstileBypass(log=log).solve_result(
        page, mode='page_access', timeout=wait_seconds, deadline=deadline, diagnostics=diagnostics,
    )
    if diagnostics is not None:
        diagnostics.update(result.data.get('diagnostics', {}))
        diagnostics.update(result.data)
    return result.ok


async def get_cf_clearance(
    page: Page,
    url: str,
    wait_seconds: int = 10,
    max_attempts: int = 3,
) -> dict[str, str]:
    """破解 Cloudflare 挑战并返回包含 cf_clearance 的 cookies（兼容旧接口）。"""
    _check_camoufox()
    try:
        if page.url != url:
            await page.goto(url, wait_until="domcontentloaded", timeout=30000)
    except Exception:
        pass
    await solve_cloudflare(page, wait_seconds=wait_seconds)
    try:
        cookies = await page.context.cookies()
        return {c["name"]: c["value"] for c in cookies}
    except Exception:
        return {}


# ───────────────────────── 阿里云 WAF cookies ────────────────────────────
async def get_waf_cookies(
    page: Page,
    url: str,
    wait_seconds: int = 5,
) -> dict[str, str]:
    """预加载页面获取阿里云 WAF cookies（acw_tc / cdn_sec_tc / acw_sc__v2）。

    阿里云 WAF 会在首次访问时通过 JavaScript 动态生成这些 cookies，后续请求
    必须携带才能通过。本函数用浏览器预加载页面，等待 cookies 生成后返回。

    Args:
        page: Playwright Page 对象。
        url: 目标 URL（通常是站点首页或登录页）。
        wait_seconds: 等待 cookies 生成的时间（秒）。

    Returns:
        包含 WAF cookies 的字典，如 {"acw_tc": "xxx", "cdn_sec_tc": "yyy", ...}。
        若未检测到 WAF 则返回空字典。

    Raises:
        Exception: 页面加载失败。
    """
    try:
        # 用 domcontentloaded（networkidle 在 WAF 挑战页会一直不空闲而超时）
        await page.goto(url, wait_until="domcontentloaded", timeout=30000)
        await asyncio.sleep(wait_seconds)

        # 提取所有 cookies
        cookies = await page.context.cookies()
        cookie_dict = {c["name"]: c["value"] for c in cookies}

        # 过滤出 WAF cookies（阿里云 WAF 三件套）
        waf_keys = {"acw_tc", "cdn_sec_tc", "acw_sc__v2"}
        waf_cookies = {k: v for k, v in cookie_dict.items() if k in waf_keys}

        return waf_cookies

    except Exception as exc:
        raise Exception(f"获取 WAF cookies 失败：{exc}") from exc


async def aliyun_captcha_solver(
    page: Page,
    wait_seconds: int = 15,
    log=None,
    *,
    deadline: float | None = None,
) -> bool:
    """对可见阿里云滑块发出一次真实鼠标拖动，再有界观察控件状态。

    只定位验证容器内的轨道与手柄。返回 True 只表示控件已消失/没有该控件，调用方
    仍须回读原接口确认放行；不能把拖动输入或 DOM 状态当作已认证证据。
    """
    from math import isfinite

    stop = deadline if deadline is not None else time.monotonic() + 30.0 + max(0.0, float(wait_seconds))
    holding = False
    # v2 的外层 wrapper 可能占满页面；实际轨道是 sliding-body，不能拖到 wrapper 右缘。
    track_selector = '#nocaptcha .nc_scale, #nc_1_wrapper .nc_scale, #aliyunCaptcha-sliding-body'
    handle_selector = (
        '#nocaptcha .btn_slide, #nc_1_wrapper .btn_slide, '
        '#aliyunCaptcha-sliding-body #aliyunCaptcha-sliding-slider'
    )

    def emit(message: str) -> None:
        if callable(log):
            log(message)

    def left(cap: float) -> float:
        budget = min(cap, stop - time.monotonic())
        if budget <= 0:
            raise TimeoutError
        return budget

    async def operation(call, cap: float = 3.0):
        budget = left(cap)
        return await asyncio.wait_for(call(), timeout=budget)

    try:
        present = await operation(lambda: page.evaluate("""() => Boolean(document.querySelector(
            '#traceid, #nocaptcha, #nc_1_wrapper, #aliyunCaptcha-sliding-wrapper'
        ))"""))
        if not present:
            return True  # 兼容旧调用；不是服务端已放行的证据。
        wait_cap = left(20.0)
        # Playwright 内部分配超时必须严格短于外层 asyncio.wait_for，避免取消后留下未回收的 Future 异常。
        pw_seconds = max(0.05, wait_cap - 0.5) if wait_cap > 1.0 else wait_cap * 0.5
        pw_ms = max(1, int(pw_seconds * 1000))
        try:
            await operation(lambda: page.wait_for_selector(
                handle_selector, state='visible', timeout=pw_ms,
            ), wait_cap + 0.5)
        except Exception:
            try:
                shape = await operation(lambda: page.evaluate("""() => ({
                    traceid: Boolean(document.querySelector('#traceid')),
                    nocaptcha: Boolean(document.querySelector('#nocaptcha')),
                    nc: Boolean(document.querySelector('#nc_1_wrapper')),
                    v2: Boolean(document.querySelector('[id^="aliyunCaptcha"], [class*="aliyunCaptcha"]')),
                    iframe: document.querySelectorAll('iframe').length,
                })"""), 1.0)
                if isinstance(shape, dict):
                    emit(
                        f"阿里云滑块容器未出现（traceid={shape.get('traceid')} nocaptcha={shape.get('nocaptcha')} "
                        f"nc={shape.get('nc')} v2={shape.get('v2')} iframe={shape.get('iframe')}）"
                    )
            except Exception:
                pass
            raise
        scale = await operation(lambda: page.query_selector(track_selector))
        handle = await operation(lambda: page.query_selector(handle_selector))
        if scale is None or handle is None:
            emit('阿里云验证轨道或手柄尚未就绪')
            return False
        if not await operation(scale.is_visible) or not await operation(handle.is_visible):
            return False
        track, grip = await operation(scale.bounding_box), await operation(handle.bounding_box)
        if not isinstance(track, dict) or not isinstance(grip, dict):
            return False
        for box in (track, grip):
            if any(isinstance(box.get(key), bool) or not isinstance(box.get(key), (int, float))
                   or not isfinite(box[key]) for key in ('x', 'y', 'width', 'height')):
                return False
            if box['width'] <= 1 or box['height'] <= 1:
                return False
        start_x, start_y = grip['x'] + grip['width'] / 2, grip['y'] + grip['height'] / 2
        end_x = track['x'] + track['width'] - grip['width'] / 2
        if not (track['x'] <= start_x < end_x < track['x'] + track['width']
                and track['y'] <= start_y < track['y'] + track['height']):
            return False
        emit('已定位阿里云滑块，执行一次真实鼠标拖动')
        await operation(lambda: page.mouse.move(start_x, start_y))
        await asyncio.sleep(min(random.uniform(0.1, 0.3), left(0.3)))
        await operation(page.mouse.down)
        holding = True
        steps = random.randint(15, 25)
        for index in range(1, steps + 1):
            progress = index / steps
            # smoothstep 从 0 单调增加到 1；旧曲线从终点倒退到起点，无法完成拖动。
            easing = progress * progress * (3.0 - 2.0 * progress)
            x = start_x + (end_x - start_x) * easing
            y = start_y
            if index != steps:
                x = min(end_x, max(start_x, x + random.uniform(-1.0, 1.0)))
                y += random.uniform(-0.5, 0.5)
            await operation(lambda: page.mouse.move(x, y))
            await asyncio.sleep(min(random.uniform(0.01, 0.03), left(0.03)))
        await operation(page.mouse.up)
        holding = False
        observe_stop = min(stop, time.monotonic() + max(0.0, float(wait_seconds)))
        while True:
            state = await operation(lambda: page.evaluate("""() => {
                const visible = (el) => {
                    if (!el) return false;
                    const r = el.getBoundingClientRect(), s = getComputedStyle(el);
                    return r.width > 0 && r.height > 0 && s.display !== 'none' && s.visibility !== 'hidden';
                };
                const root = document.querySelector('#aliyunCaptcha-sliding-wrapper');
                return {
                    v2: Boolean(root), visible: visible(root),
                    rejected: visible(document.querySelector('#aliyunCaptcha-sliding-body #aliyunCaptcha-sliding-fail-text')),
                };
            }"""))
            if isinstance(state, dict) and state.get('rejected') is True:
                emit('阿里云验证控件明确返回验证失败，不重复拖动')
                return False
            current = await operation(lambda: page.query_selector(handle_selector))
            handle_gone = current is None or not await operation(current.is_visible)
            # v2 失败或校验中都会隐藏把手；外层仍可见时不能当作通过。
            v2_visible = isinstance(state, dict) and state.get('v2') and state.get('visible')
            if handle_gone and not v2_visible:
                emit('阿里云验证控件已退出，等待调用方确认接口放行')
                return True
            if time.monotonic() >= observe_stop:
                emit('阿里云滑块拖动后仍未确认通过')
                return False
            await asyncio.sleep(min(0.5, observe_stop - time.monotonic()))
    except Exception as exc:
        emit(f'阿里云滑块处理未完成（{type(exc).__name__}）')
        return False
    finally:
        if holding:
            # 取消或 RPC 失败时释放鼠标，不将按下状态带入后续流程。
            try:
                await asyncio.wait_for(page.mouse.up(), timeout=1.0)
            except Exception:
                pass


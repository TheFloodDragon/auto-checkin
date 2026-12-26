"""Turnstile 令牌铸造：在站点 origin 下注入一个 widget，拿到令牌交给 HTTP 层提交。

与 ``solvers/web.py`` 里的 ``turnstile`` 的区别：
- ``turnstile``：页面上**已经有**站点自己的 widget（登录表单里那种），点它一下；
- ``turnstile:inject``（本模块）：页面上**没有** widget，站点只在 ``/api/status`` 里
  给了 sitekey，需要我们自己造一个来换令牌。

原理（原样迁自 ``scripts/newapi_turnstile.py``，那套参数是 A/B 实测出来的）：
1. 用路由拦截在站点 origin 下打开一个空白承载页——Turnstile 只校验
   (sitekey, hostname)，不关心页面内容，而站点首页是数 MB 的 SPA；
2. 在**主世界**注入 widget（``page.evaluate`` 的隔离上下文拿不到 ``window.turnstile``）；
3. 先看是否自动签发（managed/invisible 模式无需点击），否则用真实鼠标点击复选框
   （Cloudflare 校验 ``isTrusted``，JS click 无效）；
4. 使用共享的有界 probe/click/observe；输入未确认或处理中不盲目补点、不主动重置。
   可恢复错误交给 Turnstile 自动重试，确认复位后的交互控件仅有限补点。

只消费 Cloudflare 正常签发的令牌，不伪造、不绕过。令牌绑定 (sitekey, hostname, 出口 IP)，
浏览器与 HTTP 层同机运行，因此 IP 一致。
"""

from __future__ import annotations

import asyncio
import json
import math
import sys
import time
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

from core.outcome import Evidence
from .registry import CAP_BROWSER, SolveResult

__all__ = ["TurnstileInjectSolver", "register"]

# widget 注入脚本。把签发的令牌写进 host 元素的 data-token 属性，供隔离上下文读取。
_WIDGET_BOOTSTRAP_JS = r"""
(() => {
  const SITEKEY = __SITEKEY_JSON__;
  const host = document.createElement('div');
  host.id = 'ck-ts-host';
  host.setAttribute('data-state', 'init');
  host.style.cssText = 'position:fixed;left:24px;top:24px;width:320px;'
    + 'z-index:2147483647;background:#fff;padding:4px';
  const slot = document.createElement('div');
  slot.id = 'ck-ts-slot';
  host.appendChild(slot);
  document.body.appendChild(host);

  const invalidate = (state, error) => {
    host.removeAttribute('data-token');
    host.removeAttribute('data-token-generation');
    host.setAttribute('data-generation', String(Number(host.getAttribute('data-generation') || 0) + 1));
    host.setAttribute('data-state', state);
    host.setAttribute('data-error', String(error || state));
  };
  const render = () => {
    try {
      host.setAttribute('data-state', 'rendered');
      const widgetId = window.turnstile.render(slot, {
        sitekey: SITEKEY,
        // 由 CF 自行恢复临时错误/超时，不从 Python 重置仍在处理中的挑战。
        // 重试和刷新仍受求解器原有总预算约束，不额外创建页面或延长 deadline。
        retry: 'auto',
        'retry-interval': 8000,
        'refresh-expired': 'auto',
        'refresh-timeout': 'auto',
        'before-interactive-callback': () => {
          host.setAttribute('data-interactive', 'true');
          host.setAttribute('data-state', 'rendered');
          host.removeAttribute('data-error');
        },
        'after-interactive-callback': () => host.setAttribute('data-interactive', 'false'),
        'expired-callback': () => invalidate('expired', 'expired'),
        callback: (token) => {
          host.setAttribute('data-token', token);
          host.setAttribute('data-token-generation', host.getAttribute('data-generation') || '0');
          host.removeAttribute('data-error');
          host.setAttribute('data-state', 'done');
        },
        'error-callback': (code) => {
          invalidate('error', code || 'unknown');
          return false; // 保持 CF 自动重试；只观察，不主动 reset。
        },
        'timeout-callback': () => invalidate('timeout', 'timeout'),
      });
      host.setAttribute('data-widget-id', String(widgetId));
    } catch (e) {
      invalidate('error', String((e && e.message) || e));
    }
  };

  if (window.turnstile && window.turnstile.render) { render(); return; }
  const s = document.createElement('script');
  s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
  s.async = true;
  s.onload = () => {
    let n = 0;
    const w = setInterval(() => {
      if (window.turnstile && window.turnstile.render) { clearInterval(w); render(); }
      else if (++n > 100) { clearInterval(w); host.setAttribute('data-state', 'no-global'); }
    }, 100);
  };
  s.onerror = () => invalidate('error', 'api.js load failed');
  document.head.appendChild(s);
})();
"""

# 令牌有两个来源，必须都读：我们注入的 callback 写的 data-token，以及 Turnstile 自己
# 在 widget 内创建的 input[name=cf-turnstile-response]。只读前者会漏掉「人工完成了
# 验证但 callback 没触发」的情况，表现为「明明点过却不算数」。
_STATE_JS = """() => {
  const host = document.getElementById('ck-ts-host');
  const slot = document.getElementById('ck-ts-slot');
  const r = slot ? slot.getBoundingClientRect() : null;
  const state = (host && host.getAttribute('data-state')) || 'missing';
  const widgetId = String((host && host.getAttribute('data-widget-id')) || '').replace(/^cf-chl-widget-/, '');
  const generation = (host && host.getAttribute('data-generation')) || '0';
  let token = host && state === 'done' && host.getAttribute('data-token-generation') === generation
    ? host.getAttribute('data-token') || '' : '';
  if (!token && host && widgetId && !['error', 'expired', 'timeout'].includes(state)) {
    const fields = Array.from(host.querySelectorAll(
      'input[name^="cf-turnstile-response"], textarea[name^="cf-turnstile-response"]'
    )).filter(f => f.isConnected && (f.id === 'cf-chl-widget-' + widgetId + '_response'
      || f.name === 'cf-turnstile-response-' + widgetId));
    // 自动重试前的旧字段不能被用作新 widget 的令牌；多字段归属不明确时不取首个。
    if (fields.length === 1) {
      const f = fields[0];
      token = typeof f.value === 'string' ? f.value.trim() : String(f.textContent || '').trim();
    }
  }
  return {
    state: state,
    error: (host && host.getAttribute('data-error')) || '',
    token: token,
    interactive: !!host && host.getAttribute('data-interactive') === 'true',
    slot: r ? { x: r.x, y: r.y, w: r.width, h: r.height } : null,
  };
}"""

_RESET_JS = """() => {
  const host = document.getElementById('ck-ts-host');
  if (host) host.setAttribute('data-cmd', 'reset');
}"""

#: widget 的最小有效高度（未挂载时为 0，挂载后约 65–74px）。
MIN_WIDGET_HEIGHT = 50
#: 轮询间隔（ms）。widget 挂载只需 1–2s，秒级间隔会把「已就绪」的发现推迟近一秒。
POLL_INTERVAL_MS = 200
#: 点击后等待令牌的上限（ms）。快主机上点击后 1–5s 即签发；但 2 核高负载主机实测 widget
#: 就绪时仍停在「Verifying…」，不点击则就绪后 10.6–14.8s 才自动签发。旧的 12s 窗口会在
#: 签发前放弃，这里按实测最大值约两倍留余量，仍受整轮预算约束。
TOKEN_WAIT_MS = 30_000
#: widget 挂载等待上限（ms）。api.js 下载 + render 实测 1.5–6.6s，高负载或 Cloudflare 侧
#: 波动时会再翻倍。
MOUNT_WAIT_MS = 30_000
#: widget 报错后仍继续观察的宽限期（ms）。600xxx 偶尔会先报错再自行恢复成签发。
ERROR_GRACE_MS = 1_500
#: 承载页路径。用站点前端不会接管的路径，避免 SPA 路由抢走渲染。
HOST_PATH = "/__checkin_turnstile__"
#: 整体尝试次数。连续两次失败通常是当前 IP/指纹被风控，第三次成功率很低。
MAX_ATTEMPTS = 2
RETRY_COOLDOWN_MS = 2_000


#: 整轮预算（启动、建页、挂载、点击、等令牌与收尾都算在内）。2 核高负载主机实测启动 8–19s、
#: 建页 8–9s、挂载约 5s，自动签发还要 10–15s；旧的 90s 在批量并发时放不下一次完整尝试。
#: 实际仍按账号剩余时间截断（registry 为收尾预留余量）。
DEFAULT_BUDGET_SECONDS = 150.0
RPC_TIMEOUT_SECONDS = 5.0
#: 建页至少可等的时间。单独运行实测 7.8–8.9s（CPU 75–100%），旧的 10s 上限直接报「创建验证页面超时」；
#: 两个浏览器并发启动时实测仍超过 30s，因此预算有余时继续等，见 POST_PAGE_RESERVE_SECONDS。
PAGE_CREATE_TIMEOUT_SECONDS = 30.0
#: 建页之后完成一次尝试仍需的时间：实测打开承载页 ≤ 3.8s、挂载就绪 ≤ 6.8s、就绪到签发 ≤ 14.8s
#: （不点击也会自动签发），合计约 26s，再为并发留余量。建页多等时不能挤占这段时间。
POST_PAGE_RESERVE_SECONDS = 40.0
NAVIGATION_TIMEOUT_SECONDS = 20.0
#: CF 复选框的移动与点击各自的上限（分开计时）。二者超时都不结束本轮，见 _click_checkbox。
CLICK_TIMEOUT_SECONDS = 8.0
SCREENSHOT_TIMEOUT_SECONDS = 2.0
CLEANUP_RESERVE_SECONDS = 5.0
AUTO_WAIT_SECONDS = 2.0


class _StageTimeout(TimeoutError):
    def __init__(self, stage: str):
        super().__init__(f"{stage}超时")
        self.stage = stage


def _consume_task(task: asyncio.Future) -> None:
    if not task.cancelled():
        task.exception()


async def _within(
    operation: Callable[[], Awaitable[Any]], deadline: float, stage: str, limit: float | None = None,
) -> Any:
    """每个 RPC 截到剩余总预算；取消挂起操作，不等可能卡死的取消清理。"""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _StageTimeout(stage)
    timeout = remaining if limit is None else min(remaining, limit)
    task = asyncio.ensure_future(operation())
    try:
        done, _pending = await asyncio.wait({task}, timeout=timeout)
        if task not in done:
            raise _StageTimeout(stage)
        try:
            return task.result()
        except TimeoutError as exc:
            raise _StageTimeout(stage) from exc
    finally:
        if not task.done():
            task.cancel()
        task.add_done_callback(_consume_task)


async def _state(page: Any, deadline: float, stage: str) -> dict[str, Any]:
    value = await _within(lambda: page.evaluate(_STATE_JS), deadline, stage, RPC_TIMEOUT_SECONDS)
    if not isinstance(value, dict):
        raise ValueError("widget 状态不是对象")
    return value


async def _read_state(page: Any, deadline: float, stage: str) -> dict[str, Any] | None:
    """轮询用的单次读取：主机繁忙时一次 evaluate 可能超过 RPC 上限（实测可达 2.2s）。

    阶段窗口未关就返回 None，由调用方接着读；窗口已关才按该阶段超时上报。
    读得慢不等于没签发，不能因此放弃仍在进行的验证。
    """
    try:
        return await _state(page, deadline, stage)
    except _StageTimeout:
        if time.monotonic() >= deadline:
            raise
        return None


async def _pause(deadline: float, milliseconds: int | None = None) -> None:
    # 本地定时器不依赖页面/驱动，页面 JS 卡死也不影响预算推进。
    interval = POLL_INTERVAL_MS if milliseconds is None else milliseconds
    await asyncio.sleep(min(interval / 1000, max(0.0, deadline - time.monotonic())))


class TurnstileInjectSolver:
    """按 sitekey 铸造一枚 Turnstile 令牌。"""

    async def solve(
        self,
        ctx: Any,
        /,
        *,
        sitekey: str = "",
        origin: str = "",
        budget: float | None = None,
        **_: Any,
    ) -> SolveResult:
        key = str(sitekey or "").strip()
        if not key:
            return SolveResult.failure("invalid", "缺少 sitekey，无法注入 Turnstile widget")
        browser = getattr(ctx, "browser_service", None) or getattr(ctx, "browser", None)
        if browser is None:
            return SolveResult.failure("unavailable", "Turnstile 铸造需要浏览器")
        seconds = DEFAULT_BUDGET_SECONDS if budget is None else float(budget)
        if not math.isfinite(seconds):
            return SolveResult.failure("invalid", "Turnstile 时间预算必须为有限值")
        if seconds <= 0:
            return SolveResult.failure("timeout", "Turnstile 剩余预算不足，未启动浏览器")

        log = getattr(ctx, "log", None) or (lambda _m: None)
        started = time.monotonic()
        deadline = started + seconds
        # 在传入的预算内预留关闭页面时间，不额外占用账号的收尾余量。
        work_deadline = deadline - min(CLEANUP_RESERVE_SECONDS, seconds / 10)
        manager = browser.lease(reason="turnstile")
        lease = page = None
        attempts = 0
        stage = "启动浏览器"
        result: SolveResult | None = None
        log(f"Turnstile 铸造总预算 {seconds:g}s（含启动、点击、截图和收尾）")
        try:
            lease = await _within(manager.__aenter__, work_deadline, stage)
            stage = "创建验证页面"
            # 建页慢只说明主机繁忙，多等没有副作用：至少等 PAGE_CREATE_TIMEOUT_SECONDS，预算有余时
            # 继续等，但给挂载、点击和等令牌留出 POST_PAGE_RESERVE_SECONDS。
            page_limit = max(
                PAGE_CREATE_TIMEOUT_SECONDS, work_deadline - time.monotonic() - POST_PAGE_RESERVE_SECONDS
            )
            page_started = time.monotonic()
            # 空白承载页没有公告；不要让公告守卫误删验证控件或占用浏览器 RPC。
            page = await _within(lambda: lease.new_page(guard_origin=""), work_deadline, stage, page_limit)
            net_issues: list[str] = []
            console_issues: list[str] = []
            pending_reads: list[Any] = []
            if callable(getattr(page, "on", None)):
                def _request_failed(request: Any) -> None:
                    if len(net_issues) >= 40:
                        return
                    try:
                        url = urlsplit(str(getattr(request, "url", "") or ""))
                        host = str(getattr(url, "hostname", "") or "")[:80]
                        path = str(getattr(url, "path", "") or "")[:100]
                        net_issues.append(f"FAIL {getattr(request, 'failure', None) or 'error'} {host}{path}")
                    except Exception:
                        pass

                def _response_all(response: Any) -> None:
                    if len(net_issues) >= 40:
                        return
                    try:
                        raw_url = str(getattr(response, "url", "") or "")
                        url = urlsplit(raw_url)
                        host = str(getattr(url, "hostname", "") or "")[:80]
                        if "cloudflare" not in host.lower() and "challenge" not in host.lower():
                            return
                        status = int(getattr(response, "status", 0) or 0)
                        req = getattr(response, "request", None)
                        method = str(getattr(req, "method", "") or "")
                        path = str(getattr(url, "path", "") or "")[:120]
                        if getattr(url, "query", ""):
                            path = f"{path}?{str(url.query)[:160]}"
                        entry = f"{status} {method} {host}{path}"
                        if entry not in net_issues:
                            net_issues.append(entry)
                        try:
                            post = getattr(req, "post_data", None)
                            if post:
                                preview = " ".join(str(post).split())[:240]
                                if preview and len(net_issues) < 60:
                                    net_issues.append(f"POSTDATA [{entry}] {preview}")
                        except Exception:
                            pass
                        headers = getattr(response, "headers", None)
                        ctype = str(headers.get("content-type", "") if isinstance(headers, dict) else "").lower()
                        if "json" not in ctype and "text" not in ctype:
                            return

                        async def _read(resp: Any = response, tag: str = entry) -> None:
                            try:
                                body = await asyncio.wait_for(resp.text(), timeout=3.0)
                            except Exception:
                                return
                            preview = " ".join(str(body or "").split())[:260]
                            if preview and len(net_issues) < 60:
                                net_issues.append(f"BODY [{tag}] {preview}")

                        pending_reads.append(asyncio.ensure_future(_read()))
                    except Exception:
                        pass

                def _console_any(message: Any) -> None:
                    if len(console_issues) >= 40:
                        return
                    try:
                        level = str(getattr(message, "type", "") or "log").lower()
                        text = str(getattr(message, "text", "") or "").replace("\n", " ")[:260]
                        if not text:
                            return
                        loc = getattr(message, "location", None)
                        url = str(loc.get("url", "") if isinstance(loc, dict) else "") or ""
                        if level not in {"error", "warning"} and "cloudflare" not in url.lower():
                            return
                        entry = f"{level}: {text}" + (f" @{url[-70:]}" if url else "")
                        if entry in console_issues:
                            return
                        console_issues.append(entry)
                    except Exception:
                        pass

                try:
                    page.on("requestfailed", _request_failed)
                    page.on("response", _response_all)
                    page.on("console", _console_any)
                except Exception:
                    pass
            page_seconds = time.monotonic() - page_started
            if page_seconds > PAGE_CREATE_TIMEOUT_SECONDS:
                log(f"验证页面创建耗时 {page_seconds:.1f}s（主机繁忙），继续本轮验证")
            stage = "打开最小承载页"
            await _open_widget_host(lease, page, log, work_deadline, expected_origin=origin)
            stage = "注入 Turnstile widget"
            log("注入 Turnstile widget（主世界）…")
            script = _WIDGET_BOOTSTRAP_JS.replace("__SITEKEY_JSON__", json.dumps(key))
            await _within(lambda: page.add_script_tag(content=script), work_deadline, stage, RPC_TIMEOUT_SECONDS)
            from browser import turnstile

            stage = '获取 Turnstile 令牌'
            last_state: dict[str, Any] = {}

            async def current_token():
                info = await _read_state(page, work_deadline, '读取当前 widget 令牌')
                if isinstance(info, dict):
                    last_state.update(info)
                token = (info or {}).get('token')
                return token.strip() if isinstance(token, str) else ''

            # 注入页和站点自有 widget 使用同一真实 checkbox probe/click/observe。
            # 仅有 host 高度/interactive callback 不是可点击证据；也不 reset pending。
            result = await turnstile.solve_result(
                page, mode='widget_token', timeout_ms=max(0, work_deadline - time.monotonic()) * 1000,
                log=log, token_reader=current_token, poll_interval_ms=POLL_INTERVAL_MS,
            )
            attempts = result.attempts
            if not result.ok:
                data = result.data if isinstance(result.data, dict) else {}
                summary = {key: data.get(key) for key in (
                    "status", "stage", "reason", "timeout_stage", "probe_reason",
                    "error_type", "input_dispatched", "widget_acknowledged", "attempts",
                ) if data.get(key) not in (None, "")}
                log(f"Turnstile 求解失败诊断：reason={result.reason} data={summary}")
                log(
                    "Turnstile widget 收尾详情："
                    f"ws={last_state.get('state')!r} we={str(last_state.get('error') or '')[:80]!r} "
                    f"tl={len(str(last_state.get('token') or ''))}"
                )
                if pending_reads:
                    try:
                        await asyncio.wait(pending_reads, timeout=2.0)
                    except Exception:
                        pass
                log(f"Turnstile 网络诊断：{net_issues} 控制台诊断：{console_issues}")
                if type(getattr(page, "mouse", None)).__module__.startswith("playwright."):
                    try:
                        env = await asyncio.wait_for(page.evaluate(
                            "() => ({"
                            " ua: String(navigator.userAgent || '').slice(0, 120),"
                            " platform: navigator.platform,"
                            " langs: Array.from(navigator.languages || []).slice(0, 4),"
                            " tz: String((Intl.DateTimeFormat().resolvedOptions() || {}).timeZone || ''),"
                            " wd: navigator.webdriver,"
                            " hc: navigator.hardwareConcurrency,"
                            " scr: [screen.width, screen.height, screen.colorDepth],"
                            " win: [window.outerWidth, window.outerHeight, window.innerWidth, window.innerHeight],"
                            " dpr: window.devicePixelRatio,"
                            " avail: [screen.availWidth, screen.availHeight],"
                            " focus: (typeof document.hasFocus === 'function' ? document.hasFocus() : null),"
                            " vis: document.visibilityState,"
                            " gl: (() => { try {"
                            "   const c = document.createElement('canvas');"
                            "   const g = c.getContext('webgl') || c.getContext('experimental-webgl');"
                            "   if (!g) return 'no-webgl';"
                            "   const e = g.getExtension('WEBGL_debug_renderer_info');"
                            "   return e ? String(g.getParameter(e.UNMASKED_RENDERER_WEBGL)).slice(0, 80) : 'no-ext';"
                            " } catch (err) { return 'err:' + (err && err.name); } })()"
                            "})"
                        ), timeout=2.0)
                        log(f"Turnstile 页面环境诊断：{env}")
                    except Exception as exc:
                        log(f"Turnstile 页面环境诊断失败：{type(exc).__name__}")
                    try:
                        frames = [
                            frame for frame in (getattr(page, "frames", ()) or ())
                            if "challenges.cloudflare.com" in str(getattr(frame, "url", "") or "")
                        ]
                        details = []
                        for frame in frames[:3]:
                            info = await asyncio.wait_for(frame.evaluate(
                                "() => ({"
                                " text: String(document.body && document.body.innerText || '').replace(/\\s+/g,' ').slice(0,240),"
                                " inputs: Array.from(document.querySelectorAll('input')).slice(0,6).map(i => ({"
                                "   type: i.type, checked: !!i.checked, disabled: !!i.disabled,"
                                "   aria: i.getAttribute('aria-checked')})),"
                                " buttons: Array.from(document.querySelectorAll('button')).slice(0,6).map(b => ({"
                                "   text: String(b.innerText || '').slice(0,60), disabled: !!b.disabled})),"
                                " html_len: (document.documentElement && document.documentElement.outerHTML || '').length,"
                                " hint: (() => {"
                                "   const h = (document.documentElement && document.documentElement.outerHTML) || '';"
                                "   const m = h.match(/.{0,60}(error|fail|retry|blocked|denied).{0,60}/i);"
                                "   return m ? String(m[0]).slice(0, 180) : ''; })()"
                                "})"
                            ), timeout=2.0)
                            details.append({"url": str(getattr(frame, "url", ""))[-100:], "info": info})
                        log(f"Turnstile iframe 诊断：{details}")
                    except Exception as exc:
                        log(f"Turnstile iframe 诊断失败：{type(exc).__name__}")
        except _StageTimeout as exc:
            log(f"Turnstile {exc}，停止本轮；不会继续等待到账号硬超时")
            result = SolveResult.failure("timeout", f"Turnstile {exc}，已停止本轮验证。",
                                         attempts=attempts, data={"stage": exc.stage})
        except Exception as exc:
            # 不回显可能含完整 sitekey/令牌的驱动异常。
            log(f"Turnstile {stage}失败：{type(exc).__name__}")
            result = SolveResult.failure("error", f"Turnstile {stage}失败：{type(exc).__name__}",
                                         attempts=attempts, data={"stage": stage})
        finally:
            if lease is not None:
                if result is not None and not result.ok and page is not None and time.monotonic() < work_deadline:
                    try:
                        shot = await _within(
                            lambda: lease.screenshot("turnstile-inject-failed.png", page=page),
                            work_deadline, "采集验证截图", SCREENSHOT_TIMEOUT_SECONDS,
                        )
                        if shot:
                            result = result.with_evidence(Evidence().with_screenshot(shot))
                    except Exception:
                        pass
                exc_info = sys.exc_info()
                try:
                    await _within(lambda: manager.__aexit__(*exc_info), deadline, "关闭验证页面", CLEANUP_RESERVE_SECONDS)
                except Exception:
                    log("验证页面收尾未完成，交由浏览器服务回收；保留本次验证结果")
        return result


async def _open_widget_host(lease: Any, page: Any, log: Any, deadline: float, *, expected_origin: str = "") -> None:
    """在原站点同源下打开空白承载页；回退导航也只能使用同一份剩余预算。"""
    from browser.storage_scope import same_origin

    base_url = lease.service.base_url.rstrip("/")
    if expected_origin and not same_origin(expected_origin, base_url):
        raise RuntimeError("登录页与令牌承载页不同源，停止注入")
    target = base_url + HOST_PATH
    try:
        await _within(
            lambda: page.route(target, lambda route: route.fulfill(
                status=200, content_type="text/html; charset=utf-8",
                body="<!doctype html><html><head><title>checkin</title></head><body></body></html>",
            )), deadline, "设置承载页路由", RPC_TIMEOUT_SECONDS,
        )
        await _within(
            lambda: lease.goto(HOST_PATH, page=page, wait_until="domcontentloaded", timeout=20000),
            deadline, "打开最小承载页", NAVIGATION_TIMEOUT_SECONDS,
        )
        origin = await _within(lambda: page.evaluate("() => location.origin"), deadline, "确认承载页同源", RPC_TIMEOUT_SECONDS)
        if same_origin(str(origin or ""), base_url):
            log(f"已在 {urlsplit(base_url).hostname} 下打开最小承载页（跳过 SPA 加载）")
            return
        log("承载页同源校验未通过，回落真实导航")
    except _StageTimeout:
        raise
    except Exception as exc:
        log(f"最小承载页不可用（{type(exc).__name__}），回落真实导航")

    await _within(lambda: lease.goto("", page=page, wait_until="domcontentloaded", timeout=20000),
                  deadline, "回退站点导航", NAVIGATION_TIMEOUT_SECONDS)
    from browser import bypass

    if not await _within(lambda: bypass.solve_cloudflare(page, log=log, wait_seconds=15),
                         deadline, "等待承载页放行", 15):
        raise RuntimeError("承载页仍被 Cloudflare 拦截")
    origin = await _within(lambda: page.evaluate("() => location.origin"), deadline, "确认承载页同源", RPC_TIMEOUT_SECONDS)
    if not same_origin(str(origin or ""), base_url):
        raise RuntimeError("承载页离开站点同源，停止注入")


async def _one_attempt(page: Any, log: Any, deadline: float) -> tuple[str, str]:
    """等挂载/自动签发，再点击一次；不在处理中重复点击或刷新。"""
    from browser import turnstile

    async def current_token():
        info = await _read_state(page, deadline, '读取当前 widget 令牌')
        token = (info or {}).get('token')
        return token.strip() if isinstance(token, str) else ''

    result = await turnstile.solve_result(page, mode='widget_token',
        timeout_ms=max(0, deadline - time.monotonic()) * 1000, log=log, token_reader=current_token)
    return (result.value if result.ok else ''), result.reason


async def _settled_before_click(page: Any, deadline: float, stage: str) -> str | None:
    """点击前复查：已签发返回令牌；错误/消失返回空串交给轮询；仍可点击或读不到返回 None。"""
    info = await _read_state(page, deadline, stage)
    if info is None:
        return None  # 读得慢不代表状态变了；widget 刚确认就绪，照常点击一次。
    token = info.get("token")
    if isinstance(token, str) and token.strip():
        return token.strip()
    if info.get("state") in {"missing", "error", "timeout", "no-global"}:
        return ""  # 状态已变化，交给轮询处理；不能点错误/消失的控件。
    return None


async def _bounded_input(operation: Callable[[], Awaitable[Any]], deadline: float, stage: str) -> bool:
    """执行一次鼠标 RPC，返回是否在单步上限内完成。

    单步上限先到只说明主机繁忙，交给调用方降级；整轮预算先到则按该阶段超时上报。
    """
    budget_bound = deadline - time.monotonic() <= CLICK_TIMEOUT_SECONDS
    try:
        await _within(operation, deadline, stage, CLICK_TIMEOUT_SECONDS)
    except _StageTimeout:
        if budget_bound or time.monotonic() >= deadline:
            raise
        return False
    return True


async def _click_checkbox(page: Any, slot: dict, log: Any, deadline: float) -> str:
    """旧私有接缝：忽略容器几何，只消费统一 probe 的真实 checkbox 证据。"""
    from browser import turnstile

    info = await _read_state(page, deadline, '点击前检查当前 widget')
    if info is None:
        return ''
    token = info.get('token')
    if isinstance(token, str) and token.strip():
        return token.strip()
    stop = asyncio.get_running_loop().time() + max(0, deadline - time.monotonic())
    target = await turnstile.probe(page, deadline=stop)
    await turnstile.click(page, target=target, deadline=stop, log=log)
    return ''


async def _poll_token(page: Any, deadline: float, stage: str) -> tuple[str, str]:
    """轮询期间每个 evaluate 也有上限；没有 token 不能误报成功。

    慢读取只重读：窗口内最后一次读取仍未返回时才按本阶段超时上报，不把「读得慢」当成「没签发」。
    """
    error_deadline: float | None = None
    stalled = False
    while time.monotonic() < deadline:
        info = await _read_state(page, deadline, stage)
        stalled = info is None
        if info is not None:
            token = info.get("token")
            if isinstance(token, str) and token.strip():
                return token.strip(), ""
            state = str(info.get("state") or "missing")
            err = info.get("error") or ""
            now = time.monotonic()
            if state == "missing":
                return "", "widget 容器丢失（页面可能已跳转）"
            if state == "no-global":
                return "", "Turnstile api.js 未就绪"
            if state in {"error", "timeout"}:
                if error_deadline is None:
                    error_deadline = now + ERROR_GRACE_MS / 1000
                elif now >= error_deadline:
                    return "", f"widget 错误 {str(err or state)[:120]}"
            else:
                error_deadline = None
        await _pause(deadline)
    if stalled:
        raise _StageTimeout(stage)
    return "", f"{stage}超时"


def register(registry: Any) -> None:
    registry.register(
        "turnstile:inject",
        TurnstileInjectSolver,
        requires={CAP_BROWSER},
        title="Turnstile 令牌铸造",
        description="按 sitekey 注入 widget 换取令牌，供纯 HTTP 提交使用",
        default_budget=DEFAULT_BUDGET_SECONDS,
    )

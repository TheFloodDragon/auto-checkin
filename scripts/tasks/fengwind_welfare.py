#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""站点模板：Fengwind API 福利站每日签到。

该站不是标准 New API OAuth：登录需要 LinuxDO → Fengwind 主站 → 福利站的**双层
SSO**。模板优先直接使用福利站原生 localStorage 键 ``welfare_token`` 调 ``/api``；
token 失效时才开浏览器，复用共享 LinuxDO 登录态走完整回跳。

模板通过 ``login`` 钩子接管 ``oauth``：有效 Token 直接复用，失效时用共享 LinuxDO
登录态完成本站双层 SSO，再把新 Token 交给签到阶段和运行期覆盖层。
"""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import quote, urlsplit

from browser import bypass, oauth_providers

from core.errors import ConfigError, LoginRequired, NotApplicable, TaskError, TransientError, VerificationRequired
from login.base import LoginState
from net.http import extract_message, normalize_access_token, unwrap_data
from sdk import (
    DisplaySpec,
    DisplayDefaults,
    LoginOption,
    Outcome,
    PageHelpers,
    TaskOption,
    TemplateManifest,
    already_done,
    need_login,
    success,
)

SITE_LABEL = "Fengwind API 福利站"
API_PREFIX = "/api"
STATUS_PATH = "/checkin/status"
CHECKIN_PATH = "/checkin"
HISTORY_PATH = "/checkin/history?limit=14"
ME_PATH = "/me"
LOGIN_URL_PATH = "/auth/login-url"
EXCHANGE_PATH = "/auth/sso/exchange"
PUBLIC_SITE_PATH = "/public/site"
TURNSTILE_HEADER = "X-Turnstile-Token"
TURNSTILE_ACTION = "welfare.checkin"
# 运行器统一缓存键；Fengwind 页面仍要求 welfare_token，仅在页面边界转换。
MANIFEST = TemplateManifest(
    id="fengwind_welfare",
    title="Fengwind 福利站",
    description="LinuxDO → 主站 → 福利站 双层 SSO 的每日签到",
    login=(
        # OAuth 由本站 login 钩子完成双层 SSO，不访问 New API 的 /api/oauth/state。
        # 有效福利站 Token 可直接复用，不必启动浏览器。
        LoginOption("access_token", priority=10, title="福利站 Token"),
        LoginOption("browser_state", priority=20, requires=frozenset({"browser"}), title="浏览器登录态"),
        LoginOption("oauth", priority=30, requires=frozenset({"browser"}), title="LinuxDO 双层 SSO"),
    ),
    task=(
        TaskOption(
            "script",
            priority=10,
            title="福利站签到",
            # 状态、签到、历史与结果确认全部由本模板调用站点原生 /api 完成；
            # 通用层不得先用别的 profile 猜 /api/v1/* 端点。
            owns=frozenset({"detect", "confirm"}),
        ),
    ),
    display=DisplayDefaults(text_label="积分"),
    endpoints={
        "prefix": API_PREFIX,
        "state": f"{API_PREFIX}{STATUS_PATH}",
        "submit": f"{API_PREFIX}{CHECKIN_PATH}",
        "user": f"{API_PREFIX}{ME_PATH}",
    },
)

INTERNAL_TOKEN_KEY = "auth_token"
SITE_TOKEN_KEY = "welfare_token"

# ── 双层 SSO 的每一跳 ────────────────────────────────────────────────────────
# 实测链路：福利站 /api/auth/login-url → 主站 /sso/continue → 主站 /login（未登录时）
# → 主站 /api/v1/auth/oauth/linuxdo/start → connect.linux.do/oauth2/authorize
# → linux.do/session/sso_provider（302 中转）→ connect.linux.do 授权同意页
# → 主站 callback → 福利站 /auth/callback?code=...
#
# 其中两跳需要动手：主站登录页要点「Continue with Linux.do」，LINUX DO Connect 的
# 同意页要点「允许」—— 实测它是 a[href^="/oauth2/approve"] 而不是 button。
MAIN_LOGIN_SELECTORS = (
    "button:has-text('Continue with Linux.do')",
    "button:has-text('使用 Linux.do 登录')",
    "button:has-text('使用 LinuxDO 登录')",
    "button:has-text('Linux.do')",
    "button:has-text('LinuxDO')",
    "[href*='/auth/oauth/linuxdo/start']",
)
CONNECT_APPROVE_SELECTORS = (
    "a[href^='/oauth2/approve']",
    "a:has-text('允许')",
)
STAGE_LABELS = {
    "welfare_callback": "福利站 callback（已带 code）",
    "welfare_home": "福利站页面（未带 code）",
    "main_login": "主站登录页",
    "main_other": "主站页面（可能已登录）",
    "connect": "LINUX DO Connect 授权页",
    "linuxdo": "linux.do SSO 中转/登录页",
    "other": "未知页面",
}
# 主站/福利站页面刚打开时 SPA 还在决定跳哪里，先给它这么久再判定「停住了」。
STAGE_SETTLE_SECONDS = 6.0
# 任一跳停滞超过这个时间就先解一次验证再刷新：实测 linux.do 的 302 中转跳会被
# Cloudflare Turnstile 挡住，干等只会耗完预算（旧实现就是这样白等 25 秒）。
STAGE_STALL_SECONDS = 8.0


def _origin_of(url: str) -> str:
    parsed = urlsplit(str(url or ""))
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}"


def _linuxdo_start_url(login_url: str) -> str:
    """主站「Continue with Linux.do」按钮背后的 OAuth 起跳地址。

    直接导航而不是点按钮：那个按钮由主站 SPA 渲染，实测（当时浏览器全局 humanize 轨迹下）三种点击
    方式都会 TimeoutError（元素被动画/遮挡判为不可操作），一旦点不动就会把整个脚本
    预算耗尽。按钮本身只是 302 到这个端点，导航是等价且确定的做法。
    """
    parsed = urlsplit(str(login_url or ""))
    if not parsed.scheme or not parsed.netloc:
        return ""
    redirect = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return (
        f"{parsed.scheme}://{parsed.netloc}/api/v1/auth/oauth/linuxdo/start"
        f"?redirect={quote(redirect, safe='')}"
    )


def _sso_stage(url: str, welfare_origin: str, main_origin: str) -> str:
    """判断当前 URL 处于双层 SSO 的哪一跳（纯函数，便于直接断言）。"""
    parsed = urlsplit(str(url or ""))
    host = (parsed.hostname or "").casefold()
    if not host:
        return "other"
    path = (parsed.path or "").casefold()
    has_code = any(part.partition("=")[0] == "code" for part in (parsed.query or "").split("&"))

    if _origin_of(url) == _origin_of(welfare_origin):
        return "welfare_callback" if has_code else "welfare_home"
    main_host = (urlsplit(main_origin).hostname or "").casefold()
    if main_host and host == main_host:
        # 主站已经把 code 发回来时 URL 会带上它；否则 /login 表示还要点 LinuxDO。
        if has_code:
            return "main_other"
        return "main_login" if path.rstrip("/").endswith("/login") or path == "/login" else "main_other"
    if host == "connect.linux.do":
        return "connect"
    if host == "linux.do" or host.endswith(".linux.do"):
        return "linuxdo"
    return "other"


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _status_data(value: Any) -> dict[str, Any]:
    return _as_dict(unwrap_data(value))


def _history_items(value: Any) -> list[dict[str, Any]]:
    data = _as_dict(unwrap_data(value))
    items = data.get("items")
    return [item for item in (items or []) if isinstance(item, dict)]


def _history_excerpt(value: Any) -> list[dict[str, Any]]:
    """只保留签到历史的业务字段，避免把用户资料或原始响应扩散到结果。"""
    fields = ("id", "biz_date", "amount", "floor_amount", "bonus_actual", "status", "streak_after", "tier_name")
    out: list[dict[str, Any]] = []
    for item in _history_items(value)[:14]:
        out.append({key: item.get(key) for key in fields if key in item})
    return out


def _credit_label(value: Any) -> str:
    return {
        "credited": "已入账",
        "pending_credit": "入账中",
        "credit_failed": "入账失败",
    }.get(str(value or "").strip().casefold(), str(value or "").strip())


def _today(data: dict[str, Any], fallback: dict[str, Any] | None = None) -> dict[str, Any]:
    today = data.get("today")
    if isinstance(today, dict):
        return today
    return dict(fallback or {})


def _amount(today: dict[str, Any]) -> float | None:
    for key in ("amount", "total_amount", "rebate_amount"):
        value = _number(today.get(key))
        if value is not None:
            return value
    return None


def _message(*, already: bool, today: dict[str, Any], fallback: dict[str, Any] | None = None) -> str:
    current = dict(today or fallback or {})
    amount = _amount(current)
    prefix = "今日已签到" if already else "签到成功"
    if amount is None:
        return prefix
    credit = _credit_label(current.get("status"))
    suffix = f"（{credit}）" if credit else ""
    return f"{prefix}，获得 ${amount:.2f}{suffix}"


def _safe_status_detail(
    status: dict[str, Any],
    level: dict[str, Any],
    history: Any,
    action: dict[str, Any] | None = None,
) -> dict[str, Any]:
    today = _today(status, action)
    keys = (
        "enabled",
        "checked_in_today",
        "amount_floor",
        "amount_cap",
        "current_streak",
        "longest_streak",
        "biz_date",
        "next_reset_at",
        "checkin_eligible",
        "checkin_qualification",
        "linuxdo_trust_level",
    )
    detail: dict[str, Any] = {key: status.get(key) for key in keys if key in status}
    detail.update(
        {
            "today": {
                key: today.get(key)
                for key in (
                    "amount",
                    "floor_amount",
                    "bonus_actual",
                    "tier_name",
                    "status",
                )
                if key in today
            },
            "history": _history_excerpt(history),
        }
    )
    if level:
        detail.update(
            {
                "welfare_level": level.get("profile", {}).get("level")
                if isinstance(level.get("profile"), dict)
                else level.get("level"),
                "checkin_eligible": level.get("checkin_eligible"),
                "checkin_qualification": level.get("checkin_qualification"),
                "linuxdo_trust_level": level.get("linuxdo_trust_level"),
            }
        )
    return {key: value for key, value in detail.items() if value is not None}


def _is_transport_failure(exc: TaskError) -> bool:
    """纯 HTTP 连接层失败（TLS 握手被重置、连接被拒/超时）——无 HTTP 状态码的瞬时错误。

    ``api-welfalre.fengwind.com`` 在 Cloudflare 后，对标准库 Python 的 TLS 指纹直接
    在握手阶段重置连接（``SSL: UNEXPECTED_EOF_WHILE_READING``），而 Camoufox 的真实
    浏览器指纹能正常连上。这类失败意味着「纯 HTTP 这条捷径走不通」，应当降级到浏览器
    双层 SSO，而不是当成终局的「站点不可达」——与百倍/林夕站 http_first 的降级判断一致。
    5xx/429 带 HTTP 状态码，是服务端应用层临时故障，浏览器同样无解，故排除在外。
    """
    return isinstance(exc, TransientError) and not exc.status


def _request(ctx: Any, method: str, path: str, body: dict[str, Any] | None = None, *,
             token: str = "", turnstile_token: str = "") -> Any:
    """调用福利站原生 ``/api``。

    ``token`` 非空时覆盖 ctx 已注入的认证——浏览器路径拿到的是页面里的
    ``welfare_token``，与登录阶段注入的可能不是同一枚。
    """
    headers = {"Accept": "application/json"}
    value = normalize_access_token(token)
    if value:
        headers["Authorization"] = f"Bearer {value}"
    elif not ctx.http.headers.get("Authorization"):
        raise TaskError(f"{SITE_LABEL}缺少 welfare_token", status=401, reason="need_login",
                        payload={"reason": "WELFARE_TOKEN_MISSING"})
    if turnstile_token:
        headers[TURNSTILE_HEADER] = turnstile_token
    payload = ctx.http.request(
        method,
        f"{API_PREFIX}{path}",
        json_body=(body or {}) if method.upper() in {"POST", "PUT", "PATCH"} else None,
        headers=headers,
    )
    # 站点用 {code,...} 信封表达业务错误，HTTP 状态仍是 200。
    if isinstance(payload, dict) and payload.get("code") not in (None, 0, "0"):
        raise TaskError(extract_message(payload), payload=payload)
    return payload


def _optional_request(ctx: Any, method: str, path: str, *, token: str = "") -> Any:
    try:
        return _request(ctx, method, path, token=token)
    except TaskError:
        return None


def _already_outcome(
    status: dict[str, Any],
    level: dict[str, Any],
    history: Any,
) -> Outcome:
    today = _today(status)
    return already_done(
        _message(already=True, today=today),
        data={
            "completion_signal": "welfare_status",
            "welfare_status": _safe_status_detail(status, level, history),
        },
    ).with_display(_display(today))


def _display(today: dict[str, Any], *, awarded: Any = None) -> DisplaySpec:
    """自定义文本列展示积分；本站没有「额度」概念，所以列头是「积分」。"""
    amount = _amount(today)
    text = _credit_label(amount) if amount is not None else ""
    extras: tuple[tuple[str, str], ...] = ()
    gained = _number(awarded)
    if gained is not None and gained != 0:
        extras = (("获得", _credit_label(gained)),)
    return DisplaySpec(text=text, text_label="积分" if text else "", extras=extras)


def _is_already_error(exc: TaskError) -> bool:
    payload = exc.payload if isinstance(exc.payload, dict) else {}
    text = " ".join(
        str(value or "")
        for value in (exc.message, payload.get("message"), payload.get("reason"))
    ).casefold()
    return any(marker in text for marker in ("already", "已签到", "今日已", "checked_in_today"))


def _is_turnstile_required_error(exc: TaskError) -> bool:
    payload = exc.payload if isinstance(exc.payload, dict) else {}
    text = " ".join(
        str(value or "")
        for value in (exc.message, payload.get("message"), payload.get("message_key"), payload.get("reason"))
    ).casefold()
    return "turnstile" in text and any(
        marker in text for marker in ("required", "verification", "token", "验证", "校验", "为空", "empty")
    )


def http_checkin(ctx: Any, *, token: str = "", turnstile_token: str = "") -> Outcome:
    """执行福利站每日签到并返回可展示的结论。

    ``token`` 由浏览器路径传入（页面里的 welfare_token）；纯 HTTP 路径留空，用登录
    阶段注入的凭据。
    """
    ctx.log("读取 Fengwind 福利站签到状态")
    before_raw = _request(ctx, "GET", STATUS_PATH, token=token)
    before = _status_data(before_raw)
    level = _status_data(_optional_request(ctx, "GET", "/level", token=token))
    history_raw = _optional_request(ctx, "GET", HISTORY_PATH, token=token)

    if before.get("checked_in_today") is True:
        outcome = _already_outcome(before, level, history_raw)
        ctx.log(outcome.message)
        return outcome
    if before.get("enabled") is False:
        # 站点没开门：不是故障，重试与开浏览器都不会改变结���。
        raise NotApplicable(f"{SITE_LABEL}签到功能暂未开放", payload=before_raw)
    if level.get("checkin_eligible") is False:
        # 等级门禁是**账号状态**，与站点是否开放不同：需要用户去提升等级，
        # 因此归为需配置而不是未开放（旧实现在这里报 403 失败，噪声很大）。
        qualification = level.get("checkin_qualification") or "资格不足"
        raise ConfigError(
            f"{SITE_LABEL}当前不具备签到资格（{qualification}）；这是账号等级门禁，"
            "达标后会自动恢复，可先为该账号打开 policy.tolerate_failure。",
            payload=level,
        )

    ctx.log("今日尚未签到，调用 Fengwind 福利站签到接口")
    try:
        action_raw = _request(ctx, "POST", CHECKIN_PATH, {}, token=token, turnstile_token=turnstile_token)
    except TaskError as exc:
        # POST 发生网络/服务端不确定错误时，先读状态确认服务端是否已经记账。
        after_raw = _optional_request(ctx, "GET", STATUS_PATH, token=token)
        after = _status_data(after_raw)
        if after.get("checked_in_today") is True or _is_already_error(exc):
            outcome = _already_outcome(after or before, level, history_raw)
            ctx.log(outcome.message)
            return outcome
        if _is_turnstile_required_error(exc):
            raise VerificationRequired(
                "Fengwind 福利站签到需要 Turnstile 验证",
                data={"source": "welfare_checkin", "turnstile_required": True},
            ) from exc
        raise

    action = _as_dict(unwrap_data(action_raw))
    after_raw = _request(ctx, "GET", STATUS_PATH, token=token)
    after = _status_data(after_raw)
    history_after = _optional_request(ctx, "GET", HISTORY_PATH, token=token)
    today = _today(after, action)
    amount = _amount(today)
    action_status = str(action.get("status") or today.get("status") or "").casefold()
    confirmed = after.get("checked_in_today") is True or action_status in {
        "credited",
        "pending_credit",
        "credit_failed",
    }
    if not confirmed:
        raise TransientError(
            f"{SITE_LABEL}签到接口返回成功，但状态接口未确认签到结果",
            payload={"status": after, "action": action},
        )

    detail = _safe_status_detail(after, level, history_after, action)
    detail.update(
        {
            "completion_signal": "welfare_checkin_response",
            "response_status": action.get("status"),
            "awarded": amount,
        }
    )
    message = _message(already=False, today=today, fallback=action)
    ctx.log(message)
    return success(message, data=detail).with_display(_display(today, awarded=amount))


def _turnstile_settings(ctx: Any, *, token: str = "") -> dict[str, str]:
    data = _as_dict(unwrap_data(_optional_request(ctx, "GET", PUBLIC_SITE_PATH, token=token)))
    enabled = data.get("turnstile_enabled") is True
    sitekey = str(data.get("turnstile_site_key") or "").strip()
    script_url = str(data.get("turnstile_script_url") or "").strip()
    if not (enabled and sitekey and script_url):
        raise VerificationRequired(
            "Fengwind 福利站签到需要 Turnstile，但站点未返回可用的验证配置",
            data={"source": "welfare_checkin", "turnstile_required": True},
        )
    return {"sitekey": sitekey, "script_url": script_url}


def _turnstile_cdata(ctx: Any, *, token: str = "") -> str:
    me = _as_dict(unwrap_data(_optional_request(ctx, "GET", ME_PATH, token=token)))
    value = me.get("sub2api_user_id")
    return str(value) if value not in (None, "") else ""


_TURNSTILE_RENDER_JS = r"""async ({sitekey, scriptUrl}) => {
  const expected = new URL(scriptUrl, location.href).href;
  const existing = document.querySelector('script[data-welfare-turnstile]');
  if (!(window.turnstile && existing && existing.src === expected)) {
    if (existing) {
      existing.remove();
      try { delete window.turnstile; } catch (_) { window.turnstile = undefined; }
    }
    await new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.dataset.welfareTurnstile = 'true';
      s.async = true;
      s.defer = true;
      s.src = scriptUrl;
      s.onload = () => resolve();
      s.onerror = () => reject(new Error('script load failed'));
      document.head.appendChild(s);
    });
  }
  if (!window.turnstile || !window.turnstile.render) throw new Error('turnstile unavailable');
  document.querySelectorAll('[data-ck-fw]').forEach((el) => el.remove());
  const pad = document.createElement('div');
  pad.setAttribute('data-ck-fw', 'pad');
  pad.style.cssText = 'position:fixed;right:8px;bottom:8px;width:48px;height:48px;z-index:2147483647;background:rgba(0,0,0,0.01)';
  document.body.appendChild(pad);
  const host = document.createElement('div');
  host.setAttribute('data-ck-fw', 'host');
  host.style.cssText = 'position:fixed;left:24px;top:24px;width:340px;min-height:80px;z-index:2147483646;background:#fff';
  document.body.appendChild(host);
  const id = window.turnstile.render(host, {sitekey: sitekey, execution: 'execute'});
  if (id === undefined || id === null) throw new Error('render failed');
  window.__ckFwWidget = id;
  return String(id);
}"""

_TURNSTILE_EXECUTE_JS = r"""async ({action, cdata}) => {
  const id = window.__ckFwWidget;
  if (!window.turnstile || id === undefined || id === null) throw new Error('widget missing');
  const token = await window.turnstile.execute(id, {action: action, cdata: cdata});
  if (token) return String(token);
  return String(window.turnstile.getResponse ? (window.turnstile.getResponse(id) || '') : '');
}"""


async def _turnstile_token_from_page(page: Any, settings: dict[str, str], *, cdata: str, timeout: float = 90.0) -> str:
    await page.evaluate(_TURNSTILE_RENDER_JS, {"sitekey": settings["sitekey"], "scriptUrl": settings["script_url"]})
    await page.wait_for_timeout(500)
    try:
        await page.mouse.move(240, 260)
        await page.mouse.move(640, 360, steps=8)
    except Exception:
        pass
    try:
        box = await page.locator('[data-ck-fw="pad"]').first.bounding_box()
        if box:
            x = box["x"] + box["width"] / 2
            y = box["y"] + box["height"] / 2
            await page.mouse.move(x, y, steps=6)
            await page.mouse.click(x, y)
    except Exception:
        pass
    token = await asyncio.wait_for(
        page.evaluate(_TURNSTILE_EXECUTE_JS, {"action": TURNSTILE_ACTION, "cdata": cdata}),
        timeout=timeout,
    )
    return str(token or "")


async def _turnstile_checkin(ctx: Any, *, token: str = "", page: Any = None) -> Outcome:
    settings = _turnstile_settings(ctx, token=token)
    cdata = _turnstile_cdata(ctx, token=token)
    origin = _origin_of(ctx.account.base_url)
    try:
        if page is None:
            async with ctx.browser.lease(reason="turnstile") as lease:
                page = await lease.new_page(guard_origin="")
                await lease.goto("/", page=page, wait_until="domcontentloaded", timeout=60000)
                token_value = await _turnstile_token_from_page(page, settings, cdata=cdata)
        else:
            current = urlsplit(str(getattr(page, "url", "") or ""))
            if current.netloc != urlsplit(origin).netloc or (current.path or "/") != "/":
                await page.goto(origin + "/", wait_until="domcontentloaded", timeout=60000)
            token_value = await _turnstile_token_from_page(page, settings, cdata=cdata)
    except VerificationRequired:
        raise
    except Exception as exc:
        raise VerificationRequired(
            "Fengwind 福利站 Turnstile 验证未完成",
            data={"source": "welfare_checkin", "turnstile_required": True, "error_type": type(exc).__name__},
        ) from exc
    if not token_value:
        raise VerificationRequired(
            "Fengwind 福利站 Turnstile 未签发令牌",
            data={"source": "welfare_checkin", "turnstile_required": True},
        )
    try:
        return http_checkin(ctx, token=token, turnstile_token=token_value)
    except TaskError as exc:
        if _is_turnstile_required_error(exc):
            raise VerificationRequired(
                "Fengwind 福利站签到 Turnstile 令牌未通过验证",
                data={"source": "welfare_checkin", "turnstile_required": True},
            ) from exc
        raise


async def _page_token(page: Any) -> str:
    """以站点原生 Token 为准，避免旧 auth_token 遮住前端刚换取的新登录态。"""
    js = f"""() => {{
        const internal = String(localStorage.getItem({INTERNAL_TOKEN_KEY!r}) || '').trim();
        const site = String(localStorage.getItem({SITE_TOKEN_KEY!r}) || '').trim();
        const token = site || internal;
        if (token && internal !== token) localStorage.setItem({INTERNAL_TOKEN_KEY!r}, token);
        if (token && site !== token) localStorage.setItem({SITE_TOKEN_KEY!r}, token);
        return token;
    }}"""
    try:
        value = await page.evaluate(js)
    except Exception:
        return ""
    return normalize_access_token(str(value or ""))


async def _verify_page_token(page: Any, origin: str) -> bool:
    js = """async ([baseUrl, token]) => {
        try {
            const response = await fetch(baseUrl + '/api/me', {
                credentials: 'include',
                headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
            });
            return Boolean(response.ok);
        } catch (_) {
            return false;
        }
    }"""
    token = await _page_token(page)
    if not token:
        return False
    try:
        return bool(await page.evaluate(js, [origin, token]))
    except Exception:
        return False


async def _fetch_login_url(page: Any, origin: str, state_value: str) -> str:
    js = """async ([baseUrl, state]) => {
        try {
            const response = await fetch(baseUrl + '/api/auth/login-url?state=' + encodeURIComponent(state), {
                credentials: 'include',
                headers: { Accept: 'application/json' },
            });
            const raw = await response.json();
            const data = raw && raw.data ? raw.data : raw;
            return response.ok && data ? String(data.login_url || '') : '';
        } catch (_) {
            return '';
        }
    }"""
    try:
        result = await page.evaluate(js, [origin, state_value])
    except Exception:
        return ""
    return str(result or "").strip()


async def _exchange_callback(page: Any, origin: str, expected_state: str) -> dict[str, Any]:
    js = """async ([baseUrl, expectedState]) => {
        try {
            const url = new URL(location.href);
            const code = String(url.searchParams.get('code') || '');
            const state = String(url.searchParams.get('state') || '');
            if (!code) return { ok: false, stage: 'missing_code' };
            if (state && state !== expectedState) return { ok: false, stage: 'state_mismatch' };
            const response = await fetch(baseUrl + '/api/auth/sso/exchange', {
                method: 'POST',
                credentials: 'include',
                headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
                body: JSON.stringify({ code, state: state || expectedState }),
            });
            const raw = await response.json();
            const data = raw && raw.data ? raw.data : raw;
            const token = data && String(data.access_token || '');
            if (!response.ok || !token) {
                return {
                    ok: false,
                    stage: 'exchange_rejected',
                    status: response.status,
                    message: String(raw && raw.message || '').slice(0, 120),
                };
            }
            // 福利站前端要求 welfare_token；运行器统一缓存键使用 auth_token。
            localStorage.setItem('welfare_token', token);
            localStorage.setItem('auth_token', token);
            return { ok: true, stage: 'exchanged' };
        } catch (error) {
            return { ok: false, stage: String(error && error.name || 'exchange_error') };
        }
    }"""
    try:
        result = await page.evaluate(js, [origin, expected_state])
    except Exception as exc:
        return {"ok": False, "stage": type(exc).__name__}
    return result if isinstance(result, dict) else {"ok": False, "stage": "invalid_result"}


async def _wait_for_welfare_token(
    page: Any,
    origin: str,
    state_value: str,
    log: Any = None,
    timeout_ms: int = 30000,
) -> str:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(1000, timeout_ms) / 1000
    last_stage = ""
    while loop.time() < deadline:
        token = await _page_token(page)
        if token and await _verify_page_token(page, origin):
            return token
        exchange = await _exchange_callback(page, origin, state_value)
        stage = str(exchange.get("stage") or "")
        if stage and stage != last_stage and callable(log):
            log(f"Fengwind callback Token 交换阶段：{stage}")
            if exchange.get("message"):
                log(f"Fengwind callback 返回：{str(exchange['message'])[:120]}")
            last_stage = stage
        await page.wait_for_timeout(500)
    return ""


async def _click_first_visible(page: Any, selectors: tuple[str, ...], log: Any) -> str:
    """点击第一个可见的候选元素，返回命中的选择器；都不可见返回空串。"""
    for selector in selectors:
        try:
            locator = page.locator(selector).first
            if await locator.count() <= 0 or not await locator.is_visible():
                continue
        except Exception:
            continue
        before_url = str(getattr(page, "url", "") or "")
        for label, click in (
            ("普通点击", lambda: locator.click(timeout=5000)),
            ("强制点击", lambda: locator.click(timeout=3000, force=True)),
            ("DOM dispatch", lambda: locator.dispatch_event("click")),
        ):
            try:
                await click()
                return selector
            except Exception as exc:
                try:
                    await page.wait_for_timeout(400)
                    moved = str(getattr(page, "url", "") or "") != before_url
                except Exception:
                    moved = False
                if moved:
                    if callable(log):
                        log(f"{selector} {label}报超时但页面已跳转")
                    return selector
                if callable(log):
                    log(f"{selector} {label}失败（{type(exc).__name__}）")
    return ""


async def _has_any_selector(page: Any, selectors: tuple[str, ...] | list[str]) -> bool:
    for selector in selectors:
        try:
            if await page.locator(selector).first.count() > 0:
                return True
        except Exception:
            continue
    return False


async def _drive_sso_chain(
    page: Any,
    helpers: Any,
    origin: str,
    login_url: str,
    state_value: str,
    budget_seconds: float,
) -> dict[str, Any]:
    """按当前所处的一跳逐步推进双层 SSO，直到福利站回调带回 code。

    返回 ``{"token": str, "reason": str, "stage": str}``：reason 为空表示成功，
    ``provider_login`` 表示停在 linux.do 登录页（共享登录态失效），``timeout``
    表示预算内没能走完，stage 指出最后停在哪一跳 —— 这是排查的关键信息，
    旧实现只会回一句「SSO 未完成」。
    """
    provider = oauth_providers.get_oauth_provider("linuxdo")
    main_origin = _origin_of(login_url)
    start_url = _linuxdo_start_url(login_url)
    approve_selectors = tuple(provider.approve_selectors) + CONNECT_APPROVE_SELECTORS
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(0.0, budget_seconds)

    last_stage = ""
    stale_url = ""
    stale_since = loop.time()
    reopen_left = 3      # 重新发起 /sso/continue 的次数（主站登录完成后要靠它带回 code）
    nudge_left = 2       # 对卡住的 302 中转跳做「解 CF + 刷新」的次数
    start_left = 2       # 直连主站 linuxdo start 端点的次数
    exchange_tried = 0

    while loop.time() < deadline:
        from runtime.events import challenge_data, emit_challenge
        result = await bypass.TurnstileBypass(log=helpers.log).solve_result(
            page, mode="page_access", timeout=min(20, max(0, deadline - loop.time())), deadline=deadline)
        emit_challenge(result)
        if not result.ok:
            return {"token": "", "reason": "challenge_unconfirmed", "stage": last_stage or "other", **challenge_data(result)}
        url = str(getattr(page, "url", "") or "")
        stage = _sso_stage(url, origin, main_origin)
        if stage != last_stage:
            helpers.log(f"SSO 当前位置：{STAGE_LABELS.get(stage, stage)}")
            last_stage = stage
            stale_url = url
            stale_since = loop.time()
        elif url != stale_url:
            stale_url = url
            stale_since = loop.time()
        stale_for = loop.time() - stale_since

        if stage == "welfare_callback":
            exchange_tried += 1
            token = await _wait_for_welfare_token(
                page, origin, state_value, log=helpers.log, timeout_ms=15000
            )
            if token:
                return {"token": token, "reason": "", "stage": stage}
            if exchange_tried >= 2 or reopen_left <= 0:
                return {"token": "", "reason": "exchange_failed", "stage": stage}
            reopen_left -= 1
            helpers.log("callback 未能换出 welfare_token，重新发起主站 SSO")
            await _safe_goto(page, login_url, helpers.log)
            continue

        if stage == "main_login":
            # 主站要求登录：直连 OAuth 起跳端点，点按钮只作兜底。
            if start_url and start_left > 0:
                start_left -= 1
                helpers.log("主站要求登录，直连 LinuxDO OAuth 起跳端点")
                await _safe_goto(page, start_url, helpers.log)
                await page.wait_for_timeout(1200)
                continue
            selector = await _click_first_visible(page, MAIN_LOGIN_SELECTORS, helpers.log)
            if selector:
                helpers.log(f"已点击主站 LinuxDO 登录入口：{selector}")
                await page.wait_for_timeout(1500)
                continue
            await page.wait_for_timeout(600)
            continue

        if stage == "welfare_home":
            # 前端可能已自动交换 code 并清理回调 URL，不能只在带 code 的页面认登录。
            token = await _page_token(page)
            if token and await _verify_page_token(page, origin):
                return {"token": token, "reason": "", "stage": stage}

        if stage in {"welfare_home", "main_other"}:
            # 主站页面刚打开时 SPA 还没决定跳哪里，先给它几秒；确实停住了才重新发起
            # /sso/continue —— 主站已登录时靠这一步把 code 发回福利站，旧实现完全没有，
            # 主站登录成功后链路就断在这里。
            if stale_for < STAGE_SETTLE_SECONDS:
                await page.wait_for_timeout(700)
                continue
            if reopen_left <= 0:
                return {"token": "", "reason": "timeout", "stage": stage}
            reopen_left -= 1
            helpers.log("重新发起主站 /sso/continue 以换取福利站 code")
            await _safe_goto(page, login_url, helpers.log)
            await page.wait_for_timeout(1500)
            continue

        if stage == "connect":
            selector = await _click_first_visible(page, approve_selectors, helpers.log)
            if selector:
                helpers.log(f"已在 LINUX DO Connect 点击授权：{selector}")
                await page.wait_for_timeout(1500)
                continue
            await page.wait_for_timeout(600)

        if stage == "linuxdo":
            if await _has_any_selector(page, provider.login_markers):
                return {"token": "", "reason": "provider_login", "stage": stage}

        # 同一个页面长时间没有进展：先给 Cloudflare 一次机会，再刷新这一跳。
        # linux.do 的 /session/sso_provider 正常只是 302，停在那里说明这一跳被
        # 挡住或超时，干等到底只会耗完预算。
        if stale_for > STAGE_STALL_SECONDS:
            if nudge_left > 0:
                nudge_left -= 1
                helpers.log(f"{STAGE_LABELS.get(stage, stage)} 停滞，尝试解验证并重试该跳")
                # 本轮入口已经结构化确认 page_access，不重放求解器。
                try:
                    await page.reload(wait_until="domcontentloaded", timeout=30000)
                except Exception:
                    pass
                stale_since = loop.time()
                continue
            if stage in {"linuxdo", "connect", "other"} and reopen_left > 0:
                reopen_left -= 1
                helpers.log(f"{STAGE_LABELS.get(stage, stage)} 仍无进展，从主站 SSO 重新开始")
                await _safe_goto(page, login_url, helpers.log)
                stale_since = loop.time()
                continue

        await page.wait_for_timeout(700)

    return {"token": "", "reason": "timeout", "stage": last_stage or "other"}


async def _safe_goto(page: Any, url: str, log: Any) -> None:
    try:
        await page.goto(url, wait_until="domcontentloaded", timeout=45000)
    except Exception as exc:
        if callable(log):
            log(f"打开 {url[:80]} 失败：{type(exc).__name__}")


async def _login_with_linuxdo(page: Any, helpers: Any, origin: str) -> dict[str, Any]:
    """在统一硬预算内完成双层 SSO；页面 evaluate 卡住时也必须能收尾。"""
    # PageHelpers 没有 remaining_seconds；任务上下文与登录上下文分别持有时钟接口。
    remaining_fn = getattr(helpers.ctx, "remaining_seconds", None)
    deadline = getattr(helpers.ctx, "deadline", None)
    remaining = remaining_fn() if callable(remaining_fn) else (deadline.remaining() if deadline else None)
    # 留出签到 API 和续存登录态的时间，不能在剩余预算不足时强行再等 20 秒。
    budget = 100.0 if remaining is None else max(0.0, min(150.0, remaining - 45.0))
    if budget <= 0:
        return {"token": "", "reason": "timeout", "stage": "welfare_home"}
    state_value = "fengwind-" + __import__("secrets").token_urlsafe(18)
    login_url = ""
    try:
        async with asyncio.timeout(budget):
            login_url = await _fetch_login_url(page, origin, state_value)
            if not login_url:
                helpers.log("Fengwind SSO 登录地址获取失败")
                return {"token": "", "reason": "login_url_missing", "stage": "welfare_home"}
            helpers.log("已获取 Fengwind SSO 地址，打开主站登录页")
            await _safe_goto(page, login_url, helpers.log)
            return await _drive_sso_chain(page, helpers, origin, login_url, state_value, budget)
    except TimeoutError:
        stage = _sso_stage(str(getattr(page, "url", "")), origin, _origin_of(login_url))
        helpers.log(f"Fengwind SSO 等待超时，最后停在{STAGE_LABELS.get(stage, stage)}")
        detail = {"token": "", "reason": "timeout", "stage": stage}
        try:
            async with asyncio.timeout(5):
                detail["screenshot"] = await helpers.screenshot("fengwind-sso-timeout.png")
        except Exception:
            pass
        return detail


SSO_FAILURE_MESSAGES = {
    "provider_login": (
        "共享 linuxdo 登录态已失效（浏览器停在 linux.do 登录页），"
        "请在管理界面重新捕获 linuxdo:default 登录态"
    ),
    "login_url_missing": (
        "Fengwind 福利站未下发 SSO 登录地址（/api/auth/login-url 无响应或被拦截），"
        "站点可能临时不可用，请稍后重试"
    ),
    "exchange_failed": (
        "已回到 Fengwind 福利站 callback，但 code 换取 welfare_token 失败；"
        "请确认账号已在 Fengwind 主站完成 LinuxDO 绑定"
    ),
}


def _sso_failure_message(outcome: dict[str, Any]) -> str:
    reason = str(outcome.get("reason") or "timeout")
    stage = STAGE_LABELS.get(str(outcome.get("stage") or ""), "未知位置")
    known = SSO_FAILURE_MESSAGES.get(reason)
    if known:
        return known
    return (
        f"Fengwind 双层 SSO 尚未确认完成（最后停在{stage}）。"
        "已保留现有登录态；请检查页面验证状态或稍后重试，不自动重新认证。"
    )


def login(ctx: Any, option: LoginOption) -> Any:
    """只接管 OAuth 候选；同步返回 None 才能让其他候选回落内置登录方式。"""
    if option.method == "oauth":
        return _oauth_login(ctx)
    return None


async def _oauth_login(ctx: Any) -> LoginState:
    """在登录阶段完成本站双层 SSO，不调用不适用的通用 New API OAuth。"""
    provider = str(ctx.args.get("provider") or ctx.account.login.provider or "linuxdo").strip().lower()
    if provider != "linuxdo":
        raise ConfigError("Fengwind 双层 SSO 仅支持 linuxdo，请检查 login.provider。")
    token = normalize_access_token(ctx.credentials.access_token)
    if token:
        try:
            _request(ctx, "GET", ME_PATH, token=token)
        except TaskError as exc:
            # 401/403 = token 失效；连接层失败（SSL EOF/重置）= 纯 HTTP 指纹被防护拦下。
            # 两者都该降级到浏览器双层 SSO；只有其它错误（配置/未开放/5xx）才终局抛出。
            if int(exc.status or 0) not in {401, 403} and not _is_transport_failure(exc):
                raise
            if _is_transport_failure(exc):
                ctx.log(f"福利站 Token 纯 HTTP 校验遇连接层失败（{exc.message}），改走浏览器双层 SSO")
            else:
                ctx.log("福利站 Token 已失效，使用共享 LinuxDO 登录态完成双层 SSO")
        else:
            return LoginState(
                method="oauth",
                headers={"Authorization": f"Bearer {token}"},
                verified=True,
                origin="config",
                note="复用经 /api/me 验证的福利站 Token",
            )

    account_name = str(ctx.args.get("account") or ctx.account.login.account or "default").strip()
    state_text = str(ctx.credentials.browser_state or "").strip() or ctx.oauth_state(provider, account_name)
    async with ctx.browser.lease(reason="fengwind_sso", state_text=state_text) as lease:
        page = await lease.new_page()
        token, detail = await _browser_login(ctx, lease, page)
        if not token:
            error = LoginRequired if detail.get("reason") == "provider_login" else VerificationRequired
            raise error(
                _sso_failure_message(detail),
                data={
                    "sso_stage": detail.get("stage", ""),
                    "sso_reason": detail.get("reason", ""),
                    **{key: detail[key] for key in ("status", "stage", "input_dispatched", "widget_acknowledged", "preserve_page", "retry_allowed", "generation") if key in detail},
                    "screenshot": detail.get("screenshot", ""),
                },
            )
    return LoginState(
        method="oauth",
        headers={"Authorization": f"Bearer {token}"},
        credentials={"access_token": token},
        verified=True,
        origin="oauth",
        note="LinuxDO → Fengwind 主站 → 福利站双层 SSO 登录成功",
    )


async def run(ctx: Any) -> Outcome:
    """先用已有 welfare_token 直接签到；不可用时才开浏览器走双层 SSO。"""
    if ctx.http.headers.get("Authorization"):
        try:
            return http_checkin(ctx)
        except NotApplicable:
            raise
        except VerificationRequired:
            ctx.log("Fengwind 福利站签到需要 Turnstile 验证，使用浏览器获取令牌")
            return await _turnstile_checkin(ctx)
        except TaskError as exc:
            # 401/403 = token 失效；连接层失败（SSL EOF/重置）= 纯 HTTP 被防护拦下。
            # 两者都改走浏览器双层 SSO（浏览器用真实指纹能连上）；其它错误终局抛出。
            if int(exc.status or 0) not in {401, 403} and not _is_transport_failure(exc):
                raise
            cause = "纯 HTTP 连接层失败" if _is_transport_failure(exc) else "token 已失效"
            ctx.log(f"福利站 {cause}（{exc.message}），改走双层 SSO")

    async with ctx.browser.lease(reason="sso") as lease:
        page = await lease.new_page()
        return await _browser_checkin(ctx, lease, page)


async def _browser_login(ctx: Any, lease: Any, page: Any) -> tuple[str, dict[str, Any]]:
    """只完成浏览器认证，不提交签到；登录钩子和任务内续期共用此流程。"""
    helpers = PageHelpers(ctx, lease, page)
    origin = helpers.resolve_url("/").rstrip("/")
    await helpers.goto("/", timeout=60000, wait_until="domcontentloaded")

    token = await _page_token(page)
    verified = bool(token and await _verify_page_token(page, origin))
    outcome: dict[str, Any] = {}
    if not verified:
        ctx.log("Fengwind welfare_token 不可用，开始双层 LinuxDO SSO")
        outcome = await _login_with_linuxdo(page, helpers, origin)
        token = str(outcome.get("token") or "")
        verified = bool(token and await _verify_page_token(page, origin))
    if verified:
        lease.mark_authenticated()
        return token, outcome
    return "", outcome


async def _browser_checkin(ctx: Any, lease: Any, page: Any) -> Outcome:
    """复用当前浏览器会话，完成 Fengwind 双层 SSO 后签到。"""
    origin = _origin_of(ctx.account.base_url)
    token, outcome = await _browser_login(ctx, lease, page)
    if not token:
        # 失败原因必须落到具体那一跳：旧实现无论卡在主站登录页、授权同意页还是
        # linux.do 中转，都只回同一句「请重新捕获登录态」，而这三种情况该做的事完全不同。
        return need_login(
            _sso_failure_message(outcome),
            data={
                "oauth_provider": "linuxdo",
                "target_url": origin,
                "sso_stage": outcome.get("stage") or "",
                "sso_reason": outcome.get("reason") or "",
            },
        )

    lease.mark_authenticated()
    ctx.log("Fengwind 福利站登录态验证成功，执行签到 API")
    try:
        result = http_checkin(ctx, token=token)
    except VerificationRequired:
        ctx.log("Fengwind 福利站签到需要 Turnstile 验证，使用当前浏览器获取令牌")
        result = await _turnstile_checkin(ctx, token=token, page=page)
    except TaskError as exc:
        status = int(exc.status or 0)
        data = {"auth_verified": True, "response_status": status, "target_url": origin}
        if status in {401, 403} and "资格" not in str(exc.message):
            return need_login(exc.message, data=data)
        return exc.to_outcome().with_data(**data)
    return result.with_data(auth_verified=True, oauth_provider="linuxdo", source="browser_api")

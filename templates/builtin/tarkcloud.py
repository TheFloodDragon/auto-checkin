"""内置模板：TArk 元舟（tarkcloud.com）每日签到。

协议取自站点前端实际调用的接口：

- ``GET  /app-api/member/sign-in/record/get-summary`` → ``{code, data:{todaySignIn,...}}``
- ``POST /app-api/member/sign-in/record/create``      → ``{code, data:{bonusBalance,point,experience}}``
- ``GET  /app-api/member/user/get``                   → 登录态确认
- ``POST /app-api/member/auth/login``                → 账号密码换取 Bearer token

TarkCloud 的业务回执、登录态和签到奖励使用以下规则。

1. **业务结论在 ``code`` 里**，不是 ``success`` 布尔。HTTP 200 且 ``code != 0`` 是明确的
   业务拒绝，必须报错而不是当成成功，否则就成了「显示成功但余额没动」。
2. **登录态是 Bearer token**。账号密码登录使用手机号或邮箱换取 ``data.accessToken``，
   供后续签到请求使用。
3. **奖励由三种币种组成**：赠送余额（元）、积分、经验值，一次可能只给其中一部分。
   展示时只列非零项，避免出现「获得 ¥0.00」。

签到前先读 summary：只有服务端明确表示今日未签到才提交；已签到的结论来自
``todaySignIn``，绝不靠「提交没报错」推断。
"""

from __future__ import annotations

import math
from dataclasses import replace
from typing import Any

from core.errors import LoginRequired, TaskError, VerificationRequired
from core.manifest import (
    ArgSchema,
    ArgSpec,
    DetectSpec,
    DisplayDefaults,
    LoginOption,
    ResponseMap,
    TaskOption,
    TemplateManifest,
)
from core.outcome import DisplaySpec, Outcome, already_done, failed, no_effect, success
from login._common import auth_headers
from login.base import LoginContext, LoginState
from net import guard
from net.http import extract_message, normalize_access_token, unwrap_data

SUMMARY_PATH = "/app-api/member/sign-in/record/get-summary"
SUBMIT_PATH = "/app-api/member/sign-in/record/create"
USER_PATH = "/app-api/member/user/get"
LOGIN_PATH = "/app-api/member/auth/login"

#: 站点 app-api 的成功码：0 成功，非 0 是业务拒绝。
OK_CODE = 0

ALREADY_DONE_PATTERNS = ("已签到", "已领取", "重复签到", "今天已", "明日再来", "already")
NOT_OPEN_PATTERNS = ("未开启", "未开放", "签到功能", "活动结束", "活动未开始", "not open")
LOGIN_PATTERNS = (
    "未登录", "请先登录", "登录失效", "unauthorized", "token", "expired", "过期", "无效凭证",
)
CAPTCHA_PATTERNS = ("验证码", "captcha", "人机验证", "滑块")

MANIFEST = TemplateManifest(
    id="tarkcloud",
    title="TArk 元舟",
    description="TArk 元舟（/app-api/member/sign-in，{code,data,msg}，Bearer 登录）",
    detect=DetectSpec(
        paths=(USER_PATH, SUMMARY_PATH),
        json_keys=("todaySignIn", "bonusBalance"),
        markers=("tark", "元舟"),
    ),
    login=(
        LoginOption("access_token", priority=10, title="Access Token"),
        LoginOption(
            "password",
            priority=30,
            title="账号密码",
            args=ArgSchema((
                ArgSpec("username", required=True, title="手机号或邮箱"),
                ArgSpec("password", required=True, secret=True, title="密码"),
            )),
        ),
        LoginOption("browser_state", priority=50, requires=frozenset({"browser"}), title="浏览器登录态"),
    ),
    task=(
        TaskOption(
            "http_api",
            priority=10,
            title="接口签到",
            # run() 自己读 summary 再提交：通用声明式执行器只认 HTTP 状态码，
            # 而本站的失败藏在 code 里，交给它会误判成功。
            owns=frozenset({"execute"}),
        ),
    ),
    display=DisplayDefaults(text_label="赠送余额"),
    endpoints={
        "state": SUMMARY_PATH,
        "submit": SUBMIT_PATH,
        "user": USER_PATH,
        "login": LOGIN_PATH,
    },
    headers={"Referer": "{base_url}/zh-CN/home/sign-in", "tenant-id": "1"},
    response=ResponseMap(
        checked_in=("todaySignIn", "data.todaySignIn"),
        awarded=("bonusBalance",),
        balance=("bonusBalance",),
        streak=("continuousDays", "continuous_days"),
        total=("totalSignIn", "totalSignInDays"),
        message=("msg", "message"),
        unit="usd",
    ),
)


# ── 基础工具 ────────────────────────────────────────────────────────────────
def _number(value: Any) -> float | None:
    """非数字（含 bool）、非有限值一律 None。

    bool 必须挡掉：``True`` 会被 ``float()`` 静默转成 1，把「没回数值」变成假事实。
    """
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _money(value: Any) -> str:
    """赠送余额展示（站点单位是元）。0 视为「没回金额」，不是「获得 0 元」。"""
    number = _number(value)
    if number is None or abs(number) <= 0:
        return ""
    return f"¥{number:.2f}"


def _metric(value: Any) -> str:
    number = _number(value)
    if number is None or abs(number) <= 0:
        return ""
    return str(int(number)) if float(number).is_integer() else f"{number:g}"


def _first(data: Any, keys: tuple[str, ...]) -> Any:
    if not isinstance(data, dict):
        return None
    for key in keys:
        value = data.get(key)
        if value not in (None, ""):
            return value
    return None


def _flag(value: Any) -> bool | None:
    """只认真正的布尔编码；字符串 ``"false"`` 不是已签到证据。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        return {"true": True, "1": True, "false": False, "0": False}.get(value.strip().casefold())
    return None


def _business_error(payload: Any) -> TaskError | None:
    code = payload.get("code") if isinstance(payload, dict) else None
    if type(code) is not int:
        return TaskError("TarkCloud 响应缺少有效的业务状态码。", reason="unconfirmed")
    if code == OK_CODE:
        return None
    message = payload.get("msg")
    if not isinstance(message, str) or not message.strip():
        message = f"TarkCloud 返回业务状态码 {code}。"
    return TaskError(message, status=code if code in {401, 403} else None)


def _classify(exc: TaskError) -> str:
    if exc.reason:
        return exc.reason
    if exc.status in {401, 403}:
        return "need_login"
    if guard.not_open_hint(exc.message) or guard.contains_any(exc.message, NOT_OPEN_PATTERNS):
        return "not_open"
    if guard.contains_any(exc.message, ALREADY_DONE_PATTERNS):
        return "already_done"
    if guard.contains_any(exc.message, CAPTCHA_PATTERNS):
        return "need_verification"
    if guard.contains_any(exc.message, LOGIN_PATTERNS):
        return "need_login"
    return "error"


def _outcome_from_error(exc: TaskError) -> Outcome:
    kind = _classify(exc)
    message = exc.message or extract_message(exc.payload)
    if kind == "already_done":
        return already_done(message or "今日已签到。", data={"source": "http_api"})
    if kind == "not_open":
        return no_effect(message, reason="not_open")
    if kind in {"need_login", "need_config", "need_verification"}:
        return failed(message, reason=kind)
    return exc.to_outcome()


def login(ctx: LoginContext, option: LoginOption) -> LoginState | None:
    if option.method != "password":
        return None

    username = ctx.args["username"].strip()
    account = {"loginType": 2, "mail": username} if "@" in username else {"loginType": 1, "mobile": username}
    client = ctx.http.with_auth(extra=ctx.base_headers(), replace_auth=True).with_session()
    # 登录回执会返回新 token，关闭这个请求的响应体日志。
    client.config = replace(client.config, log_body=False)
    try:
        payload = client.post(ctx.endpoint("login"), json_body={**account, "password": ctx.args["password"]})
    except TaskError as exc:
        raise TaskError("TarkCloud 密码登录请求失败。", reason=exc.reason, status=exc.status,
                        verdict=exc.verdict, evidence=exc.evidence) from None

    rejection = _business_error(payload)
    if rejection is not None:
        if rejection.reason == "unconfirmed":
            raise TaskError("无法确认 TarkCloud 密码登录回执。", reason="authentication_unknown")
        if guard.contains_any(rejection.message, CAPTCHA_PATTERNS) or guard.looks_like_verification(rejection.message):
            raise VerificationRequired("TarkCloud 要求完成验证，请在官网处理。")
        raise LoginRequired("TarkCloud 拒绝了密码登录，请核对账号和密码。")

    data = unwrap_data(payload)
    raw_token = data.get("accessToken") if isinstance(data, dict) else None
    token = normalize_access_token(raw_token) if isinstance(raw_token, str) else ""
    if not token or any(not ch.isprintable() or ch.isspace() for ch in token):
        raise TaskError("TarkCloud 登录回执缺少有效的访问令牌。", reason="authentication_unknown")
    return LoginState(
        method="password", headers=auth_headers(ctx, token), credentials={"access_token": token},
        verified=True, cookie_jar=client.cookie_jar, origin="password",
    )

# ── 状态读取 ────────────────────────────────────────────────────────────────
def _summary(ctx: Any) -> dict[str, Any]:
    """读签到状态；业务拒绝与网络错误都以 TaskError 抛出，由调用方决定是否继续。"""
    payload = ctx.http.get(SUMMARY_PATH)
    error = _business_error(payload)
    if error is not None:
        raise error
    data = unwrap_data(payload)
    return data if isinstance(data, dict) else {}


async def fetch_state(ctx: Any) -> dict[str, Any]:
    state: dict[str, Any] = {"raw": {}}
    try:
        data = _summary(ctx)
    except TaskError as exc:
        state["state_error"] = _classify(exc)
        state["error"] = exc
        return state
    state["raw"] = data
    state["checked_in_today"] = _flag(data.get("todaySignIn"))
    return state


# ── 展示 ────────────────────────────────────────────────────────────────────
def _display(summary: Any, awarded: Any = None) -> DisplaySpec:
    """左列显示当前赠送余额，额外列显示本次实际奖励与连续天数。

    ``summary`` 是签到状态回体，``awarded`` 是提交回体 —— 两者字段同名但语义不同
    （前者是余额，后者是本次发放），混用会把「今天发了多少」显示成「账户里有多少」。
    """
    rows: list[tuple[str, str]] = []
    reward = awarded if isinstance(awarded, dict) else {}
    for key, label, fmt in (
        ("bonusBalance", "获得", _money),
        ("point", "积分", _metric),
        ("points", "积分", _metric),
        ("experience", "经验", _metric),
    ):
        text = fmt(reward.get(key))
        if text and all(row[0] != label for row in rows):
            rows.append((label, text))
    streak = _metric(_first(summary, ("continuousDays", "continuous_days")))
    if streak:
        rows.append(("连续签到", f"{streak} 天"))
    balance = _money(_first(summary, ("bonusBalance", "balance")))
    return DisplaySpec(text=balance, text_label="赠送余额" if balance else "", extras=tuple(rows))


def _awarded_message(awarded: Any) -> str:
    """按实际奖励拼结论；一个数值都没有时只报签到成功，不编造 ¥0.00。"""
    data = awarded if isinstance(awarded, dict) else {}
    parts: list[str] = []
    money = _money(_first(data, ("bonusBalance",)))
    if money:
        parts.append(f"赠送余额 {money}")
    points = _metric(_first(data, ("point", "points")))
    if points:
        parts.append(f"积分 {points}")
    experience = _metric(_first(data, ("experience",)))
    if experience:
        parts.append(f"经验 {experience}")
    return f"签到成功，获得{'、'.join(parts)}。" if parts else "签到成功。"


async def run(ctx: Any) -> Outcome:
    """状态确认今日未签到时提交一次，按业务回执给出结论。"""
    state = await fetch_state(ctx)
    error = state.get("error")
    if isinstance(error, TaskError):
        return _outcome_from_error(error)

    summary = state["raw"]
    checked_in = state["checked_in_today"]
    if checked_in is True:
        return already_done("今日已签到。", data={"source": "http_api"}).with_display(_display(summary))
    if checked_in is not False:
        return failed("TarkCloud 未返回明确的今日签到状态。", reason="unconfirmed")

    ctx.log("今日尚未签到，提交签到接口…")
    try:
        payload = ctx.http.request(
            "POST", SUBMIT_PATH, headers={"Content-Type": "application/json"}, retry_non_idempotent=False,
        )
    except TaskError as exc:
        return _outcome_from_error(exc)

    rejection = _business_error(payload)
    if rejection is not None:
        return _outcome_from_error(rejection)

    data = unwrap_data(payload)
    detail: dict[str, Any] = {"source": "http_api"}
    if isinstance(data, dict):
        detail.update(data)
    return success(_awarded_message(data), data=detail).with_display(_display(summary, data))


def render(outcome: Outcome) -> DisplaySpec:
    """兜底渲染：结论自带展示优先，没有时按奖励字段拼一次（引擎同步调用此钩子）。"""
    if outcome.display.text or outcome.display.extras:
        return outcome.display
    data = outcome.data
    rows: list[tuple[str, str]] = []
    for key, label, fmt in (
        ("bonusBalance", "获得", _money),
        ("point", "积分", _metric),
        ("experience", "经验", _metric),
    ):
        text = fmt(data.get(key))
        if text and all(row[0] != label for row in rows):
            rows.append((label, text))
    return DisplaySpec(extras=tuple(rows))

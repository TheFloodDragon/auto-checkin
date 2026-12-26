"""ChatFlowsAI 每日签到：继承 Sub2API 登录、令牌续期与余额展示。

/custom/daily-checkin 内嵌同源 /checkin/，使用独立的 /api/checkin 接口。
服务端按北京时间每天 12:00 划分周期，can_checkin=false 表示本轮已签；
不按本地日期推断、不补签、不购买额度，也不硬编码页面上的奖励金额。
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from core.errors import TaskError
from core.manifest import DetectSpec, TaskOption, TemplateManifest
from core.outcome import DisplaySpec, Outcome, already_done, failed, success
from net.http import unwrap_data
from templates.builtin.sub2api import format_usd, render as render_balance, to_usd

STATUS_PATH = "/api/checkin/status"
SUBMIT_PATH = "/api/checkin"

MANIFEST = TemplateManifest(
    id="chatflowsai",
    title="ChatFlowsAI",
    extends="sub2api",
    description="独立签到接口；复用 Sub2API AT/RT 登录与续期，北京时间 12:00 重置",
    detect=DetectSpec(paths=(STATUS_PATH,), json_keys=("can_checkin", "period_key")),
    endpoints={"state": STATUS_PATH, "submit": SUBMIT_PATH, "user": "/api/v1/auth/me"},
    task=tuple(
        TaskOption(method, priority=priority, title=title, owns=frozenset({"detect", "confirm", "execute"}))
        for method, priority, title in (
            ("http_api", 10, "每日签到"),
            ("browser_flow", 20, "浏览器登录后签到"),
        )
    ),
)


def _data(payload: Any) -> dict[str, Any]:
    """要求明确的业务成功，不能将 HTTP 200 或余额字段当成签到成功。"""
    if not isinstance(payload, dict):
        raise TaskError("ChatFlowsAI 接口响应格式无法确认。", reason="unconfirmed")
    code = payload.get("code")
    if isinstance(code, bool) or not isinstance(code, (int, str)):
        raise TaskError("ChatFlowsAI 接口缺少有效的业务状态码。", reason="unconfirmed")
    if code not in (0, "0"):
        reason = "need_login" if code in (401, 403, "401", "403") else "checkin_failed"
        # 不把服务端可能回显的凭据或个人资料带入结果/日志。
        raise TaskError("ChatFlowsAI 接口拒绝了请求。", reason=reason, payload={"code": code})
    data = unwrap_data(payload)
    if not isinstance(data, dict):
        raise TaskError("ChatFlowsAI 接口没有返回有效数据。", reason="unconfirmed")
    return data


async def fetch_state(ctx: Any) -> dict[str, Any]:
    data = _data(ctx.http.get(STATUS_PATH))
    can_checkin = data.get("can_checkin")
    if not isinstance(can_checkin, bool):
        raise TaskError("签到状态缺少明确的 can_checkin，未提交签到。", reason="unconfirmed")
    return {
        **{key: data[key] for key in ("balance", "period_key", "next_reset_at", "checked_in_at") if key in data},
        "checked_in_today": not can_checkin,
    }


async def _read_back(ctx: Any) -> dict[str, Any]:
    try:
        return await fetch_state(ctx)
    except TaskError:
        ctx.log("签到后状态暂不可确认；不重试签到提交。")
        return {}


def _outcome(state: dict[str, Any], *, already: bool, reward: float | None = None) -> Outcome:
    detail: dict[str, Any] = {"source": "http_api", "checked_in_today": True, "checkin_route": SUBMIT_PATH}
    for key in ("period_key", "next_reset_at", "checked_in_at"):
        if isinstance(state.get(key), str):
            detail[key] = state[key]
    balance = to_usd(state.get("balance"))
    if balance is not None:
        detail["current_quota"] = balance
    if reward is not None and not already:
        detail["quota_awarded"] = reward
    detail["completion_signal"] = "checkin_reward" if reward is not None else "checkin_status"
    message = "本轮已签到。" if already else "本轮签到已确认。"
    if reward is not None and not already:
        message = f"签到成功，获得额度：{format_usd(reward)}"
    outcome = (already_done if already else success)(message, data=detail)
    return outcome.with_display(render(outcome))


async def run(ctx: Any) -> Outcome:
    try:
        before = await fetch_state(ctx)
    except TaskError as exc:
        return exc.to_outcome()
    if before["checked_in_today"]:
        return _outcome(before, already=True)

    ctx.log("本轮尚未签到，调用 ChatFlowsAI 独立签到接口。")
    try:
        action = _data(ctx.http.request(
            "POST", SUBMIT_PATH, headers={"Content-Type": "application/json"}, retry_non_idempotent=False,
        ))
    except TaskError as exc:
        duplicate = exc.status == 409 or (
            isinstance(exc.payload, dict) and exc.payload.get("code") in (409, "409")
        )
        if duplicate or exc.reason in {"network_error", "unconfirmed"}:
            after = await _read_back(ctx)
            if after.get("checked_in_today") is True:
                return _outcome(after, already=True)
            if duplicate:
                return failed("接口表示本轮已签，但状态回读未能确认。", reason="unconfirmed")
        return exc.to_outcome()

    after = await _read_back(ctx)
    if after.get("checked_in_today") is False:
        return failed("提交后状态仍为可签到，未确认签到成立。", reason="unconfirmed")
    reward = to_usd(action.get("amount"))
    if reward is not None and reward > 0:
        # 奖励取提交响应；余额取回读或提交响应，不把签到前余额冒充当前余额。
        return _outcome(after or action, already=False, reward=reward)
    if after.get("checked_in_today") is True:
        return _outcome(after, already=False)
    return failed("签到响应没有有效奖励，状态回读也未确认已签到。", reason="unconfirmed")


def render(outcome: Outcome) -> DisplaySpec:
    # 复用父模板的美元余额/奖励格式化；父 _first 只收 dict，而 Outcome.data 是只读映射。
    spec = render_balance(replace(outcome, data=dict(outcome.data)))
    # 负余额时父模板会拼成 $-0.02，统一为常见的 -$0.02。
    return replace(spec, text=spec.text.replace("$-", "-$", 1)) if spec.text.startswith("$-") else spec


# 必须覆盖继承的访问链入口，避免 run_http/run_browser 调回标准 Sub2API 签到路径。
run_http = run
run_browser = run

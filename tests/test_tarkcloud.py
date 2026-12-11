"""TArk 元舟签到模板回归：全部使用合成响应，绝不请求真实站点。

这里锁住的是三条「宁可报失败也不要谎报成功」的边界：

- 状态接口说今天已签 → 不提交；
- 提交回体 ``code != 0`` → 业务拒绝，不能因为 HTTP 200 就报成功；
- 状态接口明确拒绝认证 → 不提交，直接把登录失效暴露出来。
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest

from config.overlay import Overlay
from config.schema import parse_account
from core.errors import TaskError
from core.outcome import Verdict
from net.http import HttpClient
from runtime import engine
from templates.builtin import tarkcloud


def ctx(*, summary=None, submit=None, summary_error=None):
    http = SimpleNamespace(get=Mock(side_effect=summary_error) if summary_error else Mock(return_value=summary),
                           request=Mock(return_value=submit))
    return SimpleNamespace(http=http, log=Mock(), args={})


def run(ctx):
    return asyncio.run(tarkcloud.run(ctx))


def test_already_signed_today_never_posts():
    state = {"code": 0, "data": {"todaySignIn": True, "bonusBalance": 12.5, "continuousDays": 4}}
    c = ctx(summary=state)
    outcome = run(c)
    assert outcome.verdict is Verdict.ALREADY_DONE
    assert outcome.display.extras == (("连续签到", "4 天"),)
    assert outcome.display.text == "¥12.50"
    c.http.request.assert_not_called()


def test_successful_sign_in_reports_reward_and_keeps_summary_balance_separate():
    summary = {"code": 0, "data": {"todaySignIn": False, "bonusBalance": 2.5, "continuousDays": 3}}
    submit = {"code": 0, "data": {"bonusBalance": 1.5, "point": 10, "experience": 5}}
    c = ctx(summary=summary, submit=submit)
    outcome = run(c)
    assert outcome.verdict is Verdict.SUCCESS
    assert outcome.message == "签到成功，获得赠送余额 ¥1.50、积分 10、经验 5。"
    # 余额来自 summary，奖励来自提交回体；两者同名但语义不同，不能混。
    assert outcome.display.text == "¥2.50"
    assert dict(outcome.display.extras) == {"获得": "¥1.50", "积分": "10", "经验": "5", "连续签到": "3 天"}
    assert c.http.request.call_count == 1
    method, path = c.http.request.call_args.args[:2]
    assert (method, path) == ("POST", tarkcloud.SUBMIT_PATH)
    assert c.http.request.call_args.kwargs["retry_non_idempotent"] is False


@pytest.mark.parametrize(
    "payload,reason",
    [
        ({"code": 1, "msg": "今天已经签到过了", "data": None}, "already"),
        ({"code": 401, "msg": "请先登录", "data": None}, "login"),
        ({"code": 500, "msg": "签到失败，请稍后再试", "data": None}, "error"),
    ],
)
def test_nonzero_code_is_never_reported_as_success(payload, reason):
    summary = {"code": 0, "data": {"todaySignIn": False}}
    outcome = run(ctx(summary=summary, submit=payload))
    assert outcome.verdict is not Verdict.SUCCESS
    if reason == "already":
        assert outcome.verdict is Verdict.ALREADY_DONE
    elif reason == "login":
        assert outcome.reason == "need_login"
    else:
        assert outcome.verdict is Verdict.FAILED


def test_zero_reward_is_not_rendered_as_zero_money():
    summary = {"code": 0, "data": {"todaySignIn": False}}
    outcome = run(ctx(summary=summary, submit={"code": 0, "data": {"bonusBalance": 0, "point": 0}}))
    assert outcome.verdict is Verdict.SUCCESS
    assert outcome.message == "签到成功。"
    assert outcome.display.text == ""
    assert outcome.display.extras == ()


def test_rejected_state_read_blocks_submission():
    error = TaskError("请先登录", payload={"code": 401, "msg": "请先登录"})
    c = ctx(summary_error=error)
    outcome = run(c)
    assert outcome.verdict is Verdict.FAILED
    assert outcome.reason == "need_login"
    c.http.request.assert_not_called()


@pytest.mark.parametrize("summary", [None, {"data": {"todaySignIn": False}}, {"code": 0, "data": {}}])
def test_unknown_state_blocks_submission(summary):
    c = ctx(summary=summary)
    outcome = run(c)
    assert outcome.verdict is Verdict.FAILED
    assert outcome.reason == "unconfirmed"
    c.http.request.assert_not_called()


@pytest.mark.parametrize("payload", [None, {}, {"code": False}, {"code": 0.5}])
def test_invalid_submit_response_is_unconfirmed(payload):
    c = ctx(summary={"code": 0, "data": {"todaySignIn": False}}, submit=payload)
    outcome = run(c)
    assert outcome.verdict is Verdict.FAILED
    assert outcome.reason == "unconfirmed"
    c.http.request.assert_called_once()


def test_not_open_state_is_no_effect():
    c = ctx(summary_error=TaskError("签到功能未开启", payload={"code": 1, "msg": "签到功能未开启"}))
    outcome = run(c)
    assert outcome.verdict is Verdict.NO_EFFECT
    assert outcome.reason == "not_open"
    c.http.request.assert_not_called()


@pytest.mark.parametrize("value,expected", [(True, True), ("true", True), (1, True), ("false", False), (False, False), ("unknown", None)])
def test_flag_only_accepts_real_booleans(value, expected):
    assert tarkcloud._flag(value) is expected


def test_render_hook_is_synchronous_and_keeps_outcome_display():
    """引擎同步调用 render()：返回协程会被丢弃，展示就静默消失。"""
    from core.outcome import DisplaySpec, success

    outcome = success("签到成功。", data={"bonusBalance": 2}).with_display(DisplaySpec(text="¥9.00"))
    spec = tarkcloud.render(outcome)
    assert isinstance(spec, DisplaySpec)
    assert spec.text == "¥9.00"


@pytest.fixture
def password_sign_in(monkeypatch, tmp_path):
    def execute(username, login_payload):
        password = "synthetic-password"
        spec = parse_account({
            "id": "tarkcloud",
            "base_url": "https://tarkcloud.invalid",
            "template": "tarkcloud",
            "login": {"method": "password", "args": {"username": username, "password": password}},
            "tasks": [{"id": "daily", "method": "http_api"}],
            "network": {"proxy_mode": "direct"},
            "policy": {"allow_browser": False},
        })
        replies = {
            ("POST", tarkcloud.LOGIN_PATH): login_payload,
            ("GET", tarkcloud.SUMMARY_PATH): {"code": 0, "data": {"todaySignIn": False}},
            ("POST", tarkcloud.SUBMIT_PATH): {"code": 0, "data": {"point": 10}},
        }
        calls = []

        def exchange(client, url, *, method, headers, body, timeout):
            route = (method, urlsplit(url).path)
            calls.append((route, json.loads(body) if body is not None else None, headers, client.config.log_body))
            reply = replies[route]
            if isinstance(reply, TaskError):
                raise reply
            return json.dumps(reply), {}

        monkeypatch.setattr(HttpClient, "_exchange", exchange)
        overlay = Overlay(path=tmp_path / "overlay.json").load()
        result = asyncio.run(engine.run_account(spec, overlay=overlay, structured=False))
        return result.records[0].outcome, calls

    return execute


@pytest.mark.parametrize("username,kind,field", [
    (" 13800000000 ", 1, "mobile"),
    ("test@example.invalid", 2, "mail"),
])
def test_password_login_supplies_token_to_daily_checkin(password_sign_in, capsys, username, kind, field):
    token = "synthetic-tark-token"
    outcome, calls = password_sign_in(username, {"code": 0, "data": {"accessToken": token}})
    assert outcome.verdict is Verdict.SUCCESS
    assert dict(outcome.display.extras) == {"积分": "10"}
    assert [call[0] for call in calls] == [
        ("POST", tarkcloud.LOGIN_PATH), ("GET", tarkcloud.SUMMARY_PATH), ("POST", tarkcloud.SUBMIT_PATH),
    ]
    _, body, headers, log_body = calls[0]
    assert body == {"loginType": kind, field: username.strip(), "password": "synthetic-password"}
    assert "Authorization" not in headers and not log_body
    assert calls[2][1] is None
    assert calls[2][2]["Content-Type"] == "application/json"
    for _, _, request_headers, _ in calls:
        assert request_headers["tenant-id"] == "1"
    for _, _, request_headers, _ in calls[1:]:
        assert request_headers["Authorization"] == f"Bearer {token}"
    captured = capsys.readouterr()
    assert token not in captured.out + captured.err


@pytest.mark.parametrize("reply,reason", [
    ({"code": 401, "msg": "synthetic-password", "data": {"accessToken": "never-used"}}, "need_login"),
    ({"code": 2, "msg": "请先完成验证码"}, "need_verification"),
    ({"code": 0, "data": {}}, "authentication_unknown"),
    ({"data": {"accessToken": "never-used"}}, "authentication_unknown"),
    (TaskError("reflected synthetic-password", reason="network_error"), "network_error"),
])
def test_rejected_password_login_stops_before_checkin(password_sign_in, capsys, reply, reason):
    outcome, calls = password_sign_in("13800000000", reply)
    assert outcome.verdict is Verdict.FAILED
    assert outcome.reason == reason
    assert [call[0] for call in calls] == [("POST", tarkcloud.LOGIN_PATH)]
    captured = capsys.readouterr()
    assert "synthetic-password" not in str(outcome.to_payload()) + captured.out + captured.err


def test_missing_username_stops_before_login(password_sign_in):
    outcome, calls = password_sign_in("", {})
    assert outcome.reason == "need_config"
    assert not calls

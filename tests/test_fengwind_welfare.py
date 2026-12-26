"""Fengwind 福利站 Turnstile 签到回归：全部使用合成响应，绝不请求真实站点。"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from core.errors import TaskError, VerificationRequired
from core.outcome import Verdict, success
from scripts.tasks import fengwind_welfare as fw


def _ctx(*, request=None, headers=None):
    return SimpleNamespace(
        log=Mock(),
        http=SimpleNamespace(
            headers={"Authorization": "Bearer synthetic-token"} if headers is None else headers,
            request=Mock(side_effect=request) if callable(request) else Mock(return_value=request),
        ),
        account=SimpleNamespace(base_url="https://welfare.invalid"),
    )


def test_turnstile_required_error_detection():
    assert fw._is_turnstile_required_error(
        TaskError("turnstile verification required", status=400, payload={"code": 400, "message": "turnstile verification required"})
    )
    assert fw._is_turnstile_required_error(
        TaskError("Check-in failed", payload={"message": "请完成 Turnstile 验证"})
    )
    assert not fw._is_turnstile_required_error(TaskError("请先登录", status=401))


def test_request_sends_turnstile_header():
    calls = []

    def request(method, path, **kwargs):
        calls.append((method, path, kwargs))
        return {"code": 0, "data": {}}

    ctx = _ctx(request=request)
    fw._request(ctx, "POST", fw.CHECKIN_PATH, {}, turnstile_token="synthetic-ts-token")
    method, path, kwargs = calls[0]
    assert (method, path) == ("POST", f"{fw.API_PREFIX}{fw.CHECKIN_PATH}")
    assert kwargs["headers"][fw.TURNSTILE_HEADER] == "synthetic-ts-token"
    assert kwargs["json_body"] == {}


def test_http_checkin_turnstile_error_raises_verification_required():
    status = {"code": 0, "data": {
        "enabled": True, "checked_in_today": False, "can_check_in": True,
        "biz_date": "2026-12-26", "amount_floor": 3, "amount_cap": 15,
    }}
    calls = []

    def request(method, path, **kwargs):
        calls.append((method, path))
        if method == "GET":
            return status
        if method == "POST":
            raise TaskError(
                "turnstile verification required", status=400,
                payload={"code": 400, "message": "turnstile verification required"},
            )
        raise AssertionError("unexpected")

    ctx = _ctx(request=request)
    with pytest.raises(VerificationRequired):
        fw.http_checkin(ctx)
    assert ("POST", f"{fw.API_PREFIX}{fw.CHECKIN_PATH}") in calls
    assert calls.count(("POST", f"{fw.API_PREFIX}{fw.CHECKIN_PATH}")) == 1


def test_run_uses_browser_turnstile_when_http_checkin_requires_it(monkeypatch):
    expected = success("签到成功，获得 $4.00。", data={"completion_signal": "welfare_checkin_response"})
    first = Mock(side_effect=VerificationRequired("Fengwind 福利站签到需要 Turnstile 验证"))
    monkeypatch.setattr(fw, "http_checkin", first)
    solver = AsyncMock(return_value=expected)
    monkeypatch.setattr(fw, "_turnstile_checkin", solver)
    ctx = _ctx()
    result = asyncio.run(fw.run(ctx))
    assert result.verdict is Verdict.SUCCESS
    solver.assert_awaited_once_with(ctx)
    first.assert_called_once_with(ctx)


def test_turnstile_checkin_posts_header_on_retry(monkeypatch):
    settings = {"sitekey": "pk_live_test", "script_url": "https://captcha.invalid/turnstile/v0/api.js"}
    monkeypatch.setattr(fw, "_turnstile_settings", lambda ctx, token="": settings)
    monkeypatch.setattr(fw, "_turnstile_cdata", lambda ctx, token="": "5023")
    token_from_page = AsyncMock(return_value="synthetic-ts-token")
    monkeypatch.setattr(fw, "_turnstile_token_from_page", token_from_page)
    expected = success("签到成功。", data={"completion_signal": "welfare_checkin_response"})
    posted = {}
    retry = Mock(return_value=expected)

    def http_checkin(ctx, *, token="", turnstile_token=""):
        posted["token"] = token
        posted["turnstile_token"] = turnstile_token
        return retry(ctx, token=token, turnstile_token=turnstile_token)

    monkeypatch.setattr(fw, "http_checkin", http_checkin)
    page = SimpleNamespace(url="https://welfare.invalid/")
    ctx = _ctx()
    result = asyncio.run(fw._turnstile_checkin(ctx, page=page))
    assert result is expected
    assert posted == {"token": "", "turnstile_token": "synthetic-ts-token"}
    token_from_page.assert_awaited_once_with(page, settings, cdata="5023")


def test_turnstile_settings_requires_complete_config(monkeypatch):
    monkeypatch.setattr(fw, "_optional_request", lambda ctx, method, path, *, token="": {"code": 0, "data": {"turnstile_enabled": True}})
    ctx = _ctx()
    with pytest.raises(VerificationRequired):
        fw._turnstile_settings(ctx)

"""ChatFlowsAI 独立签到协议：合成响应，绝不访问真实站点。"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest

from config import paths
from config.overlay import Overlay
from config.schema import parse_account, parse_document
from core.errors import LoginRequired, TaskError, TransientError
from core.outcome import Verdict
from net.http import HttpClient, _http_error
from runtime import engine
from scripts.tasks import chatflowsai as site
from templates import registry
from templates.builtin import sub2api


def state(can_checkin=True, balance=0):
    return {"code": 0, "data": {
        "can_checkin": can_checkin, "balance": balance,
        "period_key": "test-period", "next_reset_at": "2026-12-27T12:00:00+08:00",
    }}


def ctx(*, before=None, after=None, action=None, error=None):
    return SimpleNamespace(
        http=SimpleNamespace(
            get=Mock(side_effect=[state() if before is None else before, state(False) if after is None else after]),
            request=Mock(side_effect=error, return_value={"code": 0, "data": {"amount": 20}} if action is None else action),
        ),
        log=Mock(),
    )


def run(context):
    return asyncio.run(site.run(context))


def test_already_done_follows_server_period_and_keeps_zero_balance():
    context = ctx(before=state(False))
    outcome = run(context)
    assert outcome.verdict is Verdict.ALREADY_DONE
    assert outcome.data["period_key"] == "test-period"
    assert outcome.data["next_reset_at"] == "2026-12-27T12:00:00+08:00"
    assert outcome.display.text == "$0.0000"
    assert "quota_awarded" not in outcome.data
    context.http.request.assert_not_called()


@pytest.mark.parametrize("payload", [
    {}, {"code": 0}, {"code": 0, "data": None}, {"code": 0, "data": {}},
    {"code": False, "data": {"can_checkin": True}}, {"code": 0.5, "data": {"can_checkin": True}},
    {"code": 1, "data": {"can_checkin": True}}, state("false"), state("unknown"), state(1),
])
def test_invalid_status_never_posts(payload):
    context = ctx(before=payload)
    assert run(context).verdict is Verdict.FAILED
    context.http.request.assert_not_called()


def test_rejected_auth_is_not_reclassified_or_submitted():
    context = ctx(before=LoginRequired("请先登录", status=401))
    assert run(context).reason == "need_login"
    context.http.request.assert_not_called()


@pytest.mark.parametrize("reward", [3, "3.5"])
def test_success_uses_response_reward_and_readback_balance(reward):
    context = ctx(before=state(True, 100), after=state(False, 0), action={"code": 0, "data": {"amount": reward}})
    outcome = run(context)
    assert outcome.verdict is Verdict.SUCCESS
    assert outcome.data["quota_awarded"] == float(reward)
    assert outcome.data["current_quota"] == 0
    context.http.request.assert_called_once_with(
        "POST", site.SUBMIT_PATH, headers={"Content-Type": "application/json"}, retry_non_idempotent=False,
    )
    assert all(call.args == (site.STATUS_PATH,) for call in context.http.get.call_args_list)


@pytest.mark.parametrize("after,verdict", [(state(False), Verdict.ALREADY_DONE), (state(True), Verdict.FAILED)])
@pytest.mark.parametrize("error,action", [
    (TaskError("本轮已签到", status=409), None),
    (None, {"code": 409, "message": "本轮已签到"}),
])
def test_duplicate_requires_readback_and_never_retries(after, verdict, error, action):
    context = ctx(after=after, action=action, error=error)
    outcome = run(context)
    assert outcome.verdict is verdict
    assert "quota_awarded" not in outcome.data
    context.http.request.assert_called_once()


def test_business_rejection_cannot_be_overridden_by_reward_or_balance():
    context = ctx(action={"code": 9, "message": "synthetic-secret", "data": {"amount": 20, "balance": 100}})
    outcome = run(context)
    assert outcome.verdict is Verdict.FAILED
    assert "synthetic-secret" not in str(outcome.to_payload())
    assert context.http.get.call_count == 1


@pytest.mark.parametrize("reward", [None, 0, True, -3, "nan", "inf", "unknown"])
def test_invalid_reward_without_readback_never_reports_success(reward):
    context = ctx(action={"code": 0, "data": {"amount": reward}}, after=TransientError("offline"))
    assert run(context).reason == "unconfirmed"


def test_status_still_available_after_post_blocks_success_even_with_reward():
    outcome = run(ctx(after=state(True)))
    assert outcome.verdict is Verdict.FAILED
    assert outcome.reason == "unconfirmed"


def test_readback_can_confirm_empty_reward_without_inventing_amount():
    outcome = run(ctx(action={"code": 0, "data": {}}))
    assert outcome.verdict is Verdict.SUCCESS
    assert "quota_awarded" not in outcome.data


@pytest.mark.parametrize("after,verdict", [(state(False), Verdict.ALREADY_DONE), (state(True), Verdict.FAILED)])
def test_uncertain_post_is_read_back_not_retried(after, verdict):
    context = ctx(after=after, error=TransientError("offline"))
    assert run(context).verdict is verdict
    context.http.request.assert_called_once()


def test_render_formats_mapping_data_and_separates_reward_from_balance():
    template = registry.get("scripts/tasks/chatflowsai.py")
    already = template.hook("render")(run(ctx(before=state(False, balance=0))))
    assert (already.text, already.text_label, already.extras) == ("$0.0000", "额度", ())
    success_display = template.hook("render")(run(ctx(before=state(True, 100), after=state(False, 0))))
    assert success_display.text == "$0.0000"
    assert dict(success_display.extras) == {"获得": "$20.00"}
    negative = template.hook("render")(run(ctx(before=state(False, balance=-0.0240342))))
    assert negative.text == "-$0.02"


def test_template_reuses_sub2api_login_refresh_and_overrides_all_run_hooks():
    template = registry.get("scripts/tasks/chatflowsai.py")
    assert template.manifest.login_order() == sub2api.MANIFEST.login_order()
    assert template.manifest.endpoints["refresh"] == "/api/v1/auth/refresh"
    assert template.manifest.endpoints["user"] == "/api/v1/auth/me"
    assert template.hook("render") is not sub2api.render
    assert template.hook("run_http") is template.hook("run")
    assert template.hook("run_browser") is template.hook("run")
    assert template.manifest.task_option("http_api").owns == frozenset({"detect", "confirm", "execute"})


def test_example_account_config_uses_chatflowsai_template():
    raw = json.loads((Path(__file__).resolve().parents[1] / "ACCOUNTS.example.json").read_text(encoding="utf-8-sig"))
    document = parse_document(raw)
    account = document.account("example-chatflowsai")
    assert account is not None and account.enabled is False
    assert account.template == "scripts/tasks/chatflowsai.py"
    assert tuple(account.flow["login"]) == ("access_token", "refresh")
    assert account.network.referer_path == "/checkin/"
    assert account.policy.allow_browser is False


def _jwt(exp):
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).decode().rstrip("=")
    body = base64.urlsafe_b64encode(json.dumps({"exp": exp, "user_id": 7}).encode()).decode().rstrip("=")
    return f"{header}.{body}.synthetic"


def _engine_spec(**overrides):
    raw = {
        "id": "chatflowsai-test", "name": "ChatFlowsAI Test",
        "base_url": "https://ai.chatflowsai.invalid",
        "template": "scripts/tasks/chatflowsai.py", "enabled": True,
        "flow": {"login": ["access_token", "refresh"]},
        "credentials": {"access_token": _jwt(time.time() + 3600), "refresh_token": "synthetic-rt"},
        "network": {"referer_path": "/checkin/", "proxy_mode": "direct"},
        "policy": {"allow_browser": False},
        "tasks": [{"id": "daily", "method": "http_api"}],
    }
    raw.update(overrides)
    return parse_account(raw)


def _install_fake_http(monkeypatch, handler):
    calls = []

    def exchange(client, url, *, method, headers, body, timeout):
        route = (method, urlsplit(url).path)
        calls.append((route, headers.get("Authorization", ""), body))
        reply = handler(route, headers.get("Authorization", ""))
        if isinstance(reply, tuple):
            status, payload = reply
            if status >= 400:
                raise _http_error(status, json.dumps(payload), retry_statuses=frozenset({429, 500, 502, 503, 504}))
            return json.dumps(payload), {}
        if isinstance(reply, TaskError):
            raise reply
        return json.dumps(reply), {}

    monkeypatch.setattr(HttpClient, "_exchange", exchange)
    return calls


def test_engine_end_to_end_uses_only_custom_checkin_routes(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "OVERLAY_PATH", tmp_path / "overlay.json")
    seen = {"posted": False}
    spec = _engine_spec()
    expected_auth = f"Bearer {spec.credentials.access_token}"

    def handler(route, auth):
        assert auth == expected_auth
        if route == ("GET", "/api/checkin/status"):
            return state(can_checkin=not seen["posted"], balance=25 if seen["posted"] else 5)
        if route == ("POST", "/api/checkin"):
            seen["posted"] = True
            return {"code": 0, "data": {"amount": 20}}
        raise AssertionError(f"unexpected route {route}")

    calls = _install_fake_http(monkeypatch, handler)
    overlay = Overlay(path=tmp_path / "overlay.json").load()
    result = asyncio.run(engine.run_account(spec, overlay=overlay, structured=False))
    outcome = result.records[0].outcome
    assert outcome.verdict is Verdict.SUCCESS
    assert outcome.data["quota_awarded"] == 20
    assert outcome.data["current_quota"] == 25
    assert outcome.display.text == "$25.00"
    assert dict(outcome.display.extras) == {"获得": "$20.00"}
    assert [route for route, _, _ in calls] == [
        ("GET", "/api/checkin/status"), ("POST", "/api/checkin"), ("GET", "/api/checkin/status"),
    ]


def test_engine_expired_at_is_renewed_by_sub2api_refresh(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "OVERLAY_PATH", tmp_path / "overlay.json")
    expired = _jwt(time.time() - 60)
    fresh = _jwt(time.time() + 7200)
    seen = {"posted": False}

    def handler(route, auth):
        if route == ("POST", "/api/v1/auth/refresh"):
            return {"code": 0, "data": {"access_token": fresh, "refresh_token": "rotated-rt"}}
        assert route in {("GET", "/api/checkin/status"), ("POST", "/api/checkin")}
        if auth != f"Bearer {fresh}":
            return (401, {"code": 401, "message": "token expired"})
        if route[0] == "POST":
            seen["posted"] = True
            return {"code": 0, "data": {"amount": 20}}
        return state(can_checkin=not seen["posted"], balance=20)

    calls = _install_fake_http(monkeypatch, handler)
    overlay = Overlay(path=tmp_path / "overlay.json").load()
    spec = _engine_spec(credentials={"access_token": expired, "refresh_token": "synthetic-rt"})
    result = asyncio.run(engine.run_account(spec, overlay=overlay, structured=False))
    outcome = result.records[0].outcome
    assert outcome.verdict is Verdict.SUCCESS, (outcome.reason, outcome.message, [c[0] for c in calls])
    routes = [route for route, _, _ in calls]
    assert ("POST", "/api/v1/auth/refresh") in routes
    assert ("POST", "/api/checkin") in routes
    assert not any(path.startswith("/api/v1/check") or path.startswith("/api/v1/play") for _, path in routes)
    refresh_call = next(c for c in calls if c[0] == ("POST", "/api/v1/auth/refresh"))
    assert json.loads(refresh_call[2]) == {"refresh_token": "synthetic-rt"}

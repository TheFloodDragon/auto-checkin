"""NewAPI 真实登录页 Turnstile 优先求解的合成测试（不访问真实站点）。"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from solvers.registry import SolveResult
from templates.builtin import newapi_verify as verify


class _Lease:
    def __init__(self, page):
        self.page = page
        self.goto = AsyncMock()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def new_page(self, **kwargs):
        return self.page


def _browser(page):
    browser = Mock()
    browser.lease.return_value = _Lease(page)
    return browser


def test_login_page_path_returns_none_without_browser():
    ctx = SimpleNamespace(log=Mock())
    assert asyncio.run(verify._turnstile_from_login_page(ctx)) is None


def test_login_page_path_solves_real_widget_and_submits(monkeypatch):
    page = SimpleNamespace(
        url="https://api.example.invalid/sign-in",
        frames=[SimpleNamespace(url="https://challenges.cloudflare.com/turnstile/v0/api.html")],
    )
    browser = _browser(page)
    solved = SolveResult.solved("page-token")
    calls = []

    class Ctx:
        browser_service = browser
        log = staticmethod(lambda *_a, **_k: None)

        def __init__(self):
            self.http = SimpleNamespace(request=Mock(return_value={"success": True, "data": {"quota_awarded": 1000}}))

        async def solve(self, solver_id, /, **kwargs):
            calls.append((solver_id, kwargs))
            return solved

    ctx = Ctx()
    data = asyncio.run(verify._turnstile_checkin(ctx, {"turnstile_check": True, "turnstile_site_key": "site-key"}))
    assert calls and calls[0][0] == "turnstile" and calls[0][1]["page"] is page
    assert data == {"quota_awarded": 1000, "verification_mode": "turnstile", "solver": "turnstile_page"}
    ctx.http.request.assert_called_once_with(
        "POST", "/api/user/checkin?turnstile=page-token", json_body={}, retry_non_idempotent=True,
    )


def test_login_page_path_missing_widget_falls_back_to_inject(monkeypatch):
    monkeypatch.setattr(verify, "LOGIN_TURNSTILE_WAIT_SECONDS", 0.05)
    page = SimpleNamespace(url="https://api.example.invalid/sign-in", frames=[])
    browser = _browser(page)
    results = {"turnstile": SolveResult.failure("not_found", "no widget"), "turnstile:inject": SolveResult.solved("inject-token")}
    calls = []

    class Ctx:
        browser_service = browser
        log = staticmethod(lambda *_a, **_k: None)

        def __init__(self):
            self.http = SimpleNamespace(request=Mock(return_value={"success": True, "data": {}}))

        async def solve(self, solver_id, /, **kwargs):
            calls.append((solver_id, kwargs))
            return results[solver_id]

    data = asyncio.run(verify._turnstile_checkin(Ctx(), {"turnstile_check": True, "turnstile_site_key": "site-key"}))
    assert [sid for sid, _ in calls] == ["turnstile:inject"]
    assert data["verification_mode"] == "turnstile"
    assert data.get("solver") != "turnstile_page"

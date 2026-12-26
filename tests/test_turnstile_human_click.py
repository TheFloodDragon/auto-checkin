"""Turnstile 拟人按压：真实 Playwright Mouse 才走 down/hold/up，替身仍走 click。"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from browser import turnstile as ts


class _RealMouse:
    def __init__(self):
        self.events = []

    async def move(self, x, y, **kwargs):
        self.events.append(("move", x, y))

    async def down(self):
        self.events.append(("down",))

    async def up(self):
        self.events.append(("up",))

    async def click(self, x, y):
        self.events.append(("click", x, y))


# 模拟真实 Playwright Mouse 的模块名，触发分步按压分支。
_RealMouse.__module__ = "playwright.async_api._generated"


class _FakeMouse:
    def __init__(self):
        self.clicks = []

    async def click(self, x, y):
        self.clicks.append((x, y))


def test_human_click_uses_down_and_up_for_playwright_mouse(monkeypatch):
    monkeypatch.setattr(ts, "_remaining", lambda *_a, **_k: 5.0)
    mouse = _RealMouse()
    page = SimpleNamespace(mouse=mouse)
    data = {}
    asyncio.run(ts._human_click(page, 12.0, 34.0, data=data))
    kinds = [event[0] for event in mouse.events]
    assert kinds == ["move", "down", "up"]
    assert mouse.events[0] == ("move", 12.0, 34.0)


def test_human_click_keeps_single_click_for_test_double(monkeypatch):
    monkeypatch.setattr(ts, "_remaining", lambda *_a, **_k: 5.0)
    mouse = _FakeMouse()
    page = SimpleNamespace(mouse=mouse)
    asyncio.run(ts._human_click(page, 12.0, 34.0, data={}))
    assert mouse.clicks == [(12.0, 34.0)]

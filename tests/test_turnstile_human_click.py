"""Turnstile 拟人输入：真实 Playwright Mouse 走曲线移动/按住，替身保持旧路径。"""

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


# 模拟真实 Playwright Mouse 的模块名，触发拟人路径。
_RealMouse.__module__ = "playwright.async_api._generated"


class _FakeMouse:
    def __init__(self):
        self.moves = []
        self.clicks = []

    async def move(self, x, y, steps=1):
        self.moves.append((x, y, steps))

    async def click(self, x, y):
        self.clicks.append((x, y))


def test_human_move_uses_curved_timed_path_for_playwright_mouse(monkeypatch):
    monkeypatch.setattr(ts, "_remaining", lambda *_a, **_k: 5.0)
    mouse = _RealMouse()
    page = SimpleNamespace(mouse=mouse)
    asyncio.run(ts._human_move(page, 120.0, 240.0, data={}))
    moves = [event for event in mouse.events if event[0] == "move"]
    assert len(moves) > 8
    assert moves[-1] == ("move", 120.0, 240.0)
    assert page._ck_mouse_x == 120.0 and page._ck_mouse_y == 240.0


def test_human_click_uses_down_and_up_for_playwright_mouse(monkeypatch):
    monkeypatch.setattr(ts, "_remaining", lambda *_a, **_k: 5.0)
    mouse = _RealMouse()
    page = SimpleNamespace(mouse=mouse)
    asyncio.run(ts._human_click(page, 12.0, 34.0, data={}))
    assert [event[0] for event in mouse.events] == ["down", "up"]


def test_human_move_and_click_keep_single_calls_for_test_double(monkeypatch):
    monkeypatch.setattr(ts, "_remaining", lambda *_a, **_k: 5.0)
    mouse = _FakeMouse()
    page = SimpleNamespace(mouse=mouse, context=None)
    asyncio.run(ts._human_move(page, 12.0, 34.0, data={}))
    asyncio.run(ts._human_click(page, 12.0, 34.0, data={}))
    assert mouse.moves == [(12.0, 34.0, 1)]
    assert mouse.clicks == [(12.0, 34.0)]

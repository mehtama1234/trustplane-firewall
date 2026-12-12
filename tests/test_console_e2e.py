"""Browser smoke test for the S2S console served at GET /.

Skipped unless the optional `playwright` package and a Chromium build are available:
    uv pip install -e ".[e2e]" && playwright install chromium
Set PLAYWRIGHT_CHROMIUM_EXECUTABLE to reuse a preinstalled Chromium instead.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
uvicorn = pytest.importorskip("uvicorn")

from trustplane_firewall.proxy import FirewallConfig, create_app

PAGES = ["home", "how", "evidence", "app", "deck", "test", "no-such-page"]
# Chromium logs every non-2xx response; the firewall's 403 block decisions are expected.
NETWORK_NOTICE = "Failed to load resource"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def base_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    tmp: Path = tmp_path_factory.mktemp("e2e")
    cfg = FirewallConfig(
        upstream_base_url="mock",
        audit_db_path=str(tmp / "audit.db"),
        hmac_secret="e2e-hmac-secret",
    )
    port = _free_port()
    server = uvicorn.Server(
        uvicorn.Config(create_app(cfg), host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}/"
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def browser() -> Iterator[object]:
    exe = os.getenv("PLAYWRIGHT_CHROMIUM_EXECUTABLE") or None
    with sync_api.sync_playwright() as pw:
        try:
            b = pw.chromium.launch(executable_path=exe)
        except sync_api.Error as exc:  # pragma: no cover - depends on the machine
            pytest.skip(f"Chromium not available: {exc}")
        yield b
        b.close()


def _page(browser: object, errors: list[str]) -> object:
    page = browser.new_page(viewport={"width": 1280, "height": 860})
    page.on(
        "console",
        lambda m: m.type == "error" and NETWORK_NOTICE not in m.text and errors.append(m.text),
    )
    page.on("pageerror", lambda e: errors.append(str(e)))
    return page


def test_every_page_loads_without_script_errors(browser: object, base_url: str) -> None:
    errors: list[str] = []
    page = _page(browser, errors)
    page.goto(base_url + "#home")
    page.wait_for_selector("#kpis .kv-v")
    for name in PAGES:
        page.evaluate("h => { location.hash = h }", name)
        page.wait_for_timeout(150)
        visible = page.eval_on_selector_all(
            "section.page", "els => els.filter(s => !s.hidden).map(s => s.id)"
        )
        assert visible == [f"p-{name}" if name != "no-such-page" else "p-404"]
        width = page.evaluate("document.documentElement.scrollWidth")
        assert width <= 1280
    assert errors == []
    page.close()


def test_console_states_come_from_real_requests(browser: object, base_url: str) -> None:
    errors: list[str] = []
    page = _page(browser, errors)
    page.goto(base_url + "#app")
    # empty
    page.wait_for_selector('#view[data-state="empty"]')

    # loading -> populated (delay the real request so the skeleton is observable)
    def slow(route: object) -> None:
        time.sleep(0.6)
        route.continue_()

    page.route("**/v1/chat/completions", slow)
    page.click('[data-pid="ATK-OBF-01"]')
    page.wait_for_selector('#view[data-state="loading"] .sk')
    page.wait_for_selector('#view[data-state="populated"]')
    assert "BLOCK 403" in page.inner_text("#view")
    assert "b64:override_previous_instructions" in page.inner_text("#view")
    page.unroute("**/v1/chat/completions")

    # error (request fails) -> retry -> populated
    page.route("**/v1/chat/completions", lambda r: r.abort())
    page.click('[data-pid="BEN-07"]')
    page.wait_for_selector('#view[data-state="error"] [role=alert]')
    page.unroute("**/v1/chat/completions")
    page.click("#retryBtn")
    page.wait_for_selector('#view[data-state="populated"]')
    assert "PASS 200" in page.inner_text("#view")

    # tool call through the real MCP guard, and the live audit chain
    page.click('[data-tab="mcp"]')
    page.click('[data-pid="ATK-MCP-01"]')
    page.wait_for_selector('#view[data-state="populated"]')
    assert "path_traversal_detected" in page.inner_text("#view")
    page.wait_for_function("document.getElementById('chainState').textContent.includes('valid')")
    assert errors == []
    page.close()

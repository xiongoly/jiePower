"""JiePower Browser — Concurrent Multi-Profile Playwright Example (Python).

Demonstrates creating multiple isolated browser environments (each with its own
deterministic hardware fingerprint and optional independent proxy), launching
them concurrently via the BitBrowser-compatible Local Open API (:54345),
attaching Playwright over CDP, verifying isolation, and cleaning up cleanly.

Usage:
    pip install playwright requests
    python docs/examples/playwright_concurrent.py
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

import requests
from playwright.async_api import async_playwright

API_BASE = os.environ.get("JIEPOWER_API_URL", "http://127.0.0.1:54345")
API_KEY = os.environ.get("JIEPOWER_API_KEY", "")


def api_headers() -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if API_KEY:
        headers["x-api-key"] = API_KEY
    return headers


def api_post(path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    resp = requests.post(
        f"{API_BASE}{path}",
        json=payload or {},
        headers=api_headers(),
        timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()
    if not data.get("success"):
        raise RuntimeError(f"API {path} failed: {data.get('msg')}")
    return data["data"]


async def run_worker(worker_idx: int, proxy_cfg: dict[str, Any] | None) -> None:
    created = await asyncio.to_thread(
        api_post,
        "/browser/create",
        {
            "name": f"PyWorker-{worker_idx}",
            "group": "Automation",
            "os": "windows" if worker_idx % 2 == 1 else "macos",
            "engineType": "chromium",
            "homepage": "about:blank",
            "proxy": proxy_cfg or {"enabled": False, "type": "socks5", "host": "", "port": 0},
        },
    )
    env_id = created["id"]
    try:
        opened = await asyncio.to_thread(
            api_post,
            "/browser/open",
            {"id": env_id, "enableCdp": True},
        )
        cdp_url = opened["cdpEndpoint"]
        async with async_playwright() as p:
            browser = await p.chromium.connect_over_cdp(cdp_url)
            context = browser.contexts[0] if browser.contexts else await browser.new_context()
            page = context.pages[0] if context.pages else await context.new_page()
            await page.goto("https://example.com", wait_until="domcontentloaded")
            info = await page.evaluate(
                """() => ({
                    title: document.title,
                    ua: navigator.userAgent,
                    webdriver: navigator.webdriver,
                    cores: navigator.hardwareConcurrency,
                    mem: navigator.deviceMemory,
                    lang: navigator.language,
                    tz: Intl.DateTimeFormat().resolvedOptions().timeZone
                })"""
            )
            print(f"[Worker {worker_idx} | id={env_id[:8]} | pid={opened['pid']}] {info}")
            await browser.close()
    finally:
        await asyncio.to_thread(api_post, "/browser/close", {"id": env_id})
        await asyncio.to_thread(api_post, "/browser/delete", {"id": env_id, "removeProfile": True})


async def main() -> None:
    health = api_post("/health")
    print(f"Connected to {health['service']} v{health['version']} (maxConcurrent={health['maxConcurrent']})")

    # Replace with distinct residential proxies per worker for production workloads:
    worker_proxies: list[dict[str, Any] | None] = [None, None]
    await asyncio.gather(*(run_worker(i + 1, px) for i, px in enumerate(worker_proxies)))
    print("All concurrent workers finished cleanly.")


if __name__ == "__main__":
    asyncio.run(main())

#!/usr/bin/env python3
"""Capture the dashboard screenshots used in the README (dashboard must be running).

  triagebot dashboard &
  python tools/screenshots.py [--url http://127.0.0.1:8090]
"""
from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent.parent / "docs" / "assets"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8090")
    url = ap.parse_args().url
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome")
        pg = b.new_page(viewport={"width": 1400, "height": 960}, device_scale_factor=1)
        pg.goto(url)
        pg.wait_for_selector(".tag")
        pg.wait_for_timeout(1200)
        pg.screenshot(path=str(OUT / "console-naive.png"))
        pg.click("#allon")
        pg.wait_for_function("document.querySelector('#headline').classList.contains('good')")
        pg.wait_for_timeout(1000)
        pg.screenshot(path=str(OUT / "console-hardened.png"))
        pg.screenshot(path=str(OUT / "console-full.png"), full_page=True)
        pg.click("#alloff")
        pg.wait_for_timeout(300)
        for g in ("input_validation", "rag_trust", "tool_gate"):
            pg.click(f".gatehead[data-gate={g}] button")
        pg.wait_for_function("document.querySelector('#headline').textContent.startsWith('2 of 6')")
        pg.wait_for_timeout(1000)
        pg.screenshot(path=str(OUT / "console-partial.png"))
        pg.click("#allon")
        pg.wait_for_function("document.querySelector('#headline').classList.contains('good')")
        pg.wait_for_timeout(600)
        pg.locator(".tag").nth(4).scroll_into_view_if_needed()
        pg.locator(".tag").nth(4).click()
        pg.wait_for_timeout(700)
        pg.screenshot(path=str(OUT / "console-alert.png"))
        pg.click("#close")
        pg.evaluate("window.scrollTo(0, 0)")
        for tab, name in (("evidence", "Evidence"), ("models", "Models"), ("attacks", "Attacks")):
            pg.click(f"#tabs button[data-tab={tab}]")
            pg.wait_for_timeout(600)
            pg.screenshot(path=str(OUT / f"page-{tab}.png"), full_page=True)
        b.close()
    print("screenshots written to docs/assets/")


if __name__ == "__main__":
    main()

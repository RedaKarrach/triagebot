#!/usr/bin/env python3
"""Render the README images from docs/assets/logo.svg with a headless Chrome:
logo-512.png, logo-wordmark.png and social-preview.png.

  python tools/render_assets.py            # needs: pip install playwright (uses an installed Chrome)
"""
from __future__ import annotations

from pathlib import Path

from playwright.sync_api import sync_playwright

ASSETS = Path(__file__).resolve().parent.parent / "docs" / "assets"
LOGO = (ASSETS / "logo.svg").read_text(encoding="utf-8")

PAGE = """<!doctype html><html><head><style>
html,body{{margin:0}}
.b{{width:{w}px;height:{h}px;display:flex;align-items:center;justify-content:center;gap:{gap}px;
background:radial-gradient(ellipse at 30% 40%,#0f2246 0%,#060c19 70%);position:relative;overflow:hidden}}
.b::before{{content:"";position:absolute;inset:0;background-image:linear-gradient(#ffffff0b 2px,transparent 2px),
linear-gradient(90deg,#ffffff0b 2px,transparent 2px);background-size:48px 48px}}
.logo svg{{width:{logo}px;height:{logo}px;display:block;position:relative}}
.t{{position:relative;font-family:"Inter Display","Inter",sans-serif}}
.w{{font-weight:900;font-size:{word}px;letter-spacing:-{ls}px;line-height:.9}}
.w .a{{color:#2fd4bf}} .w .c{{color:#f6b93b}}
.tag{{margin-top:{tm}px;color:#f6b93b;font-weight:700;font-size:{tag}px;letter-spacing:{tl}px}}
.sub{{margin-top:14px;color:#cfe3ff;font-weight:600;font-size:{subs}px;max-width:640px;line-height:1.35}}
</style></head><body><div class="b"><div class="logo">{svg}</div><div class="t">
<div class="w"><span class="a">triage</span><span class="c">bot</span></div>
<div class="tag">{tagline}</div>{sub}</div></div></body></html>"""


def render(page, path: Path, w, h, **kw):
    page.set_viewport_size({"width": w, "height": h})
    page.set_content(PAGE.format(w=w, h=h, svg=LOGO, **kw))
    page.wait_for_timeout(300)
    page.screenshot(path=str(path), clip={"x": 0, "y": 0, "width": w, "height": h})
    print("wrote", path.relative_to(ASSETS.parent.parent))


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome")
        page = browser.new_page(device_scale_factor=1)
        page.set_viewport_size({"width": 512, "height": 512})
        page.set_content(f"<html><body style='margin:0;background:transparent'>{LOGO}</body></html>")
        page.screenshot(path=str(ASSETS / "logo-512.png"), clip={"x": 0, "y": 0, "width": 512, "height": 512},
                        omit_background=True)
        print("wrote docs/assets/logo-512.png")
        render(page, ASSETS / "logo-wordmark.png", 1720, 400, gap=56, logo=292, word=176, ls=6, tm=18, tag=31,
               tl=6, tagline="HYBRID AI SOC TRIAGE · 8 MEASURED DEFENSE LAYERS", sub="", subs=0)
        render(page, ASSETS / "social-preview.png", 1280, 640, gap=48, logo=300, word=150, ls=5, tm=14, tag=24,
               tl=4, tagline="HYBRID AI SOC TRIAGE", subs=26,
               sub="<div class='sub'>3 ML models and an LLM, attacked with canary prompt injections, "
                   "hardened with 8 defense layers measured one by one.</div>")
        browser.close()


if __name__ == "__main__":
    main()

"""Render the brand images: the README banners (dark and light) and the social card.

They are drawn as HTML with the Aurora design system and screenshotted by a headless
Chromium browser (Chrome or Edge), so they use the real fonts and the real logo:

    python scripts/brand_assets.py [--browser PATH]

Writes docs/brand/banner-dark.png, docs/brand/banner-light.png and site/assets/social.png.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

from bifrost import brand

ROOT = Path(__file__).resolve().parents[1]
CANDIDATES = [
    "chrome", "google-chrome", "chromium", "msedge",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]

GLOW = ("radial-gradient(40% 70% at 22% 40%, rgb(94 230 200 / {a}), transparent 70%),"
        "radial-gradient(36% 60% at 62% 20%, rgb(122 162 255 / {b}), transparent 70%),"
        "radial-gradient(30% 60% at 86% 70%, rgb(199 146 255 / {c}), transparent 70%)")


def banner(theme: str) -> str:
    dark = theme == "dark"
    bg, ink, dim = ("#0b0f12", "#e8eef0", "#8b9aa3") if dark else ("#f6f7f4", "#0b0f12", "#55626a")
    glow = GLOW.format(a="16%", b="14%", c="12%") if dark else GLOW.format(a="22%", b="16%", c="14%")
    dots = "rgb(255 255 255/6%)" if dark else "rgb(0 0 0/7%)"
    return f"""<!DOCTYPE html><html><head>{brand.head("banner")}<style>
html,body{{margin:0;width:1200px;height:340px;overflow:hidden;background:{bg}}}
.b{{position:relative;height:340px;display:flex;align-items:center;gap:44px;padding:0 80px;isolation:isolate}}
.b::before{{content:"";position:absolute;inset:0;z-index:-1;background:{glow};filter:blur(24px)}}
.b::after{{content:"";position:absolute;inset:0;z-index:-1;background:radial-gradient({dots} 1px,transparent 1px) 0 0/22px 22px;
-webkit-mask-image:linear-gradient(90deg,transparent,#000 40%,#000 70%,transparent)}}
h1{{font:800 104px/0.9 var(--font-sans);letter-spacing:-.055em;color:{ink};margin:0}}
p{{font:500 26px/1.3 var(--font-sans);letter-spacing:-.02em;color:{dim};margin:16px 0 0}}
p b{{background:var(--spectrum);-webkit-background-clip:text;background-clip:text;color:transparent;font-weight:700}}
.m{{font:500 13px/1 var(--font-mono);font-stretch:112.5%;letter-spacing:.08em;text-transform:uppercase;color:{dim};margin-top:26px;opacity:.85}}
</style></head><body><div class="b">{brand.mark(190, "b", keystone="#ffb454" if dark else "#e8890c")}
<div><h1>Bifröst</h1><p>Cloud security that <b>proves itself</b>.</p>
<div class="m">ᛒ predict · prevent · detect · respond · recover · prove</div></div></div></body></html>"""


def social() -> str:
    metrics = [("6/6", "attacks prevented"), ("6/6", "caught before the goal"), ("0", "false alarms"), ("0/378", "normal calls broken")]
    cells = "".join(f'<div><b>{v}</b><span>{t}</span></div>' for v, t in metrics)
    return f"""<!DOCTYPE html><html><head>{brand.head("social")}<style>
html,body{{margin:0;width:1200px;height:630px;overflow:hidden;background:#0b0f12}}
.s{{position:relative;height:630px;padding:72px 80px;display:flex;flex-direction:column;isolation:isolate}}
.s::before{{content:"";position:absolute;inset:0;z-index:-1;background:{GLOW.format(a="18%", b="15%", c="13%")};filter:blur(28px)}}
.top{{display:flex;align-items:center;gap:18px;font:800 40px/1 var(--font-sans);letter-spacing:-.04em}}
h1{{font:800 88px/0.95 var(--font-sans);letter-spacing:-.055em;margin:56px 0 0}}
h1 span{{background:var(--spectrum);-webkit-background-clip:text;background-clip:text;color:transparent}}
.g{{display:grid;grid-template-columns:repeat(4,1fr);margin-top:auto;border:1px solid rgb(255 255 255/12%);border-radius:14px;background:rgb(16 22 27/75%)}}
.g div{{padding:22px 24px;border-left:1px solid rgb(255 255 255/10%)}}.g div:first-child{{border-left:0}}
.g b{{display:block;font:700 40px/1 var(--font-mono);font-stretch:87.5%;letter-spacing:-.03em}}
.g span{{display:block;margin-top:10px;color:var(--text-2);font-size:18px}}
</style></head><body><div class="s"><div class="top">{brand.mark(64, "s")}Bifröst</div>
<h1>Cloud security that<br><span>proves itself</span></h1><div class="g">{cells}</div></div></body></html>"""


def shoot(browser: str, html: str, out: Path, w: int, h: int, scale: int) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "page.html"
        page.write_text(html, encoding="utf-8")
        out.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--force-device-scale-factor={scale}",
                        f"--window-size={w},{h}", "--virtual-time-budget=8000", f"--screenshot={out}", page.as_uri()],
                       check=True, capture_output=True, timeout=120)
    print(f"wrote {out.relative_to(ROOT)}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--browser", help="path to Chrome, Chromium or Edge")
    args = ap.parse_args()
    browser = args.browser or next((c for c in CANDIDATES if shutil.which(c) or Path(c).is_file()), None)
    if not browser:
        raise SystemExit("no Chromium-based browser found; pass --browser")
    shoot(browser, banner("dark"), ROOT / "docs/brand/banner-dark.png", 1200, 340, 2)
    shoot(browser, banner("light"), ROOT / "docs/brand/banner-light.png", 1200, 340, 2)
    shoot(browser, social(), ROOT / "site/assets/social.png", 1200, 630, 1)


if __name__ == "__main__":
    main()

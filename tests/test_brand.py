"""The brand: one design system shared by the site and every report, and reports that stay single files."""

import json
import re
from pathlib import Path

from bifrost import brand, hlidskjalf

ROOT = Path(__file__).resolve().parents[1]


def _hex_contrast(a: str, b: str) -> float:
    def lum(h):
        c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_site_uses_the_same_design_system_as_the_reports():
    assert (ROOT / "site/assets/aurora.css").read_text(encoding="utf-8") == brand.css(), \
        "site/assets/aurora.css drifted: copy src/bifrost/static/aurora.css over it"


def test_text_and_status_colors_meet_wcag_aa_on_every_surface():
    tokens = dict(re.findall(r"--([\w-]+):\s*(#[0-9a-f]{6})", brand.css()))
    surfaces = [tokens[k] for k in ("night-1", "night-2", "night-3", "night-4")]
    for name in ("snow-1", "snow-2", "snow-3", "aurora-1", "crit", "high", "med", "low", "pass", "watch"):
        worst = min(_hex_contrast(tokens[name], s) for s in surfaces)
        assert worst >= 4.5, f"--{name} is {worst:.2f}:1 on a surface"


def test_every_character_has_a_unique_rune_and_the_site_loads_them_all():
    runes = list(brand.RUNES.values())
    assert len(runes) == len(set(runes))
    site = (ROOT / "site/index.html").read_text(encoding="utf-8")
    assert brand.FONTS.split("Noto+Sans+Runic&text=")[1].split("&")[0] in site, "the site's rune subset is stale"
    used = {ch for ch in site if 0x16A0 <= ord(ch) <= 0x16FF}
    assert used <= set(runes), f"runes on the site without a font subset: {used - set(runes)}"


def test_mark_is_valid_svg_with_unique_ids_and_matches_the_site_file():
    a, b = brand.mark(32, "a"), brand.mark(32, "b")
    assert 'id="gate-a"' in a and 'id="gate-b"' in b, "two marks on one page must not share a mask id"
    assert brand.mark(64, "x", label=None).count('aria-hidden="true"') == 1
    assert (ROOT / "site/assets/mark.svg").read_text(encoding="utf-8") == brand.mark(64, "s").replace('class="mark" ', "")


def test_scorecard_is_a_single_self_contained_branded_file():
    report = json.loads((ROOT / "tests/fixtures/ragnarok-mini.json").read_text(encoding="utf-8"))
    html = hlidskjalf.scorecard(report)
    assert html.startswith("<!DOCTYPE html>") and html.rstrip().endswith("</html>")
    assert "--spectrum" in html, "the design system is inlined"
    # the only external requests are the optional web fonts
    external = set(re.findall(r'(?:href|src)="(https?://[^"/]+)', html))
    assert external <= {"https://fonts.googleapis.com", "https://fonts.gstatic.com", "https://danielguillaumont.github.io",
                        "https://github.com"}, external
    assert "⛔" not in html and "👁" not in html, "status is shown with words and shapes, not emoji"
    assert html.count("<h2>") == html.count("</h2>")

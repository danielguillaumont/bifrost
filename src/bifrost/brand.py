"""The Bifröst brand: the Aurora design system, the logo, and a rune for every character.

The website and every HTML report Bifröst writes share this, so a dashboard opened from a
laptop looks like the site it was published on. Reports stay single files: the CSS is inlined,
and the web fonts are an enhancement (offline, they fall back to the system fonts).
"""

from __future__ import annotations

from functools import cache
from importlib import resources
from urllib.parse import quote

# One Elder Futhark rune per character, chosen for meaning where the myth gives one:
# ᚦ thurisaz is Thor's rune, ᛜ ingwaz is Ing-Freyr's, ᚱ raidō is the journey to the end.
RUNES = {
    "Bifröst": "ᛒ", "Heimdall": "ᚺ", "Tyr": "ᛏ", "Frigg": "ᚠ", "Gleipnir": "ᚷ", "Forseti": "ᛞ",
    "Huginn": "ᚢ", "Muninn": "ᛗ", "Thor": "ᚦ", "Mimir": "ᛇ", "Ratatoskr": "ᛉ", "Norns": "ᚾ",
    "Ragnarök": "ᚱ", "Loki": "ᛚ", "Freyr": "ᛜ", "Odin": "ᛟ", "Gjallarhorn": "ᚸ", "Víðarr": "ᚹ",
    "Einherjar": "ᛃ", "Valkyrie": "ᛋ",
}
SPECTRUM = ("#5ee6c8", "#7aa2ff", "#c792ff", "#ff7ab6", "#ffb454")

FONTS = (
    '<link rel="preconnect" href="https://fonts.googleapis.com">'
    '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
    '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Martian+Mono:wdth,wght@75..112.5,400..700'
    '&family=Schibsted+Grotesk:wght@400..800&display=swap">'
    # only the rune glyphs we use are downloaded
    f'<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Noto+Sans+Runic&text={quote("".join(sorted(set(RUNES.values()))))}&display=swap">'
)


@cache
def css() -> str:
    """The Aurora design system (tokens and components)."""
    return resources.files("bifrost").joinpath("static/aurora.css").read_text(encoding="utf-8")


def mark(size: int = 28, uid: str = "m", keystone: str = "#ffb454", label: str | None = "Bifröst") -> str:
    """The logo mark: the bridge as four aurora arcs, locked at the crest by Heimdall's gate (the keystone)."""
    a = f'role="img" aria-label="{label}"' if label else 'aria-hidden="true"'
    arcs = "".join(
        f'<path d="M{6 + 6 * i} 50a{26 - 6 * i} {26 - 6 * i} 0 0 1 {52 - 12 * i} 0" stroke="{c}"/>'
        for i, c in enumerate(SPECTRUM[:4]))
    return (f'<svg class="mark" width="{size}" height="{size}" viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" {a}>'
            f'<defs><mask id="gate-{uid}"><rect width="64" height="64" fill="#fff"/><rect x="28" width="8" height="64" fill="#000"/></mask></defs>'
            f'<g fill="none" stroke-width="3.6" stroke-linecap="round" mask="url(#gate-{uid})">{arcs}</g>'
            f'<rect x="28.5" y="19" width="7" height="14" rx="1.75" fill="{keystone}"/></svg>')


def favicon() -> str:
    """The mark as a data: URL for <link rel=icon>."""
    return "data:image/svg+xml," + quote(mark(64, "f", label=None))


def head(title: str, description: str = "", extra_css: str = "") -> str:
    """The shared <head> of every Bifröst page: fonts, favicon and the design system."""
    desc = f'<meta name="description" content="{description}">' if description else ""
    return (f'<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta name="color-scheme" content="dark"><meta name="theme-color" content="#0b0f12">'
            f'<title>{title}</title>{desc}<link rel="icon" href="{favicon()}">{FONTS}<style>{css()}{extra_css}</style>')

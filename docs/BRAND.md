# Bifröst brand and design system

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/banner-dark.png">
  <img alt="Bifröst: cloud security that proves itself" src="brand/banner-light.png">
</picture>

Bifröst is a security tool that keeps score, so its look has to read as **precise and trustworthy first, mythic second**. The saga is the hook; the numbers are the point.

- **Personality:** a calm engineering document under a northern sky. A near-black night, one aurora on the horizon, and everything else quiet. The aurora is the brand, and data never wears it.
- **Voice:** plain words, then the proof. "6/6 prevented" beats "industry-leading protection". Every claim on the site links to the run that produced it.

## The mark

<img src="../site/assets/mark.svg" width="72" alt="The Bifröst mark">

The bridge as four aurora arcs, locked at the crest by Heimdall's gate: the **keystone**. The gate is a gap cut through every arc, and the keystone holds it. Nothing crosses without passing it, which is what the product does to a Terraform change.

- Generated in code: `brand.mark(size, uid, keystone=…)` in [`src/bifrost/brand.py`](../src/bifrost/brand.py); `site/assets/mark.svg` is its output.
- Minimum size 16 px. On light backgrounds, darken the keystone to `#e8890c`.
- Don't recolor the arcs, add a fifth one, or close the gate.

## Color

Dark-first. Tokens live in one file, [`src/bifrost/static/aurora.css`](../src/bifrost/static/aurora.css), in three tiers: raw scale → roles → components. Components only use roles.

| Role | Token | Value | Use |
|---|---|---|---|
| Background | `--bg` | `#0b0f12` | A cold, faintly green near-black. Not navy, not `#000` |
| Surfaces | `--surface-1/2/3` | `#10161b` `#151d24` `#1b252e` | Cards, table headers, hover. Separated by a lighter step and a hairline, never a shadow |
| Hairlines | `--line-1/2/3` | white at 7 / 12 / 20 % | Borders adapt to any surface |
| Text | `--text-1/2/3` | `#e8eef0` `#a3b3bb` `#7d8f99` | 16.4, 8.9 and 5.7 : 1 on the background; every pair stays at or above 4.5 : 1 on every surface |
| Accent | `--accent` | `#5ee6c8` | Links, primary buttons, runes. Interactive and brand only |
| Aurora | `--spectrum` | `#5ee6c8 → #7aa2ff → #c792ff → #ff7ab6 → #ffb454` | The logo, the hero headline, the saga timeline. **Never encodes data** |

Status colors come in pairs, a fill and a soft tint, and **always travel with a word or a shape** so nothing depends on color alone:

| Status | Fill | Shape in pills |
|---|---|---|
| critical | `#ff5a6a` | ◆ diamond |
| high | `#ff9548` | ■ square |
| medium | `#f2c94c` | ● dot |
| low | `#7aa2ff` | ● dot |
| pass | `#6fdc9a` | ● dot, plus the word |
| watch (entry points, objectives, "new") | `#ffb454` | Heimdall's horn |

## Type

All three are open-licensed (OFL) and served by Google Fonts. Offline, the reports fall back to system fonts and stay readable.

- **Schibsted Grotesk** (made in Oslo) for everything people read. Headlines at 750–800 weight, tracked tight (−0.03 to −0.055 em).
- **Martian Mono** for what machines produce: identifiers, ARNs, numbers, and the uppercase eyebrow labels. Its width axis does two jobs: 87.5 % keeps numbers and code compact; 112.5 % spreads the labels.
- **Noto Sans Runic**, loaded with `&text=` so only the twenty glyphs in use are downloaded.

Numbers use tabular figures everywhere, so columns line up and KPIs don't jitter.

## Runes

Every character has one Elder Futhark rune (`brand.RUNES`). They lead section eyebrows (`ᚺ ACT 1 · HEIMDALL`), act cards and the cast. Where the myth offers a meaning, the rune follows it:

| | | | |
|---|---|---|---|
| ᛒ Bifröst | ᚺ Heimdall | ᛏ Tyr | ᚠ Frigg |
| ᚷ Gleipnir | ᛞ Forseti | ᚢ Huginn | ᛗ Muninn |
| ᚦ Thor (*thurisaz*, his own rune) | ᛇ Mimir | ᛉ Ratatoskr | ᚾ The Norns |
| ᚱ Ragnarök (*raidō*, the journey) | ᛚ Loki | ᛜ Freyr (*ingwaz*, Ing-Freyr) | ᛟ Odin |
| ᚸ Gjallarhorn (Anglo-Saxon *gār*, the futhark has no 25th rune) | ᚹ Víðarr (*wunjo*) | ᛃ Einherjar (*jēra*, the year: they fight again every day) | ᛋ Valkyrie (*sōwilō*, the sun: she sees who fell, and how) |

## Rules

1. One token file for the website and every report; the site's `assets/aurora.css` is a byte-for-byte copy, and a test keeps it that way.
2. The aurora is for brand moments only. Data uses the status colors, or neutral.
3. Status never relies on color alone: a word, a glyph or a shape goes with it.
4. Mono is for identifiers, numbers and labels; never for paragraphs.
5. Radius: 6 px on controls, 12 px on cards, fully round on pills. Nothing else.
6. A 4 px spacing grid (4, 8, 12, 16, 24, 32, 48, 64, 96).
7. Show real output, captioned like a figure (`Fig. 1 · …`), instead of mockups.
8. Motion is 150–200 ms ease-out on state changes, plus one slow aurora drift in the hero. All of it stops under `prefers-reduced-motion`.
9. Focus is always visible: a 2 px ring in the accent, offset from the surface.
10. No build step. The site is static HTML and CSS; the reports are single files you can email.

## Where it lives

| Surface | Source |
|---|---|
| Website | [`site/index.html`](../site/index.html), [`site/assets/site.css`](../site/assets/site.css) on top of `aurora.css` |
| Dashboard, scorecard | [`src/bifrost/hlidskjalf.py`](../src/bifrost/hlidskjalf.py), via `brand.head()` (inlines `aurora.css`) |
| Logo, runes, fonts | [`src/bifrost/brand.py`](../src/bifrost/brand.py) |
| README banners, social card | `python scripts/brand_assets.py` (renders HTML with headless Chrome or Edge) |

The direction came from studying how security and infrastructure tools present data. Linear and Grafana separate layers with hairlines in white at low opacity. Radix colors and GitHub's Primer give a step scale where every step has a job. Oxide makes its pages read like engineering documents, figures captioned and real output shown. Carbon's data-visualization rules keep color for meaning.

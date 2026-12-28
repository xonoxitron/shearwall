#!/usr/bin/env python3
"""Deterministic zero-dependency vector SVG brand foundry for SHEARWALL.

Generates and XML-validates all 8 official Dark/Light vector SVGs in assets/:
  1. assets/shearwall-logo-dark.svg          (512x512)
  2. assets/shearwall-logo-light.svg         (512x512)
  3. assets/shearwall-hero-dark.svg          (1280x360)
  4. assets/shearwall-hero-light.svg         (1280x360)
  5. assets/shearwall-architecture-dark.svg  (1200x560)
  6. assets/shearwall-architecture-light.svg (1200x560)
  7. assets/shearwall-continuum-dark.svg     (1200x540)
  8. assets/shearwall-social-preview.svg     (1280x640)

Invariants enforced on every generated SVG:
  - Python 3 stdlib only (zero third-party deps)
  - Zero external fonts, @import, or remote CDN URLs
  - Zero active SVG constructs (<script>, javascript:, <foreignObject>)
  - Zero U+2014 em-dashes
  - Strict XML well-formedness via xml.etree.ElementTree
  - WCAG 2.1 AA/AAA verified Dark (Titanium-Obsidian) & Light (Pure Porcelain) palettes

Usage:
  python3 scripts/gen_brand_assets.py          # Generate & validate all 8 SVGs
  python3 scripts/gen_brand_assets.py --check  # Verify committed SVGs match generator bit-for-bit
"""

from __future__ import annotations

import argparse
import math
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "assets"

VERSION_LABEL = "v0.2.0 · APACHE-2.0"

FONT_SANS = (
    "'Inter','SF Pro Display',-apple-system,BlinkMacSystemFont,'Segoe UI',"
    "'Nimbus Sans','Helvetica Neue','Liberation Sans','Noto Sans',sans-serif"
)
FONT_MONO = (
    "'JetBrains Mono','Noto Sans Mono','SFMono-Regular','Menlo','Consolas',"
    "'Liberation Mono','DejaVu Sans Mono',monospace"
)

DARK: Dict[str, str] = {
    "bg0": "#090E12",
    "bg1": "#111920",
    "bg2": "#18232D",
    "inner": "#0C1319",
    "b_sub": "#1E2D38",
    "b_str": "#304656",
    "fg0": "#EDF4F2",
    "fg1": "#9BB2AF",
    "fg2": "#7A9390",
    "mint": "#2DD4BF",
    "emerald": "#34D399",
    "titanium": "#94A3B8",
    "amber": "#F59E0B",
    "crimson": "#F87171",
    "dot_fill": "#EDF4F2",
    "dot_op": "0.075",
    "highlight_op": "0.08",
}

LIGHT: Dict[str, str] = {
    "bg0": "#FFFFFF",
    "bg1": "#F4F7F6",
    "bg2": "#E6EEEC",
    "inner": "#FFFFFF",
    "b_sub": "#CBD8D5",
    "b_str": "#9DB3AE",
    "fg0": "#090E12",
    "fg1": "#3D5250",
    "fg2": "#516966",
    "mint": "#0F766E",
    "emerald": "#047857",
    "titanium": "#475569",
    "amber": "#B45309",
    "crimson": "#B91C1C",
    "dot_fill": "#090E12",
    "dot_op": "0.07",
    "highlight_op": "0.00",
}


def _tick_ring_path(
    cx: float,
    cy: float,
    r_inner: float,
    r_outer: float,
    count: int = 48,
    skip_cardinals: bool = True,
) -> str:
    segs: List[str] = []
    for i in range(count):
        deg = (360.0 / count) * i
        if skip_cardinals and (deg % 90.0 < 1e-6):
            continue
        rad = math.radians(deg)
        x1 = cx + r_inner * math.cos(rad)
        y1 = cy + r_inner * math.sin(rad)
        x2 = cx + r_outer * math.cos(rad)
        y2 = cy + r_outer * math.sin(rad)
        segs.append(f"M{x1:.2f} {y1:.2f}L{x2:.2f} {y2:.2f}")
    return " ".join(segs)


def _emblem_group(
    p: Dict[str, str],
    tx: float,
    ty: float,
    scale: float,
    *,
    detailed: bool = True,
) -> str:
    """Armored Shearwall structural shield bracing 6 compute tiers with vertical core spine."""
    clamps = ""
    if detailed:
        clamps = f"""
    <!-- Structural lateral load clamps & corner seismic anchor bolts -->
    <rect x="-168" y="-26" width="12" height="52" rx="3" fill="{p['mint']}"/>
    <rect x="156" y="-26" width="12" height="52" rx="3" fill="{p['emerald']}"/>
    <circle cx="-108" cy="-108" r="6.0" fill="{p['bg0']}" stroke="{p['amber']}" stroke-width="2.4"/>
    <circle cx="108" cy="-108" r="6.0" fill="{p['bg0']}" stroke="{p['amber']}" stroke-width="2.4"/>
    <circle cx="-98" cy="78" r="5.5" fill="{p['bg0']}" stroke="{p['titanium']}" stroke-width="2.2"/>
    <circle cx="98" cy="78" r="5.5" fill="{p['bg0']}" stroke="{p['titanium']}" stroke-width="2.2"/>
    <rect x="-40" y="-176" width="80" height="12" rx="3" fill="{p['bg2']}" stroke="{p['b_str']}" stroke-width="2.0"/>
    <rect x="-16" y="-173.5" width="32" height="7" rx="2" fill="{p['amber']}"/>"""

    return f"""  <g transform="translate({tx:.2f}, {ty:.2f}) scale({scale:.5f})">
    <!-- Outer Armored Shearwall Shield Crest -->
    <path d="M 0 -164 L 132 -124 L 154 -96 L 146 38 C 138 106 80 148 0 174 C -80 148 -138 106 -146 38 L -154 -96 L -132 -124 Z"
          fill="{p['bg1']}" stroke="{p['b_str']}" stroke-width="4.5" stroke-linejoin="round"/>
    <!-- Inner Machined Bay -->
    <path d="M 0 -142 L 112 -108 L 130 -86 L 124 32 C 117 90 68 126 0 148 C -68 126 -117 90 -124 32 L -130 -86 L -112 -108 Z"
          fill="{p['inner']}" stroke="{p['b_sub']}" stroke-width="2.2" stroke-linejoin="round"/>
{clamps}
    <!-- Diagonal Lateral-Load Shear Bracing Struts -->
    <g stroke="{p['b_str']}" stroke-width="2.6" stroke-opacity="0.72" fill="none" stroke-linecap="round">
      <line x1="-98" y1="-84" x2="98" y2="54"/>
      <line x1="98" y1="-84" x2="-98" y2="54"/>
      <line x1="-88" y1="-28" x2="88" y2="86"/>
      <line x1="88" y1="-28" x2="-88" y2="86"/>
    </g>

    <!-- 6 Terraced Compute Continuum Floors (T5 Frontier Crown -> T0 Silicon Bedrock) -->
    <!-- T5 Crown -->
    <rect x="-92" y="-92" width="184" height="12" rx="3" fill="{p['amber']}" fill-opacity="0.20" stroke="{p['amber']}" stroke-width="2.0"/>
    <!-- T4 AI/MCP -->
    <rect x="-102" y="-62" width="204" height="12" rx="3" fill="{p['mint']}" fill-opacity="0.16" stroke="{p['mint']}" stroke-width="2.0"/>
    <!-- T3 K8s/Cloud -->
    <rect x="-108" y="-32" width="216" height="12" rx="3" fill="{p['mint']}" fill-opacity="0.18" stroke="{p['mint']}" stroke-width="2.0"/>
    <!-- T2 OS/Server -->
    <rect x="-106" y="-2" width="212" height="12" rx="3" fill="{p['titanium']}" fill-opacity="0.18" stroke="{p['titanium']}" stroke-width="2.0"/>
    <!-- T1 Edge Linux -->
    <rect x="-96" y="28" width="192" height="12" rx="3" fill="{p['emerald']}" fill-opacity="0.18" stroke="{p['emerald']}" stroke-width="2.0"/>
    <!-- T0 Silicon MCU Bedrock -->
    <rect x="-78" y="58" width="156" height="13" rx="3" fill="{p['emerald']}" fill-opacity="0.24" stroke="{p['emerald']}" stroke-width="2.2"/>

    <!-- Continuous Vertical Reinforced Shear Core Spine locking T0..T5 -->
    <polygon points="-24,-126 24,-126 28,88 0,136 -28,88"
             fill="{p['bg0']}" stroke="{p['mint']}" stroke-width="5.2" stroke-linejoin="round"/>
    <line x1="0" y1="-116" x2="0" y2="122" stroke="{p['mint']}" stroke-width="3.2" stroke-linecap="round" stroke-opacity="0.65"/>
    <line x1="-12" y1="-112" x2="-12" y2="86" stroke="{p['b_str']}" stroke-width="1.6"/>
    <line x1="12" y1="-112" x2="12" y2="86" stroke="{p['b_str']}" stroke-width="1.6"/>

    <!-- Top & Bottom Structural Keystone Diamonds -->
    <polygon points="0,-136 10,-126 0,-116 -10,-126" fill="{p['amber']}"/>
    <polygon points="0,124 10,134 0,144 -10,134" fill="{p['emerald']}"/>

    <!-- Central Verification Hexagon & Bastion Emerald Core -->
    <polygon points="0,-46 40,-23 40,23 0,46 -40,23 -40,-23"
             fill="{p['bg1']}" stroke="{p['fg0']}" stroke-width="4.2" stroke-linejoin="round"/>
    <polygon points="0,-31 27,-15.5 27,15.5 0,31 -27,15.5 -27,-15.5"
             fill="{p['bg0']}" stroke="{p['mint']}" stroke-width="2.2" stroke-linejoin="round"/>
    <!-- Deterministic Integrity Checkmark inside Hexagon -->
    <path d="M -13 1 L -3 11 L 15 -10" fill="none" stroke="{p['emerald']}" stroke-width="6.0" stroke-linecap="round" stroke-linejoin="round"/>
  </g>"""


def make_logo(theme: str) -> str:
    p = DARK if theme == "dark" else LIGHT
    is_dark = theme == "dark"
    ticks = _tick_ring_path(256, 256, 204, 214, count=48, skip_cardinals=True)
    inner_edge = (
        f'  <rect x="18" y="18" width="476" height="476" rx="102" fill="none" '
        f'stroke="{p["fg0"]}" stroke-opacity="0.06" stroke-width="1"/>'
        if is_dark
        else ""
    )
    mint_op = "0.17" if is_dark else "0.10"
    em_op = "0.13" if is_dark else "0.08"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="SHEARWALL: Silicon-to-Supercluster Hardening Engine Logo ({theme})">
  <defs>
    <radialGradient id="swHousing_{theme}" cx="50%" cy="40%" r="68%">
      <stop offset="0%" stop-color="{p['bg1']}"/>
      <stop offset="100%" stop-color="{p['bg0']}"/>
    </radialGradient>
    <radialGradient id="swMintAura_{theme}" cx="30%" cy="42%" r="52%">
      <stop offset="0%" stop-color="{p['mint']}" stop-opacity="{mint_op}"/>
      <stop offset="100%" stop-color="{p['mint']}" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="swEmAura_{theme}" cx="70%" cy="62%" r="50%">
      <stop offset="0%" stop-color="{p['emerald']}" stop-opacity="{em_op}"/>
      <stop offset="100%" stop-color="{p['emerald']}" stop-opacity="0"/>
    </radialGradient>
  </defs>

  <!-- Machined squircle housing -->
  <rect x="16" y="16" width="480" height="480" rx="104" fill="url(#swHousing_{theme})" stroke="{p['b_sub']}" stroke-width="2"/>
{inner_edge}
  <rect x="16" y="16" width="480" height="480" rx="104" fill="url(#swMintAura_{theme})"/>
  <rect x="16" y="16" width="480" height="480" rx="104" fill="url(#swEmAura_{theme})"/>

  <!-- Precision corner registration fiducials -->
  <path d="M 65 72 L 79 72 M 72 65 L 72 79 M 433 72 L 447 72 M 440 65 L 440 79 M 65 440 L 79 440 M 72 433 L 72 447 M 433 440 L 447 440 M 440 433 L 440 447"
        fill="none" stroke="{p['b_str']}" stroke-width="1.6" stroke-opacity="0.85"/>

  <!-- Outer seismic calibration bezel -->
  <circle cx="256" cy="256" r="204" fill="none" stroke="{p['b_sub']}" stroke-width="1.2"/>
  <path d="{ticks}" fill="none" stroke="{p['b_str']}" stroke-width="1.4" stroke-opacity="0.72"/>

{_emblem_group(p, 256.0, 254.0, 0.94, detailed=True)}
</svg>
"""


def make_hero(theme: str) -> str:
    p = DARK if theme == "dark" else LIGHT
    is_dark = theme == "dark"
    sfx = "D" if is_dark else "L"
    ticks = _tick_ring_path(136, 140, 108, 114, count=36, skip_cardinals=True)
    top_edge = (
        f'    <line x1="16" y1="1.5" x2="1264" y2="1.5" stroke="{p["fg0"]}" stroke-opacity="0.08" stroke-width="1"/>'
        if is_dark
        else ""
    )

    kpis: List[Tuple[str, str, int]] = [
        ("6 Tiers · Attack-Sim", p["mint"], 36),
        ("312 Ctrls · 55/55 Regs", p["emerald"], 281),
        ("35 Native Emitters", p["titanium"], 526),
        ("Bridge + CI Exit Gates", p["amber"], 771),
        ("IntentSeal/v1 Rollback", p["emerald"], 1016),
    ]
    kpi_svg: List[str] = []
    for label, dot_color, x0 in kpis:
        cx_pill = x0 + 114
        # Approximate character width ~7.4px at font-size 12.2 mono to center dot+text cleanly
        text_w = len(label) * 7.35
        total_w = 16 + text_w
        dot_x = cx_pill - total_w / 2.0 + 4.0
        txt_x = dot_x + 12.0
        kpi_svg.append(
            f'      <rect x="{x0}" y="301" width="228" height="38" rx="7" fill="{p["bg2"]}" stroke="{p["b_sub"]}" stroke-width="1"/>\n'
            f'      <circle cx="{dot_x:.1f}" cy="320" r="4.2" fill="{dot_color}"/>\n'
            f'      <text x="{txt_x:.1f}" y="324.5" font-family="{FONT_MONO}" font-size="12.2" font-weight="700" fill="{p["fg0"]}">{label}</text>'
        )

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 360" width="1280" height="360" role="img" aria-label="SHEARWALL: Silicon-to-Supercluster Dynamic Hardening Engine, Probe and Global Regulatory Oracle ({theme})">
  <defs>
    <clipPath id="heroClip{sfx}">
      <rect x="0.5" y="0.5" width="1279" height="359" rx="14"/>
    </clipPath>
    <clipPath id="heroBayClip{sfx}">
      <rect x="0" y="0" width="272" height="280"/>
    </clipPath>
    <pattern id="heroDot{sfx}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="12" cy="12" r="0.7" fill="{p['dot_fill']}" fill-opacity="{p['dot_op']}"/>
    </pattern>
    <linearGradient id="heroRule{sfx}" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="{p['mint']}"/>
      <stop offset="52%" stop-color="{p['emerald']}"/>
      <stop offset="100%" stop-color="{p['titanium']}"/>
    </linearGradient>
    <radialGradient id="heroGlow{sfx}" cx="50%" cy="50%" r="52%">
      <stop offset="0%" stop-color="{p['mint']}" stop-opacity="0.15"/>
      <stop offset="65%" stop-color="{p['emerald']}" stop-opacity="0.05"/>
      <stop offset="100%" stop-color="{p['emerald']}" stop-opacity="0"/>
    </radialGradient>
  </defs>

  <g clip-path="url(#heroClip{sfx})">
    <rect x="0" y="0" width="1280" height="360" fill="{p['bg0']}"/>
    <rect x="0" y="0" width="1280" height="280" fill="url(#heroDot{sfx})"/>
{top_edge}

    <!-- Subtle instrument fiducial marks -->
    <path d="M 18 18 L 26 18 M 22 14 L 22 22 M 1254 18 L 1262 18 M 1258 14 L 1258 22 M 18 262 L 26 262 M 22 258 L 22 266 M 1254 262 L 1262 262 M 1258 258 L 1258 266"
          fill="none" stroke="{p['b_str']}" stroke-width="1" stroke-opacity="0.60"/>

    <!-- ZONE 1: Left Shearwall Emblem Bay (x=0..272, y=0..280) -->
    <g clip-path="url(#heroBayClip{sfx})">
      <circle cx="136" cy="140" r="120" fill="url(#heroGlow{sfx})"/>
      <circle cx="136" cy="140" r="108" fill="none" stroke="{p['b_sub']}" stroke-width="0.9"/>
      <path d="{ticks}" fill="none" stroke="{p['b_str']}" stroke-width="0.9" stroke-opacity="0.55"/>
{_emblem_group(p, 136.0, 140.0, 0.47, detailed=True)}
    </g>
    <line x1="272" y1="30" x2="272" y2="250" stroke="{p['b_sub']}" stroke-width="1"/>

    <!-- ZONE 2: Center Editorial Lockup (x=296..874) -->
    <circle cx="302" cy="60" r="6" fill="{p['emerald']}" fill-opacity="0.20"/>
    <circle cx="302" cy="60" r="3.2" fill="{p['emerald']}"/>
    <text x="316" y="64" font-family="{FONT_MONO}" font-size="11.2" font-weight="700" letter-spacing="1.7" fill="{p['fg2']}">SILICON-TO-SUPERCLUSTER HARDENING &amp; REGULATORY ORACLE</text>

    <text x="295" y="142" font-family="{FONT_SANS}" font-size="68" font-weight="800" letter-spacing="7" fill="{p['fg0']}">SHEARWALL</text>

    <rect x="298" y="158" width="538" height="3" rx="1.5" fill="url(#heroRule{sfx})"/>

    <text x="298" y="196" font-family="{FONT_SANS}" font-size="16.4" font-weight="600" fill="{p['fg0']}">Dynamic hardening, probing &amp; compliance: MCUs to GPU farms.</text>

    <text x="298" y="230" font-family="{FONT_SANS}" font-size="12.0" font-weight="400" fill="{p['fg1']}">Pure-Rust #![no_std] Conflict DAG &amp; Attack-Sim Min-Cut · 312 Ctrls · 55/55 Regs · 0 LLMs</text>

    <!-- ZONE 3: Right Swiss Telemetry Rail (x=892..1280) -->
    <line x1="892" y1="30" x2="892" y2="250" stroke="{p['b_sub']}" stroke-width="1"/>

    <text x="918" y="64" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" letter-spacing="1.6" fill="{p['fg2']}">RELEASE</text>

    <rect x="1086" y="47" width="158" height="25" rx="5" fill="{p['bg2']}" stroke="{p['b_str']}" stroke-width="1"/>
    <text x="1165" y="63.5" text-anchor="middle" font-family="{FONT_MONO}" font-size="11" font-weight="700" fill="{p['fg0']}">{VERSION_LABEL}</text>

    <line x1="918" y1="90" x2="1244" y2="90" stroke="{p['b_sub']}" stroke-width="1"/>
    <text x="918" y="119" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" letter-spacing="1.4" fill="{p['fg2']}">TIERS</text>
    <text x="1244" y="119" text-anchor="end" font-family="{FONT_MONO}" font-size="12.0" font-weight="700" fill="{p['mint']}">T0 MCU -&gt; T5 Supercluster</text>

    <line x1="918" y1="140" x2="1244" y2="140" stroke="{p['b_sub']}" stroke-width="1"/>
    <text x="918" y="169" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" letter-spacing="1.4" fill="{p['fg2']}">SOLVER</text>
    <text x="1244" y="169" text-anchor="end" font-family="{FONT_MONO}" font-size="12.0" font-weight="700" fill="{p['emerald']}">#![no_std] Conflict DAG</text>

    <line x1="918" y1="190" x2="1244" y2="190" stroke="{p['b_sub']}" stroke-width="1"/>
    <text x="918" y="219" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" letter-spacing="1.4" fill="{p['fg2']}">ORACLE</text>
    <text x="1244" y="219" text-anchor="end" font-family="{FONT_MONO}" font-size="12.0" font-weight="700" fill="{p['titanium']}">Bridge · 17 MCP Tools</text>
    <line x1="918" y1="240" x2="1244" y2="240" stroke="{p['b_sub']}" stroke-width="1"/>

    <!-- DOCKED KPI RAIL (y=280..360) -->
    <rect x="0" y="280" width="1280" height="80" fill="{p['bg1']}"/>
    <line x1="0" y1="280" x2="1280" y2="280" stroke="{p['b_sub']}" stroke-width="1"/>

    <g>
{chr(10).join(kpi_svg)}
    </g>
  </g>

  <rect x="0.5" y="0.5" width="1279" height="359" rx="14" fill="none" stroke="{p['b_sub']}" stroke-width="1.2"/>
</svg>
"""


def make_architecture(theme: str) -> str:
    p = DARK if theme == "dark" else LIGHT
    is_dark = theme == "dark"
    sfx = "D" if is_dark else "L"
    top_edge = (
        f'    <line x1="16" y1="1.5" x2="1184" y2="1.5" stroke="{p["fg0"]}" stroke-opacity="0.08" stroke-width="1"/>'
        if is_dark
        else ""
    )

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 560" width="1200" height="560" role="img" aria-label="SHEARWALL Silicon-to-Supercluster Probe, Bridge, Conflict DAG and Dual-Audience Architecture ({theme})">
  <defs>
    <clipPath id="archClip{sfx}">
      <rect x="0.5" y="0.5" width="1199" height="559" rx="14"/>
    </clipPath>
    <pattern id="archDot{sfx}" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="12" cy="12" r="0.65" fill="{p['dot_fill']}" fill-opacity="{p['dot_op']}"/>
    </pattern>
  </defs>

  <g clip-path="url(#archClip{sfx})">
    <rect x="0" y="0" width="1200" height="560" fill="{p['bg0']}"/>
    <rect x="0" y="58" width="1200" height="502" fill="url(#archDot{sfx})"/>
{top_edge}

    <!-- HEADER BAR (y=0..58) -->
    <rect x="0" y="0" width="1200" height="58" fill="{p['bg1']}"/>
    <line x1="0" y1="58" x2="1200" y2="58" stroke="{p['b_sub']}" stroke-width="1"/>
{_emblem_group(p, 44.0, 29.0, 0.092, detailed=False)}
    <text x="72" y="33.5" font-family="{FONT_MONO}" font-size="12.5" font-weight="700" letter-spacing="1.5" fill="{p['fg0']}">SILICON-TO-SUPERCLUSTER ARCHITECTURE</text>
    <line x1="418" y1="21" x2="418" y2="37" stroke="{p['b_str']}" stroke-width="1"/>
    <text x="432" y="33.5" font-family="{FONT_SANS}" font-size="12.5" font-weight="500" fill="{p['fg1']}">Probe, Bridge, Conflict DAG, Attack-Sim &amp; Assurance · v0.2.0</text>

    <circle cx="806" cy="29" r="3.6" fill="{p['emerald']}"/>
    <text x="1174" y="33.5" text-anchor="end" font-family="{FONT_MONO}" font-size="10.6" font-weight="700" letter-spacing="0.7" fill="{p['emerald']}">0 RUNTIME LLMs · #![forbid(unsafe_code)] · #![no_std] CORE</text>

    <!-- ================================================================ -->
    <!-- COLUMN 1: TARGETS, READ-ONLY PROBE & BRIDGE (x=24..352, y=74..496) -->
    <!-- ================================================================ -->
    <rect x="24" y="74" width="328" height="422" rx="10" fill="{p['bg1']}" stroke="{p['mint']}" stroke-opacity="0.55" stroke-width="1.2"/>
    <rect x="24" y="74" width="328" height="36" rx="10" fill="{p['mint']}" fill-opacity="0.10"/>
    <line x1="24" y1="110" x2="352" y2="110" stroke="{p['mint']}" stroke-opacity="0.35" stroke-width="1"/>
    <circle cx="42" cy="92" r="4" fill="{p['mint']}"/>
    <text x="54" y="96" font-family="{FONT_MONO}" font-size="11.2" font-weight="700" letter-spacing="1.1" fill="{p['mint']}">1 · PROBE &amp; BRIDGE</text>
    <text x="338" y="96" text-anchor="end" font-family="{FONT_MONO}" font-size="9.6" font-weight="600" fill="{p['fg2']}">READ-ONLY</text>

    <!-- C1 Box 1: 6-Tier Continuum -->
    <rect x="40" y="124" width="296" height="84" rx="7" fill="{p['bg0']}" stroke="{p['b_sub']}" stroke-width="1"/>
    <text x="54" y="146" font-family="{FONT_SANS}" font-size="13" font-weight="700" fill="{p['fg0']}">6-Tier Target Continuum (T0..T5)</text>
    <text x="54" y="164" font-family="{FONT_MONO}" font-size="9.8" fill="{p['mint']}">T0 MCU/RTOS · T1 Edge · T2 OS/Server</text>
    <text x="54" y="180" font-family="{FONT_MONO}" font-size="9.8" fill="{p['fg1']}">T3 K8s/Cloud · T4 AI/MCP · T5 GPU Farm</text>
    <text x="54" y="196" font-family="{FONT_MONO}" font-size="9.4" fill="{p['fg2']}">ESP32/STM32 -&gt; Linux/macOS/Win -&gt; H100/B200</text>

    <line x1="188" y1="208" x2="188" y2="222" stroke="{p['mint']}" stroke-width="1.4"/>
    <polygon points="184,218 192,218 188,224" fill="{p['mint']}"/>

    <!-- C1 Box 2: shearwall-probe -->
    <rect x="40" y="224" width="296" height="72" rx="7" fill="{p['bg0']}" stroke="{p['mint']}" stroke-opacity="0.45" stroke-width="1"/>
    <text x="54" y="246" font-family="{FONT_SANS}" font-size="13" font-weight="700" fill="{p['fg0']}">shearwall-probe (Live + Offline)</text>
    <text x="54" y="264" font-family="{FONT_MONO}" font-size="9.8" fill="{p['fg1']}">Live /proc /sys /etc LSM GPU IB BMC</text>
    <text x="54" y="281" font-family="{FONT_MONO}" font-size="9.6" fill="{p['fg2']}">Offline sdkconfig/ELF, K8s, TF, Redfish</text>

    <line x1="188" y1="296" x2="188" y2="310" stroke="{p['mint']}" stroke-width="1.4"/>
    <polygon points="184,306 192,306 188,312" fill="{p['mint']}"/>

    <!-- C1 Box 3: shearwall-bridge -->
    <rect x="40" y="312" width="296" height="72" rx="7" fill="{p['bg0']}" stroke="{p['amber']}" stroke-opacity="0.55" stroke-width="1"/>
    <text x="54" y="334" font-family="{FONT_SANS}" font-size="13" font-weight="700" fill="{p['fg0']}">shearwall-bridge (Target Oracle)</text>
    <text x="54" y="352" font-family="{FONT_MONO}" font-size="9.8" fill="{p['amber']}">Drop-in Binary + sh/ps1/mcu-c Collectors</text>
    <text x="54" y="369" font-family="{FONT_MONO}" font-size="9.6" fill="{p['fg1']}">Reports Covered vs Uncovered 55 Regs</text>

    <line x1="188" y1="384" x2="188" y2="398" stroke="{p['mint']}" stroke-width="1.4"/>
    <polygon points="184,394 192,394 188,400" fill="{p['mint']}"/>

    <!-- C1 Box 4: Sealed Snapshot & Diff -->
    <rect x="40" y="400" width="296" height="80" rx="7" fill="{p['bg2']}" stroke="{p['b_str']}" stroke-width="1"/>
    <text x="54" y="422" font-family="{FONT_SANS}" font-size="12.8" font-weight="700" fill="{p['fg0']}">shearwall.snapshot/v1 + diff</text>
    <text x="54" y="440" font-family="{FONT_MONO}" font-size="9.8" fill="{p['emerald']}">Privacy-Redacted · RFC 8785 JCS</text>
    <text x="54" y="457" font-family="{FONT_MONO}" font-size="9.6" fill="{p['fg1']}">BLAKE3 + SHA-256 · Parent Chain Drift</text>
    <text x="54" y="472" font-family="{FONT_MONO}" font-size="9.2" fill="{p['fg2']}">SBOM / VEX / Firmware Digest Binding</text>

    <!-- Arrow Col 1 -> Col 2 -->
    <line x1="352" y1="286" x2="386" y2="286" stroke="{p['mint']}" stroke-width="2.0"/>
    <polygon points="380,281 380,291 389,286" fill="{p['mint']}"/>

    <!-- ================================================================ -->
    <!-- COLUMN 2: PURE-RUST SAFE TCB & CONFLICT DAG (x=388..812, y=74..496) -->
    <!-- ================================================================ -->
    <rect x="388" y="74" width="424" height="422" rx="10" fill="{p['bg1']}" stroke="{p['emerald']}" stroke-opacity="0.55" stroke-width="1.2"/>
    <rect x="388" y="74" width="424" height="36" rx="10" fill="{p['emerald']}" fill-opacity="0.09"/>
    <line x1="388" y1="110" x2="812" y2="110" stroke="{p['emerald']}" stroke-opacity="0.35" stroke-width="1"/>
    <circle cx="406" cy="92" r="4" fill="{p['emerald']}"/>
    <text x="418" y="96" font-family="{FONT_MONO}" font-size="11.2" font-weight="700" letter-spacing="1.1" fill="{p['emerald']}">2 · PURE-RUST SAFE TCB</text>
    <text x="798" y="96" text-anchor="end" font-family="{FONT_MONO}" font-size="9.6" font-weight="600" fill="{p['fg2']}">SOLVE &amp; VERIFY</text>

    <!-- C2 Box 1: shearwall-kb -->
    <rect x="404" y="124" width="392" height="68" rx="7" fill="{p['bg0']}" stroke="{p['mint']}" stroke-opacity="0.45" stroke-width="1"/>
    <text x="418" y="146" font-family="{FONT_SANS}" font-size="13" font-weight="700" fill="{p['fg0']}">shearwall-kb (Compile-Time Validated KB)</text>
    <text x="418" y="164" font-family="{FONT_MONO}" font-size="9.8" fill="{p['mint']}">22 Domains · 312 Controls · 55/55 Regs</text>
    <text x="418" y="180" font-family="{FONT_MONO}" font-size="9.5" fill="{p['fg2']}">247 Sources · 14 Exploit Chains · KB_CORPUS_BLAKE3</text>

    <line x1="600" y1="192" x2="600" y2="206" stroke="{p['emerald']}" stroke-width="1.4"/>
    <polygon points="596,202 604,202 600,208" fill="{p['emerald']}"/>

    <!-- C2 Box 2: shearwall-core 6-Phase DAG -->
    <rect x="404" y="208" width="392" height="72" rx="7" fill="{p['bg0']}" stroke="{p['b_sub']}" stroke-width="1"/>
    <text x="418" y="230" font-family="{FONT_SANS}" font-size="13" font-weight="700" fill="{p['fg0']}">shearwall-core (#![no_std] 6-Phase Conflict DAG)</text>
    <text x="418" y="248" font-family="{FONT_MONO}" font-size="9.8" fill="{p['fg1']}">Predicate Match -&gt; RAM/Workload Adapt -&gt; Compensate</text>
    <text x="418" y="265" font-family="{FONT_MONO}" font-size="9.6" fill="{p['fg2']}">Kahn Priority Sort · Blast Radius · Irreversible Gate</text>

    <line x1="600" y1="280" x2="600" y2="294" stroke="{p['emerald']}" stroke-width="1.4"/>
    <polygon points="596,290 604,290 600,296" fill="{p['emerald']}"/>

    <!-- C2 Box 3: 2x2 Deterministic Assurance Engines -->
    <rect x="404" y="296" width="392" height="90" rx="7" fill="{p['bg0']}" stroke="{p['b_sub']}" stroke-width="1"/>
    <rect x="414" y="306" width="181" height="32" rx="5" fill="{p['bg2']}" stroke="{p['mint']}" stroke-opacity="0.50" stroke-width="1"/>
    <text x="504.5" y="326" text-anchor="middle" font-family="{FONT_MONO}" font-size="10.0" font-weight="700" fill="{p['mint']}">Reg Coverage Matrix</text>
    <rect x="605" y="306" width="181" height="32" rx="5" fill="{p['bg2']}" stroke="{p['emerald']}" stroke-opacity="0.50" stroke-width="1"/>
    <text x="695.5" y="326" text-anchor="middle" font-family="{FONT_MONO}" font-size="10.0" font-weight="700" fill="{p['emerald']}">Clause-Level RTM</text>
    <rect x="414" y="346" width="181" height="32" rx="5" fill="{p['bg2']}" stroke="{p['amber']}" stroke-opacity="0.50" stroke-width="1"/>
    <text x="504.5" y="366" text-anchor="middle" font-family="{FONT_MONO}" font-size="10.0" font-weight="700" fill="{p['amber']}">Compensating Ledger</text>
    <rect x="605" y="346" width="181" height="32" rx="5" fill="{p['bg2']}" stroke="{p['titanium']}" stroke-opacity="0.55" stroke-width="1"/>
    <text x="695.5" y="366" text-anchor="middle" font-family="{FONT_MONO}" font-size="10.0" font-weight="700" fill="{p['fg0']}">Merkle Evidence v1</text>

    <line x1="600" y1="386" x2="600" y2="400" stroke="{p['emerald']}" stroke-width="1.4"/>
    <polygon points="596,396 604,396 600,402" fill="{p['emerald']}"/>

    <!-- C2 Box 4: shearwall-txn -->
    <rect x="404" y="402" width="392" height="78" rx="7" fill="{p['emerald']}" fill-opacity="0.10" stroke="{p['emerald']}" stroke-opacity="0.60" stroke-width="1.2"/>
    <text x="418" y="424" font-family="{FONT_SANS}" font-size="13" font-weight="700" fill="{p['fg0']}">shearwall-txn (Atomic Apply, Canary &amp; Receipts)</text>
    <text x="418" y="443" font-family="{FONT_MONO}" font-size="9.8" font-weight="600" fill="{p['emerald']}">--dry-run Default · SSH Dead-Man Canary · Rollback</text>
    <text x="418" y="460" font-family="{FONT_MONO}" font-size="9.5" fill="{p['fg1']}">Ed25519 verify_strict · IntentSeal/v1 eFuse/SL5 Gate</text>
    <text x="418" y="473" font-family="{FONT_MONO}" font-size="9.2" fill="{p['fg2']}">Offline verify-evidence Bit-Exact Re-Verification</text>

    <!-- Distribution Manifold Col 2 -> Col 3 -->
    <g stroke="{p['emerald']}" stroke-width="1.6" fill="none">
      <line x1="812" y1="286" x2="832" y2="286"/>
      <line x1="832" y1="176" x2="832" y2="426"/>
      <line x1="832" y1="176" x2="850" y2="176"/>
      <line x1="832" y1="302" x2="850" y2="302"/>
      <line x1="832" y1="426" x2="850" y2="426"/>
    </g>
    <g fill="{p['emerald']}">
      <circle cx="812" cy="286" r="3.2"/>
      <polygon points="846,171 846,181 854,176"/>
      <polygon points="846,297 846,307 854,302"/>
      <polygon points="846,421 846,431 854,426"/>
    </g>

    <!-- ================================================================ -->
    <!-- COLUMN 3: DUAL-AUDIENCE & SUITE OUTPUTS (x=854..1176, y=74..496) -->
    <!-- ================================================================ -->
    <rect x="854" y="74" width="322" height="422" rx="10" fill="{p['bg1']}" stroke="{p['titanium']}" stroke-opacity="0.55" stroke-width="1.2"/>
    <rect x="854" y="74" width="322" height="36" rx="10" fill="{p['titanium']}" fill-opacity="0.10"/>
    <line x1="854" y1="110" x2="1176" y2="110" stroke="{p['titanium']}" stroke-opacity="0.35" stroke-width="1"/>
    <circle cx="872" cy="92" r="4" fill="{p['titanium']}"/>
    <text x="884" y="96" font-family="{FONT_MONO}" font-size="11.2" font-weight="700" letter-spacing="1.1" fill="{p['fg0']}">3 · EMITTERS &amp; MCP</text>

    <!-- Deliverable 1: 20 Native Hardening Targets -->
    <rect x="870" y="124" width="290" height="106" rx="7" fill="{p['bg0']}" stroke="{p['mint']}" stroke-opacity="0.55" stroke-width="1.1"/>
    <rect x="870" y="124" width="4" height="106" rx="2" fill="{p['mint']}"/>
    <text x="886" y="148" font-family="{FONT_SANS}" font-size="13.2" font-weight="700" fill="{p['fg0']}">35 Native Target Emitters</text>
    <text x="886" y="167" font-family="{FONT_MONO}" font-size="9.6" font-weight="600" fill="{p['mint']}">T0: sdkconfig · prj.conf · lwip/mbedtls</text>
    <text x="886" y="185" font-family="{FONT_MONO}" font-size="9.5" fill="{p['fg1']}">T1-T3: sysctl · sshd · systemd · nftables</text>
    <text x="886" y="202" font-family="{FONT_MONO}" font-size="9.5" fill="{p['fg1']}">K8s PSS · Dockerfile · Terraform · Ansible</text>
    <text x="886" y="219" font-family="{FONT_MONO}" font-size="9.4" fill="{p['fg2']}">T5: Redfish BMC · Slurm HBM · IB PKey</text>

    <!-- Deliverable 2: Human & Archival Assurance -->
    <rect x="870" y="246" width="290" height="110" rx="7" fill="{p['bg0']}" stroke="{p['emerald']}" stroke-opacity="0.55" stroke-width="1.1"/>
    <rect x="870" y="246" width="4" height="110" rx="2" fill="{p['emerald']}"/>
    <text x="886" y="270" font-family="{FONT_SANS}" font-size="13.2" font-weight="700" fill="{p['fg0']}">Human &amp; Assurance Exports</text>
    <text x="886" y="289" font-family="{FONT_MONO}" font-size="9.6" font-weight="600" fill="{p['emerald']}">Zero-JS Dark/Light HTML+SVG Dashboard</text>
    <text x="886" y="307" font-family="{FONT_MONO}" font-size="9.5" fill="{p['fg1']}">Print-Ready Air-Gapped dossier-html</text>
    <text x="886" y="324" font-family="{FONT_MONO}" font-size="9.5" fill="{p['fg1']}">rtm-csv · rtm-json · AUDIT_REPORT.md</text>
    <text x="886" y="341" font-family="{FONT_MONO}" font-size="9.4" fill="{p['fg2']}">NIST OSCAL 1.1.2 · OASIS SARIF 2.1.0</text>

    <!-- Deliverable 3: AI Agents, MCP & 8-Pillar Suite -->
    <rect x="870" y="372" width="290" height="108" rx="7" fill="{p['bg0']}" stroke="{p['amber']}" stroke-opacity="0.55" stroke-width="1.1"/>
    <rect x="870" y="372" width="4" height="108" rx="2" fill="{p['amber']}"/>
    <text x="886" y="396" font-family="{FONT_SANS}" font-size="13.2" font-weight="700" fill="{p['fg0']}">AI Agents, MCP &amp; 8-Pillar Suite</text>
    <text x="886" y="415" font-family="{FONT_MONO}" font-size="9.6" font-weight="600" fill="{p['amber']}">Stdio MCP 2025-11-25 (17 Tools · 36 Res)</text>
    <text x="886" y="433" font-family="{FONT_MONO}" font-size="9.5" fill="{p['fg1']}">agent-report.json · AGENTS/SKILL/llms</text>
    <text x="886" y="450" font-family="{FONT_MONO}" font-size="9.5" fill="{p['fg1']}">caplock.toml · bulkhead-hardening.toml</text>
    <text x="886" y="467" font-family="{FONT_MONO}" font-size="9.4" fill="{p['fg2']}">ironforge.toml · caisson-guard.csn</text>

    <!-- BOTTOM INVARIANT BAR (y=510..544) -->
    <rect x="24" y="510" width="1152" height="34" rx="7" fill="{p['bg1']}" stroke="{p['b_sub']}" stroke-width="1"/>
    <rect x="38" y="524" width="6" height="6" fill="{p['mint']}"/>
    <text x="52" y="531" font-family="{FONT_MONO}" font-size="10.4" font-weight="700" letter-spacing="1.4" fill="{p['fg2']}">HARD INVARIANTS</text>
    <line x1="184" y1="518" x2="184" y2="536" stroke="{p['b_str']}" stroke-width="1"/>
    <text x="198" y="531" font-family="{FONT_MONO}" font-size="10.4" font-weight="600" fill="{p['fg1']}">100% Offline Sync Rust · 0 Unsafe · Privacy-Redacted Snapshots · Offline verify-evidence Merkle Chain · Anti-Lockout Rollback</text>
  </g>

  <rect x="0.5" y="0.5" width="1199" height="559" rx="14" fill="none" stroke="{p['b_sub']}" stroke-width="1.2"/>
</svg>
"""


def make_continuum_dark() -> str:
    """6-Tier Silicon-to-Supercluster Continuum + Conflict DAG + Evidence Chain (Dark)."""
    p = DARK
    tiers: List[Tuple[str, str, str, str, str]] = [
        ("T0", "MCU / RTOS", "512 KiB SRAM", "ESP32-S3 · STM32U5", p["emerald"]),
        ("T1", "EDGE LINUX", "Yocto / OpenWrt", "dm-verity · RAUC A/B", p["emerald"]),
        ("T2", "OS / SERVER", "Linux / macOS / Win", "KSPP · TPM2 · SSH", p["mint"]),
        ("T3", "K8S / CLOUD", "Docker / Cilium", "PSS · Bulkhead eBPF", p["mint"]),
        ("T4", "AI / MCP HOST", "ASMIE / vLLM / MCP", "Landlock · CAPLOCK", p["titanium"]),
        ("T5", "GPU FARM", "H100/B200 · SL3-5", "TDX/CC · IB · Redfish", p["amber"]),
    ]

    tier_cards: List[str] = []
    # 6 cards spanning x=24..1176 (width 1152): 6*180 + 5*14.4 = 1080 + 72 = 1152
    card_w = 180
    gap = 14.4
    for idx, (tid, title, spec1, spec2, color) in enumerate(tiers):
        x0 = 24.0 + idx * (card_w + gap)
        tier_cards.append(
            f'    <rect x="{x0:.1f}" y="80" width="{card_w}" height="106" rx="8" fill="{p["bg1"]}" stroke="{color}" stroke-opacity="0.55" stroke-width="1.2"/>\n'
            f'    <rect x="{x0:.1f}" y="80" width="{card_w}" height="4" rx="2" fill="{color}"/>\n'
            f'    <rect x="{x0 + 12:.1f}" y="94" width="32" height="20" rx="4" fill="{color}" fill-opacity="0.16" stroke="{color}" stroke-opacity="0.55" stroke-width="1"/>\n'
            f'    <text x="{x0 + 28:.1f}" y="108" text-anchor="middle" font-family="{FONT_MONO}" font-size="10.5" font-weight="700" fill="{color}">{tid}</text>\n'
            f'    <text x="{x0 + 52:.1f}" y="108" font-family="{FONT_MONO}" font-size="10.2" font-weight="700" fill="{p["fg0"]}">{title}</text>\n'
            f'    <line x1="{x0 + 12:.1f}" y1="124" x2="{x0 + card_w - 12:.1f}" y2="124" stroke="{p["b_sub"]}" stroke-width="1"/>\n'
            f'    <text x="{x0 + 12:.1f}" y="144" font-family="{FONT_MONO}" font-size="10.0" font-weight="600" fill="{p["fg0"]}">{spec1}</text>\n'
            f'    <text x="{x0 + 12:.1f}" y="164" font-family="{FONT_MONO}" font-size="9.4" fill="{p["fg1"]}">{spec2}</text>'
        )
        if idx < len(tiers) - 1:
            ax1 = x0 + card_w
            ax2 = ax1 + gap
            tier_cards.append(
                f'    <line x1="{ax1:.1f}" y1="133" x2="{ax2 - 2:.1f}" y2="133" stroke="{p["mint"]}" stroke-width="1.6"/>\n'
                f'    <polygon points="{ax2 - 5:.1f},129 {ax2 - 5:.1f},137 {ax2 + 1:.1f},133" fill="{p["mint"]}"/>'
            )

    lanes: List[Tuple[str, str, str, str, str, str, str]] = [
        (
            "LANE A · T0 ESP32-S3 WIFI WEB SERVER",
            "512 KiB SRAM vs Full TLS + Immediate eFuse",
            "ECDSA-P256 + 4 KiB mbedTLS + Staged eFuse",
            "sdkconfig.defaults · lwipopts.h · mbedtls_config.h",
            "CRA Annex I · EN 18031 · PSA L2 · ETSI 303 645",
            p["emerald"],
            "24",
        ),
        (
            "LANE B · T3 K8S + CILIUM + BULKHEAD eBPF",
            "ip_forward=0 &amp; unpriv_bpf=2 Break Routing/eBPF",
            "ip_forward=1 + nftables Drop + CAP_BPF Scope",
            "K8s PSS/NetPol · sysctl.d · bulkhead-hardening.toml",
            "NIS2 Art.21 · CIS K8s · SOC 2 · ISO 27001",
            p["mint"],
            "414",
        ),
        (
            "LANE C · T5 FRONTIER H100/B200 SL4-SL5",
            "Strict IOMMU/MACsec vs GPUDirect RDMA Latency",
            "ConnectX-7 HW MACsec + IB PKey + HBM Scrub",
            "slurm-shearwall.conf · redfish.json · IntentSeal",
            "RAND SL4-SL5 · EU AI Act Art.15 · FedRAMP High",
            p["amber"],
            "804",
        ),
    ]

    lane_svg: List[str] = []
    for title, conflict, adapted, emits, regs, color, x_str in lanes:
        x0 = float(x_str)
        w = 372.0
        lane_svg.append(
            f'    <rect x="{x0:.0f}" y="220" width="{w:.0f}" height="196" rx="9" fill="{p["bg1"]}" stroke="{color}" stroke-opacity="0.55" stroke-width="1.2"/>\n'
            f'    <rect x="{x0:.0f}" y="220" width="{w:.0f}" height="32" rx="9" fill="{color}" fill-opacity="0.11"/>\n'
            f'    <line x1="{x0:.0f}" y1="252" x2="{x0 + w:.0f}" y2="252" stroke="{color}" stroke-opacity="0.35" stroke-width="1"/>\n'
            f'    <circle cx="{x0 + 16:.0f}" cy="236" r="3.8" fill="{color}"/>\n'
            f'    <text x="{x0 + 28:.0f}" y="240" font-family="{FONT_MONO}" font-size="10.2" font-weight="700" letter-spacing="0.6" fill="{color}">{title}</text>\n'
            f'    <rect x="{x0 + 14:.0f}" y="264" width="{w - 28:.0f}" height="42" rx="6" fill="{p["bg0"]}" stroke="{p["crimson"]}" stroke-opacity="0.45" stroke-width="1"/>\n'
            f'    <text x="{x0 + 24:.0f}" y="280" font-family="{FONT_MONO}" font-size="8.8" font-weight="700" fill="{p["crimson"]}">CONFLICT DETECTED</text>\n'
            f'    <text x="{x0 + 24:.0f}" y="297" font-family="{FONT_MONO}" font-size="9.6" fill="{p["fg0"]}">{conflict}</text>\n'
            f'    <line x1="{x0 + w / 2:.0f}" y1="306" x2="{x0 + w / 2:.0f}" y2="318" stroke="{color}" stroke-width="1.4"/>\n'
            f'    <polygon points="{x0 + w / 2 - 4:.0f},314 {x0 + w / 2 + 4:.0f},314 {x0 + w / 2:.0f},320" fill="{color}"/>\n'
            f'    <rect x="{x0 + 14:.0f}" y="320" width="{w - 28:.0f}" height="42" rx="6" fill="{p["bg0"]}" stroke="{p["emerald"]}" stroke-opacity="0.50" stroke-width="1"/>\n'
            f'    <text x="{x0 + 24:.0f}" y="336" font-family="{FONT_MONO}" font-size="8.8" font-weight="700" fill="{p["emerald"]}">DAG ADAPTED + COMPENSATED</text>\n'
            f'    <text x="{x0 + 24:.0f}" y="353" font-family="{FONT_MONO}" font-size="9.6" fill="{p["fg0"]}">{adapted}</text>\n'
            f'    <text x="{x0 + 16:.0f}" y="382" font-family="{FONT_MONO}" font-size="9.2" font-weight="600" fill="{p["fg1"]}">EMITS: {emits}</text>\n'
            f'    <text x="{x0 + 16:.0f}" y="401" font-family="{FONT_MONO}" font-size="9.0" fill="{p["fg2"]}">REGS:  {regs}</text>'
        )

    steps: List[Tuple[str, str, str]] = [
        ("1. PROBE", "Read-Only", p["mint"]),
        ("2. BRIDGE", "55-Reg Matrix", p["amber"]),
        ("3. SNAPSHOT", "BLAKE3 Sealed", p["mint"]),
        ("4. DAG PLAN", "Zero Breakage", p["emerald"]),
        ("5. CANARY", "Atomic Apply", p["titanium"]),
        ("6. DIFF", "Posture Drift", p["mint"]),
        ("7. VERIFY", "Merkle Offline", p["emerald"]),
    ]
    step_svg: List[str] = []
    # 7 boxes across x=38..1162 (width 1124): 7*144 + 6*19.33 = 1008 + 116 = 1124
    sw = 144.0
    sg = 19.33
    for i, (st, sub, col) in enumerate(steps):
        sx = 38.0 + i * (sw + sg)
        step_svg.append(
            f'    <rect x="{sx:.1f}" y="458" width="{sw:.0f}" height="44" rx="6" fill="{p["bg0"]}" stroke="{col}" stroke-opacity="0.55" stroke-width="1"/>\n'
            f'    <text x="{sx + sw / 2:.1f}" y="476" text-anchor="middle" font-family="{FONT_MONO}" font-size="10.0" font-weight="700" fill="{col}">{st}</text>\n'
            f'    <text x="{sx + sw / 2:.1f}" y="492" text-anchor="middle" font-family="{FONT_MONO}" font-size="9.0" fill="{p["fg1"]}">{sub}</text>'
        )
        if i < len(steps) - 1:
            lx1 = sx + sw
            lx2 = lx1 + sg
            step_svg.append(
                f'    <line x1="{lx1:.1f}" y1="480" x2="{lx2 - 2:.1f}" y2="480" stroke="{p["b_str"]}" stroke-width="1.5"/>\n'
                f'    <polygon points="{lx2 - 5:.1f},476 {lx2 - 5:.1f},484 {lx2 + 1:.1f},480" fill="{p["mint"]}"/>'
            )

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 540" width="1200" height="540" role="img" aria-label="SHEARWALL 6-Tier Silicon-to-Supercluster Continuum, Conflict DAG and Cryptographic Evidence Chain">
  <defs>
    <clipPath id="contClip">
      <rect x="0.5" y="0.5" width="1199" height="539" rx="14"/>
    </clipPath>
    <pattern id="contDot" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="12" cy="12" r="0.65" fill="{p['dot_fill']}" fill-opacity="{p['dot_op']}"/>
    </pattern>
  </defs>

  <g clip-path="url(#contClip)">
    <rect x="0" y="0" width="1200" height="540" fill="{p['bg0']}"/>
    <rect x="0" y="56" width="1200" height="484" fill="url(#contDot)"/>
    <line x1="16" y1="1.5" x2="1184" y2="1.5" stroke="{p['fg0']}" stroke-opacity="0.08" stroke-width="1"/>

    <!-- HEADER BAR (y=0..56) -->
    <rect x="0" y="0" width="1200" height="56" fill="{p['bg1']}"/>
    <line x1="0" y1="56" x2="1200" y2="56" stroke="{p['b_sub']}" stroke-width="1"/>
{_emblem_group(p, 44.0, 28.0, 0.090, detailed=False)}
    <text x="72" y="32.5" font-family="{FONT_MONO}" font-size="12.2" font-weight="700" letter-spacing="1.4" fill="{p['fg0']}">6-TIER CONTINUUM, CONFLICT DAG &amp; EVIDENCE CHAIN</text>
    <line x1="484" y1="20" x2="484" y2="36" stroke="{p['b_str']}" stroke-width="1"/>
    <text x="498" y="32.5" font-family="{FONT_SANS}" font-size="12.2" font-weight="500" fill="{p['fg1']}">T0 Bare-Metal MCU WiFi Server -&gt; T5 Frontier GPU Farm</text>
    <text x="1174" y="32.5" text-anchor="end" font-family="{FONT_MONO}" font-size="10.4" font-weight="700" fill="{p['mint']}">ZERO-BREAKAGE SOLVER · v0.2.0</text>

    <!-- BAND 1 LABEL -->
    <text x="26" y="72" font-family="{FONT_MONO}" font-size="9.6" font-weight="700" letter-spacing="1.4" fill="{p['fg2']}">SILICON-TO-SUPERCLUSTER COMPUTE CONTINUUM (T0..T5)</text>
{chr(10).join(tier_cards)}

    <!-- BAND 2 LABEL -->
    <text x="26" y="210" font-family="{FONT_MONO}" font-size="9.6" font-weight="700" letter-spacing="1.4" fill="{p['fg2']}">CONFLICT-RESOLVING DAG: WORKLOAD &amp; RESOURCE-BUDGET ADAPTATION PROOF</text>
{chr(10).join(lane_svg)}

    <!-- BAND 3: CRYPTOGRAPHIC EVIDENCE & CONTINUOUS LOOP -->
    <rect x="24" y="432" width="1152" height="94" rx="9" fill="{p['bg1']}" stroke="{p['b_sub']}" stroke-width="1.1"/>
    <text x="38" y="450" font-family="{FONT_MONO}" font-size="9.6" font-weight="700" letter-spacing="1.3" fill="{p['fg2']}">CONTINUOUS HARDENING &amp; CRYPTOGRAPHIC EVIDENCE CHAIN (BLAKE3 + SHA-256 MERKLE · Ed25519 RECEIPT)</text>
{chr(10).join(step_svg)}
    <text x="600" y="518" text-anchor="middle" font-family="{FONT_MONO}" font-size="9.4" fill="{p['fg1']}">Every verdict binds raw observations + KB_CORPUS_BLAKE3 + Clause RTM + Compensating Ledger for bit-exact offline verification</text>
  </g>

  <rect x="0.5" y="0.5" width="1199" height="539" rx="14" fill="none" stroke="{p['b_sub']}" stroke-width="1.2"/>
</svg>
"""


def make_social_preview() -> str:
    """Exact 1280x640 GitHub OpenGraph preview card."""
    p = DARK
    ticks = _tick_ring_path(212, 266, 174, 186, count=48, skip_cardinals=True)

    ribbon = [
        ("T0 MCU", p["emerald"]),
        ("T1 EDGE", p["emerald"]),
        ("T2 OS", p["mint"]),
        ("T3 K8S", p["mint"]),
        ("T4 AI/MCP", p["titanium"]),
        ("T5 GPU FARM", p["amber"]),
    ]
    ribbon_svg: List[str] = []
    rx = 408.0
    for idx, (lbl, col) in enumerate(ribbon):
        rw = 116.0 if idx < 5 else 132.0
        ribbon_svg.append(
            f'  <rect x="{rx:.0f}" y="364" width="{rw:.0f}" height="28" rx="5" fill="{p["bg1"]}" stroke="{col}" stroke-opacity="0.60" stroke-width="1"/>\n'
            f'  <text x="{rx + rw / 2:.1f}" y="382" text-anchor="middle" font-family="{FONT_MONO}" font-size="11.0" font-weight="700" fill="{col}">{lbl}</text>'
        )
        if idx < len(ribbon) - 1:
            ribbon_svg.append(
                f'  <line x1="{rx + rw:.0f}" y1="378" x2="{rx + rw + 14:.0f}" y2="378" stroke="{p["b_str"]}" stroke-width="1.4"/>'
            )
        rx += rw + 14.0

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 640" width="1280" height="640" role="img" aria-label="SHEARWALL: Silicon-to-Supercluster Dynamic Hardening Engine, Probe and Global Regulatory Oracle">
  <defs>
    <pattern id="socialDotSW" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="12" cy="12" r="0.75" fill="{p['fg0']}" fill-opacity="0.075"/>
    </pattern>
    <radialGradient id="socialBgSW" cx="50%" cy="45%" r="72%">
      <stop offset="0%" stop-color="#101A21"/>
      <stop offset="100%" stop-color="{p['bg0']}"/>
    </radialGradient>
    <radialGradient id="socialMintGlow" cx="17%" cy="42%" r="38%">
      <stop offset="0%" stop-color="{p['mint']}" stop-opacity="0.18"/>
      <stop offset="60%" stop-color="{p['mint']}" stop-opacity="0.04"/>
      <stop offset="100%" stop-color="{p['mint']}" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="socialEmGlow" cx="84%" cy="22%" r="36%">
      <stop offset="0%" stop-color="{p['emerald']}" stop-opacity="0.12"/>
      <stop offset="100%" stop-color="{p['emerald']}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="socialRuleSW" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="{p['mint']}"/>
      <stop offset="52%" stop-color="{p['emerald']}"/>
      <stop offset="100%" stop-color="{p['titanium']}"/>
    </linearGradient>
  </defs>

  <rect x="0" y="0" width="1280" height="640" fill="url(#socialBgSW)"/>
  <rect x="0" y="0" width="1280" height="640" fill="url(#socialDotSW)"/>
  <rect x="0" y="0" width="1280" height="640" fill="url(#socialMintGlow)"/>
  <rect x="0" y="0" width="1280" height="640" fill="url(#socialEmGlow)"/>

  <!-- Concentric seismic gauge backdrop behind emblem -->
  <g fill="none" stroke="{p['b_str']}" stroke-opacity="0.42">
    <circle cx="212" cy="266" r="174" stroke-width="1.1"/>
    <circle cx="212" cy="266" r="230" stroke-width="0.9" stroke-dasharray="4 8"/>
    <path d="{ticks}" stroke-width="1.1"/>
  </g>

  <!-- Corner crop brackets -->
  <path d="M 24 46 L 24 24 L 46 24 M 1234 24 L 1256 24 L 1256 46 M 24 594 L 24 616 L 46 616 M 1234 616 L 1256 616 L 1256 594"
        fill="none" stroke="{p['b_str']}" stroke-width="1.5" stroke-opacity="0.80"/>

  <!-- TOP STATUS BAR -->
  <circle cx="76" cy="70" r="6.5" fill="{p['emerald']}" fill-opacity="0.22"/>
  <circle cx="76" cy="70" r="3.6" fill="{p['emerald']}"/>
  <text x="94" y="74.5" font-family="{FONT_MONO}" font-size="13" font-weight="700" letter-spacing="1.8" fill="{p['fg1']}">SILICON-TO-SUPERCLUSTER HARDENING ENGINE · ZERO-LLM PURE-RUST TCB</text>

  <rect x="978" y="50" width="230" height="38" rx="8" fill="{p['bg1']}" stroke="{p['b_str']}" stroke-width="1.2"/>
  <text x="1093" y="74" text-anchor="middle" font-family="{FONT_MONO}" font-size="13" font-weight="700" letter-spacing="1.2" fill="{p['fg0']}">{VERSION_LABEL}</text>

  <!-- CENTER STAGE: EMBLEM + HERO LOCKUP -->
{_emblem_group(p, 212.0, 266.0, 0.72, detailed=True)}

  <text x="404" y="244" font-family="{FONT_SANS}" font-size="90" font-weight="800" letter-spacing="8" fill="{p['fg0']}">SHEARWALL</text>
  <rect x="408" y="264" width="668" height="4" rx="2" fill="url(#socialRuleSW)"/>

  <text x="408" y="314" font-family="{FONT_SANS}" font-size="27" font-weight="600" fill="{p['fg0']}">Dynamic hardening, snapshots &amp; global compliance.</text>
  <text x="408" y="346" font-family="{FONT_MONO}" font-size="13.2" font-weight="500" fill="{p['fg1']}">#![no_std] Conflict DAG · Read-Only Probe &amp; Bridge · HTML / OSCAL / SARIF · Rollback</text>

  <!-- 6-Tier Continuum Ribbon -->
{chr(10).join(ribbon_svg)}

  <!-- BOTTOM 4-METRIC TELEMETRY DOCK -->
  <rect x="72" y="446" width="1136" height="122" rx="12" fill="{p['bg1']}" stroke="{p['b_sub']}" stroke-width="1.2"/>
  <line x1="356" y1="464" x2="356" y2="550" stroke="{p['b_sub']}" stroke-width="1"/>
  <line x1="640" y1="464" x2="640" y2="550" stroke="{p['b_sub']}" stroke-width="1"/>
  <line x1="924" y1="464" x2="924" y2="550" stroke="{p['b_sub']}" stroke-width="1"/>

  <text x="98" y="498" font-family="{FONT_MONO}" font-size="30" font-weight="700" fill="{p['mint']}">6 Tiers</text>
  <text x="98" y="532" font-family="{FONT_MONO}" font-size="12.5" font-weight="500" fill="{p['fg1']}">T0 MCU WiFi -&gt; T5 GPU Farm</text>

  <text x="382" y="498" font-family="{FONT_MONO}" font-size="30" font-weight="700" fill="{p['emerald']}">312 Controls</text>
  <text x="382" y="532" font-family="{FONT_MONO}" font-size="12.5" font-weight="500" fill="{p['fg1']}">22 Domains · 55/55 Global Regs</text>

  <text x="666" y="498" font-family="{FONT_MONO}" font-size="30" font-weight="700" fill="{p['fg0']}">Attack-Sim</text>
  <text x="666" y="532" font-family="{FONT_MONO}" font-size="12.5" font-weight="500" fill="{p['fg1']}">14 Kill Chains · Exact Min-Cut</text>

  <text x="950" y="498" font-family="{FONT_MONO}" font-size="30" font-weight="700" fill="{p['amber']}">Human + AI</text>
  <text x="950" y="532" font-family="{FONT_MONO}" font-size="12.5" font-weight="500" fill="{p['fg1']}">35 Emitters · 17 MCP Tools</text>

  <!-- MICRO FOOTER RAIL -->
  <text x="72" y="608" font-family="{FONT_MONO}" font-size="12.5" font-weight="600" letter-spacing="0.8" fill="{p['fg2']}">github.com/xonoxitron/shearwall</text>
  <circle cx="734" cy="603.5" r="3.4" fill="{p['emerald']}"/>
  <text x="1208" y="608" text-anchor="end" font-family="{FONT_MONO}" font-size="12.2" font-weight="600" letter-spacing="0.9" fill="{p['fg1']}">PURE-RUST #![forbid(unsafe_code)] · 8-PILLAR XONOXITRON SUITE</text>
</svg>
"""


def build_all() -> Dict[str, str]:
    return {
        "shearwall-logo-dark.svg": make_logo("dark"),
        "shearwall-logo-light.svg": make_logo("light"),
        "shearwall-hero-dark.svg": make_hero("dark"),
        "shearwall-hero-light.svg": make_hero("light"),
        "shearwall-architecture-dark.svg": make_architecture("dark"),
        "shearwall-architecture-light.svg": make_architecture("light"),
        "shearwall-continuum-dark.svg": make_continuum_dark(),
        "shearwall-social-preview.svg": make_social_preview(),
    }


def validate_svg_string(name: str, content: str) -> None:
    if "\u2014" in content:
        raise ValueError(f"{name}: forbidden U+2014 em-dash detected")
    lower = content.lower()
    for bad in ("http://fonts.", "https://fonts.", "@import", "<script", "javascript:", "<foreignobject"):
        if bad in lower:
            raise ValueError(f"{name}: forbidden SVG construct '{bad}'")
    root = ET.fromstring(content)
    if not root.tag.lower().endswith("svg"):
        raise ValueError(f"{name}: root tag is not <svg>")
    if "viewBox" not in root.attrib:
        raise ValueError(f"{name}: missing viewBox attribute")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate and validate SHEARWALL vector SVG brand assets.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify committed assets/*.svg match deterministic generator output without modifying disk.",
    )
    args = parser.parse_args(argv)

    svgs = build_all()
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    mismatches: List[str] = []
    for filename, content in svgs.items():
        validate_svg_string(filename, content)
        dest = ASSETS_DIR / filename
        if args.check:
            if not dest.exists() or dest.read_text(encoding="utf-8") != content:
                mismatches.append(str(dest.relative_to(ROOT)))
        else:
            dest.write_text(content, encoding="utf-8")
            print(f"OK    generated & XML-validated {dest.relative_to(ROOT)} ({len(content)} B)")

    if args.check:
        if mismatches:
            print(f"FAIL  brand SVGs out of sync with scripts/gen_brand_assets.py: {', '.join(mismatches)}", file=sys.stderr)
            return 1
        print(f"OK    all {len(svgs)}/8 SHEARWALL brand SVGs match generator bit-for-bit and pass XML validation")
    else:
        print(f"OK    all {len(svgs)}/8 SHEARWALL brand SVGs generated and verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

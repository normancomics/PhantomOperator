#!/usr/bin/env python3
"""Generate a truthful X-ready PhantomOperator MCP/Bazaar launch card."""
from PIL import Image, ImageDraw, ImageFont, ImageFilter
from pathlib import Path
import random

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'assets' / 'phantomoperator-bazaar-mcp-launch.png'
LOGO = ROOT / 'assets' / 'phantom-operator-logo.png'
FONT = '/nix/store/zdxpbxr8s3npw71icfxx7x230vsqil0h-dejavu-fonts-minimal-2.37/share/fonts/truetype/DejaVuSans.ttf'
BOLD = FONT

W, H = 1200, 675
img = Image.new('RGB', (W, H), '#05080c')
d = ImageDraw.Draw(img)

# Subtle grid + green scan paths.
for x in range(0, W, 48): d.line((x, 0, x, H), fill='#0b1820', width=1)
for y in range(0, H, 48): d.line((0, y, W, y), fill='#0b1820', width=1)
random.seed(402)
for _ in range(70):
    x, y = random.randrange(W), random.randrange(H)
    d.rectangle((x, y, x + random.randrange(1, 5), y + random.randrange(1, 5)), fill='#0b2b2b')
for y in [123, 185, 550]:
    d.line((55, y, W - 55, y), fill='#00d8bd', width=1)

font_small = ImageFont.truetype(FONT, 22)
font_label = ImageFont.truetype(BOLD, 25)
font_title = ImageFont.truetype(BOLD, 70)
font_sub = ImageFont.truetype(BOLD, 31)
font_mono = ImageFont.truetype(FONT, 21)

# Logo.
logo = Image.open(LOGO).convert('RGBA')
logo.thumbnail((154, 154))
img.paste(logo, (58, 42), logo)

d = ImageDraw.Draw(img)
d.text((235, 58), 'PHANTOMOPERATOR', font=font_label, fill='#c8fff4')
d.text((235, 91), 'AUTHORIZED PRIVACY & OPSEC INFRASTRUCTURE', font=font_small, fill='#70a7a5')

# Main message.
d.text((58, 225), 'MCP TOOLS', font=font_title, fill='#f1fffd')
d.text((58, 302), 'NOW BAZAAR-READY', font=font_title, fill='#00f5d4')
d.text((62, 392), '11 paid tools · Base USDC x402 · MCP / A2A · ERC-8004', font=font_sub, fill='#bce2de')

# Right info panel.
panel = (760, 214, 1140, 485)
d.rounded_rectangle(panel, radius=18, fill='#09151b', outline='#00f5d4', width=2)
d.text((792, 246), 'DISCOVERY ENDPOINT', font=font_label, fill='#00f5d4')
d.text((792, 289), 'freysaai.freysa.dev', font=font_mono, fill='#ffffff')
d.text((792, 319), '/mcp/x402', font=font_mono, fill='#00f5d4')
d.line((792, 357, 1108, 357), fill='#1d4246', width=1)
d.text((792, 379), 'No fake volume.', font=font_label, fill='#ffb55f')
d.text((792, 415), 'Real tools. Real x402 payments.', font=font_small, fill='#bce2de')

# Footer.
d.rounded_rectangle((58, 563, 1140, 627), radius=14, fill='#00f5d4')
d.text((84, 580), 'FREE PUBLIC WEBSITE PRIVACY PREVIEW  →  freysaai.freysa.dev', font=font_label, fill='#031111')
d.text((58, 645), '@phntmop  ·  authorized targets only  ·  public-exposure signals, not a pentest', font=font_small, fill='#719392')

img.save(OUT, 'PNG', optimize=True)
print(OUT)

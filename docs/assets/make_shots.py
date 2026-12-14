#!/usr/bin/env python3
"""Render plain-text CLI captures into professional terminal-style PNGs.

This is a docs helper (not part of the runtime framework). It turns the files in
`.shots/` into the images committed under `docs/assets/`.

Usage:  make_shots.py <in.txt> <out.png> "<window title>"
"""
import re
import sys

from PIL import Image, ImageDraw, ImageFont

MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

BG = (13, 17, 23)
BAR = (22, 27, 34)
BORDER = (48, 54, 61)
FG = (201, 209, 217)
GREEN = (63, 185, 80)
CYAN = (86, 182, 194)
YEL = (210, 153, 34)
RED = (248, 81, 73)
GREY = (139, 148, 158)
MAG = (188, 140, 255)

ANSI = re.compile("\x1b\\[[0-9;]*[A-Za-z]")


def color_for(line):
    if line.startswith("[+]"):
        return GREEN
    if line.startswith("[*]"):
        return CYAN
    if line.startswith("[!]"):
        return YEL
    if line.startswith("[x]"):
        return RED
    if line.lstrip().startswith("=="):
        return MAG
    if re.match(r"^ok \d", line):
        return GREEN
    if line.startswith("not ok"):
        return RED
    return FG


def render(infile, outfile, title):
    raw = open(infile, errors="replace").read()
    lines = [ANSI.sub("", ln.rstrip("\n")) for ln in raw.split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()

    font = ImageFont.truetype(MONO, 15)
    title_font = ImageFont.truetype(MONO_B, 13)
    lh = 21
    pad = 18
    bar_h = 30
    longest = max((font.getlength(ln) for ln in lines), default=80)
    width = int(min(max(longest + 2 * pad, 560), 1180))
    height = bar_h + pad + lh * len(lines) + pad

    img = Image.new("RGB", (width, height), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, bar_h], fill=BAR)
    d.line([0, bar_h, width, bar_h], fill=BORDER)
    for i, c in enumerate((RED, YEL, GREEN)):
        x = 16 + i * 18
        d.ellipse([x, 10, x + 10, 20], fill=c)
    d.text((width / 2, bar_h / 2), title, font=title_font, fill=GREY, anchor="mm")

    y = bar_h + pad - 4
    for line in lines:
        d.text((pad, y), line, font=font, fill=color_for(line))
        y += lh
    img.save(outfile)
    print(f"{outfile}  {width}x{height}")


if __name__ == "__main__":
    render(sys.argv[1], sys.argv[2], sys.argv[3])

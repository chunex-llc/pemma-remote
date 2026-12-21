#!/usr/bin/env python3
"""Makes every icon the program uses from the Pemma app icon (res/pemma/icon-only.png).

Replaces RustDesk's icons: the Windows .ico files, the macOS .icns and tray icons, the PNGs
the Rust and Flutter sides embed. Needs ImageMagick's `convert`. Run from the repository root:

    python3 res/pemma/make-icons.py

The generated files are committed; run this only when the source icon changes.
"""
import os
import struct
import subprocess
import sys
import tempfile

SRC = "res/pemma/icon-only.png"
# The icon's background colour, made transparent for the small tray icons.
BACKGROUND = "#f3efea"


def convert(*args):
    subprocess.run(["convert", *args], check=True)


def resize(src, size, out, extra=()):
    convert(src, "-resize", f"{size}x{size}", *extra, out)


def rounded(src, out, size=1024, radius_ratio=0.2237):
    """The icon on a rounded square (what macOS expects an app icon to carry itself)."""
    r = int(size * radius_ratio)
    convert(src, "-resize", f"{size}x{size}", "(", "-size", f"{size}x{size}", "xc:none", "-fill", "white",
            "-draw", f"roundrectangle 0,0 {size - 1},{size - 1} {r},{r}", ")", "-alpha", "set",
            "-compose", "DstIn", "-composite", out)


def write_icns(path, pngs):
    """pngs: {ostype: png path}. Each entry is the type, its length, then the PNG data."""
    body = b""
    for ostype, png in pngs.items():
        data = open(png, "rb").read()
        body += ostype.encode() + struct.pack(">I", len(data) + 8) + data
    with open(path, "wb") as f:
        f.write(b"icns" + struct.pack(">I", len(body) + 8) + body)


def main():
    if not os.path.exists(SRC):
        sys.exit(f"missing {SRC}; run from the repository root")
    tmp = tempfile.mkdtemp()
    sizes = {}
    for s in (16, 20, 24, 32, 40, 48, 64, 128, 256, 512, 1024):
        p = f"{tmp}/{s}.png"
        resize(SRC, s, p)
        sizes[s] = p

    # Windows: the application icon, and the small tray icon (the flower on a transparent ground).
    convert(*[sizes[s] for s in (16, 20, 24, 32, 40, 48, 64, 128, 256)], "res/icon.ico")
    convert(*[sizes[s] for s in (16, 20, 24, 32, 40, 48, 64, 128, 256)],
            "flutter/windows/runner/resources/app_icon.ico")
    flower = f"{tmp}/flower.png"
    convert(SRC, "-fuzz", "6%", "-transparent", BACKGROUND, flower)
    tray = []
    for s in (16, 24, 32, 48):
        p = f"{tmp}/tray{s}.png"
        resize(flower, s, p)
        tray.append(p)
    convert(*tray, "res/tray-icon.ico")

    # PNGs the Rust side embeds and the packaging scripts use.
    resize(SRC, 32, "res/32x32.png")
    resize(SRC, 64, "res/64x64.png")
    resize(SRC, 128, "res/128x128.png")
    resize(SRC, 256, "res/128x128@2x.png")
    resize(SRC, 1024, "res/icon.png")
    rounded(SRC, "res/mac-icon.png")
    # macOS menu bar icons (2x), colour on a transparent ground.
    resize(flower, 44, "res/mac-tray-dark-x2.png")
    resize(flower, 44, "res/mac-tray-light-x2.png")
    # The Flutter app's own image (the small window).
    resize(SRC, 256, "flutter/assets/icon.png")

    # macOS application icon.
    mac = {}
    for ostype, s in (("ic07", 128), ("ic08", 256), ("ic09", 512), ("ic10", 1024)):
        p = f"{tmp}/mac{s}.png"
        rounded(SRC, p, size=s)
        mac[ostype] = p
    write_icns("flutter/macos/Runner/AppIcon.icns", mac)
    print("icons written")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Genera iconos PNG de Código 2FA para Android a partir del diseño del favicon."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "android" / "app" / "src" / "main" / "res"

TEAL = (15, 122, 108, 255)
RING = (215, 244, 238, 255)
LIME = (198, 239, 74, 255)
WHITE = (255, 255, 255, 255)

MIPMAP = {
    "mipmap-mdpi": 48,
    "mipmap-hdpi": 72,
    "mipmap-xhdpi": 96,
    "mipmap-xxhdpi": 144,
    "mipmap-xxxhdpi": 192,
}

FOREGROUND = {
    "mipmap-mdpi": 108,
    "mipmap-hdpi": 162,
    "mipmap-xhdpi": 216,
    "mipmap-xxhdpi": 324,
    "mipmap-xxxhdpi": 432,
}


def font_for(size):
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    ]
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def draw_mark(img, box, rounded=True):
    draw = ImageDraw.Draw(img)
    x0, y0, x1, y1 = box
    size = x1 - x0
    if rounded:
        radius = int(size * 0.25)
        draw.rounded_rectangle(box, radius=radius, fill=TEAL)
    cx = (x0 + x1) / 2
    cy = (y0 + y1) / 2
    ring_r = size * 0.328
    stroke = max(2, int(size * 0.069))
    ring_box = [cx - ring_r, cy - ring_r, cx + ring_r, cy + ring_r]
    draw.ellipse(ring_box, outline=RING, width=stroke)
    draw.arc(ring_box, start=-90, end=30, fill=LIME, width=stroke)
    font = font_for(int(size * 0.42))
    text = "2"
    bbox = draw.textbbox((0, 0), text, font=font)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    draw.text((cx - tw / 2 - bbox[0], cy - th / 2 - bbox[1] + size * 0.02), text, font=font, fill=WHITE)


def save_png(path, image):
    path.parent.mkdir(parents=True, exist_ok=True)
    image.save(path, "PNG")


def main():
    for folder, size in MIPMAP.items():
        icon = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        draw_mark(icon, (0, 0, size - 1, size - 1), rounded=True)
        save_png(RES / folder / "ic_launcher.png", icon)
        save_png(RES / folder / "ic_launcher_round.png", icon)

    for folder, size in FOREGROUND.items():
        fg = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        inset = int(size * 0.18)
        draw_mark(fg, (inset, inset, size - inset - 1, size - inset - 1), rounded=False)
        save_png(RES / folder / "ic_launcher_foreground.png", fg)

    play = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
    draw_mark(play, (0, 0, 511, 511), rounded=True)
    save_png(ROOT / "android" / "app" / "src" / "main" / "ic_launcher-playstore.png", play)
    print("Iconos de Android generados.")


if __name__ == "__main__":
    main()

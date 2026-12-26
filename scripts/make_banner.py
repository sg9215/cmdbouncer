#!/usr/bin/env python3
"""Generate the cmdbouncer banner (1600x420), matching the portfolio banner
design language: near-black navy gradient background, left accent bar, white
wordmark + tagline, accent-colored stats line, right-side motif.
Accent for this skill: teal #03fcfc (chosen by constrained max-min-distance
sampling against all previously recorded family accents).
Motif: a command chain (a && b && c && d) where the fourth node is dim and
crossed out - the bouncer stops the last link."""
import os
import random

from PIL import Image, ImageDraw, ImageFont

W, H = 1600, 420
BG_TOP = (17, 17, 28)
BG_BOT = (10, 10, 19)
ACCENT = (3, 252, 252)            # teal #03fcfc
ACCENT_DIM = (3, 140, 140)        # dimmed teal for stopped node
WHITE_WORD = (230, 230, 245)
WHITE_TAG = (214, 214, 238)

FONT_DIR = '/usr/share/fonts/truetype/dejavu'
BOLD = os.path.join(FONT_DIR, 'DejaVuSans-Bold.ttf')
REG = os.path.join(FONT_DIR, 'DejaVuSans.ttf')

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   '..', 'assets', 'banner.png')


def fit(text, path, size, max_w):
    """Largest font size <= size whose rendered width fits max_w."""
    while size > 20:
        f = ImageFont.truetype(path, size)
        w = f.getbbox(text)[2] - f.getbbox(text)[0]
        if w <= max_w:
            return f, w
        size -= 3
    return ImageFont.truetype(path, size), size


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)

    # --- background: vertical gradient + fine noise ---
    base = Image.new('RGB', (W, H))
    px = base.load()
    random.seed(42)
    for y in range(H):
        t = y / (H - 1)
        r = int(BG_TOP[0] + (BG_BOT[0] - BG_TOP[0]) * t)
        g = int(BG_TOP[1] + (BG_BOT[1] - BG_TOP[1]) * t)
        b = int(BG_TOP[2] + (BG_BOT[2] - BG_TOP[2]) * t)
        for x in range(W):
            n = random.randint(-2, 2)
            px[x, y] = (max(0, r + n), max(0, g + n), max(0, b + n))

    overlay = Image.new('RGBA', (W, H), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)

    # --- left vertical accent bar (family layout) ---
    od.rounded_rectangle([76, 118, 83, 340], radius=3, fill=ACCENT + (255,))

    # --- text stack ---
    word = 'cmdbouncer'
    f_word, _ = fit(word, BOLD, 92, 930)
    od.text((110, 122), word, font=f_word, fill=WHITE_WORD + (255,))

    tagline = 'The bouncer for AI-agent shell commands: verdicts at the door.'
    f_tag, _ = fit(tagline, REG, 46, 880)
    od.text((110, 243), tagline, font=f_tag, fill=WHITE_TAG + (255,))

    stats = 'ALLOW / CONFIRM / UNKNOWN / DENY · offline · 0 dependencies'
    f_st, _ = fit(stats, BOLD, 33, 880)
    od.text((110, 306), stats, font=f_st, fill=ACCENT + (255,))

    # --- right motif: command chain, last link stopped by the bouncer ---
    cx, cy = 1250, 210
    box_w, box_h, gap = 92, 56, 26
    xs = [cx - 1.5 * (box_w + gap) + 10, cx - 0.5 * (box_w + gap) + 10,
          cx + 0.5 * (box_w + gap) + 10, cx + 1.5 * (box_w + gap) + 10]
    labels = ['a', 'b', 'c', 'd']
    ops = ['&&', '&&', '&&']
    f_op = ImageFont.truetype(BOLD, 26)
    f_lbl = ImageFont.truetype(BOLD, 34)

    for k, (x, lbl) in enumerate(zip(xs, labels)):
        stopped = k == 3
        col = ACCENT_DIM if stopped else ACCENT
        alpha = 150 if stopped else 230
        od.rounded_rectangle([x, cy - box_h / 2, x + box_w, cy + box_h / 2],
                             radius=10, outline=col + (alpha,), width=4)
        tb = od.textbbox((0, 0), lbl, font=f_lbl)
        tw, th = tb[2] - tb[0], tb[3] - tb[1]
        od.text((x + box_w / 2 - tw / 2 - tb[0],
                 cy - th / 2 - tb[1]), lbl, font=f_lbl, fill=col + (alpha,))
        if stopped:
            # crossed out: the bouncer refuses this link
            od.line([x + 6, cy - box_h / 2 + 6, x + box_w - 6, cy + box_h / 2 - 6],
                    fill=(240, 80, 80) + (255,), width=5)
        if k < 3:
            tb2 = od.textbbox((0, 0), ops[k], font=f_op)
            ow = tb2[2] - tb2[0]
            mid = x + box_w + gap / 2
            od.text((mid - ow / 2, cy - 16), ops[k], font=f_op,
                    fill=ACCENT + (200,))

    # gate arc over the last node: the checkpoint
    od.arc([xs[3] - 14, cy - box_h / 2 - 22, xs[3] + box_w + 14, cy + box_h / 2 + 22],
           start=200, end=340, fill=ACCENT + (120,), width=3)

    img = Image.alpha_composite(base.convert('RGBA'), overlay).convert('RGB')
    img.save(OUT, 'PNG')
    print(f'wrote {OUT} ({img.size[0]}x{img.size[1]})')


if __name__ == '__main__':
    main()

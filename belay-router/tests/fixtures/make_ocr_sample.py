"""Render the OCR test image: synthetic text, Pillow's built-in font. Usage: make_fixture.py <out.png>"""
import sys
from PIL import Image, ImageDraw, ImageFont
lines = ["Deploy notes for staging", "Owner: platform team", "GitHub token: ghp_" + "R8xk2LmQ9vTz4NpW7yHc3JdF6sBa1GeK0uVo", "Rotate it after the release."]
font = ImageFont.load_default(size=26)
img = Image.new("L", (900, 220), 255)
d = ImageDraw.Draw(img)
for i, t in enumerate(lines):
    d.text((24, 20 + i * 46), t, font=font, fill=0)
img.save(sys.argv[1], optimize=True)
print(img.size)

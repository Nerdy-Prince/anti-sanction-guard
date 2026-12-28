"""Render the toolbar and README assets with PyGObject (Rsvg 2.0) and Pillow."""
from pathlib import Path
from io import BytesIO
import gi
from PIL import Image

gi.require_version('Rsvg', '2.0')
from gi.repository import Rsvg

ROOT = Path(__file__).resolve().parent


def render(svg):
    pix = Rsvg.Handle.new_from_data(svg.encode()).get_pixbuf()
    return Image.open(BytesIO(pix.save_to_bufferv('png', [], [])[1])).convert('RGBA')


mark = render((ROOT / 'guard.svg').read_text())
# Toolbar variant: one-pixel keyline, solid fill and a pixel-aligned crossbar.
small = render('''<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 16 16">
<path fill="#48f4d2" stroke="#071a30" stroke-linejoin="round" d="M8 .5 15.5 3V7Q15.5 12 8 15.5Q.5 12 .5 7V3Z"/>
<path fill="#071a30" fill-rule="evenodd" d="M7 3H9L13 11H10.5L10 10H6L5.5 11H3Z M8 5.5 6.9 8H9.1Z"/>
</svg>''')
for size in (16, 20, 24, 28, 32, 40):
    small.resize((size, size), Image.Resampling.LANCZOS).save(ROOT / f'icon{size}.png')
for size in (48, 128):
    mark.resize((size, size), Image.Resampling.LANCZOS).save(ROOT / f'icon{size}.png')

# Offset topographic curves frame the wordmark without external resources.
lines = ''.join(
    f'<path d="M{810+i*14} -50 C{1210+i*6} 145 {800+i*18} 255 {1250+i*10} 490"/>'
    for i in range(55)
)
hero = render(f'''<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="410">
<defs><linearGradient id="ink"><stop stop-color="#071424"/><stop offset="1" stop-color="#093846"/></linearGradient></defs>
<rect width="1600" height="410" rx="32" fill="url(#ink)"/>
<g fill="none" stroke="#3de3d0" stroke-width="1.6" opacity=".24">{lines}</g>
<text x="374" y="127" font-family="DejaVu Sans Mono" font-size="27" letter-spacing="5" fill="#70f5d6">CHROME  /  MANIFEST V3</text>
<text x="366" y="231" font-family="DejaVu Sans" font-weight="bold" font-size="94" letter-spacing="-4" fill="#f3faff">AntiSanction <tspan fill="#66f5d6">Guard</tspan></text>
<text x="372" y="305" font-family="DejaVu Sans" font-size="40" fill="#c2d8e6">Choose your route. Check your exit IP.</text></svg>''')
hero.alpha_composite(mark.resize((260, 260), Image.Resampling.LANCZOS), (64, 75))
hero.save(ROOT.parent / 'docs' / 'banner.png', optimize=True)

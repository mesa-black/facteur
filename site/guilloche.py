#!/usr/bin/env python3
"""
The background of the page: a guilloché rosette, the fine interlaced curves
engraved on stamps, banknotes and registered-mail forms so that they cannot
be copied by hand. Security printing, for a tool about mail security.

Generated from fixed numbers, so the same command writes the same file:
python3 guilloche.py > guilloche.svg
"""
import math

SIZE = 1000
C = SIZE / 2
out = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" fill="none" stroke="#000" stroke-width="1">' % (SIZE, SIZE)]


def curve(radius, amp, lobes, phase):
    # Sixteen points per lobe: smooth at the size it is shown, and a file a
    # tenth of the size of one drawn at screen resolution.
    steps = lobes * 16
    pts = []
    for i in range(steps + 1):
        t = 2 * math.pi * i / steps
        r = radius + amp * math.sin(lobes * t + phase) + amp * .35 * math.sin((lobes * 3) * t - phase * 2)
        pts.append('%.0f %.0f' % (C + r * math.cos(t), C + r * math.sin(t)))
    return 'M' + ' L'.join(pts) + 'Z'


# Three bands, each a set of the same wave shifted in phase: where they cross,
# the eye sees the woven ribbon a guilloché is made of.
for radius, amp, lobes, count in [(440, 26, 24, 14), (330, 22, 18, 12), (220, 18, 12, 10)]:
    d = [curve(radius, amp, lobes, 2 * math.pi * k / count) for k in range(count)]
    out.append('<path d="%s"/>' % ' '.join(d))
# The rings that frame the bands.
for r in (482, 476, 372, 366, 268, 262, 150):
    out.append('<circle cx="%d" cy="%d" r="%d"/>' % (C, C, r))
out.append('</svg>')
print(''.join(out))

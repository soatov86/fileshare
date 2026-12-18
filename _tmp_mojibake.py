# -*- coding: utf-8 -*-
"""Barcha static fayllarda mojizaga aylangan (mojibake) belgilarni topish."""
import io, os, re

d = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
# mojibake belgilari: kirill + ‰ Ґ € â Ð Ñ kombinatsiyalari
BAD = re.compile(r'[\u0400-\u04FF][\u2030\u0490\u0491\u20AC\u00A5\u2019\u2018\u201C\u201D\u20AC\u0161\u017E\u0152\u0153\u20AC]')
for fn in sorted(os.listdir(d)):
    if not fn.endswith(('.html', '.js', '.css')):
        continue
    p = os.path.join(d, fn)
    src = io.open(p, encoding='utf-8', errors='replace').read()
    for i, line in enumerate(src.split('\n'), 1):
        for m in BAD.finditer(line):
            seg = line[max(0, m.start() - 25):m.start() + 25]
            print('%-16s L%-5d %r' % (fn, i, seg))

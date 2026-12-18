# -*- coding: utf-8 -*-
"""register.html: mojibake'langan '≥' ni tiklash + label'larni i18n ga ulash."""
import io, os

P = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'register.html')
b = bytearray(io.open(P, 'rb').read())

BAD = bytes([0xD0, 0xB2, 0xE2, 0x80, 0xB0, 0xD2, 0x90])   # U+0432 U+2030 U+0490
GOOD = bytes([0xE2, 0x89, 0xA5])                          # U+2265  ≥

n = b.count(BAD)
if n == 0:
    raise SystemExit('mojibake baytlari topilmadi')
b = b.replace(BAD, GOOD)
print('tiklandi: %d ta >= belgisi' % n)

src = b.decode('utf-8')
pairs = [
    ('<label>Login (\u2265 belgi):</label>'.replace(' belgi', '3 belgi'),
     '<label data-i18n="reg.loginMin">Login (\u22653 belgi):</label>'),
    ('<label>Parol (\u22654 belgi):</label>',
     '<label data-i18n="reg.passMin">Parol (\u22654 belgi):</label>'),
]
for old, new in pairs:
    if old not in src:
        raise SystemExit('topilmadi: %r' % old.encode('unicode_escape').decode())
    src = src.replace(old, new)
    print('i18n ga ulandi')

with io.open(P, 'wb') as fh:
    fh.write(src.encode('utf-8'))
print('register.html OK')

import re, io, os, collections

p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'i18n.js')
src = io.open(p, encoding='utf-8').read()
marks = [(m.group(1), m.start()) for m in re.finditer(r'(?m)^  (uz|ru|en): \{', src)]
marks.append(('END', len(src)))
blocks = {marks[i][0]: src[marks[i][1]:marks[i + 1][1]] for i in range(len(marks) - 1)}
keyre = re.compile(r"'([A-Za-z0-9_.]+)'\s*:\s*'((?:[^'\\]|\\.)*)'")

for L in ('uz', 'ru', 'en'):
    keys = [m.group(1) for m in keyre.finditer(blocks[L])]
    dup = {k: c for k, c in collections.Counter(keys).items() if c > 1}
    print('%s: takror kalitlar: %d' % (L, len(dup)))
    for k in dup:
        vals = [m.group(2) for m in keyre.finditer(blocks[L]) if m.group(1) == k]
        print('   %-40s %s' % (k, ' | '.join(vals)))

# uz bloki ichida ruscha qiymat bormi?
print('\n=== UZ blokida kirill qiymatlar ===')
for m in keyre.finditer(blocks['uz']):
    if re.search(r'[\u0400-\u04FF]', m.group(2)):
        print('   L%d %-40s %s' % (src[:m.start()].count('\n') + 1, m.group(1), m.group(2)))

# uz bloki qayerda tugaydi — t() fallback
i = src.find('function t(')
print('\n=== t() ===')
print(src[i:i + 700] if i > 0 else 't() topilmadi')

import re, io, os

p = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'i18n.js')
src = io.open(p, encoding='utf-8').read()
marks = [(m.group(1), m.start()) for m in re.finditer(r'(?m)^  (uz|ru|en): \{', src)]
marks.append(('END', len(src)))
blocks = {marks[i][0]: src[marks[i][1]:marks[i + 1][1]] for i in range(len(marks) - 1)}

# bir va ikki xil qo'shtirnoqni hisobga oladi
keyre = re.compile(r"""(['"])([A-Za-z0-9_.]+)\1\s*:\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')""")

def parse(b):
    out = {}
    for m in keyre.finditer(b):
        v = m.group(3) if m.group(3) is not None else m.group(4)
        out[m.group(2)] = v
    return out

map_ = {L: parse(blocks[L]) for L in ('uz', 'ru', 'en')}
for L in map_:
    print('%s: %d kalit' % (L, len(map_[L])))

allk = sorted(set().union(*[set(v) for v in map_.values()]))
print('JAMI: %d' % len(allk))

print('\n=== KAM KALITLAR ===')
for L in ('uz', 'ru', 'en'):
    miss = [k for k in allk if k not in map_[L]]
    print('%s: %d %s' % (L, len(miss), miss))

def latin(s): return re.search(r'[A-Za-z]', s)
def cyr(s): return re.search(r'[\u0400-\u04FF]', s)

print('\n=== RU hali ham lotincha (tarjima qilinmagan) ===')
n = 0
for k in allk:
    if k in map_['ru'] and k in map_['uz'] and not cyr(map_['ru'][k]) and latin(map_['ru'][k]) and map_['ru'][k] == map_['uz'][k]:
        print('   %-40s %s' % (k, map_['ru'][k])); n += 1
print('jami: %d' % n)

print('\n=== EN hali uzacha (o\'zbekcha qo\'shimcha belgilar yoki aynan uz) ===')
n = 0
for k in allk:
    if k in map_['en'] and k in map_['uz'] and map_['en'][k] == map_['uz'][k] and latin(map_['en'][k]):
        print('   %-40s %s' % (k, map_['en'][k])); n += 1
print('jami: %d' % n)

print('\n=== UZ blokida kirillcha ===')
for k, v in map_['uz'].items():
    if cyr(v):
        print('   %-40s %s' % (k, v))

# -*- coding: utf-8 -*-
"""i18n.js ga kalit qo'shish/yangilash.
Blok chegaralari: uz/ru/en boshlanishlari va I18N obyektini yopuvchi `};` qatori.
(Oldingi xato: en bloki fayl oxirigacha olinib, qo'shimalar obyekt tashqarisiga tushgan.)"""
import io, os, re

P = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'i18n.js')
SRC = io.open(P, encoding='utf-8').read()


def spans(src):
    m = [(x.group(1), x.start()) for x in re.finditer(r'(?m)^  (uz|ru|en): \{', src)]
    # obyekt yopilishi — keyingi til bloki emas, balki `};` qatori
    close = re.search(r'(?m)^\};', src)
    if not close:
        raise SystemExit('I18N obyekti yopilishi (};) topilmadi')
    m.append(('END', close.start()))
    out = {m[i][0]: (m[i][1], m[i + 1][1]) for i in range(len(m) - 1)}
    if 'END' not in [x[0] for x in m[:-1]] and len(out) != 3:
        raise SystemExit('til bloklarini topishda xato: %s' % list(out))
    return out


def apply(src, lang, key, val):
    a, b = spans(src)[lang]
    block = src[a:b]
    pat = re.compile(r"(?m)^([ \t]*)'%s':\s*(?:'[^']*'|\"[^\"]*\"),[ \t]*$" % re.escape(key))
    m = pat.search(block)
    if m:
        block2 = pat.sub(lambda mm: "%s'%s': '%s'," % (mm.group(1), key, val), block, count=1)
        act = 'yangilandi'
    else:
        # blokning o'z yopilish `}` ini topamiz (blok ichidagi oxirgisi)
        idx = block.rfind('}')
        if idx < 0:
            raise SystemExit('%s bloki yopilishi topilmadi' % lang)
        block2 = block[:idx] + "    '%s': '%s',\n  " % (key, val) + block[idx:]
        act = 'qoshildi'
    return src[:a] + block2 + src[b:], act


EDITS = [
    ('uz', 'admin.server.uptime', 'Ish vaqti'),
    ('uz', 'admin.server.load', 'Yuklama (1 daq)'),
    ('en', 'admin.server.uptime.kun', 'd'),
    ('en', 'admin.server.uptime.soat', 'h'),
    ('en', 'admin.server.uptime.daq', 'min'),
    ('en', 'admin.server.load', 'Load (1 min)'),
    ('en', 'admin.server.online', 'Online (5 min)'),
    ('ru', 'admin.ips.title', 'IP-allowlist'),
    ('ru', 'admin.server.load', 'Нагрузка (1 мин)'),
    ('ru', 'admin.server.online', 'Онлайн (5 мин)'),
    ('ru', 'admin.settings.rateLimit', 'Ограничение частоты'),
    ('uz', 'admin.common.deleteShort', 'O\\\'chirish'),
    ('ru', 'admin.common.deleteShort', 'Удалить'),
    ('en', 'admin.common.deleteShort', 'Delete'),
    ('uz', 'admin.common.logoutAll', 'Barcha qurilmalardan chiqarish'),
    ('ru', 'admin.common.logoutAll', 'Выйти на всех устройствах'),
    ('en', 'admin.common.logoutAll', 'Sign out of all devices'),
    ('uz', 'admin.common.plusDays', 'Yana 7 kun'),
    ('ru', 'admin.common.plusDays', 'Ещё 7 дней'),
    ('en', 'admin.common.plusDays', '7 more days'),
    ('uz', 'home.addFile', 'Qo\\\'shimcha fayl qo\\\'shish'),
    ('ru', 'home.addFile', 'Добавить ещё файл'),
    ('en', 'home.addFile', 'Add another file'),
    ('uz', 'home.uploadShort', 'Yuklash'),
    ('ru', 'home.uploadShort', 'Загрузить'),
    ('en', 'home.uploadShort', 'Upload'),
    ('uz', 'home.selectAll', 'Barchasini tanlash'),
    ('ru', 'home.selectAll', 'Выбрать все'),
    ('en', 'home.selectAll', 'Select all'),
    ('uz', 'reg.loginMin', 'Login (\u22653 belgi):'),
    ('ru', 'reg.loginMin', 'Логин (\u22653 знаков):'),
    ('en', 'reg.loginMin', 'Login (\u22653 characters):'),
    ('uz', 'reg.passMin', 'Parol (\u22654 belgi):'),
    ('ru', 'reg.passMin', 'Пароль (\u22654 знаков):'),
    ('en', 'reg.passMin', 'Password (\u22654 characters):'),
]

out = SRC
for lang, key, val in EDITS:
    out, act = apply(out, lang, key, val)
    print('%s %s -> %s' % (lang, key, act))

# tekshiruv: har bir qo'shilgan kalit o'z bloki ichida bo'lishi shart
sp = spans(out)
for lang, key, _ in EDITS:
    a, b = sp[lang]
    if "'%s':" % key not in out[a:b]:
        raise SystemExit('XATO: %s %s o\'z bloki ichida emas!' % (lang, key))

with io.open(P, 'wb') as fh:
    fh.write(out.encode('utf-8'))
print('\nOK: %d kalit, barchasi o\'z bloki ichida' % len(EDITS))

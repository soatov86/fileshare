# -*- coding: utf-8 -*-
"""Dinamik innerHTML ichidagi hardcoded title="..." larni joriy til tarjimasisiga o'tkazish."""
import io, os

FILES = {
    'admin.html': [
        ("title=\"O'chirish\"", "title=\"${t('admin.common.deleteShort')}\""),
        ("title=\"Barcha qurilmalardan chiqarish\" data-i18n-title=\"admin.users.revokeTitle\"",
         "title=\"${t('admin.common.logoutAll')}\""),
    ],
    'dashboard.js': [
        ("title=\"O'chirish\"", "title=\"${t('admin.common.deleteShort')}\""),
        ("title=\"+7 kun\"", "title=\"${t('admin.common.plusDays')}\""),
        ("title=\"Yuklash\"", "title=\"${t('home.uploadShort')}\""),
    ],
    'app.js': [
        ("title=\"O'chirish\"", "title=\"${t('admin.common.deleteShort')}\""),
    ],
}

d = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
for fn, pairs in FILES.items():
    p = os.path.join(d, fn)
    if not os.path.exists(p):
        print('%s YOQ' % fn); continue
    src = io.open(p, encoding='utf-8').read()
    for old, new in pairs:
        c = src.count(old)
        if c == 0:
            print('  %s: topilmadi -> %s' % (fn, old)); continue
        src = src.replace(old, new)
        print('  %s: %d x  %s' % (fn, c, new[:56]))
    io.open(p, 'w', encoding='utf-8', newline='\n').write(src)
print('OK')

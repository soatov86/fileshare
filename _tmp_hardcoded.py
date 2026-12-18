import re, io, os

d = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
UZ = re.compile(r"\b(?:O['’ʻ`]?chir|Saql|Yuklab|Yuklash|Qidir|Barcha|Ko['’ʻ`]?rish|Qo['’ʻ`]?shish|Belgilangan|Yoqilgan|O['’ʻ`]?chirilgan|daqiqa|soat|kun|hafta|oy|yil|Jami|Soni|Hajmi|Havola|Fayl|Izoh|Versiya|Sana|Holat|Tasdiq|Bekor|Qayta|Endi|hozir|Ishlaydi|Kirish|Chiqish)", re.I)

for fn in ('admin.html', 'dashboard.js', 'share.html', 'dashboard.html', 'index.html', 'app.js'):
    p = os.path.join(d, fn)
    if not os.path.exists(p):
        continue
    src = io.open(p, encoding='utf-8').read()
    print('\n########## %s ##########' % fn)
    n = 0
    for i, line in enumerate(src.split('\n'), 1):
        s = line.strip()
        if not s or s.startswith('//') or s.startswith('*'):
            continue
        # data-i18n atributi bo'lsa — qoplangan
        if 'data-i18n' in s:
            continue
        # title="..." ichida o'zbekcha
        for m in re.finditer(r'title="([^"]*)"', s):
            if UZ.search(m.group(1)):
                print('  L%-5d title=%r' % (i, m.group(1))); n += 1
        # alert / confirm ichida
        for m in re.finditer(r"(?:alert|confirm)\((.{0,90})", s):
            if UZ.search(m.group(1)):
                print('  L%-5d %s' % (i, s[:110])); n += 1
        # innerHTML/textContent ga to'g'ridan-to'g'ri o'zbekcha matn (i18n chaqiruvisiz)
        for m in re.finditer(r"(?:textContent|innerHTML)\s*=\s*['\"`]([^'\"`]{4,90})['\"`]", s):
            if UZ.search(m.group(1)):
                print('  L%-5d SET: %r' % (i, m.group(1))); n += 1
    print('  --- jami: %d' % n)

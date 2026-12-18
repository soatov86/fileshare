# -*- coding: utf-8 -*-
"""admin.html: toLocaleDateString/String('uz') -> fmtDate/fmtDateTime (tilga bog'liq)."""
import io, os, re

P = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static', 'admin.html')
src = io.open(P, encoding='utf-8').read()

# new Date(<expr>).toLocaleDateString('uz')  ->  fmtDate(<expr>)
pat_date = re.compile(r"new Date\(([^()]+?)\)\.toLocaleDateString\('uz'\)")
# new Date(<expr>).toLocaleString('uz')      ->  fmtDateTime(<expr>)
pat_dt = re.compile(r"new Date\(([^()]+?)\)\.toLocaleString\('uz'\)")

n1 = len(pat_date.findall(src))
n2 = len(pat_dt.findall(src))
src = pat_date.sub(lambda m: "fmtDate(%s)" % m.group(1), src)
src = pat_dt.sub(lambda m: "fmtDateTime(%s)" % m.group(1), src)

io.open(P, 'w', encoding='utf-8', newline='\n').write(src)
print("fmtDate: %d, fmtDateTime: %d almashtirildi" % (n1, n2))
print("qolgan 'uz' locale: %d" % len(re.findall(r"toLocale\w*\('uz'\)", src)))

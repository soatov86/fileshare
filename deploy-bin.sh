#!/bin/bash
# fileshare: yangi binary'ni ishga tushirish (zaxira bilan)
set -euo pipefail

cd /home/ms8107/fileshare

if [ ! -f fileshare.new ]; then
  echo "YANGI BINARY YO'Q"
  exit 1
fi

# Eski binar zaxiralari backups/ papkasiga, siqilgan holda va faqat oxirgi
# BINAR_KEEP tasi saqlanadi. Avval ular ish papkasida fileshare.bak.<sana>
# nomi bilan cheksiz yig'ilardi - 5 tasi 106 MB joy egallagan edi.
BINAR_KEEP=${BINAR_KEEP:-2}
mkdir -p backups

TS=$(date +%Y%m%d-%H%M%S)
gzip -c fileshare > "backups/fileshare.bak.$TS.gz"
echo "zaxira: backups/fileshare.bak.$TS.gz ($(du -h "backups/fileshare.bak.$TS.gz" | cut -f1))"

# Eskilarini tozalash: nom bo'yicha saralash sana formati tufayli to'g'ri
ls -1t backups/fileshare.bak.*.gz 2>/dev/null | tail -n +$((BINAR_KEEP + 1)) | while read -r old; do
  rm -f "$old" && echo "eski zaxira o'chirildi: $old"
done

mv fileshare.new fileshare
chmod +x fileshare

sudo -n systemctl restart fileshare
sleep 3

echo "--- holat ---"
systemctl is-active fileshare
echo "--- versiya/sana ---"
ls -la fileshare
echo "--- so'nggi log ---"
sudo -n journalctl -u fileshare -n 8 --no-pager -o cat
echo "DEPLOY_OK"

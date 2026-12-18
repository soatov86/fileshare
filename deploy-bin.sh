#!/bin/bash
# fileshare: yangi binary'ni ishga tushirish (zaxira bilan)
set -euo pipefail

cd /home/ms8107/fileshare

if [ ! -f fileshare.new ]; then
  echo "YANGI BINARY YO'Q"
  exit 1
fi

TS=$(date +%Y%m%d-%H%M%S)
cp -a fileshare "fileshare.bak.$TS"
echo "zaxira: fileshare.bak.$TS"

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

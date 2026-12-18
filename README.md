# FileShare

Ichki tarmoq uchun fayl almashinuv tizimi — WeTransfer'ga o'xshash, Go + SQLite asosida.

## Imkoniyatlar

- 📁 Fayl yuklash (bir nechtala, kataloglar, izoh)
- 🔗 Havola yaratish (muddat, parol, yuklab olish limiti)
- 👁 Preview (rasm, PDF, video, audio, matn)
- 🔐 LDAP/AD autentifikatsiya (sAMAccountName, atributlar: ism, telefon, bo'lim, lavozim)
- 🛡 Antivirus skaner (ClamAV)
- 📊 Admin panel (statistika, audit log, foydalanuvchilar, havolalar)
- 🌐 3 til: O'zbek / Rus / Ingliz
- 📱 Telegram bildirishnomalar
- 🌙 Tungi rejim

## Texnologiyalar

- **Backend:** Go 1.26+, SQLite (modernc.org/sqlite)
- **Frontend:** Vanilla JS, glassmorphism dizayn
- **LDAP:** qo'lda yozilgan BER/LDAP klient (tashqi kutubxonasiz)
- **Antivirus:** ClamAV (clamscan)

## O'rnatish

```bash
# ClamAV (ixtiyoriy, antivirus uchun)
sudo apt install clamav clamav-daemon

# Build
go mod tidy
CGO_ENABLED=0 go build -o fileshare .

# Ishga tushirish
./fileshare
```

## Birinchi kirish

Birinchi ishga tushishda `admin` akkaunti avtomatik yaratiladi:

| Login | Parol |
|---|---|
| `admin` | `admin123` |

**Birinchi kirishdan keyin parolni albatta almashtiring** — bu parol ochiq
manbada va shu faylda yozilgan. Ikki usul:

1. **Admin panel** → *Foydalanuvchilar* → qatordagi 🔒 tugmasi.
   Parol almashtirilsa, foydalanuvchining barcha sessiyalari bekor qilinadi.
2. **CLI** (parol argumentda ko'rinmasligi uchun stdin'dan o'qiladi):

```bash
printf 'YangiKuchliParol' | ./fileshare -set-password admin
```

### Boshqa sozlamalar bilan birga ishga tushirish

```bash
ADMIN_PASSWORD='OZ_KUCHLI_PAROLINGIZ' ./fileshare
```

`ADMIN_PASSWORD` faqat **birinchi** ishga tushishda (akkountlar bo'sh bo'lsa)
qo'llaniladi; akkaunt yaratilgandan keyin u e'tiborsiz qoldiriladi va log'da
ogohlantirish chiqadi — uni systemd unit faylida ochiq holda qoldirmang.

## Sozlamalar (admin panel → Sozlamalar)

- Umumiy: disk hajmi, rate limit, ro'yxatdan o'tish, antivirus
- LDAP: URL, Base DN, Bind DN, parol, domen
- Rasm siqish: sifat, maksimal o'lcham, chegara

## Zaxira (backup)

Ma'lumotlar bazasi uchun kunlik, izchil nusxa avtomatik yasaladi:

```bash
./fileshare -backup                # default: <DATA_DIR>/../backups
./fileshare -backup /boshqa/papka  # ko'rsatilgan papkaga
```

Har bir nusxa `VACUUM INTO` bilan olinadi (WAL rejimida ham izchil), gzip
bilan siqiladi va **ochib ko'riladi** (`PRAGMA integrity_check` + jadvallar
soni). Tekshiruvdan o'tmagan nusxa xato hisoblanadi. `BACKUP_KEEP` (default
14) ta oxirgi nusxa saqlanadi, qolgani o'chiriladi.

Kuniga bir marta ishga tushirish uchun systemd timer:

```bash
sudo cp deploy/fileshare-backup.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fileshare-backup.timer
systemctl list-timers fileshare-backup.timer   # keyingi ishga tushish vaqti
```

Xizmat ichida ham sug'urta bor: soatlik sikl oxirgi muvaffaqiyatli zaxirani
23 soatdan kekina deb topsa, o'zi yasab qo'yadi (timer o'chib qolsa ham).

### Tiklash

```bash
systemctl stop fileshare
gunzip -c backups/fileshare-20260101-031500.db.gz > fileshare.db
rm -f fileshare.db-wal fileshare.db-shm   # eski WAL yangi DB'ga tegmasin
systemctl start fileshare
```

## Texnik xizmat: yetim yozuvlar

Fayl diskdan qandaydir yo'l bilan o'chib, DB'da yozuvi qolgan bo'lsa, panel
uni ko'rsatadi, havola esa 404 beradi. Tekshirish va tozalash:

```bash
./fileshare -cleanup-orphans            # quruq ko'rish, hech narsa o'chirilmaydi
./fileshare -cleanup-orphans --apply    # haqiqatan o'chirish
```

Bu soatiga bir marta avtomatik ham ishlaydi. **Ikki ximoya** bor: 24 soatdan
yangi yozuvlarga tegilmaydi (hali diskka yetib bormagan bo'lishi mumkin) va
agar yozuvlarning *hammasi* diskda yo'q bo'lib chiqsa, o'chirish bekor
qilinadi — bu odatda `DATA_DIR` mount bo'lmagani belgisidir, ma'lumot
yo'qolishi emas. Panelda holatni ko'rish mumkin: `GET /admin/api/orphans`
(POST — tozalash).


## Litsenziya

MIT
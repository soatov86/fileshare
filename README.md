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

## Litsenziya

MIT
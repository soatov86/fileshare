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

## Sozlamalar (admin panel → Настройки)

- Umumiy: disk hajmi, rate limit, ro'yxatdan o'tish, antivirus
- LDAP: URL, Base DN, Bind DN, parol, domen
- Rasm siqish: sifat, maksimal o'lcham, chegara

## Litsenziya

MIT
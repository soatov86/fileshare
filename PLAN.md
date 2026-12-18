# FileShare — WeTransfer'ga o'xshash self-hosted fayl almashinuv tizimi

## Arxitektura

```
┌─────────────────────────────────────────────────────────┐
│                    FileShare Server                      │
│                  (Go binary, port 8080)                  │
├─────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌──────────────┐  ┌───────────────┐  │
│  │  Upload API │  │ Download API │  │  Admin Panel  │  │
│  │  POST /api  │  │ GET /f/:id   │  │  /admin      │  │
│  └─────────────┘  └──────────────┘  └───────────────┘  │
│         │                 │                 │           │
│  ┌──────┴─────────────────┴─────────────────┴───────┐  │
│  │              SQLite Database                     │  │
│  │  files: id, token, filename, size, expires_at,  │  │
│  │         password_hash, max_downloads,            │  │
│  │         download_count, created_at               │  │
│  └──────────────────────────────────────────────────┘  │
│                         │                               │
│  ┌──────────────────────┴──────────────────────────┐   │
│  │           File Storage (./data/)                │   │
│  │  {uuid}.bin — har bir fayl uchun unique nom    │   │
│  └──────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

## Texnologiyalar

| Qatlam | Texnologiya | Sabab |
|--------|-------------|-------|
| Backend | Go 1.22+ | Bitta binary, tez, oson deploy |
| DB | SQLite (mattn/mattn) | Zero-config, server uchun yetarli |
| Frontend | Vanilla HTML/CSS/JS | Tashqi CDN'siz, ichki tarmoqda ishlaydi |
| Auth | Admin parol (env) | Soddalik |

## API endpointlar

### Public
- `GET /` — yuklash sahifasi (HTML)
- `POST /api/upload` — fayl yuklash (multipart, max 2GB)
- `GET /f/{token}` — yuklab olish sahifasi (HTML)
- `GET /d/{token}` — faylni yuklab olish (stream)
- `POST /api/verify` — parollı fayl uchun parol tekshirish

### Admin
- `GET /admin` — admin panel (login)
- `POST /admin/login` — login
- `GET /admin/api/files` — barcha fayllar ro'yxati (JSON)
- `DELETE /admin/api/files/{id}` — faylni o'chirish
- `GET /admin/api/stats` — statistika

## Xavfsizlik

- Fayl nomi: UUID (taxmin qilib bo'lmaydi)
- Token: 16 random byte hex (32 belgi)
- Parol: bcrypt hash
- Muddat: expired fayllar avtomatik o'chiriladi (cron)
- Hajm limit: default 2GB (config)
- Max downloads: ixtiyoriy limit

## Fayl strukturasi

```
fileshare/
├── main.go           # Server entry point
├── go.mod
├── go.sum
├── handlers.go       # HTTP handlerlar
├── db.go             # SQLite operatsiyalari
├── models.go         # Struct'lar
├── middleware.go     # Auth, logging
├── static/
│   ├── index.html    # Yuklash sahifasi
│   ├── download.html # Yuklab olish sahifasi
│   ├── admin.html    # Admin panel
│   ├── style.css     # Umumiy uslub
│   └── app.js        # Frontend logika
├── data/             # Fayl saqlash joyi (gitignore)
└── fileshare.db      # SQLite DB (gitignore)
```

## Sozlamalar (env yoki flag)

- `PORT` — server port (default: 8080)
- `DATA_DIR` — fayl saqlash joyi (default: ./data)
- `DB_PATH` — SQLite yo'li (default: ./fileshare.db)
- `ADMIN_PASSWORD` — admin parol (faqat birinchi ishga tushishda; default: `admin123`, README.mdga qarang)
- `MAX_FILE_SIZE` — maksimal fayl hajmi (default: 2GB)
- `BASE_URL` — tashqi URL (default: http://localhost:8080)

## Ishga tushirish

```bash
# Build
go build -o fileshare .

# Run
./fileshare -port 8080 -admin-pass mypass

# systemd
sudo cp fileshare.service /etc/systemd/system/
sudo systemctl enable --now fileshare
```

## Keyingi bosqichlar (v2)

- [ ] Email orqali yuborish
- [ ] Fayl siqish (zip)
- [ ] Ko'p qismli yuklash (chunked upload)
- [ ] LDAP/SSO auth
- [ ] S3 storage backend
- [ ] ClamAV antivrus skaner
package main

import (
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// ---------- Config ----------

type Config struct {
	Port         string
	DataDir      string
	DBPath       string
	MaxFileSize  int64
	MaxTotalSize int64
	BaseURL      string
	RateLimit    int // soatiga
}

var (
	cfg  Config
	db   *DB
	tmpl *template.Template
)

// ---------- Main ----------

func main() {
	// Xizmatni ishga tushirmasdan bajariladigan amallar (IT xodimi uchun).
	// Parol argumentda BERILMAYDI — "ps" va bash tarixida ko'rinib qolmasligi
	// uchun stdin'dan o'qiladi:
	//   printf '%s' 'YangiParol' | ./fileshare -set-password admin
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "-") {
		loadCLIConfig()
	}
	if len(os.Args) > 1 && os.Args[1] == "-set-password" {
		setPasswordCLI()
		return
	}
	// Zaxira: fileshare -backup [/papka]  (default: <DATA_DIR>/../backups)
	// systemd timer orqali kuniga bir marta ishga tushiriladi.
	if len(os.Args) > 1 && os.Args[1] == "-backup" {
		runBackupCLI()
		return
	}
	// Yetim yozuvlar: fileshare -cleanup-orphans [--apply]
	// --apply bo'lmasa faqat ko'rsatadi (quruq ko'rish), hech narsa o'chirmaydi.
	if len(os.Args) > 1 && os.Args[1] == "-cleanup-orphans" {
		cleanupOrphansCLI(len(os.Args) > 2 && os.Args[2] == "--apply")
		return
	}

	loadCLIConfig()

	cfg = Config{
		Port:         getEnv("PORT", "8080"),
		DataDir:      getEnv("DATA_DIR", "./data"),
		DBPath:       getEnv("DB_PATH", "./fileshare.db"),
		MaxFileSize:  parseInt64(getEnv("MAX_FILE_SIZE", "2147483648")),
		MaxTotalSize: parseInt64(getEnv("MAX_TOTAL_SIZE", "53687091200")), // 50GB
		BaseURL:      getEnv("BASE_URL", ""),
		RateLimit:    int(parseInt64(getEnv("RATE_LIMIT", "100"))),
	}

	os.MkdirAll(cfg.DataDir, 0755)

	var err error
	db, err = NewDB(cfg.DBPath)
	if err != nil {
		log.Fatal("DB xato:", err)
	}
	defer db.Close()

	// Admin seed
	seedAdmin()

	// Template'lar
	funcMap := template.FuncMap{
		"humanSize":  humanSize,
		"formatTime": formatTime,
		"icon": func(mime string) string {
			switch {
			case strings.HasPrefix(mime, "image/"):
				return "🖼️"
			case strings.HasPrefix(mime, "video/"):
				return "🎬"
			case strings.HasPrefix(mime, "audio/"):
				return "🎵"
			case mime == "application/pdf":
				return "📕"
			case strings.HasPrefix(mime, "text/"):
				return "📝"
			case strings.Contains(mime, "zip") || strings.Contains(mime, "compressed"):
				return "🗜️"
			case strings.Contains(mime, "word") || strings.Contains(mime, "excel") || strings.Contains(mime, "sheet") || strings.Contains(mime, "presentation"):
				return "📊"
			default:
				return "📄"
			}
		},
		"canPreview": func(mime string) bool {
			return strings.HasPrefix(mime, "image/") || strings.HasPrefix(mime, "video/") ||
				strings.HasPrefix(mime, "audio/") || mime == "application/pdf" || strings.HasPrefix(mime, "text/")
		},
	}
	tmpl = template.Must(template.New("").Funcs(funcMap).ParseGlob("static/*.html"))

	mux := http.NewServeMux()
	registerRoutes(mux)

	// Admin panel sozlamalaridagi chegaralarni ishlatiladigan qiymatlarga
	// yuklaymiz (rate_limit, max_total_size)
	loadRuntimeSettings()

	go cleanupExpired()
	// Telegram orqali muddat ogohlantirishlari (soatiga bir marta).
	// Avval bu funksiya umuman chaqirilmagan — ogohlantirishlar bormagan.
	// panic bo'lsa servis o'lmasligi uchun recover bilan o'raymiz.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("⚠ expiryChecker panic: %v", r)
			}
		}()
		startExpiryChecker()
	}()

	log.Printf("🚀 FileShare: http://0.0.0.0:%s", cfg.Port)
	log.Printf("📁 Data: %s | DB: %s | Max fayl: %s | Rate: %d/soat",
		cfg.DataDir, cfg.DBPath, humanSize(cfg.MaxFileSize), cfg.RateLimit)

	startServers(&cfg, mux)
}

// loadCLIConfig — CLI rejimlari (-backup, -cleanup-orphans, -set-password) uchun
// konfiguratsiya. Xizmat systemd env'lari bilan ishlaydi, ammo bu rejimlar
// qo'lda ishga tushirilganda env bo'lmaydi — shunda qiymatlar systemd unit
// faylidan o'qiladi. Aks holda "./fileshare -backup" noto'g'ri DB_PATH bilan
// YOQ faylni ochib, bo'sh bazaga zaxira yasab qo'yishi mumkin edi.
func loadCLIConfig() {
	read := func(key, def string) string {
		if v := os.Getenv(key); v != "" {
			return v
		}
		return ""
	}
	port := read("PORT", "")
	dataDir := read("DATA_DIR", "")
	dbPath := read("DB_PATH", "")
	maxFile := read("MAX_FILE_SIZE", "")
	maxTotal := read("MAX_TOTAL_SIZE", "")
	rate := read("RATE_LIMIT", "")

	if dataDir == "" || dbPath == "" {
		if envs := systemdUnitEnv(); envs != nil {
			if dataDir == "" {
				dataDir = envs["DATA_DIR"]
			}
			if dbPath == "" {
				dbPath = envs["DB_PATH"]
			}
			if port == "" {
				port = envs["PORT"]
			}
			if maxFile == "" {
				maxFile = envs["MAX_FILE_SIZE"]
			}
			if maxTotal == "" {
				maxTotal = envs["MAX_TOTAL_SIZE"]
			}
			if rate == "" {
				rate = envs["RATE_LIMIT"]
			}
		}
	}

	cfg = Config{
		Port:         firstNonEmpty(port, "8080"),
		DataDir:      firstNonEmpty(dataDir, "./data"),
		DBPath:       firstNonEmpty(dbPath, "./fileshare.db"),
		MaxFileSize:  parseInt64(firstNonEmpty(maxFile, "2147483648")),
		MaxTotalSize: parseInt64(firstNonEmpty(maxTotal, "53687091200")),
		BaseURL:      os.Getenv("BASE_URL"),
		RateLimit:    int(parseInt64(firstNonEmpty(rate, "100"))),
	}
}

// systemdUnitEnv — /etc/systemd/system/fileshare.service ichidagi
// Environment=KEY=VALUE qatorlari (fayl 0644, o'qish uchun root shart emas).
func systemdUnitEnv() map[string]string {
	for _, p := range []string{
		"/etc/systemd/system/fileshare.service",
		"/usr/lib/systemd/system/fileshare.service",
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		out := map[string]string{}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "Environment=") {
				continue
			}
			kv := strings.SplitN(strings.TrimPrefix(line, "Environment="), "=", 2)
			if len(kv) == 2 {
				out[strings.TrimSpace(kv[0])] = strings.Trim(strings.TrimSpace(kv[1]), `"`)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// requireDBFile — CLI rejimlarida DB fayli CHIQDI borligini tekshirish.
// sqlite "ochilmagan" faylni bo'sh yaratib qo'yadi, aks holda -backup
// bo'sh bazaga zaxira yasab, "hammasi joyida" deb yozib qo'yardi.
func requireDBFile() {
	if _, err := os.Stat(cfg.DBPath); err != nil {
		fmt.Fprintf(os.Stderr,
			"DB fayli topilmadi: %s\n"+
				"(DATA_DIR/DB_PATH to'g'riligini tekshiring yoki systemd unit'dan o'qish uchun "+
				"/etc/systemd/system/fileshare.service o'qilishi kerak)\n", cfg.DBPath)
		os.Exit(1)
	}
}

// cleanupOrphansCLI — "fileshare -cleanup-orphans [--apply]"
func cleanupOrphansCLI(apply bool) {
	requireDBFile()
	d, err := NewDB(cfg.DBPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "DB ochib bo'lmadi:", err)
		os.Exit(1)
	}
	defer d.Close()

	f, s, b, err := d.DeleteOrphanRows(!apply)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Xato:", err)
		os.Exit(1)
	}
	mode := "QURUQ KO'RISH (hech narsa o'chirilmadi)"
	if apply {
		mode = "O'CHIRILDI"
	}
	fmt.Printf("%s: %d ta fayl yozuvi, %d ta bo'sh share, %s\n", mode, f, s, humanSize(b))
	if !apply && f > 0 {
		fmt.Println("haqiqatan o'chirish uchun: -cleanup-orphans --apply")
	}
	if apply && f > 0 {
		d.AddAudit("system", "orphan_cleanup",
			fmt.Sprintf("file_rows=%d shares=%d bytes=%d", f, s, b), "cli")
	}
}

// setPasswordCLI — foydalanuvchi parolini oflayn rejimda o'rnatish.
// Parol stdin'dan o'qiladi (argument emas), shuning uchun u process ro'yxatida
// va bash tarixida ko'rinmaydi. Muvaffaqiyatli bo'lsa foydalanuvchining
// barcha sessiyalari bekor qilinadi (paneldagi almashtirish bilan bir xil).
func setPasswordCLI() {
	if len(os.Args) < 3 || strings.TrimSpace(os.Args[2]) == "" {
		fmt.Fprintln(os.Stderr, "ishlatish: printf 'PAROL' | fileshare -set-password <login>")
		os.Exit(2)
	}
	username := strings.TrimSpace(os.Args[2])

	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parolni stdin'dan o'qib bo'lmadi:", err)
		os.Exit(1)
	}
	pw := strings.TrimRight(string(raw), "\r\n")
	if len(pw) < 8 {
		fmt.Fprintln(os.Stderr, "parol kamida 8 belgidan iborat bo'lishi kerak")
		os.Exit(2)
	}

	dbPath := cfg.DBPath
	requireDBFile()
	d, err := NewDB(dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "DB xato:", err)
		os.Exit(1)
	}
	defer d.Close()

	u, err := d.GetUserByUsername(username)
	if err != nil {
		fmt.Fprintf(os.Stderr, "foydalanuvchi topilmadi: %s\n", username)
		os.Exit(1)
	}
	if err := d.SetPassword(u.ID, pw); err != nil {
		fmt.Fprintln(os.Stderr, "parolni o'rnatib bo'lmadi:", err)
		os.Exit(1)
	}
	n := d.RevokeAllSessions(username)
	if u.TotpEnabled {
		d.conn.Exec("UPDATE users SET totp_enabled = 0, totp_secret = '' WHERE id = ?", u.ID)
		fmt.Println("2FA o'chirildi")
	}
	d.AddAudit("system", "cli_password_reset", fmt.Sprintf("target=%s id=%d sessions_revoked=%d", username, u.ID, n), "cli")
	fmt.Printf("OK: %s paroli o'rnatildi, %d ta sessiya bekor qilindi\n", username, n)
}

// defaultAdminPassword — birinchi ishga tushishdagi boshlang'ich admin paroli.
//
// Bu tanlangan yechim, unutilgan parol tufayli o'z panelingizdan chiqib
// qolmaslik uchun: GitHub'dan olgan kishi admin/admin123 bilan kiradi va
// keyin panelda (Foydalanuvchilar → 🔒) yoki CLI orqali almashtiradi.
// Shu sababli parol log'ga va faylga ham yozilmaydi — u hujjatda ochiq.
//
// XAVFSIZLIK TALABI: bu parol faqat BIRINCHI kirish uchun. Panelga kirgan
// zahoti almashtirilishi shart; tashqi tarmoqqa chiqariladigan o'rnatishda
// ADMIN_PASSWORD env bilan boshdan kuchli parol qo'yilishi kerak.
const defaultAdminPassword = "admin123"

func seedAdmin() {
	users, _ := db.GetAllUsers()
	if len(users) > 0 {
		// Akkauntlar allaqachon mavjud — ADMIN_PASSWORD keyingi restartlarda
		// o'zgarishsiz qoladi va unit faylda ochiq turishi xavf tug'diradi.
		if pw := getEnv("ADMIN_PASSWORD", ""); pw != "" {
			log.Printf("⚠ ADMIN_PASSWORD berilgan, ammo akkauntlar allaqachon mavjud — u e'tiborsiz qoldirildi. Uni systemd unit'dan olib tashlang.")
		}
		return
	}

	adminPW := getEnv("ADMIN_PASSWORD", "")
	usedDefault := adminPW == ""
	if usedDefault {
		adminPW = defaultAdminPassword
	}
	if _, err := db.CreateUser("admin", adminPW, true); err != nil {
		log.Printf("⚠ Admin akkaunt yaratib bo'lmadi: %v", err)
		return
	}
	switch {
	case usedDefault:
		log.Printf("👤 Admin yaratildi: admin / (boshlang'ich parol README.md'da) — BIRINCHI KIRISHDAN KEYIN ALMASHTIRING")
	case len(adminPW) < 8:
		log.Printf("⚠ ADMIN_PASSWORD juda qisqa (%d belgi) — kamida 8 belgi bo'lishi kerak", len(adminPW))
	default:
		log.Printf("👤 Admin yaratildi: admin / (ADMIN_PASSWORD env)")
	}
}

func cleanupExpired() {
	for {
		time.Sleep(1 * time.Hour)
		// Xabar AVVAL: DeleteExpired fayllarni DB'dan o'chiradi, keyin nom
		// aniqlanmaydi
		notifyExpiredShares()
		if n := db.DeleteExpired(); n > 0 {
			log.Printf("🧹 %d ta muddati tugagan share o'chirildi", n)
		}
		db.CleanupOldSessions()
		// Audit rotatsiyasi — 90 kundan eski yozuvlar
		if n, err := db.RotateAuditLogs(90); err == nil && n > 0 {
			log.Printf("🧹 Audit: %d ta eski yozuv o'chirildi (90 kundan eski)", n)
		}
		// Orphan fayllar — DB'da yo'q, diskda bor
		if n := db.CleanupOrphanFiles(); n > 0 {
			log.Printf("🧹 Disk: %d ta orphan fayl o'chirildi", n)
		}
		// Teskarisi — DB'da bor, diskda yo'q (yetim yozuvlar: panel ularni
		// ko'rsatadi, havola esa 404 beradi). Har soat tekshirib turiladi.
		if f, s, b, err := db.DeleteOrphanRows(false); err != nil {
			log.Printf("⚠ Yetim yozuvlarni tekshirib bo'lmadi: %v", err)
		} else if f > 0 {
			log.Printf("🧹 DB: %d ta yetim fayl yozuvi va %d ta bo'sh share o'chirildi (%s joy bo'shashdi)",
				f, s, humanSize(b))
		}
		// Kunlik zaxira — oxirgi muvaffaqiyatli nusxa 24 soatdan kekina bo'lsa
		// (systemd timer o'rnatilmagan yoki ishlamay qolgan holat uchun sug'urta)
		runDailyBackup()
	}
}

// runDailyBackup — soatlik sikl ichida kuniga bir marta zaxira yasaydi.
// systemd timer asosiy mexanizm; bu undan mustaqil sug'urta.
func runDailyBackup() {
	last := db.GetSetting("last_backup_at")
	if last != "" {
		if t, err := time.Parse(time.RFC3339, last); err == nil && time.Since(t) < 23*time.Hour {
			return
		}
	}
	file, err := createBackup(db.conn, defaultBackupDir(), backupKeep())
	if err != nil {
		log.Printf("⚠ Kunlik zaxira xatosi: %v", err)
		return
	}
	db.SetSetting("last_backup_at", time.Now().UTC().Format(time.RFC3339))
	log.Printf("💾 Kunlik zaxira: %s", filepath.Base(file))
}

// backupKeep — nechta oxirgi nusxa saqlanadi (BACKUP_KEEP, default 14)
func backupKeep() int {
	n := int(parseInt64(getEnv("BACKUP_KEEP", "14")))
	if n < 1 {
		return 14
	}
	return n
}

// ---------- Upload ----------

func handleUploadPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data := map[string]interface{}{"User": getSessionUser(r), "RegEnabled": db.GetSetting("registration_enabled") != "0"}
	renderTmpl(w, "index.html", data)
}

func handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErrI18n(w, r, 405, "method_not_allowed")
		return
	}

	ip := clientIP(r)
	if !rateLimitOK(ip) {
		jsonErrI18n(w, r, 429, "rate_limited")
		return
	}

	// Jami hajm tekshiruvi (chegara — admin panel sozlamasidan, loadRuntimeSettings)
	stats, _ := db.GetStats()
	if stats["total_size"]+cfg.MaxFileSize > limitMaxTotalSize.Load() {
		jsonErrI18n(w, r, 507, "disk_full")
		return
	}

	user := getSessionUser(r)
	var userID int64
	if user != nil {
		userID = user.ID
	}

	r.Body = http.MaxBytesReader(w, r.Body, cfg.MaxFileSize)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		jsonErrI18n(w, r, 400, "file_too_large")
		return
	}

	password := r.FormValue("password")
	var expiresAt *time.Time
	if days, err := strconv.Atoi(r.FormValue("expires_days")); err == nil && days > 0 {
		t := time.Now().Add(time.Duration(days) * 24 * time.Hour)
		expiresAt = &t
	}
	maxDL := 0
	if v, err := strconv.Atoi(r.FormValue("max_downloads")); err == nil && v > 0 {
		maxDL = v
	}

	// Share yaratish
	share, err := db.CreateShare(userID, password, expiresAt, maxDL)
	if err != nil {
		jsonErrI18n(w, r, 500, "share_create_err")
		return
	}

	// Katalog va izoh.
	//
	// folder_id — foydalanuvchi yuboradigan qiymat. Avval egaligi
	// tekshirilmasdi: begona papkaning ID'sini yozib, faylni o'sha papkaga
	// solib bo'lar edi. Keyin o'sha papka egasi /api/folder-files/ orqali
	// begona fayllarning nomlarini ko'rar edi (IDOR).
	folderID, _ := strconv.ParseInt(r.FormValue("folder_id"), 10, 64)
	if folderID > 0 {
		// Anonim yuklashda papka tushunchasi yo'q; kirgan foydalanuvchida
		// esa faqat o'z papkasi hisobga olinadi. Aks holda fayl ildizga
		// tushadi — begona papkaga emas.
		if user == nil {
			folderID = 0
		} else if owner, ferr := db.GetFolderOwnerID(folderID); ferr != nil || owner != user.ID {
			folderID = 0
		}
	}
	description := r.FormValue("description")

	// Fayllarni saqlash (bir nechta bo'lishi mumkin)
	form := r.MultipartForm
	var savedFiles []FileRecord
	var avBlocked []string
	dbErr := false
	totalSize := int64(0)

	for _, headers := range form.File["files"] {
		file, err := headers.Open()
		if err != nil {
			continue
		}
		ext := safeExt(headers.Filename)
		storageName := randomToken() + ext
		dstPath := filepath.Join(cfg.DataDir, storageName)
		dst, err := os.Create(dstPath)
		if err != nil {
			file.Close()
			continue
		}
		// Read first 512 bytes for content type detection
		buf := make([]byte, 512)
		n, _ := io.ReadFull(file, buf)
		buf = buf[:n]
		mime := http.DetectContentType(buf)
		// If detection gives generic type, try from header or extension
		if mime == "application/octet-stream" {
			if ct := headers.Header.Get("Content-Type"); ct != "" && ct != "application/octet-stream" {
				mime = ct
			}
		}
		if mime == "application/octet-stream" {
			mime = mimeByExt(ext)
		}
		// Write back the bytes we read
		dst.Write(buf)
		size, err := io.Copy(dst, file)
		size += int64(n)
		dst.Close()
		file.Close()
		if err != nil {
			os.Remove(dstPath)
			continue
		}
		// Antivirus tekshiruvi
		if infected, avInfo := avScanFile(dstPath); infected {
			log.Printf("[AV] BLOKLANDI: %s (user=%s) — %s", headers.Filename, usernameOrAnon(r), avInfo)
			os.Remove(dstPath)
			avBlocked = append(avBlocked, headers.Filename)
			continue
		}
		// InsertFile xatosi avval YUTILAREDI: fayl diskda yozilgan, DB'da
		// yo'q qolardi. Foydalanuvchi "yuklandi" deb o'ylar, lekin fayl
		// hech qayerda ko'rinmas, so'ng CleanupOrphanFiles (soatiga bir)
		// uni "orphan" deb o'chirardi — ya'ni ma'lumot yo'qolardi.
		if err := db.InsertFile(share.ID, headers.Filename, size, mime, storageName, folderID, description); err != nil {
			log.Printf("⚠ DB'ga yozib bo'lmadi (%s): %v — fayl o'chiriladi", headers.Filename, err)
			os.Remove(dstPath)
			dbErr = true
			continue
		}
		savedFiles = append(savedFiles, FileRecord{OriginalName: headers.Filename, Size: size})
		totalSize += size
	}

	if len(savedFiles) == 0 {
		db.DeleteShare(share.ID)
		if dbErr {
			jsonErrI18n(w, r, 500, "db_error")
			return
		}
		if len(avBlocked) > 0 {
			jsonErrI18n(w, r, 400, "av_blocked")
			return
		}
		jsonErrI18n(w, r, 400, "no_file_selected")
		return
	}

	// publicBaseURL — Host sarlavhasi ishonchsiz: uni to'g'ridan-to'g'ri
	// ishlatish havolalarni soxta domenga yo'naltirishi mumkin edi.
	baseURL := publicBaseURL(r)

	expiryStr := "Hech qachon"
	if expiresAt != nil {
		expiryStr = expiresAt.Format("2006-01-02 15:04")
	}

	db.AddAudit(usernameOrAnon(r), "upload", fmt.Sprintf("files=%d size=%d", len(savedFiles), totalSize), clientIP(r))

	// Telegram bildirishnomasi.
	//
	// Bu chaqiruv avval UMUMAN YO'Q edi: notifyUpload funksiyasi yozilgan,
	// lekin hech qayerdan chaqirilmagan — shuning uchun test xabari kelardi
	// (u boshqa yo'l bilan), yangi fayl haqida esa hech narsa kelmasdi.
	//
	// Goroutine'da: Telegram 12 soniyagacha kutishi mumkin — uni foydalanuvchi
	// javobiga bog'lamaymiz.
	{
		names := make([]string, 0, len(savedFiles))
		for _, f := range savedFiles {
			names = append(names, f.OriginalName)
		}
		uploader := usernameOrAnon(r)
		// Telegramga FAQAT aniq (sozlangan yoki ishonchli) domen bilan
		// yuboramiz: Host sarlavhasidagi nom ishonchsiz, uni xabarga
		// qo'yish — xodimga soxta havola yuborish bo'lardi. Domen
		// sozlanmagan bo'lsa xabar yuborilmaydi (log'da ko'rsatiladi).
		if baseURL != "" {
			shareURL := baseURL + "/s/" + share.Token
			safeGo("notifyUploadMulti", func() {
				notifyUploadMulti(uploader, names, shareURL, expiresAt)
			})
		} else {
			log.Printf("[TG] yuklash bildirishnomasi yuborilmadi: BASE_URL/TRUSTED_HOSTS sozlanmagan (token=%s)", safeTokenPrefix(share.Token))
		}
	}

	jsonOut(w, map[string]interface{}{
		"token": share.Token,
		// Domen noma'lum bo'lsa nisbiy yo'l beramiz — frontend uni
		// o'z origin'i bilan to'ldiradi.
		"url":        urlOrRelative(baseURL, share.Token),
		"expires_at": expiryStr,
		"size":       totalSize,
		"files":      savedFiles,
		"file_count": len(savedFiles),
	})
}

func usernameOrAnon(r *http.Request) string {
	if u := getSessionUser(r); u != nil {
		return u.Username
	}
	return "anon"
}

// avScanFile — faylni clamscan bilan tekshirish. true = xavfli topildi
func avScanFile(path string) (bool, string) {
	if db.GetSetting("av_enabled") != "1" {
		return false, ""
	}
	cmd := exec.Command("clamscan", "--no-summary", path)
	out, err := cmd.Output()
	output := string(out)
	// clamscan: exit 0 = clean, exit 1 = infection, exit 2 = error
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			// Infected — parse the "FOUND" line
			for _, line := range strings.Split(output, "\n") {
				if strings.Contains(line, "FOUND") {
					return true, strings.TrimSpace(line)
				}
			}
			return true, "infected"
		}
		// clamscan ishlamasa (o'rnatilmagan) — bloklamaslik
		log.Printf("[AV] clamscan xato: %v (o'tkazib yuborildi)", err)
		return false, ""
	}
	return false, ""
}

// avStatus — antivirus holatini tekshirish (admin uchun)
func avStatus() map[string]interface{} {
	result := map[string]interface{}{"available": false, "enabled": db.GetSetting("av_enabled") == "1", "version": "", "lastScan": ""}
	cmd := exec.Command("clamscan", "--version")
	out, err := cmd.Output()
	if err == nil {
		result["available"] = true
		result["version"] = strings.TrimSpace(string(out))
	}
	return result
}

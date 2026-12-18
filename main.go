package main

import (
	"archive/zip"
	"bytes"
	crypto_rand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/mem"
	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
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

// ---------- Rate limiter ----------

type rateEntry struct {
	count int
	reset time.Time
}

var (
	rateMu    sync.Mutex
	rateTable = map[string]*rateEntry{}
)

func rateLimitOK(ip string) bool {
	rateMu.Lock()
	defer rateMu.Unlock()
	now := time.Now()
	e, ok := rateTable[ip]
	if !ok || now.After(e.reset) {
		rateTable[ip] = &rateEntry{count: 1, reset: now.Add(time.Hour)}
		return true
	}
	e.count++
	return e.count <= cfg.RateLimit
}

// rateLimitCheck — umumiy rate limiter (turli endpointlar uchun)
// key: "ip:endpoint" — masalan "192.168.1.1:login"
// limit: soatiga maksimal so'rovlar soni
// window: vaqt oynasi (daqiqa)
func rateLimitCheck(key string, limit int, window time.Duration) bool {
	rateMu.Lock()
	defer rateMu.Unlock()
	now := time.Now()
	e, ok := rateTable[key]
	if !ok || now.After(e.reset) {
		rateTable[key] = &rateEntry{count: 1, reset: now.Add(window)}
		return true
	}
	e.count++
	return e.count <= limit
}

// rateLimitMiddleware — IP bo'yicha umumiy rate limiting middleware
// Har bir IP uchun daqiqada 120 ta so'rovdan ko'p bo'lmasin
// Login POST so'rovlariga alohida limit: 5 daqiqada 10 ta
func rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		// Login POST — alohida qattiqroq limit
		if r.Method == "POST" && r.URL.Path == "/login" {
			if !rateLimitCheck(ip+":login", 10, 5*time.Minute) {
				http.Error(w, `{"error":"Juda ko'p urinish — 5 daqiqadan keyin qayta urinib ko'ring"}`, 429)
				return
			}
		}
		// Umumiy limit
		key := ip + ":global"
		if !rateLimitCheck(key, 120, time.Minute) {
			http.Error(w, `{"error":"Juda ko'p so'rov — biroz kutib turing"}`, 429)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loginRateLimit — login uchun alohida rate limit (5 daqiqada 10 ta urinish)
func loginRateLimit(ip string) bool {
	return rateLimitCheck(ip+":login", 10, 5*time.Minute)
}

// ---------- Helpers ----------

func humanSize(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

func formatTime(t *time.Time) string {
	if t == nil {
		return "Hech qachon"
	}
	return t.Format("2006-01-02 15:04")
}

func isExpired(s ShareRecord) bool {
	return s.ExpiresAt != nil && time.Now().After(*s.ExpiresAt)
}

func isLimitReached(s ShareRecord) bool {
	return s.MaxDownloads > 0 && s.DownloadCount >= s.MaxDownloads
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.Split(xff, ",")[0]
	}
	ip := r.RemoteAddr
	if i := strings.LastIndex(ip, ":"); i != -1 {
		ip = ip[:i]
	}
	return ip
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func parseInt64(s string) int64 {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func jsonOut(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.WriteHeader(code)
	jsonOut(w, map[string]string{"error": msg})
}

// ---------- Server xato xabarlari i18n ----------
// Accept-Language sarlavhasiga qarab til aniqlanadi (uz default)

var errMessages = map[string][3]string{
	// [uz, ru, en]
	"not_found":            {"Havola topilmadi", "Ссылка не найдена", "Link not found"},
	"file_not_found":       {"Fayl topilmadi", "Файл не найден", "File not found"},
	"no_file":              {"Fayl yo'q", "Файл отсутствует", "No file"},
	"expired":              {"Muddati tugagan", "Срок истёк", "Expired"},
	"limit_reached":        {"Limit tugagan", "Лимит исчерпан", "Limit reached"},
	"password_required":    {"Parol kerak", "Требуется пароль", "Password required"},
	"wrong_password":       {"Parol noto'g'ri", "Неверный пароль", "Wrong password"},
	"no_permission":        {"Admin huquqi yo'q", "Нет прав администратора", "No admin permission"},
	"method_not_allowed":   {"Method not allowed", "Метод не разрешён", "Method not allowed"},
	"rate_limited":         {"Juda ko'p yuklash — 1 soatdan keyin urinib ko'ring", "Слишком много загрузок — попробуйте через час", "Too many uploads — try again in an hour"},
	"disk_full":            {"Server diski to'lgan — admin bilan bog'laning", "Диск сервера заполнен — свяжитесь с админом", "Server disk full — contact admin"},
	"file_too_large":       {"Fayl juda katta yoki parse xato", "Файл слишком большой или ошибка разбора", "File too large or parse error"},
	"share_create_err":     {"Share yaratishda xato", "Ошибка создания ссылки", "Error creating link"},
	"no_file_selected":     {"Fayl tanlanmagan", "Файл не выбран", "No file selected"},
	"link_no_password":     {"Bu havola parolsiz", "Эта ссылка без пароля", "This link has no password"},
	"not_available":        {"Mavjud emas", "Недоступно", "Not available"},
	"file_required":        {"Fayl kerak", "Файл требуется", "File required"},
	"bad_id":               {"Noto'g'ri ID", "Неверный ID", "Invalid ID"},
	"preview_unsupported":  {"Bu fayl turini ko'rib bo'lmaydi", "Этот тип файла нельзя просмотреть", "This file type cannot be previewed"},
	"not_found_generic":    {"Topilmadi", "Не найдено", "Not found"},
	"user_not_found":       {"Foydalanuvchi topilmadi", "Пользователь не найден", "User not found"},
	"backup_error":         {"Backup xato", "Ошибка резервной копии", "Backup error"},
	"token_not_set":        {"Token sozlanmagan", "Токен не настроен", "Token not configured"},
	"json_error":           {"JSON xato", "Ошибка JSON", "JSON error"},
	"login_wrong":          {"Login yoki parol noto'g'ri", "Неверный логин или пароль", "Wrong username or password"},
	"reg_short":            {"Login ≥3, parol ≥4 belgi", "Логин ≥3, пароль ≥4 символа", "Username ≥3, password ≥4 chars"},
	"reg_invalid_username": {"Login faqat harf, raqam, . _ - bo'lishi mumkin", "Логин может содержать только буквы, цифры, . _ -", "Username may contain only letters, digits, . _ -"},
	"reg_taken":            {"Bu login band", "Этот логин занят", "This username is taken"},
	"reg_disabled":         {"Ro'yxatdan o'tish vaqtincha o'chirilgan", "Регистрация временно отключена", "Registration is temporarily disabled"},
	"av_blocked":           {"Fayl(x)lar virusli deb topildi — yuklash bloklandi", "Файл(ы) определены как вирусные — загрузка заблокирована", "File(s) detected as malicious — upload blocked"},
	"2fa_bad_code":         {"2FA kodi noto'g'ri", "Неверный код 2FA", "Invalid 2FA code"},
	"2fa_not_setup":        {"2FA sozlanmagan", "2FA не настроена", "2FA is not configured"},
}

func detectLang(r *http.Request) int {
	lang := strings.ToLower(r.Header.Get("Accept-Language"))
	if strings.Contains(lang, "ru") {
		return 1
	}
	if strings.Contains(lang, "en") {
		return 2
	}
	return 0 // uz
}

// i18nErr — xato kalitini joriy tilga tarjima qilish
func i18nErr(r *http.Request, key string) string {
	msgs, ok := errMessages[key]
	if !ok {
		return key
	}
	return msgs[detectLang(r)]
}

// jsonErrI18n — Accept-Language'ga qarab JSON xato
func jsonErrI18n(w http.ResponseWriter, r *http.Request, code int, key string) {
	jsonErr(w, code, i18nErr(r, key))
}

// httpErrI18n — Accept-Language'ga qarab HTTP xato
func httpErrI18n(w http.ResponseWriter, r *http.Request, msgKey string, code int) {
	http.Error(w, i18nErr(r, msgKey), code)
}

// ---------- Session ----------

func getSessionUser(r *http.Request) *UserRecord {
	cookie, err := r.Cookie("session_token")
	if err != nil {
		return nil
	}
	// Xavfsiz: cookie qiymati FAQAT DB'dagi sessiya tokeni bo'lishi mumkin.
	// (Eski «username = token» fallback'i olib tashlandi — u orqali
	// session_token: admin cookie qo'yib admin bo'lib kirish mumkin edi)
	username, ok := db.GetSessionUser(cookie.Value)
	if !ok {
		return nil
	}
	u, err := db.GetUser(username)
	if err != nil {
		return nil
	}
	db.TouchSession(username, cookie.Value)
	return u
}

func requireLogin(w http.ResponseWriter, r *http.Request) *UserRecord {
	u := getSessionUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", 302)
		return nil
	}
	return u
}

func requireAdmin(w http.ResponseWriter, r *http.Request) *UserRecord {
	u := requireLogin(w, r)
	if u == nil {
		return nil
	}
	if !u.IsAdmin {
		jsonErrI18n(w, r, 403, "no_permission")
		return nil
	}
	return u
}

// ---------- Main ----------

func main() {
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

	// Auth
	mux.HandleFunc("/login", handleLoginPage)
	mux.HandleFunc("/register", handleRegisterPage)
	mux.HandleFunc("/logout", handleLogout)

	// Public
	mux.HandleFunc("/", handleUploadPage)
	mux.HandleFunc("/api/upload", handleUpload)
	mux.HandleFunc("/api/folders", handleFolders)
	mux.HandleFunc("/api/folders/", handleFolders)
	mux.HandleFunc("/api/folder-files/", handleFolderFiles)
	mux.HandleFunc("/s/", handleSharePage)
	mux.HandleFunc("/d/", handleDownload)
	mux.HandleFunc("/p/", handlePreview)
	mux.HandleFunc("/api/verify", handleVerifyPassword)
	mux.HandleFunc("/api/file-versions/", handleFileVersions)
	mux.HandleFunc("/api/file-info/", handleFileInfo)

	// User dashboard
	mux.HandleFunc("/dashboard", handleDashboard)
	mux.HandleFunc("/api/my-shares", handleMyShares)
	mux.HandleFunc("/api/share/delete/", handleShareDelete)
	mux.HandleFunc("/api/share/extend/", handleShareExtend)

	// Admin
	mux.HandleFunc("/admin", handleAdminPage)
	mux.HandleFunc("/admin/api/files", handleAdminFiles)
	mux.HandleFunc("/admin/api/shares", handleAdminShares)
	mux.HandleFunc("/admin/api/stats", handleAdminStats)
	mux.HandleFunc("/admin/api/daily", handleAdminDaily)
	mux.HandleFunc("/admin/api/users", handleAdminUsers)
	mux.HandleFunc("/admin/api/user/", handleAdminUserAction)
	mux.HandleFunc("/admin/api/share/", handleAdminShareAction)
	mux.HandleFunc("/admin/api/logs/", handleAdminLogs)
	mux.HandleFunc("/admin/api/settings", handleAdminSettings)
	mux.HandleFunc("/admin/api/av-status", handleAdminAvStatus)
	mux.HandleFunc("/admin/api/ldap-test", handleLdapTest)
	mux.HandleFunc("/admin/api/backup", handleAdminBackup)
	mux.HandleFunc("/admin/api/online", handleAdminOnline)
	mux.HandleFunc("/admin/api/tg/", handleTelegramAdmin)
	mux.HandleFunc("/admin/api/export", handleAdminExportCSV)
	mux.HandleFunc("/admin/report", handleAdminReport)
	mux.HandleFunc("/admin/api/server-status", handleServerStatus)
	mux.HandleFunc("/admin/api/top", handleAdminTop)
	mux.HandleFunc("/admin/api/types", handleAdminTypes)
	mux.HandleFunc("/admin/api/audit", handleAdminAudit)
	mux.HandleFunc("/admin/api/audit-actions", handleAdminAuditActions)
	mux.HandleFunc("/admin/api/2fa/setup", handle2FASetup)
	mux.HandleFunc("/admin/api/2fa/enable", handle2FAEnable)
	mux.HandleFunc("/admin/api/2fa/disable", handle2FADisable)
	mux.HandleFunc("/admin/api/2fa/status", handle2FAStatus)
	mux.HandleFunc("/admin/api/2fa/secret", handle2FASecret)
	mux.HandleFunc("/admin/api/search", handleAdminSearch)
	mux.HandleFunc("/admin/api/ips", handleAdminIPs)
	mux.HandleFunc("/admin/api/ip/", handleAdminIPAction)
	mux.HandleFunc("/api/qr/", handleQRCode)
	mux.HandleFunc("/tg/webhook", handleTelegramWebhook)

	// Static — Cache-Control bilan
	mux.Handle("/static/", http.StripPrefix("/static/", cacheControlMiddleware(http.FileServer(http.Dir("static")))))

	go cleanupExpired()

	log.Printf("🚀 FileShare: http://0.0.0.0:%s", cfg.Port)
	log.Printf("📁 Data: %s | DB: %s | Max fayl: %s | Rate: %d/soat",
		cfg.DataDir, cfg.DBPath, humanSize(cfg.MaxFileSize), cfg.RateLimit)

	// TLS port — HTTPS
	tlsPort := getEnv("TLS_PORT", "")
	tlsCert := getEnv("TLS_CERT", "server.crt")
	tlsKey := getEnv("TLS_KEY", "server.key")

	if tlsPort != "" {
		// HTTP → HTTPS redirect
		go func() {
			mux2 := http.NewServeMux()
			mux2.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				target := "https://" + r.Host + r.URL.Path
				if r.URL.RawQuery != "" {
					target += "?" + r.URL.RawQuery
				}
				http.Redirect(w, r, target, 301)
			})
			log.Printf("🔄 HTTP redirect: :%s → HTTPS", cfg.Port)
			log.Fatal(http.ListenAndServe(":"+cfg.Port, mux2))
		}()

		// HTTPS server
		server := &http.Server{
			Addr:         ":" + tlsPort,
			Handler:      rateLimitMiddleware(csrfMiddleware(securityMiddleware(logMiddleware(mux)))),
			ReadTimeout:  30 * time.Minute,
			WriteTimeout: 30 * time.Minute,
		}
		log.Printf("🔒 HTTPS: :%s", tlsPort)
		log.Fatal(server.ListenAndServeTLS(tlsCert, tlsKey))
	} else {
		server := &http.Server{
			Addr:         ":" + cfg.Port,
			Handler:      rateLimitMiddleware(csrfMiddleware(securityMiddleware(logMiddleware(mux)))),
			ReadTimeout:  30 * time.Minute,
			WriteTimeout: 30 * time.Minute,
		}
		log.Fatal(server.ListenAndServe())
	}
}

func seedAdmin() {
	users, _ := db.GetAllUsers()
	if len(users) == 0 {
		adminPW := getEnv("ADMIN_PASSWORD", "")
		if adminPW == "" {
			// Parol berilmagan — random parol yaratish va log'ga yozish
			b := make([]byte, 12)
			crypto_rand.Read(b)
			adminPW = hex.EncodeToString(b)
			log.Printf("⚠ ADMIN_PASSWORD berilmagan — random admin parol: %s", adminPW)
			log.Printf("⚠ Bu parolni saqlang yoki ADMIN_PASSWORD env bilan o'rnating!")
		}
		db.CreateUser("admin", adminPW, true)
		if getEnv("ADMIN_PASSWORD", "") != "" {
			log.Printf("👤 Admin yaratildi: admin / (ADMIN_PASSWORD env)")
		}
	}
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}

// securityMiddleware — xavfsizlik sarlavhalari
func securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; frame-src 'self' blob:; connect-src 'self'; object-src 'none'")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// csrfMiddleware — state-changing so'rovlarda Origin/Referer tekshiruvi.
// Cookie asosidagi sessiyada CSRF himoyasi: begona saytning formasi
// foydalanuvchi nomidan POST/DELETE yubora olmasligi kerak.
func csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
			origin := r.Header.Get("Origin")
			if origin == "" {
				// Origin yo'q — Referer'ga tayanamiz (brauzerlar Origin yubormasa ham)
				origin = r.Header.Get("Referer")
				if i := strings.Index(origin, "//"); i >= 0 {
					rest := origin[i+2:]
					if j := strings.Index(rest, "/"); j >= 0 {
						origin = rest[:j]
					} else {
						origin = rest
					}
				} else {
					origin = ""
				}
			} else {
				// Origin: "https://host:port" → "host:port"
				if i := strings.Index(origin, "://"); i >= 0 {
					rest := origin[i+3:]
					if j := strings.Index(rest, "/"); j >= 0 {
						origin = rest[:j]
					} else {
						origin = rest
					}
				}
			}
			if origin != "" {
				// Ruxsat etilgan hostlar: r.Host + X-Forwarded-Host + CSRF_HOSTS env
				allowed := map[string]bool{r.Host: true}
				if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
					allowed[fh] = true
				}
				if extra := getEnv("CSRF_HOSTS", ""); extra != "" {
					for _, h := range strings.Split(extra, ",") {
						if h = strings.TrimSpace(h); h != "" {
							allowed[h] = true
						}
					}
				}
				if !allowed[origin] {
					http.Error(w, `{"error":"CSRF tekshiruvi rad etildi"}`, http.StatusForbidden)
					return
				}
			}
			// Origin/Referer umuman yo'q (curl, mobil ilova) — SameSite cookie himoya qiladi
		}
		next.ServeHTTP(w, r)
	})
}

// cacheControlMiddleware — statik fayllarga Cache-Control sarlavhalari
func cacheControlMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ?v=N parametri bor bo'lsa — uzoq kesh (versiyali fayl)
		if strings.Contains(r.URL.RawQuery, "v=") {
			w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
		} else {
			// Versiyasiz — qisqa kesh (1 daqiqa), keyin tekshiradi
			w.Header().Set("Cache-Control", "public, max-age=60, must-revalidate")
		}
		w.Header().Set("Vary", "Accept-Encoding")
		next.ServeHTTP(w, r)
	})
}

func cleanupExpired() {
	for {
		time.Sleep(1 * time.Hour)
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
	}
}

// ---------- Auth handlers ----------

func handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		username := r.FormValue("username")
		password := r.FormValue("password")

		var u *UserRecord
		var err error

		// LDAP tekshiruvi (agar yoqilgan bo'lsa)
		if ldapEnabled() {
			ldapURL := db.GetSetting("ldap_url")
			ldapBase := db.GetSetting("ldap_base")
			ldapUserDomain := db.GetSetting("ldap_user_domain")
			log.Printf("[LDAP] login attempt: user=%s url=%s base=%s domain=%s", username, ldapURL, ldapBase, ldapUserDomain)
			if ldapURL != "" {
				ldapOK := false

				// 1-usul: sAMAccountName bilan to'g'ridan-to'g'ri bind (AD: DOMAIN\user yoki user)
				_, e := ldapBind(ldapURL, username, password)
				if e == nil {
					ldapOK = true
				} else {
					log.Printf("[LDAP] sAMAccountName bind failed: %v", e)
				}

				// 2-usul: DOMAIN\username (down-level)
				if !ldapOK && ldapUserDomain != "" && !strings.Contains(username, "\\") {
					dom := ldapUserDomain
					if idx := strings.Index(dom, "."); idx > 0 {
						dom = dom[:idx] // uzautomotors.com -> uzautomotors
					}
					_, e = ldapBind(ldapURL, dom+"\\"+username, password)
					if e == nil {
						ldapOK = true
					} else {
						log.Printf("[LDAP] DOMAIN\\user bind failed: %v", e)
					}
				}

				// 3-usul: UPN (user@domain.com)
				if !ldapOK && ldapUserDomain != "" && !strings.Contains(username, "@") {
					_, e = ldapBind(ldapURL, username+"@"+ldapUserDomain, password)
					if e == nil {
						ldapOK = true
					} else {
						log.Printf("[LDAP] UPN bind failed: %v", e)
					}
				}

				// 4-usul: to'liq DN (CN=username,base)
				if !ldapOK && ldapBase != "" {
					var userDN string
					if strings.Contains(ldapBase, "{username}") {
						userDN = strings.Replace(ldapBase, "{username}", username, 1)
					} else {
						userDN = "CN=" + username + "," + ldapBase
					}
					_, e = ldapBind(ldapURL, userDN, password)
					if e == nil {
						ldapOK = true
					} else {
						log.Printf("[LDAP] CN DN bind failed: %v", e)
					}
				}

				if ldapOK {
					log.Printf("[LDAP] SUCCESS: user=%s", username)
					// LDAP muvaffaqiyatli — lokal foydalanuvchini topish yoki yaratish
					u, err = db.GetUser(username)
					if err != nil {
						_, createErr := db.CreateUser(username, randomToken(), false)
						if createErr == nil {
							u, err = db.GetUser(username)
						} else {
							err = createErr
						}
					}
					// Eski o'chirilgan hisob bo'lsa (username band) — qayta yaratish
					if err != nil && u == nil {
						db.conn.Exec("UPDATE users SET username = username || '-old-' || CAST(id AS TEXT) WHERE username = ?", username)
						_, createErr := db.CreateUser(username, randomToken(), false)
						if createErr == nil {
							u, err = db.GetUser(username)
						} else {
							err = createErr
						}
					}
					// LDAP atributlarini olish va saqlash
					if err == nil && u != nil {
						ldapURL := db.GetSetting("ldap_url")
						ldapBase := db.GetSetting("ldap_base")
						ldapBindDN := db.GetSetting("ldap_bind_dn")
						ldapBindPW, _ := decryptString(db.GetSetting("ldap_bind_password"))
						if ldapURL != "" && ldapBase != "" && ldapBindDN != "" {
							// LDAP filter: (sAMAccountName=username)
							ldapFilter := "(sAMAccountName=" + username + ")"
							log.Printf("[LDAP] searching attributes for %s with filter %s", username, ldapFilter)

							// Use ldapsearch command (more reliable than manual BER parsing)
							attrs, searchErr := ldapSearchViaCommand(ldapURL, ldapBindDN, ldapBindPW, ldapBase, ldapFilter, []string{"displayName", "telephoneNumber", "department", "title"})
							if searchErr != nil {
								log.Printf("[LDAP] attribute search error: %v", searchErr)
							} else {
								log.Printf("[LDAP] search result: %v", attrs)
							}
							if searchErr == nil && len(attrs) > 0 {
								fullName := attrs["displayName"]
								phone := attrs["telephoneNumber"]
								department := attrs["department"]
								position := attrs["title"]
								db.UpdateUserLDAPAttributes(username, fullName, phone, department, position)
								log.Printf("[LDAP] attributes saved for %s: name=%s phone=%s dept=%s pos=%s", username, fullName, phone, department, position)
							} else if searchErr != nil {
								log.Printf("[LDAP] attribute search failed: %v", searchErr)
							}
						}
					}
				}
			}
		}

		// LDAP ishlamasa yoki yoqilmagan bo'lsa — oddiy parol tekshiruvi
		if err != nil || u == nil {
			u, err = db.CheckPassword(username, password)
		}

		if err != nil {
			db.AddAudit(username, "login_failed", "", clientIP(r))
			tmpl.ExecuteTemplate(w, "login.html", map[string]interface{}{"Error": i18nErr(r, "login_wrong"), "RegEnabled": db.GetSetting("registration_enabled") != "0"})
			return
		}

		// 2FA tekshiruvi — agar foydalanuvchida yoqilgan bo'lsa
		if u.TotpEnabled {
			totpCode := r.FormValue("totp_code")
			if totpCode == "" {
				// Kod kiritilmagan — 2FA sahifasini ko'rsatish
				tmpl.ExecuteTemplate(w, "login.html", map[string]interface{}{
					"Show2FA":    true,
					"Username":   u.Username,
					"RegEnabled": db.GetSetting("registration_enabled") != "0",
				})
				return
			}
			if !verifyTotpForLogin(u.Username, totpCode) {
				db.AddAudit(u.Username, "login_failed", "2fa kod noto'g'ri", clientIP(r))
				tmpl.ExecuteTemplate(w, "login.html", map[string]interface{}{
					"Show2FA":    true,
					"Username":   u.Username,
					"Error":      i18nErr(r, "2fa_bad_code"),
					"RegEnabled": db.GetSetting("registration_enabled") != "0",
				})
				return
			}
		}

		// Yangi sessiya tokeni yaratish
		sessionToken := randomToken() + randomToken()
		db.CreateSession(u.Username, sessionToken)
		db.AddAudit(u.Username, "login", "", clientIP(r))
		http.SetCookie(w, &http.Cookie{Name: "session_token", Value: sessionToken, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 86400 * 7})
		http.Redirect(w, r, "/dashboard", 302)
		return
	}
	tmpl.ExecuteTemplate(w, "login.html", map[string]interface{}{"RegEnabled": db.GetSetting("registration_enabled") != "0"})
}

func handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		if db.GetSetting("registration_enabled") == "0" {
			tmpl.ExecuteTemplate(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_disabled")})
			return
		}
		username := r.FormValue("username")
		password := r.FormValue("password")
		if len(username) < 3 || len(password) < 4 {
			tmpl.ExecuteTemplate(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_short")})
			return
		}
		// Username validatsiyasi — faqat harf, raqam, . _ - (XSS/injection himoyasi)
		if !regexp.MustCompile(`^[a-zA-Z0-9._-]{3,64}$`).MatchString(username) {
			tmpl.ExecuteTemplate(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_invalid_username")})
			return
		}
		_, err := db.CreateUser(username, password, false)
		if err != nil {
			tmpl.ExecuteTemplate(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_taken")})
			return
		}
		db.AddAudit(username, "register", "", clientIP(r))
		http.Redirect(w, r, "/login", 302)
		return
	}
	if db.GetSetting("registration_enabled") == "0" {
		tmpl.ExecuteTemplate(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_disabled")})
		return
	}
	tmpl.ExecuteTemplate(w, "register.html", nil)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	if u := getSessionUser(r); u != nil {
		db.AddAudit(u.Username, "logout", "", clientIP(r))
		if c, err := r.Cookie("session_token"); err == nil {
			db.DeleteSession(u.Username, c.Value)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "session_token", Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	http.Redirect(w, r, "/", 302)
}

// ---------- Upload ----------

func handleUploadPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data := map[string]interface{}{"User": getSessionUser(r), "RegEnabled": db.GetSetting("registration_enabled") != "0"}
	tmpl.ExecuteTemplate(w, "index.html", data)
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

	// Jami hajm tekshiruvi
	stats, _ := db.GetStats()
	if stats["total_size"]+cfg.MaxFileSize > cfg.MaxTotalSize {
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

	// Katalog va izoh
	folderID, _ := strconv.ParseInt(r.FormValue("folder_id"), 10, 64)
	description := r.FormValue("description")

	// Fayllarni saqlash (bir nechta bo'lishi mumkin)
	form := r.MultipartForm
	var savedFiles []FileRecord
	var avBlocked []string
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
		db.InsertFile(share.ID, headers.Filename, size, mime, storageName, folderID, description)
		savedFiles = append(savedFiles, FileRecord{OriginalName: headers.Filename, Size: size})
		totalSize += size
	}

	if len(savedFiles) == 0 {
		db.DeleteShare(share.ID)
		if len(avBlocked) > 0 {
			jsonErrI18n(w, r, 400, "av_blocked")
			return
		}
		jsonErrI18n(w, r, 400, "no_file_selected")
		return
	}

	baseURL := cfg.BaseURL
	if baseURL == "" {
		scheme := "http"
		if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
			scheme = "https"
		}
		baseURL = scheme + "://" + r.Host
	}

	expiryStr := "Hech qachon"
	if expiresAt != nil {
		expiryStr = expiresAt.Format("2006-01-02 15:04")
	}

	db.AddAudit(usernameOrAnon(r), "upload", fmt.Sprintf("files=%d size=%d", len(savedFiles), totalSize), clientIP(r))

	jsonOut(w, map[string]interface{}{
		"token":      share.Token,
		"url":        baseURL + "/s/" + share.Token,
		"expires_at": expiryStr,
		"size":       totalSize,
		"files":      savedFiles,
		"file_count": len(savedFiles),
	})
}

// ---------- Share page ----------

func handleSharePage(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/s/")
	share, err := db.GetShareByToken(token)
	if err != nil {
		httpErrI18n(w, r, "not_found", 404)
		return
	}
	if isExpired(*share) {
		tmpl.ExecuteTemplate(w, "expired.html", nil)
		return
	}
	if isLimitReached(*share) {
		tmpl.ExecuteTemplate(w, "limit.html", nil)
		return
	}

	files, _ := db.GetFilesByShare(share.ID)
	var totalSize int64
	for _, f := range files {
		totalSize += f.Size
	}
	data := map[string]interface{}{
		"Share":       share,
		"Files":       files,
		"TotalSize":   humanSize(totalSize),
		"HasPassword": share.HasPassword,
		"Token":       token,
		"Expires":     formatTime(share.ExpiresAt),
	}
	tmpl.ExecuteTemplate(w, "share.html", data)
}

func handleVerifyPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErrI18n(w, r, 405, "method_not_allowed")
		return
	}
	token := r.FormValue("token")
	password := r.FormValue("password")
	share, err := db.GetShareByToken(token)
	if err != nil {
		jsonErrI18n(w, r, 404, "not_found")
		return
	}
	if !share.HasPassword {
		jsonErrI18n(w, r, 400, "link_no_password")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(share.PasswordHash), []byte(password)); err != nil {
		jsonErrI18n(w, r, 401, "wrong_password")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "verified_" + token, Value: "yes", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 3600})
	jsonOut(w, map[string]bool{"ok": true})
}

// ---------- Download & Preview ----------

func handleDownload(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/d/"), "/")
	token := parts[0]
	share, err := db.GetShareByToken(token)
	if err != nil {
		httpErrI18n(w, r, "not_found", 404)
		return
	}
	if isExpired(*share) {
		httpErrI18n(w, r, "expired", 410)
		return
	}
	if isLimitReached(*share) {
		httpErrI18n(w, r, "limit_reached", 403)
		return
	}
	if share.HasPassword {
		cookie, err := r.Cookie("verified_" + token)
		if err != nil || cookie.Value != "yes" {
			httpErrI18n(w, r, "password_required", 401)
			return
		}
	}

	// Fayl ID berilganmi yoki hammasi?
	var files []FileRecord
	if len(parts) > 1 {
		if fileID, err := strconv.ParseInt(parts[1], 10, 64); err == nil {
			f, err := db.GetFile(fileID)
			if err != nil || f.ShareID != share.ID {
				httpErrI18n(w, r, "file_not_found", 404)
				return
			}
			files = []FileRecord{*f}
		}
	} else {
		files, _ = db.GetFilesByShare(share.ID)
	}

	if len(files) == 0 {
		httpErrI18n(w, r, "no_file", 404)
		return
	}

	// Bitta fayl bo'lsa — to'g'ridan-to'g'ri; ko'p bo'lsa — zip
	if len(files) == 1 {
		f := files[0]
		w.Header().Set("Content-Disposition", "attachment; filename=\""+f.OriginalName+"\"")
		if f.MimeType != "" {
			w.Header().Set("Content-Type", f.MimeType)
		}
		http.ServeFile(w, r, filepath.Join(cfg.DataDir, f.StorageName))
		db.IncrementShareDownloads(share.ID)
		db.LogDownload(share.ID, f.ID, clientIP(r), r.UserAgent())
		db.AddAudit(shareOwnerName(share.UserID), "download", fmt.Sprintf("file=%s share_id=%d", f.OriginalName, share.ID), clientIP(r))
		return
	}

	// ZIP yaratish
	w.Header().Set("Content-Disposition", "attachment; filename=\"fayllar.zip\"")
	w.Header().Set("Content-Type", "application/zip")
	if err := writeZip(w, files, cfg.DataDir); err != nil {
		log.Printf("ZIP xato: %v", err)
	}
	db.IncrementShareDownloads(share.ID)
	db.LogDownload(share.ID, 0, clientIP(r), r.UserAgent())
	db.AddAudit(shareOwnerName(share.UserID), "download", fmt.Sprintf("zip files=%d share_id=%d", len(files), share.ID), clientIP(r))
}

// shareOwnerName — share egasining username'i (audit uchun)
func shareOwnerName(userID int64) string {
	if userID <= 0 {
		return "anon"
	}
	var u UserRecord
	if err := db.conn.QueryRow("SELECT username FROM users WHERE id = ?", userID).Scan(&u.Username); err == nil {
		return u.Username
	}
	return "anon"
}

func handlePreview(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/p/"), "/")
	token := parts[0]
	share, err := db.GetShareByToken(token)
	if err != nil {
		httpErrI18n(w, r, "not_found", 404)
		return
	}
	if isExpired(*share) || isLimitReached(*share) {
		httpErrI18n(w, r, "not_available", 403)
		return
	}
	if share.HasPassword {
		cookie, err := r.Cookie("verified_" + token)
		if err != nil || cookie.Value != "yes" {
			httpErrI18n(w, r, "password_required", 401)
			return
		}
	}

	if len(parts) < 2 {
		httpErrI18n(w, r, "file_required", 400)
		return
	}
	fileID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		httpErrI18n(w, r, "bad_id", 400)
		return
	}
	f, err := db.GetFile(fileID)
	if err != nil || f.ShareID != share.ID {
		httpErrI18n(w, r, "file_not_found", 404)
		return
	}

	// Preview mumkin: rasm, PDF, video, audio, matn
	mime := f.MimeType
	previewable := strings.HasPrefix(mime, "image/") || strings.HasPrefix(mime, "video/") ||
		strings.HasPrefix(mime, "audio/") || mime == "application/pdf" || strings.HasPrefix(mime, "text/")

	if !previewable {
		httpErrI18n(w, r, "preview_unsupported", 400)
		return
	}

	// If browser wants raw file (via ?raw=1), serve it directly
	if r.URL.Query().Get("raw") == "1" {
		w.Header().Set("Content-Type", mime)
		w.Header().Set("Content-Disposition", "inline; filename=\""+f.OriginalName+"\"")
		http.ServeFile(w, r, filepath.Join(cfg.DataDir, f.StorageName))
		return
	}

	// Serve the preview HTML page
	tmpl.ExecuteTemplate(w, "preview.html", map[string]interface{}{"User": nil})
}

// ---------- User dashboard ----------

func handleDashboard(w http.ResponseWriter, r *http.Request) {
	u := requireLogin(w, r)
	if u == nil {
		return
	}
	tmpl.ExecuteTemplate(w, "dashboard.html", map[string]interface{}{"User": u})
}

func handleMyShares(w http.ResponseWriter, r *http.Request) {
	u := requireLogin(w, r)
	if u == nil {
		return
	}
	shares, _ := db.GetSharesByUser(u.ID)
	type shareOut struct {
		ShareRecord
		FileCount int      `json:"file_count"`
		TotalSize int64    `json:"total_size"`
		Expired   bool     `json:"expired"`
		LimitHit  bool     `json:"limit_hit"`
		Files     []string `json:"files"`
	}
	var out []shareOut
	for _, s := range shares {
		files, _ := db.GetFilesByShare(s.ID)
		var size int64
		var names []string
		for _, f := range files {
			size += f.Size
			names = append(names, f.OriginalName)
		}
		out = append(out, shareOut{ShareRecord: s, FileCount: len(files), TotalSize: size, Expired: isExpired(s), LimitHit: isLimitReached(s), Files: names})
	}
	jsonOut(w, out)
}

// handleFolders — kataloglar API (GET: ro'yxat, POST: yaratish, DELETE: o'chirish)
func handleFolders(w http.ResponseWriter, r *http.Request) {
	u := requireLogin(w, r)
	if u == nil {
		return
	}
	switch r.Method {
	case "GET":
		// ?parent=ID — katalog ichidagi papkalar (default: 0 = ildiz)
		parentID, _ := strconv.ParseInt(r.URL.Query().Get("parent"), 10, 64)
		folders, _ := db.GetFolders(u.ID, parentID)
		jsonOut(w, folders)
	case "POST":
		name := strings.TrimSpace(r.FormValue("name"))
		if name == "" {
			jsonErrI18n(w, r, 400, "file_required")
			return
		}
		parentID, _ := strconv.ParseInt(r.FormValue("parent_id"), 10, 64)
		id, err := db.CreateFolder(u.ID, name, "", parentID)
		if err != nil {
			jsonErrI18n(w, r, 500, "share_create_err")
			return
		}
		db.AddAudit(u.Username, "folder_create", fmt.Sprintf("folder_id=%d name=%s", id, name), clientIP(r))
		jsonOut(w, map[string]interface{}{"id": id})
	case "DELETE":
		id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/folders/"), 10, 64)
		if id > 0 {
			db.DeleteFolder(id)
			db.AddAudit(u.Username, "folder_delete", fmt.Sprintf("folder_id=%d", id), clientIP(r))
		}
		jsonOut(w, map[string]bool{"ok": true})
	default:
		jsonErrI18n(w, r, 405, "method_not_allowed")
	}
}

// handleFolderFiles — katalogdagi fayllar
func handleFolderFiles(w http.ResponseWriter, r *http.Request) {
	u := requireLogin(w, r)
	if u == nil {
		return
	}
	id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/folder-files/"), 10, 64)
	files, _ := db.GetFolderFiles(id)
	jsonOut(w, files)
}

func handleShareDelete(w http.ResponseWriter, r *http.Request) {
	u := requireLogin(w, r)
	if u == nil {
		return
	}
	id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/share/delete/"), 10, 64)
	shares, _ := db.GetSharesByUser(u.ID)
	for _, s := range shares {
		if s.ID == id {
			db.DeleteShare(id)
			db.AddAudit(u.Username, "share_delete", fmt.Sprintf("share_id=%d", id), clientIP(r))
			jsonOut(w, map[string]bool{"ok": true})
			return
		}
	}
	jsonErrI18n(w, r, 404, "not_found_generic")
}

func handleShareExtend(w http.ResponseWriter, r *http.Request) {
	u := requireLogin(w, r)
	if u == nil {
		return
	}
	id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/share/extend/"), 10, 64)
	shares, _ := db.GetSharesByUser(u.ID)
	for _, s := range shares {
		if s.ID == id {
			db.ExtendShare(id, 7)
			db.AddAudit(u.Username, "share_extend", fmt.Sprintf("share_id=%d days=7", id), clientIP(r))
			jsonOut(w, map[string]bool{"ok": true})
			return
		}
	}
	jsonErrI18n(w, r, 404, "not_found_generic")
}

// ---------- Admin handlers ----------

func handleAdminPage(w http.ResponseWriter, r *http.Request) {
	u := requireAdmin(w, r)
	if u == nil {
		return
	}
	tmpl.ExecuteTemplate(w, "admin.html", map[string]interface{}{"User": u})
}

func handleAdminFiles(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	shares, _ := db.GetAllShares()
	type fileOut struct {
		FileRecord
		ShareToken string `json:"share_token"`
		Expired    bool   `json:"expired"`
	}
	var out []fileOut
	for _, s := range shares {
		files, _ := db.GetFilesByShare(s.ID)
		for _, f := range files {
			out = append(out, fileOut{FileRecord: f, ShareToken: s.Token, Expired: isExpired(s)})
		}
	}
	jsonOut(w, out)
}

func handleAdminShares(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	shares, _ := db.GetAllShares()
	type fileInfo struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	type shareOut struct {
		ShareRecord
		Expired   bool       `json:"expired"`
		LimitHit  bool       `json:"limit_hit"`
		FileCount int        `json:"file_count"`
		Files     []fileInfo `json:"files"`
		Username  string     `json:"username"`
	}
	var out []shareOut
	for _, s := range shares {
		files, _ := db.GetFilesByShare(s.ID)
		var fis []fileInfo
		for _, f := range files {
			fis = append(fis, fileInfo{Name: f.OriginalName, Size: f.Size})
		}
		// Usernames olish
		username := ""
		if s.UserID > 0 {
			var u UserRecord
			err := db.conn.QueryRow("SELECT username FROM users WHERE id = ?", s.UserID).Scan(&u.Username)
			if err == nil {
				username = u.Username
			}
		}
		out = append(out, shareOut{ShareRecord: s, Expired: isExpired(s), LimitHit: isLimitReached(s), FileCount: len(files), Files: fis, Username: username})
	}
	if out == nil {
		out = []shareOut{}
	}
	jsonOut(w, out)
}

func handleAdminStats(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	stats, _ := db.GetStats()
	jsonOut(w, stats)
}

func handleAdminDaily(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	days := 30
	if v, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil && v > 0 {
		days = v
	}
	stats, _ := db.GetDailyActivity(days)
	jsonOut(w, stats)
}

func handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	users, _ := db.GetAllUsers()
	jsonOut(w, users)
}

func handleAdminUserAction(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/user/")
	parts := strings.Split(rest, "/")
	id, _ := strconv.ParseInt(parts[0], 10, 64)

	if r.Method == "DELETE" {
		var uname string
		db.conn.QueryRow("SELECT username FROM users WHERE id = ?", id).Scan(&uname)
		db.DeleteUser(id)
		db.AddAudit("admin", "user_delete", fmt.Sprintf("user=%s id=%d", uname, id), clientIP(r))
		jsonOut(w, map[string]bool{"ok": true})
		return
	}
	// POST /admin/api/user/{id}/revoke — barcha sessiyalarni bekor qilish
	if r.Method == "POST" && len(parts) > 1 && parts[1] == "revoke" {
		// Username topish
		var username string
		err := db.conn.QueryRow("SELECT username FROM users WHERE id = ?", id).Scan(&username)
		if err != nil {
			jsonErrI18n(w, r, 404, "user_not_found")
			return
		}
		n := db.RevokeAllSessions(username)
		db.AddAudit("admin", "revoke_sessions", fmt.Sprintf("user=%s revoked=%d", username, n), clientIP(r))
		jsonOut(w, map[string]interface{}{"ok": true, "revoked": n})
		return
	}
	jsonErrI18n(w, r, 405, "method_not_allowed")
}

func handleAdminShareAction(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/share/")
	parts := strings.Split(rest, "/")
	id, _ := strconv.ParseInt(parts[0], 10, 64)

	switch {
	case r.Method == "DELETE":
		db.DeleteShare(id)
		db.AddAudit("admin", "share_delete", fmt.Sprintf("share_id=%d (admin)", id), clientIP(r))
		jsonOut(w, map[string]bool{"ok": true})
	case len(parts) > 1 && parts[1] == "extend":
		days := 7
		if v, err := strconv.Atoi(parts[2]); err == nil {
			days = v
		}
		db.ExtendShare(id, days)
		db.AddAudit("admin", "share_extend", fmt.Sprintf("share_id=%d days=%d (admin)", id, days), clientIP(r))
		jsonOut(w, map[string]bool{"ok": true})
	default:
		jsonErrI18n(w, r, 405, "method_not_allowed")
	}
}

func handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	id, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/admin/api/logs/"), 10, 64)
	logs, _ := db.GetDownloadLogs(id, 100)
	jsonOut(w, logs)
}

func handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	if r.Method == "GET" {
		jsonOut(w, map[string]string{
			"max_file_size":        strconv.FormatInt(cfg.MaxFileSize, 10),
			"max_total_size":       strconv.FormatInt(cfg.MaxTotalSize, 10),
			"rate_limit":           strconv.Itoa(cfg.RateLimit),
			"img_quality":          getImgSetting("img_quality", "82"),
			"img_max_dim":          getImgSetting("img_max_dim", "2560"),
			"img_threshold":        getImgSetting("img_threshold", "100"),
			"registration_enabled": db.GetSetting("registration_enabled"),
			"av_enabled":           db.GetSetting("av_enabled"),
			"ldap_enabled":         db.GetSetting("ldap_enabled"),
			"ldap_url":             db.GetSetting("ldap_url"),
			"ldap_base":            db.GetSetting("ldap_base"),
			"ldap_bind_dn":         db.GetSetting("ldap_bind_dn"),
			"ldap_user_domain":     db.GetSetting("ldap_user_domain"),
		})
		return
	}
	// POST — sozlamalarni saqlash (DB'da)
	if v := r.FormValue("max_total_size"); v != "" {
		db.SetSetting("max_total_size", v)
	}
	if v := r.FormValue("rate_limit"); v != "" {
		db.SetSetting("rate_limit", v)
	}
	if v := r.FormValue("img_quality"); v != "" {
		db.SetSetting("img_quality", v)
	}
	if v := r.FormValue("img_max_dim"); v != "" {
		db.SetSetting("img_max_dim", v)
	}
	if v := r.FormValue("img_threshold"); v != "" {
		db.SetSetting("img_threshold", v)
	}
	if r.FormValue("registration_enabled") != "" {
		db.SetSetting("registration_enabled", r.FormValue("registration_enabled"))
	}
	if r.FormValue("av_enabled") != "" {
		db.SetSetting("av_enabled", r.FormValue("av_enabled"))
	}
	if r.FormValue("ldap_enabled") != "" {
		db.SetSetting("ldap_enabled", r.FormValue("ldap_enabled"))
	}
	if r.FormValue("ldap_url") != "" {
		db.SetSetting("ldap_url", r.FormValue("ldap_url"))
	}
	if r.FormValue("ldap_base") != "" {
		db.SetSetting("ldap_base", r.FormValue("ldap_base"))
	}
	if r.FormValue("ldap_bind_dn") != "" {
		db.SetSetting("ldap_bind_dn", r.FormValue("ldap_bind_dn"))
	}
	if r.FormValue("ldap_bind_password") != "" {
		encPW, err := encryptString(r.FormValue("ldap_bind_password"))
		if err != nil {
			jsonErrI18n(w, r, 500, "db_error")
			return
		}
		db.SetSetting("ldap_bind_password", encPW)
	}
	if r.FormValue("ldap_user_domain") != "" {
		db.SetSetting("ldap_user_domain", r.FormValue("ldap_user_domain"))
	}
	db.AddAudit("admin", "settings_update", "", clientIP(r))
	jsonOut(w, map[string]bool{"ok": true})
}

func handleAdminAvStatus(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	jsonOut(w, avStatus())
}

func handleLdapTest(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	if r.Method != "POST" {
		http.Error(w, `{"error":"method not allowed"}`, 405)
		return
	}
	url := r.FormValue("ldap_url")
	bindDN := r.FormValue("ldap_bind_dn")
	bindPW := r.FormValue("ldap_bind_password")
	if url == "" {
		jsonOut(w, map[string]interface{}{"ok": false, "error": "LDAP URL bo'sh"})
		return
	}
	_, err := ldapBind(url, bindDN, bindPW)
	if err != nil {
		db.AddAudit("admin", "ldap_test", fmt.Sprintf("url=%s result=failed", url), clientIP(r))
		jsonOut(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	db.AddAudit("admin", "ldap_test", fmt.Sprintf("url=%s result=success", url), clientIP(r))
	jsonOut(w, map[string]interface{}{"ok": true, "message": "LDAP ulanish muvaffaqiyatli!"})
}

func handleAdminBackup(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	if err := db.Backup(cfg.DBPath); err != nil {
		jsonErrI18n(w, r, 500, "backup_error")
		return
	}
	db.AddAudit("admin", "backup", "", clientIP(r))
	jsonOut(w, map[string]string{"ok": "backup yaratildi"})
}

// handleAdminOnline — onlayn foydalanuvchilar (real-vaqt)
func handleAdminOnline(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	users, err := db.GetOnlineUsers()
	if err != nil {
		jsonOut(w, []interface{}{})
		return
	}
	if users == nil {
		users = []map[string]interface{}{}
	}
	jsonOut(w, users)
}

// handleAdminExportCSV — hisobotni CSV qilib yuklab olish
func handleAdminExportCSV(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	shares, _ := db.GetAllShares()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=fileshare-report.csv")
	// UTF-8 BOM — Excel'da kirill/o'zbek matni to'g'ri ko'rinadi
	fmt.Fprint(w, "\xef\xbb\xbf")
	fmt.Fprintln(w, "Token,Foydalanuvchi,Fayllar,Hajm,Muddat,Yuklab olishlar,Holat")
	for _, s := range shares {
		files, _ := db.GetFilesByShare(s.ID)
		var size int64
		var names []string
		for _, f := range files {
			size += f.Size
			names = append(names, f.OriginalName)
		}
		expiry := "Hech qachon"
		if s.ExpiresAt != nil {
			expiry = s.ExpiresAt.Format("2006-01-02 15:04")
		}
		status := "Faol"
		if isExpired(s) {
			status = "Tugagan"
		} else if isLimitReached(s) {
			status = "Limit"
		}
		user := "Anonim"
		if s.UserID > 0 {
			user = shareOwnerName(s.UserID)
		}
		fmt.Fprintf(w, "%s,%s,%s,%d,%s,%d,%s\n", csvField(s.Token), csvField(user), csvField(strings.Join(names, "; ")), size, csvField(expiry), s.DownloadCount, csvField(status))
	}
}

// csvField — CSV maydonini xavfsizlashtirish (injection + typosiz)
func csvField(s string) string {
	// Excel formula injection himoyasi: =, +, -, @ bilan boshlansa — apostrof
	if len(s) > 0 && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@') {
		s = "'" + s
	}
	s = strings.ReplaceAll(s, "\"", "\"\"")
	if strings.ContainsAny(s, ",\"\n\r") {
		return "\"" + s + "\""
	}
	return s
}

// handleAdminReport — PDF uchun print-staylli hisobot sahifasi
func handleAdminReport(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	stats, _ := db.GetStats()
	shares, _ := db.GetAllShares()
	users, _ := db.GetAllUsers()
	daily, _ := db.GetDailyUploads(30)

	var sb strings.Builder
	sb.WriteString(`<!DOCTYPE html><html lang="uz"><head><meta charset="UTF-8"><title>FileShare hisobot</title>
<style>
	body { font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; color: #1a1a2e; }
	h1 { color: #6366f1; border-bottom: 3px solid #6366f1; padding-bottom: 10px; }
	h2 { color: #333; margin-top: 30px; }
	.stats { display: flex; gap: 20px; flex-wrap: wrap; margin: 20px 0; }
	.stat { background: #f0f0ff; border-radius: 12px; padding: 16px 24px; text-align: center; min-width: 120px; }
	.stat .num { font-size: 1.8rem; font-weight: 700; color: #6366f1; }
	.stat .label { font-size: 0.8rem; color: #666; }
	table { width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 0.85rem; }
	th { background: #6366f1; color: white; padding: 10px; text-align: left; }
	td { padding: 8px 10px; border-bottom: 1px solid #ddd; }
	tr:nth-child(even) { background: #f8f8ff; }
	.footer { margin-top: 40px; color: #999; font-size: 0.8rem; border-top: 1px solid #ddd; padding-top: 10px; }
	@media print { body { margin: 20px; } .no-print { display: none; } }
</style></head><body>`)
	sb.WriteString(`<button class="no-print" onclick="window.print()" style="padding:10px 20px;background:#6366f1;color:white;border:none;border-radius:8px;cursor:pointer;margin-bottom:20px;">🖨 PDF saqlash (Ctrl+P)</button>`)
	sb.WriteString(fmt.Sprintf(`<h1>📊 FileShare hisobot</h1><p>Sana: %s</p>`, time.Now().Format("2006-01-02 15:04")))

	// Statistika
	sb.WriteString(`<div class="stats">`)
	sb.WriteString(fmt.Sprintf(`<div class="stat"><div class="num">%v</div><div class="label">Fayllar</div></div>`, stats["total_files"]))
	sb.WriteString(fmt.Sprintf(`<div class="stat"><div class="num">%s</div><div class="label">Hajm</div></div>`, humanSize(stats["total_size"])))
	sb.WriteString(fmt.Sprintf(`<div class="stat"><div class="num">%v</div><div class="label">Yuklab olishlar</div></div>`, stats["total_downloads"]))
	sb.WriteString(fmt.Sprintf(`<div class="stat"><div class="num">%v</div><div class="label">Foydalanuvchilar</div></div>`, stats["total_users"]))
	sb.WriteString(fmt.Sprintf(`<div class="stat"><div class="num">%v</div><div class="label">Tugagan havolalar</div></div>`, stats["expired_shares"]))
	sb.WriteString(`</div>`)

	// Havolalar jadvali
	sb.WriteString(`<h2>🔗 Havolalar</h2><table><tr><th>Token</th><th>Foydalanuvchi</th><th>Fayllar</th><th>Hajm</th><th>Muddat</th><th>Yukl.</th><th>Holat</th></tr>`)
	for _, s := range shares {
		files, _ := db.GetFilesByShare(s.ID)
		var size int64
		for _, f := range files {
			size += f.Size
		}
		expiry := "—"
		if s.ExpiresAt != nil {
			expiry = s.ExpiresAt.Format("2006-01-02")
		}
		status := "Faol"
		if isExpired(s) {
			status = "Tugagan"
		} else if isLimitReached(s) {
			status = "Limit"
		}
		user := "Anonim"
		if s.UserID > 0 {
			for _, u := range users {
				if u.ID == s.UserID {
					user = u.Username
					break
				}
			}
		}
		sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>`,
			s.Token[:12]+"…", user, len(files), humanSize(size), expiry, s.DownloadCount, status))
	}
	sb.WriteString(`</table>`)

	// Foydalanuvchilar
	sb.WriteString(`<h2>👥 Foydalanuvchilar</h2><table><tr><th>Login</th><th>Rol</th><th>Yaratilgan</th></tr>`)
	for _, u := range users {
		role := "Foydalanuvchi"
		if u.IsAdmin {
			role = "Admin"
		}
		sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%s</td></tr>`, u.Username, role, u.CreatedAt.Format("2006-01-02")))
	}
	sb.WriteString(`</table>`)

	// Kunlik statistika
	sb.WriteString(`<h2>📈 So'nggi 30 kun</h2><table><tr><th>Sana</th><th>Yuklashlar</th><th>Hajm</th></tr>`)
	for _, d := range daily {
		sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%d</td><td>%s</td></tr>`, d.Date, d.Count, humanSize(d.Size)))
	}
	sb.WriteString(`</table>`)

	sb.WriteString(`<div class="footer">FileShare — ichki tarmoq uchun fayl almashinuv tizimi | Hisobot avtomatik generatsiya qilindi</div>`)
	sb.WriteString(`</body></html>`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(sb.String()))
}

// handleServerStatus — server statistikasi (uptime, load, memory, disk, CPU)
func handleServerStatus(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	result := map[string]interface{}{}

	// Uptime
	if info, err := host.Info(); err == nil {
		result["uptime_seconds"] = info.Uptime
	}

	// Load average (Linux: /proc/loadavg)
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		parts := strings.Fields(string(data))
		if len(parts) >= 1 {
			f, _ := strconv.ParseFloat(parts[0], 64)
			result["load_1m"] = f
		}
	} else {
		result["load_1m"] = 0.0
	}

	// Memory
	if vm, err := mem.VirtualMemory(); err == nil {
		result["mem_total"] = vm.Total
		result["mem_available"] = vm.Available
		result["mem_used_percent"] = vm.UsedPercent
	}

	// Disk
	if du, err := disk.Usage("/"); err == nil {
		result["disk_total"] = du.Total
		result["disk_free"] = du.Free
		result["disk_used_percent"] = du.UsedPercent
	}

	// CPU
	if cores, err := cpu.Counts(true); err == nil {
		result["cpu_count"] = cores
	}

	// Servis holati
	result["service"] = "active"

	jsonOut(w, result)
}

// ---------- ZIP (standart kutubxona) ----------

func writeZip(w http.ResponseWriter, files []FileRecord, dataDir string) error {
	zw := zip.NewWriter(w)
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(dataDir, f.StorageName))
		if err != nil {
			continue
		}
		header := &zip.FileHeader{Name: f.OriginalName, Method: zip.Deflate}
		fw, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}
		fw.Write(data)
	}
	return zw.Close()
}

// handleFileVersions — fayl versiyalarini JSON qaytaradi
func handleFileVersions(w http.ResponseWriter, r *http.Request) {
	fileID, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/file-versions/"), 10, 64)
	if err != nil {
		jsonErrI18n(w, r, 400, "bad_id")
		return
	}
	versions, err := db.GetFileVersions(fileID)
	if err != nil {
		jsonErrI18n(w, r, 404, "file_not_found")
		return
	}
	if versions == nil {
		versions = []FileRecord{}
	}
	jsonOut(w, versions)
}

// handleAdminTop — TOP yuklab olishlar
func handleAdminTop(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	rows, err := db.conn.Query(`
		SELECT f.original_name, COUNT(d.id) as downloads
		FROM files f
		JOIN download_logs d ON d.file_id = f.id
		GROUP BY f.id, f.original_name
		ORDER BY downloads DESC
		LIMIT 10`)
	if err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	defer rows.Close()
	type topItem struct {
		Name      string `json:"name"`
		Downloads int    `json:"count"`
	}
	var result []topItem
	for rows.Next() {
		var item topItem
		rows.Scan(&item.Name, &item.Downloads)
		result = append(result, item)
	}
	if result == nil {
		result = []topItem{}
	}
	jsonOut(w, result)
}

// handleAdminTypes — fayl turlari
func handleAdminTypes(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	rows, err := db.conn.Query(`
		SELECT mime_type, COUNT(*) as cnt, SUM(size) as total
		FROM files
		GROUP BY mime_type
		ORDER BY cnt DESC
		LIMIT 10`)
	if err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	defer rows.Close()
	type typeItem struct {
		Mime  string `json:"mime"`
		Count int    `json:"count"`
		Size  int64  `json:"size"`
	}
	var result []typeItem
	for rows.Next() {
		var item typeItem
		rows.Scan(&item.Mime, &item.Count, &item.Size)
		result = append(result, item)
	}
	if result == nil {
		result = []typeItem{}
	}
	jsonOut(w, result)
}

// handleAdminAuditActions — audit'dagi unikal amallar ro'yxati (filtr uchun)
func handleAdminAuditActions(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	actions, _ := db.GetAuditActions()
	if actions == nil {
		actions = []string{}
	}
	jsonOut(w, actions)
}

// handleAdminAudit — audit loglar (filtr + sahifalash)
func handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	q := r.URL.Query()
	limit := 50
	if v, err := strconv.Atoi(q.Get("limit")); err == nil && v > 0 && v <= 200 {
		limit = v
	}
	page := 1
	if v, err := strconv.Atoi(q.Get("page")); err == nil && v > 0 {
		page = v
	}
	offset := (page - 1) * limit
	filter := map[string]string{
		"user":   q.Get("user"),
		"action": q.Get("action"),
		"date":   q.Get("date"),
		"ip":     q.Get("ip"),
	}
	logs, total, err := db.GetAuditLogsFiltered(filter, limit, offset)
	if err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	if logs == nil {
		logs = []map[string]interface{}{}
	}
	jsonOut(w, map[string]interface{}{
		"logs": logs, "total": total, "page": page, "limit": limit,
		"pages": (total + limit - 1) / limit,
	})
}

// handleAdminSearch — fayl qidiruv
func handleAdminSearch(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	q := r.URL.Query().Get("q")
	if q == "" {
		jsonOut(w, []map[string]interface{}{})
		return
	}
	rows, err := db.conn.Query(`
		SELECT f.id, f.original_name, f.size, f.mime_type, f.created_at, s.token, COALESCE(f.description,'')
		FROM files f
		JOIN shares s ON s.id = f.share_id
		WHERE f.original_name LIKE ?
		ORDER BY f.created_at DESC
		LIMIT 50`, "%"+q+"%")
	if err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	defer rows.Close()
	type searchItem struct {
		ID          int64  `json:"id"`
		Name        string `json:"name"`
		Size        int64  `json:"size"`
		Mime        string `json:"mime"`
		CreatedAt   string `json:"created_at"`
		Token       string `json:"token"`
		Description string `json:"description"`
	}
	var result []searchItem
	for rows.Next() {
		var item searchItem
		if err := rows.Scan(&item.ID, &item.Name, &item.Size, &item.Mime, &item.CreatedAt, &item.Token, &item.Description); err != nil {
			fmt.Printf("SEARCH SCAN ERROR: %v\n", err)
			continue
		}
		result = append(result, item)
	}
	if result == nil {
		result = []searchItem{}
	}
	jsonOut(w, result)
}

// handleAdminIPs — IP allowlist
func handleAdminIPs(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	if r.Method == "POST" {
		ip := r.FormValue("ip")
		comment := r.FormValue("comment")
		if ip == "" {
			jsonErrI18n(w, r, 400, "bad_ip")
			return
		}
		_, err := db.conn.Exec(`INSERT OR REPLACE INTO ip_allowlist (ip, comment) VALUES (?, ?)`, ip, comment)
		if err != nil {
			jsonErrI18n(w, r, 500, "db_error")
			return
		}
		db.AddAudit("admin", "ip_add", fmt.Sprintf("ip=%s comment=%s", ip, comment), clientIP(r))
		jsonOut(w, map[string]string{"ok": "added"})
		return
	}
	rows, err := db.conn.Query(`SELECT ip, comment, created_at FROM ip_allowlist ORDER BY created_at DESC`)
	if err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	defer rows.Close()
	type ipItem struct {
		IP        string `json:"ip"`
		Comment   string `json:"comment"`
		CreatedAt string `json:"created_at"`
	}
	var result []ipItem
	for rows.Next() {
		var item ipItem
		rows.Scan(&item.IP, &item.Comment, &item.CreatedAt)
		result = append(result, item)
	}
	if result == nil {
		result = []ipItem{}
	}
	jsonOut(w, result)
}

// handleAdminIPAction — IP o'chirish
func handleAdminIPAction(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	ip := strings.TrimPrefix(r.URL.Path, "/admin/api/ip/")
	if ip == "" {
		jsonErrI18n(w, r, 400, "bad_ip")
		return
	}
	_, err := db.conn.Exec(`DELETE FROM ip_allowlist WHERE ip = ?`, ip)
	if err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	db.AddAudit("admin", "ip_remove", fmt.Sprintf("ip=%s", ip), clientIP(r))
	jsonOut(w, map[string]string{"ok": "deleted"})
}

// handleQRCode — havola uchun QR kod rasmini qaytaradi
func handleQRCode(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/api/qr/")
	if token == "" {
		http.Error(w, "token required", http.StatusBadRequest)
		return
	}
	// To'liq havolani yaratish
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s/s/%s", scheme, r.Host, token)

	png, err := qrcode.Encode(url, qrcode.Medium, 256)
	if err != nil {
		http.Error(w, "QR xato", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(png)
}

// handleFileInfo returns JSON with file name and mime for preview page
func handleFileInfo(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/file-info/"), "/")
	if len(parts) < 2 {
		http.Error(w, `{"error":"bad params"}`, 400)
		return
	}
	token := parts[0]
	share, err := db.GetShareByToken(token)
	if err != nil {
		http.Error(w, `{"error":"not found"}`, 404)
		return
	}
	if isExpired(*share) || isLimitReached(*share) {
		http.Error(w, `{"error":"not available"}`, 403)
		return
	}
	if share.HasPassword {
		cookie, err := r.Cookie("verified_" + token)
		if err != nil || cookie.Value != "yes" {
			http.Error(w, `{"error":"password required"}`, 401)
			return
		}
	}
	fileID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		http.Error(w, `{"error":"bad id"}`, 400)
		return
	}
	f, err := db.GetFile(fileID)
	if err != nil || f.ShareID != share.ID {
		http.Error(w, `{"error":"file not found"}`, 404)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"name": f.OriginalName,
		"mime": f.MimeType,
		"size": f.Size,
	})
}

// mimeByExt returns MIME type from file extension
func mimeByExt(ext string) string {
	ext = strings.ToLower(ext)
	mimes := map[string]string{
		".png":  "image/png",
		".jpg":  "image/jpeg",
		".jpeg": "image/jpeg",
		".gif":  "image/gif",
		".webp": "image/webp",
		".svg":  "image/svg+xml",
		".bmp":  "image/bmp",
		".ico":  "image/x-icon",
		".pdf":  "application/pdf",
		".mp4":  "video/mp4",
		".webm": "video/webm",
		".avi":  "video/x-msvideo",
		".mkv":  "video/x-matroska",
		".mov":  "video/quicktime",
		".mp3":  "audio/mpeg",
		".wav":  "audio/wav",
		".ogg":  "audio/ogg",
		".flac": "audio/flac",
		".txt":  "text/plain",
		".csv":  "text/csv",
		".json": "application/json",
		".xml":  "application/xml",
		".html": "text/html",
		".css":  "text/css",
		".js":   "application/javascript",
		".zip":  "application/zip",
		".doc":  "application/msword",
		".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		".xls":  "application/vnd.ms-excel",
		".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	}
	if m, ok := mimes[ext]; ok {
		return m
	}
	// Fallback: use mime package
	if m := mime.TypeByExtension(ext); m != "" {
		return m
	}
	return "application/octet-stream"
}

// ---------- LDAP ----------

func ldapEnabled() bool {
	return db.GetSetting("ldap_enabled") == "1"
}

// ldapTLSConfig — LDAPS uchun TLS konfiguratsiyasi.
// LDAP_LDAP_CA env yoki ldap_ca fayli bo'lsa — sertifikat tekshiriladi;
// aks holda tizim root sertifikatlaridan foydalaniladi (InsecureSkipVerify EMAS).
func ldapTLSConfig() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	caFile := getEnv("LDAP_CA_FILE", "")
	if caFile == "" {
		if _, err := os.Stat("ldap_ca.pem"); err == nil {
			caFile = "ldap_ca.pem"
		}
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				cfg.RootCAs = pool
			}
		}
	}
	return cfg
}

func ldapBind(url, bindDN, bindPassword string) (string, error) {
	// LDAP URL: ldap://host:389 or ldaps://host:636
	// Use LDAP simple bind via HTTP-like approach: we use net/ldap is not in stdlib.
	// Instead, use a lightweight approach: try LDAP bind via raw connection.
	// For simplicity and no external deps, we use a minimal LDAP bind implementation.
	return ldapSimpleBind(url, bindDN, bindPassword)
}

func ldapSimpleBind(url, dn, password string) (string, error) {
	// Parse URL
	var host string
	var useTLS bool
	if strings.HasPrefix(url, "ldaps://") {
		useTLS = true
		host = strings.TrimPrefix(url, "ldaps://")
	} else {
		host = strings.TrimPrefix(url, "ldap://")
	}
	if !strings.Contains(host, ":") {
		if useTLS {
			host += ":636"
		} else {
			host += ":389"
		}
	}

	var conn net.Conn
	var err error
	if useTLS {
		conn, err = tls.Dial("tcp", host, ldapTLSConfig())
	} else {
		conn, err = net.Dial("tcp", host)
	}
	if err != nil {
		return "", fmt.Errorf("LDAP ulanish xato: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Build LDAP BindRequest (BER encoding)
	// Simplified: send BindRequest with simple bind
	bindReq := buildLDAPBindRequest(dn, password)
	_, err = conn.Write(bindReq)
	if err != nil {
		return "", fmt.Errorf("LDAP yuborish xato: %v", err)
	}

	// Read response
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", fmt.Errorf("LDAP javob xato: %v", err)
	}

	// Parse response: look for success (application 1) or error
	resp := buf[:n]
	// Simple check: LDAP result code 0 = success
	// In BER: sequence -> integer(messageID) -> enum(appTag bindResponse=1) -> ...
	// We check for the success indicator: 0x61 (BindResponse application tag) followed by result 0
	if len(resp) > 10 && resp[0] == 0x30 {
		// Find the result code - it's after the enum tag 0x61 (or 0x65 for extended)
		// Simple heuristic: look for 0x0A 0x01 0x00 pattern (result code 0 = success)
		for i := 0; i < len(resp)-2; i++ {
			if resp[i] == 0x0A && resp[i+1] == 0x01 && resp[i+2] == 0x00 {
				return dn, nil // success
			}
		}
		return "", fmt.Errorf("LDAP parol noto'g'ri")
	}
	return "", fmt.Errorf("LDAP javob o'qilmadi")
}

func buildLDAPBindRequest(dn, password string) []byte {
	// LDAP message: SEQUENCE { messageID INTEGER, BindRequest [APPLICATION 0] }
	// BindRequest ::= [APPLICATION 0] SEQUENCE {
	//   version INTEGER (3),
	//   name LDAPDN,
	//   authentication AuthenticationChoice { simple: OCTET STRING }
	// }

	// BindRequest body
	var bindBody []byte
	// version: 3
	bindBody = append(bindBody, 0x02, 0x01, 0x03)
	// name (DN) — proper BER length encoding
	dnBytes := []byte(dn)
	bindBody = append(bindBody, 0x04)
	bindBody = append(bindBody, berLength(len(dnBytes))...)
	bindBody = append(bindBody, dnBytes...)
	// simple authentication: [0] OCTET STRING
	pwBytes := []byte(password)
	bindBody = append(bindBody, 0x80)
	bindBody = append(bindBody, berLength(len(pwBytes))...)
	bindBody = append(bindBody, pwBytes...)

	// BindRequest: [APPLICATION 0] = 0x60
	var bindReq []byte
	bindReq = append(bindReq, 0x60)
	bindReq = append(bindReq, berLength(len(bindBody))...)
	bindReq = append(bindReq, bindBody...)

	// messageID: INTEGER 1
	var msgID []byte
	msgID = append(msgID, 0x02, 0x01, 0x01)

	// Full LDAPMessage: SEQUENCE { messageID, bindReq }
	fullBody := append(msgID, bindReq...)
	var result []byte
	result = append(result, 0x30)
	result = append(result, berLength(len(fullBody))...)
	result = append(result, fullBody...)
	return result
}

func berLength(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	// Long form: first byte = 0x80 | number_of_length_bytes
	var lenBytes []byte
	tmp := n
	for tmp > 0 {
		lenBytes = append([]byte{byte(tmp & 0xFF)}, lenBytes...)
		tmp >>= 8
	}
	// Remove leading zero if high bit set (to avoid negative interpretation)
	if len(lenBytes) > 0 && lenBytes[0]&0x80 != 0 {
		lenBytes = append([]byte{0x00}, lenBytes...)
	}
	return append([]byte{byte(0x80 | len(lenBytes))}, lenBytes...)
}

// ldapSearch — LDAP SearchRequest yuborish va atributlarni olish
func ldapSearch(url, bindDN, bindPassword, searchBase, filter string, attributes []string) (map[string]string, error) {
	// Parse URL
	var host string
	var useTLS bool
	if strings.HasPrefix(url, "ldaps://") {
		useTLS = true
		host = strings.TrimPrefix(url, "ldaps://")
	} else {
		host = strings.TrimPrefix(url, "ldap://")
	}
	if !strings.Contains(host, ":") {
		if useTLS {
			host += ":636"
		} else {
			host += ":389"
		}
	}

	var conn net.Conn
	var err error
	if useTLS {
		conn, err = tls.Dial("tcp", host, ldapTLSConfig())
	} else {
		conn, err = net.Dial("tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("LDAP ulanish xato: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Bind
	bindReq := buildLDAPBindRequest(bindDN, bindPassword)
	_, err = conn.Write(bindReq)
	if err != nil {
		return nil, fmt.Errorf("LDAP bind yuborish xato: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return nil, fmt.Errorf("LDAP bind javob xato: %v", err)
	}
	resp := buf[:n]
	if !bytes.Contains(resp, []byte{0x0A, 0x01, 0x00}) {
		return nil, fmt.Errorf("LDAP bind muvaffaqiyatsiz")
	}

	// 2. SearchRequest
	searchReq := buildLDAPSearchRequest(searchBase, filter, attributes)
	_, err = conn.Write(searchReq)
	if err != nil {
		return nil, fmt.Errorf("LDAP search yuborish xato: %v", err)
	}

	// Read all responses until SearchResultDone
	result := make(map[string]string)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		if n == 0 {
			break
		}
		respData := buf[:n]
		// Parse SearchResultEntry (application tag 4 = 0x64)
		attrs := parseLDAPSearchEntry(respData)
		for k, v := range attrs {
			result[k] = v
		}
		// Check for SearchResultDone (application tag 5 = 0x65)
		if bytes.Contains(respData, []byte{0x65}) {
			break
		}
	}

	return result, nil
}

func buildLDAPSearchRequest(baseDN, filter string, attributes []string) []byte {
	var searchBody []byte

	// baseObject
	baseBytes := []byte(baseDN)
	searchBody = append(searchBody, 0x04)
	searchBody = append(searchBody, berLength(len(baseBytes))...)
	searchBody = append(searchBody, baseBytes...)

	// scope: wholeSubtree (2)
	searchBody = append(searchBody, 0x40, 0x01, 0x02)

	// derefAliases: neverDerefAliases (0)
	searchBody = append(searchBody, 0x40, 0x01, 0x00)

	// sizeLimit: 0 (no limit)
	searchBody = append(searchBody, 0x02, 0x01, 0x00)

	// timeLimit: 10 seconds
	searchBody = append(searchBody, 0x02, 0x01, 0x0A)

	// typesOnly: FALSE
	searchBody = append(searchBody, 0x01, 0x01, 0x00)

	// filter: (sAMAccountName=username)
	filterBytes := []byte(filter)
	var filterBody []byte
	attrName := []byte("sAMAccountName")
	filterBody = append(filterBody, 0x04)
	filterBody = append(filterBody, berLength(len(attrName))...)
	filterBody = append(filterBody, attrName...)
	matchingOID := []byte{0x2A, 0x86, 0x48, 0x06, 0x81, 0x01, 0x0C, 0x01, 0x15}
	filterBody = append(filterBody, 0x06)
	filterBody = append(filterBody, berLength(len(matchingOID))...)
	filterBody = append(filterBody, matchingOID...)
	filterBody = append(filterBody, 0x04)
	filterBody = append(filterBody, berLength(len(filterBytes))...)
	filterBody = append(filterBody, filterBytes...)

	var filterReq []byte
	filterReq = append(filterReq, 0xA3)
	filterReq = append(filterReq, berLength(len(filterBody))...)
	filterReq = append(filterReq, filterBody...)
	searchBody = append(searchBody, filterReq...)

	// attributes
	var attrList []byte
	for _, attr := range attributes {
		attrBytes := []byte(attr)
		attrList = append(attrList, 0x04)
		attrList = append(attrList, berLength(len(attrBytes))...)
		attrList = append(attrList, attrBytes...)
	}
	var attrSeq []byte
	attrSeq = append(attrSeq, 0x30)
	attrSeq = append(attrSeq, berLength(len(attrList))...)
	attrSeq = append(attrSeq, attrList...)
	searchBody = append(searchBody, attrSeq...)

	var searchReq []byte
	searchReq = append(searchReq, 0x63)
	searchReq = append(searchReq, berLength(len(searchBody))...)
	searchReq = append(searchReq, searchBody...)

	var msgID []byte
	msgID = append(msgID, 0x02, 0x01, 0x02)

	fullBody := append(msgID, searchReq...)
	var result []byte
	result = append(result, 0x30)
	result = append(result, berLength(len(fullBody))...)
	result = append(result, fullBody...)
	return result
}

func parseLDAPSearchEntry(data []byte) map[string]string {
	result := make(map[string]string)

	// LDAP search result entries contain attribute-value pairs in BER encoding
	// Format: SEQUENCE { objectDN, partialAttributeList }
	// partialAttributeList: SEQUENCE OF partialAttribute
	// partialAttribute: SEQUENCE { attributeDesc, SET OF values }
	// value: OCTET STRING

	// For simplicity, we'll use a more robust approach: convert to string and search for patterns
	// This works because LDAP attribute names are ASCII and values are usually UTF-8

	str := string(data)

	// Helper to extract attribute value after attribute name
	// Pattern: attribute_name followed by length byte(s) and then the value
	extractAttr := func(attrName string) string {
		// Find the attribute name in the data
		idx := strings.Index(str, attrName)
		if idx < 0 {
			return ""
		}

		// After the attribute name, there should be a SEQUENCE (0x30) containing values
		// Skip to after the attribute name

		// Look for the first 0x04 (OCTET STRING) tag after this point
		// But we need to skip the SET OF and other structures
		// Simple approach: find "attrName" then look for readable text after it

		// Actually, let's use a different approach: find all occurrences of known patterns
		// In LDAP response, after attribute name comes: 0x31 (SET) <len> 0x04 <len> <value>

		// Let's search for the pattern: attrName ... 0x31 ... 0x04 ... <value>
		searchStart := idx + len(attrName)
		if searchStart >= len(str) {
			return ""
		}

		// Find 0x31 (SET OF) after attribute name
		setIdx := strings.IndexByte(str[searchStart:], 0x31)
		if setIdx < 0 {
			return ""
		}
		setIdx += searchStart

		// After 0x31, there's a length byte, then 0x04 (OCTET STRING)
		if setIdx+2 >= len(str) {
			return ""
		}

		// Skip SET tag and its length
		pos := setIdx + 1
		// Read length (could be short or long form)
		if str[pos] < 0x80 {
			pos++
		} else {
			numLenBytes := int(str[pos] & 0x7F)
			pos += numLenBytes + 1
		}

		// Now should be at 0x04 (OCTET STRING)
		if pos >= len(str) || str[pos] != 0x04 {
			return ""
		}
		pos++

		// Read value length
		if pos >= len(str) {
			return ""
		}
		var valLen int
		if str[pos] < 0x80 {
			valLen = int(str[pos])
			pos++
		} else {
			numLenBytes := int(str[pos] & 0x7F)
			pos++
			valLen = 0
			for i := 0; i < numLenBytes && pos < len(str); i++ {
				valLen = valLen*256 + int(str[pos])
				pos++
			}
		}

		// Extract value
		if pos+valLen > len(str) {
			return ""
		}
		return str[pos : pos+valLen]
	}

	result["displayName"] = extractAttr("displayName")
	result["telephoneNumber"] = extractAttr("telephoneNumber")
	result["department"] = extractAttr("department")
	result["title"] = extractAttr("title")

	return result
}

// ldapSearchViaCommand — serverda ldapsearch command orqali atributlarni olish
func ldapSearchViaCommand(url, bindDN, bindPassword, searchBase, filter string, attributes []string) (map[string]string, error) {
	result := make(map[string]string)

	// Parolni vaqtinchalik faylga yozish (ps'da ko'rinmasligi uchun)
	pwFile, err := os.CreateTemp("", "ldap_pw_*")
	if err != nil {
		return nil, fmt.Errorf("parol fayli yaratib bo'lmadi: %v", err)
	}
	defer os.Remove(pwFile.Name())
	pwFile.WriteString(bindPassword)
	pwFile.Close()

	// Build ldapsearch command — parol fayl orqali (-y)
	args := []string{
		"-x",
		"-H", url,
		"-D", bindDN,
		"-y", pwFile.Name(),
		"-b", searchBase,
		filter,
	}
	args = append(args, attributes...)

	cmd := exec.Command("ldapsearch", args...)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ldapsearch failed: %v", err)
	}

	// Parse LDIF output
	lines := strings.Split(string(output), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Check if this is an attribute line (attr: value)
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			attrName := strings.TrimSpace(parts[0])
			attrValue := strings.TrimSpace(parts[1])

			// Skip dn and other non-attribute lines
			if attrName == "dn" || attrName == "search" || attrName == "result" ||
				attrName == "numResponses" || attrName == "numEntries" || attrName == "numReferences" {
				continue
			}

			// Store in map (take first value if multiple)
			if _, exists := result[attrName]; !exists {
				result[attrName] = attrValue
			}
		}
	}

	return result, nil
}

// ---------- Antivirus (ClamAV) ----------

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

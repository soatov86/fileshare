package main

import (
	crypto_rand "crypto/rand"
	"encoding/hex"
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

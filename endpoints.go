package main

import (
	"log"
	"net/http"
	"time"
)

// registerRoutes barcha HTTP route'larni mux'ga ro'yxatdan o'tkazadi
func registerRoutes(mux *http.ServeMux) {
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
	// Izoh tahriri — frontend chaqirardi, endpoint yo'q edi (404).
	// Huquq handler ichida tekshiriladi (faqat egasi/admin).
	mux.HandleFunc("/api/file-desc/", handleFileDesc)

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
	mux.HandleFunc("/admin/api/orphans", handleAdminOrphans)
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
}

// startServers HTTP va HTTPS serverlarini ishga tushiradi
func startServers(cfg *Config, mux *http.ServeMux) {
	// adminIPMiddleware — IP allowlist (admin panelga kirish cheklovi).
	// rateLimit'dan keyin: avval tezlik chegarasi, so'ng IP tekshiruvi,
	// chunki IP ro'yxatiga kirishdan oldin ham xato urinishlar sonalanadi.
	handler := rateLimitMiddleware(adminIPMiddleware(csrfMiddleware(securityMiddleware(logMiddleware(mux)))))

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
			Handler:      handler,
			ReadTimeout:  30 * time.Minute,
			WriteTimeout: 30 * time.Minute,
		}
		log.Printf("🔒 HTTPS: :%s", tlsPort)
		log.Fatal(server.ListenAndServeTLS(tlsCert, tlsKey))
	} else {
		server := &http.Server{
			Addr:         ":" + cfg.Port,
			Handler:      handler,
			ReadTimeout:  30 * time.Minute,
			WriteTimeout: 30 * time.Minute,
		}
		log.Fatal(server.ListenAndServe())
	}
}

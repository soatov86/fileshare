package main

import (
	"encoding/json"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
	"github.com/shirou/gopsutil/v3/mem"
	qrcode "github.com/skip2/go-qrcode"
) // ---------- Admin handlers ----------

func handleAdminPage(w http.ResponseWriter, r *http.Request) {
	u := requireAdmin(w, r)
	if u == nil {
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	renderTmpl(w, "admin.html", map[string]interface{}{"User": u})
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
	admin := requireAdmin(w, r)
	if admin == nil {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/user/")
	parts := strings.Split(rest, "/")
	id, _ := strconv.ParseInt(parts[0], 10, 64)

	if r.Method == "DELETE" {
		var uname string
		db.conn.QueryRow("SELECT username FROM users WHERE id = ?", id).Scan(&uname)

		// Oxirgi adminni o'chirish — tizimni boshqaruvchisiz qoldiradi:
		// keyin hech kim foydalanuvchi/create, sozlama, blok yoki parol
		// tiklay olmaydi (panelga kiradigan admin qolmaydi). Buni
		// faqat ikkinchi bir admin qolganida ruxsat etamiz.
		if id == admin.ID {
			jsonErrI18n(w, r, 400, "cannot_delete_self")
			return
		}
		var adminCount int
		db.conn.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin = 1").Scan(&adminCount)
		if adminCount <= 1 {
			var isAdmin int
			db.conn.QueryRow("SELECT is_admin FROM users WHERE id = ?", id).Scan(&isAdmin)
			if isAdmin == 1 {
				jsonErrI18n(w, r, 400, "last_admin")
				return
			}
		}

		if err := db.DeleteUser(id); err != nil {
			jsonErrI18n(w, r, 500, "db_error")
			return
		}
		db.AddAudit("admin", "user_delete", fmt.Sprintf("user=%s id=%d", uname, id), clientIP(r))
		jsonOut(w, map[string]bool{"ok": true})
		return
	}
	// POST /admin/api/user/{id}/password — parolni almashtirish.
	//
	// Faqat admin (yuqoridagi requireAdmin). Jiddiy xavfsizlik talabi:
	// parol almashtirilganda foydalanuvchining BARCHA sessiyalari bekor
	// qilinadi — aks holda eski parolni bilgan hujumchi sessiyasi tirik
	// qolardi. 2FA yoqilgan bo'lsa u ham o'chiriladi: TOTP kaliti eski
	// egasiga tegishli, parolni almashtirgan kishi uni tiklay olmaydi.
	if r.Method == "POST" && len(parts) > 1 && parts[1] == "password" {
		target, err := db.GetUserByID(id)
		if err != nil {
			jsonErrI18n(w, r, 404, "user_not_found")
			return
		}
		r.ParseForm()
		newPW := r.FormValue("password")
		if len(newPW) < 8 {
			jsonErrI18n(w, r, 400, "password_too_short")
			return
		}
		if err := db.SetPassword(id, newPW); err != nil {
			log.Printf("[ADMIN] %s parolini o'rnatib bo'lmadi: %v", target.Username, err)
			jsonErrI18n(w, r, 500, "db_error")
			return
		}
		// Parol bilan bog'liq barcha holatlar qayta boshlanadi
		revoked := db.RevokeAllSessions(target.Username)
		totpOff := false
		if target.TotpEnabled {
			db.conn.Exec("UPDATE users SET totp_enabled = 0, totp_secret = '' WHERE id = ?", id)
			totpOff = true
		}
		// Audit'da parolning o'zi YO'Q — faqat kim, kimga va qachon
		db.AddAudit("admin", "user_password_reset",
			fmt.Sprintf("target=%s id=%d sessions_revoked=%d totp_reset=%v", target.Username, id, revoked, totpOff),
			clientIP(r))
		jsonOut(w, map[string]interface{}{
			"ok":           true,
			"revoked":      revoked,
			"totp_reset":   totpOff,
			"auth_source":  target.AuthSource,
			"was_ldap":     target.AuthSource == "ldap",
			"had_local_pw": target.HasLocalPassword,
			// O'z parolini almashtirgan admin ham chiqib ketadi (sessiyasi
			// bekor qilindi) — frontend shunda panelni /login ga olib chiqadi
			"self": admin != nil && admin.ID == target.ID,
		})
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
		// parts[2] majburiy EMAS: "/admin/api/share/123/extend" so'rovida
		// index out of range panic bo'lardi (bitta so'rov butun
		// protsessni qulatadi).
		if len(parts) > 2 {
			if v, err := strconv.Atoi(parts[2]); err == nil {
				days = v
			}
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
			"max_file_size": strconv.FormatInt(cfg.MaxFileSize, 10),
			// Panelda AMALDAGI qiymat ko'rsatiladi (env emas, DB'dan yuklangan)
			"max_total_size":       strconv.FormatInt(limitMaxTotalSize.Load(), 10),
			"rate_limit":           strconv.FormatInt(limitRatePerHour.Load(), 10),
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
	// Yangi chegaralar darhol kuchga kirishi uchun qayta yuklanadi
	loadRuntimeSettings()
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
	// Avval bu db.Backup() chaqirar edi: bitta fileshare.db.bak fayliga,
	// tekshiruv va rotatsiyasiz. Endi umumiy createBackup — papkaga sanali
	// nusxa, ochib ko'rilgan (integrity_check) va eskilari o'chirilgan holda.
	file, err := createBackup(db.conn, defaultBackupDir(), backupKeep())
	if err != nil {
		log.Printf("⚠ Zaxira xatosi: %v", err)
		jsonErrI18n(w, r, 500, "backup_error")
		return
	}
	db.SetSetting("last_backup_at", time.Now().UTC().Format(time.RFC3339))
	db.AddAudit("admin", "backup", "file="+filepath.Base(file), clientIP(r))
	jsonOut(w, map[string]string{"ok": "backup yaratildi", "file": filepath.Base(file)})
}

// handleAdminOrphans — yetim yozuvlarni ko'rish / tozalash (admin panel).
//
//	GET  /admin/api/orphans -> quruq ko'rish
//	POST /admin/api/orphans -> o'chirish
func handleAdminOrphans(w http.ResponseWriter, r *http.Request) {
	u := requireAdmin(w, r)
	if u == nil {
		return
	}
	apply := r.Method == http.MethodPost
	f, s, b, err := db.DeleteOrphanRows(!apply)
	if err != nil {
		jsonErr(w, 500, err.Error())
		return
	}
	if apply && f > 0 {
		db.AddAudit(u.Username, "orphan_cleanup",
			fmt.Sprintf("file_rows=%d shares=%d bytes=%d", f, s, b), clientIP(r))
	}
	jsonOut(w, map[string]interface{}{
		"dry_run": !apply, "file_rows": f, "shares": s, "bytes": b,
		"human": humanSize(b),
	})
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
		// esc() — login (LDAP orqali istalgan belgi) va token HTMLga
		// escape'siz tushsa, hisobotni ochgan admin sessiyasida skript
		// ishlaydi (stored XSS)
		sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>`,
			esc(s.Token[:12]+"…"), esc(user), len(files), humanSize(size), esc(expiry), s.DownloadCount, esc(status)))
	}
	sb.WriteString(`</table>`)

	// Foydalanuvchilar
	sb.WriteString(`<h2>👥 Foydalanuvchilar</h2><table><tr><th>Login</th><th>Rol</th><th>Yaratilgan</th></tr>`)
	for _, u := range users {
		role := "Foydalanuvchi"
		if u.IsAdmin {
			role = "Admin"
		}
		sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%s</td></tr>`, esc(u.Username), esc(role), u.CreatedAt.Format("2006-01-02")))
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

	// Ma'lumotlar bazasi hajmi
	if fi, err := os.Stat(cfg.DBPath); err == nil {
		result["db_size"] = fi.Size()
	} else {
		result["db_size"] = 0
	}

	// Servis holati
	result["service"] = "active"

	jsonOut(w, result)
}

// handleFileVersions — fayl versiyalarini JSON qaytaradi.
// Manzil: /api/file-versions/{token}/{fileID}
//
// Ruxsat modeli /api/file-info bilan bir xil: havola tokeni qo'shiladi va
// fayl o'sha share ichida ekanligi tekshiriladi. Bu kerak, chunki versiyalar
// ro'yxati fayl nomini va izohni qaytaradi — token'siz faqat ID bo'yicha
// so'rov boshqa fayllarni ochib berardi (IDOR). Token berilgan holda esa
// havola egasining ruxsati (muddat, limit, parol) hisobga olinadi va
// anonim havola oluvchi ham o'z havolasi doirasida ko'rishi mumkin.
func handleFileVersions(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/file-versions/"), "/")
	if len(parts) < 2 {
		jsonErrI18n(w, r, 400, "bad_id")
		return
	}
	share, err := db.GetShareByToken(parts[0])
	if err != nil {
		jsonErrI18n(w, r, 404, "not_found")
		return
	}
	if isExpired(*share) || isLimitReached(*share) {
		jsonErrI18n(w, r, 403, "not_available")
		return
	}
	// Imzolangan cookie talab qilinadi (qarang: shareVerified) — eski
	// "verified_<token>=yes" qiymatini hujumchi o'zi qo'yib parolni
	// aylanib o'tar edi.
	if share.HasPassword && !shareVerified(r, parts[0]) {
		jsonErrI18n(w, r, 401, "password_required")
		return
	}
	fileID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		jsonErrI18n(w, r, 400, "bad_id")
		return
	}
	// Fayl aynan shu share'da bo'lishi shart
	f, err := db.GetFile(fileID)
	if err != nil || f.ShareID != share.ID {
		jsonErrI18n(w, r, 404, "file_not_found")
		return
	}
	// Bosh versiyani (parent) ham shu share ichidan tekshiramiz: versiyalar
	// ro'yxati parent bo'yicha qaytariladi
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

// isValidIPOrCIDR — allowlist yozuvi haqiqiy IP yoki CIDR ekanligini tekshiradi
func isValidIPOrCIDR(s string) bool {
	if s == "" {
		return false
	}
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err == nil
	}
	return net.ParseIP(s) != nil
}

// ipMatches — entry (IP yoki CIDR) berilgan IP'ga mos keladimi
func ipMatches(entry, ip string) bool {
	entry = strings.TrimSpace(entry)
	parsed := net.ParseIP(ip)
	if parsed == nil || entry == "" {
		return false
	}
	if strings.Contains(entry, "/") {
		_, n, err := net.ParseCIDR(entry)
		return err == nil && n.Contains(parsed)
	}
	return entry == ip
}

// handleAdminIPs — IP allowlist
func handleAdminIPs(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	if r.Method == "POST" {
		ip := strings.TrimSpace(r.FormValue("ip"))
		comment := r.FormValue("comment")
		// IP yoki CIDR bo'lishi shart: noto'g'ri yozuv ro'yxatga tushsa,
		// u hech qachon mos kelmaydi va panelga kirishni buzadi.
		if !isValidIPOrCIDR(ip) {
			jsonErrI18n(w, r, 400, "bad_ip")
			return
		}
		// Lockout oldini olish: ro'yxat bo'sh bo'lsa (ya'ni cheklov endi
		// yoqiladi) va admin o'z IP'sini kiritmagan bo'lsa, joriy IP
		// avtomatik qo'shiladi — aks holda admin o'zini ham blokib qo'yardi.
		myIP := clientIP(r)
		current, failed := ipAllowlist()
		if !failed && len(current) == 0 && !ipMatches(ip, myIP) {
			if _, err := db.conn.Exec(`INSERT OR REPLACE INTO ip_allowlist (ip, comment) VALUES (?, ?)`,
				myIP, "avtomatik (joriy admin) — lockout oldini olish"); err != nil {
				log.Printf("[IP] joriy admin IP qo'shib bo'lmadi: %v", err)
			}
		}
		_, err := db.conn.Exec(`INSERT OR REPLACE INTO ip_allowlist (ip, comment) VALUES (?, ?)`, ip, comment)
		if err != nil {
			jsonErrI18n(w, r, 500, "db_error")
			return
		}
		invalidateIPAllowlist()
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
	// O'zini bloklab qo'ymaslik: bu IP o'chirilgandan keyin ro'yxat bo'sh
	// qolmasa (ya'ni cheklov davom etsa) va admin boshqa IP'da kirib
	// turmasa — o'chirishga yo'l qo'ymaymiz.
	myIP := clientIP(r)
	var remaining []string
	if rows, err := db.conn.Query(`SELECT ip FROM ip_allowlist WHERE ip <> ?`, ip); err == nil {
		for rows.Next() {
			var e string
			if rows.Scan(&e) == nil {
				remaining = append(remaining, e)
			}
		}
		rows.Close()
	}
	if len(remaining) > 0 {
		stillOK := false
		for _, e := range remaining {
			if ipMatches(e, myIP) {
				stillOK = true
				break
			}
		}
		if !stillOK {
			jsonErrI18n(w, r, 400, "ip_self_lockout")
			return
		}
	}
	_, err := db.conn.Exec(`DELETE FROM ip_allowlist WHERE ip = ?`, ip)
	if err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	invalidateIPAllowlist()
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
	// QR kod telefon kamerasi bilan skanerlanadi — undagi manzil
	// absolut va ISHONCHLI bo'lishi shart. Avval r.Host ishlatilardi:
	// Host sarlavhasini mijoz yuborgani uchun hujumchi QR kodga o'z
	// domenini qo'yib, xodimni (yoki uning telefonini) begona saytga
	// yo'naltira olar edi.
	base := publicBaseURL(r)
	if base == "" {
		http.Error(w, "QR kod uchun domen sozlanmagan (BASE_URL yoki TRUSTED_HOSTS)", http.StatusBadRequest)
		return
	}
	url := base + "/s/" + token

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
	if share.HasPassword && !shareVerified(r, token) {
		http.Error(w, `{"error":"password required"}`, 401)
		return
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

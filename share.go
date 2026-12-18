package main

import (
	"archive/zip"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// ---------- Share sahifasi ----------

func handleSharePage(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/s/")
	share, err := db.GetShareByToken(token)
	if err != nil {
		httpErrI18n(w, r, "not_found", 404)
		return
	}
	if isExpired(*share) {
		renderTmpl(w, "expired.html", nil)
		return
	}
	if isLimitReached(*share) {
		renderTmpl(w, "limit.html", nil)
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
	renderTmpl(w, "share.html", data)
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

// ---------- Yuklab olish va ko'rish ----------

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

	// Limitni ATOMIK band qilamiz: tekshiruv va oshirish bir so'rovda,
	// aks holda parallel yuklab olishlar limitdan oshib ketadi.
	if !db.TryConsumeDownload(share.ID) {
		httpErrI18n(w, r, "limit_reached", 403)
		return
	}

	// Bitta fayl bo'lsa — to'g'ridan-to'g'ri; ko'p bo'lsa — zip
	if len(files) == 1 {
		f := files[0]
		w.Header().Set("Content-Disposition", "attachment; filename=\""+contentDispositionName(f.OriginalName)+"\"")
		w.Header().Set("Content-Type", safeDownloadContentType(f.MimeType))
		http.ServeFile(w, r, filepath.Join(cfg.DataDir, f.StorageName))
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
		// Xavfsizlik: MIME foydalanuvchi yuklagan fayldan keladi. Uni
		// o'zgarishsiz bersak, yuklangan .html yoki .svg fayl shu domenda
		// inline ochilib, XSS bo'ladi (text/html ga nosniff yordam bermaydi).
		// Shuning uchun faqat ko'rish uchun xavfsiz turlar inline qilinadi,
		// qolgani matn sifatida yoki yuklab olishga yo'naltiriladi.
		ct, inline := safePreviewContentType(mime)
		w.Header().Set("Content-Type", ct)
		disposition := "attachment"
		if inline {
			disposition = "inline"
		}
		w.Header().Set("Content-Disposition", disposition+"; filename=\""+contentDispositionName(f.OriginalName)+"\"")
		http.ServeFile(w, r, filepath.Join(cfg.DataDir, f.StorageName))
		return
	}

	// Serve the preview HTML page
	renderTmpl(w, "preview.html", map[string]interface{}{"User": nil})
}

// ---------- Foydalanuvchi paneli ----------

func handleDashboard(w http.ResponseWriter, r *http.Request) {
	u := requireLogin(w, r)
	if u == nil {
		return
	}
	renderTmpl(w, "dashboard.html", map[string]interface{}{"User": u})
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
			// IDOR: papka faqat egasi (yoki admin) o'chirishi mumkin
			owner, err := db.GetFolderOwnerID(id)
			if err != nil {
				jsonErrI18n(w, r, 404, "not_found")
				return
			}
			if owner != u.ID && !u.IsAdmin {
				jsonErrI18n(w, r, 403, "forbidden")
				return
			}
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
	// IDOR: papka faqat egasiga (yoki admin) ko'rinadi
	owner, err := db.GetFolderOwnerID(id)
	if err != nil {
		jsonErrI18n(w, r, 404, "not_found")
		return
	}
	if owner != u.ID && !u.IsAdmin {
		jsonErrI18n(w, r, 403, "forbidden")
		return
	}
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

// ---------- ZIP ----------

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
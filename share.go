package main

import (
	"archive/zip"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
	// Izohni tahrirlash huquqi — handler'dagi tekshiruv bilan BIR XIL
	// (handleFileDesc), aks holda tugma hammaga ko'rinib, bosganda 403
	// chiqardi.
	// Anonim yuklangan sharelarda (UserID==0) egani aniqlab bo'lmaydi,
	// shuning uchun tahrirlash o'chirilgan.
	visitor := getSessionUser(r)
	canEdit := visitor != nil && (visitor.IsAdmin || (share.UserID > 0 && share.UserID == visitor.ID))
	data := map[string]interface{}{
		"Share":       share,
		"Files":       files,
		"TotalSize":   humanSize(totalSize),
		"HasPassword": share.HasPassword,
		"Token":       token,
		"Expires":     formatTime(share.ExpiresAt),
		"CanEdit":     canEdit,
	}
	renderTmpl(w, "share.html", data)
}

// ---------- Parol bilan himoyalangan share: sessiya tasdiqlash ----------
//
// Eski xatti-harakat: /api/verify parolni tekshirib, "verified_<token>=yes"
// cookie qo'yardi. Cookie qiymati O'ZGARMAS va SERVER BILAN BOGLANMAGAN edi —
// ya'ni hujumchi parolni bilmasdan ham brauzeriga shu cookie'ni qo'yib
// (DevTools, XSS, keshlangan havola) fayllarni yuklab olar edi. Parol
// himoyasi amalda butunlay aylanib o'tilardi.
//
// Endi cookie qiymati imzo: HMAC(kalit, token|muddat). Imzosiz, eskirgan yoki
// boshqa token uchun yasalgan qiymat qabul qilinmaydi.

const shareVerifyCookiePrefix = "verified_"

// shareVerifyTTL — parol tasdig'i qancha vaqt amal qiladi.
const shareVerifyTTL = time.Hour

func shareVerifySignature(token string, expiresUnix int64) string {
	mac := hmac.New(sha256.New, getEncryptionKey())
	fmt.Fprintf(mac, "%s|%d", token, expiresUnix)
	return hex.EncodeToString(mac.Sum(nil))
}

// setShareVerified — tasdiqlangan paroldan keyin cookie o'rnatadi.
func setShareVerified(w http.ResponseWriter, token string) {
	exp := time.Now().Add(shareVerifyTTL).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     shareVerifyCookiePrefix + token,
		Value:    fmt.Sprintf("%d.%s", exp, shareVerifySignature(token, exp)),
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(shareVerifyTTL / time.Second),
	})
}

// shareVerified — cookie haqiqiy, imzolangan va eskirmaganmi.
func shareVerified(r *http.Request, token string) bool {
	c, err := r.Cookie(shareVerifyCookiePrefix + token)
	if err != nil || c.Value == "" {
		return false
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || exp < time.Now().Unix() {
		return false
	}
	want := shareVerifySignature(token, exp)
	// do'qona vaqt taqqoslash: imzoni qayta tiklash hujumlaridan himoya
	return subtle.ConstantTimeCompare([]byte(want), []byte(parts[1])) == 1
}

func handleVerifyPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErrI18n(w, r, 405, "method_not_allowed")
		return
	}
	token := r.FormValue("token")
	password := r.FormValue("password")

	// Parol brutforsi: har bir token uchun alohida limit. Avval bunday
	// cheklov yo'q edi — 32 belgili token ni bilmagan holda ham, havolani
	// olgan har qanday kishi parolni cheksiz marta tanlab ko'rishi mumkin
	// edi (4 belgili raqamli parol bir necha daqiqada topiladi).
	if !sharePasswordAttempt(token, clientIP(r)) {
		jsonErrI18n(w, r, 429, "login_blocked")
		return
	}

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
		sharePasswordFail(token, clientIP(r))
		jsonErrI18n(w, r, 401, "wrong_password")
		return
	}
	clearSharePasswordAttempts(token, clientIP(r))
	setShareVerified(w, token)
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
	if share.HasPassword && !shareVerified(r, token) {
		httpErrI18n(w, r, "password_required", 401)
		return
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
	if share.HasPassword && !shareVerified(r, token) {
		httpErrI18n(w, r, "password_required", 401)
		return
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
			if err := db.DeleteFolder(id); err != nil {
				jsonErrI18n(w, r, 500, "db_error")
				return
			}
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

// ---------- Fayl izohi ----------

// maxFileDescLen — izoh chegarasi. Frontend'dagi maxlength bilan mos:
// chegara bo'lmasa, 10 MB li matn DB'ga yozilib, hisobot va share sahifasini
// ochib bo'lmas qilardi.
const maxFileDescLen = 200

// handleFileDesc — POST /api/file-desc/{id} — fayl izohini yangilash.
//
// Bu endpoint frontend'da allaqachon chaqirilardi (share.html saveDesc /
// clearDesc), lekin serverda UMUMAN YO'Q edi — har safar 404 qaytardi,
// ya'ni izoh qo'shish funksiyasi ishlamas edi.
//
// Huquq: faqat fayl EGASI yoki ADMIN. Share havolasi bor har qanday kishi
// tahrirlay olmasligi kerak — aks holda bir kishi boshqaning fayliga
// "zararli" izoh yozib, qabul qiluvchini alday olardi.
func handleFileDesc(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonErrI18n(w, r, 405, "method_not_allowed")
		return
	}
	user := getSessionUser(r)
	if user == nil {
		// Anonim foydalanuvchining fayli bo'lmaydi (yuklashda ham ID 0,
		// lekin ularni hech kim tahrirlay olmasligi aniqroq bo'ladi)
		jsonErrI18n(w, r, 401, "unauthorized")
		return
	}
	idStr := strings.TrimPrefix(r.URL.Path, "/api/file-desc/")
	fileID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || fileID <= 0 {
		jsonErrI18n(w, r, 400, "bad_id")
		return
	}

	shareID, err := db.GetShareIDForFile(fileID)
	if err != nil {
		jsonErrI18n(w, r, 404, "not_found_generic")
		return
	}
	share, err := db.GetShareByID(shareID)
	if err != nil {
		jsonErrI18n(w, r, 404, "not_found_generic")
		return
	}
	if !user.IsAdmin && !(share != nil && share.UserID == user.ID) {
		jsonErrI18n(w, r, 403, "forbidden")
		return
	}

	desc := strings.TrimSpace(r.FormValue("description"))
	if len([]rune(desc)) > maxFileDescLen {
		jsonErrI18n(w, r, 400, "description_too_long")
		return
	}
	if err := db.UpdateFileDescription(fileID, desc); err != nil {
		jsonErrI18n(w, r, 404, "not_found_generic")
		return
	}
	db.AddAudit(user.Username, "file_desc", fmt.Sprintf("file=%d len=%d", fileID, len(desc)), clientIP(r))
	jsonOut(w, map[string]interface{}{"ok": true, "description": desc})
}

// ---------- ZIP ----------

// writeZip — share fayllarini arxivga yozadi.
//
// Eski versiya har bir faylni os.ReadFile bilan BUTUNLIGICHA xotiraga
// olardi: 2 GB limit bilan 3–4 ta katta faylli arxiv so'rovi jarayonni
// OOM bilan qulatardi (butun xizmat — bitta protsess). Endi fayl diskdan
// oqim ko'rinishida ko'chiriladi (io.Copy), xotiraga bir necha o'n KB sig'im
// bilan tushadi.
//
// Qo'shimcha himoyalar:
//   - fayl nomi tozalanadi: "..\win.txt" kabi nom arxivni ochganda papkadan
//     tashqariga chiqaradi (zip slip); yo'l komponentlari olib tashlanadi
//   - bir xil nomli fayllarga "(1)", "(2)" qo'shiladi — aks holda ko'pgina
//     unzip dasturlari ustiga yozib, faylni yo'qotadi
func writeZip(w http.ResponseWriter, files []FileRecord, dataDir string) error {
	zw := zip.NewWriter(w)
	seen := make(map[string]int, len(files))

	for _, f := range files {
		src, err := os.Open(filepath.Join(dataDir, f.StorageName))
		if err != nil {
			continue // fayl diskda yo'q — arxivni buzmaymiz
		}
		name := zipSafeName(f.OriginalName, seen)
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if st, serr := src.Stat(); serr == nil {
			header.Modified = st.ModTime()
		}
		fw, err := zw.CreateHeader(header)
		if err != nil {
			src.Close()
			return err
		}
		if _, err := io.Copy(fw, src); err != nil {
			src.Close()
			return err
		}
		src.Close()
	}
	return zw.Close()
}

// zipSafeName — arxiv ichidagi xavfsiz, noyob nom.
//
// seen — qaysi nomlar band. Har urinishda hisoblagich o'sib boradi, shuning
// uchun sikl cheksiz aylanmaydi. Oddiy "seen[n]==1 bo'lsa (1) qo'shish"
// yondashuvi "a.txt", "a(1).txt", "a.txt" ketma-ketligida ikkinchi
// nom bilan to'qnashib, fayllardan birini yo'qotardi.
func zipSafeName(raw string, seen map[string]int) string {
	// Backslash AVVAL slash'ga aylantiriladi: server Linux'da ishlaydi va
	// u yerda filepath.Base uchun "\" ajratgich EMAS — "C:\Windows\a.exe"
	// butunligicha qolardi. Windows mijozlardan keladigan nomlar shu
	// sababli to'g'ri tozalanmas edi.
	n := strings.ReplaceAll(raw, "\\", "/")
	n = path.Base(strings.TrimSpace(n))
	n = strings.NewReplacer("..", "_", "/", "_", ":", "_", "*", "_",
		"?", "_", "\"", "_", "<", "_", ">", "_", "|", "_").Replace(n)
	n = strings.Trim(n, " .")
	if n == "" {
		n = "file"
	}
	ext := path.Ext(n)
	stem := strings.TrimSuffix(n, ext)

	// Bo'sh nomgacha (1), (2), ... ketma-ketligi. Hisoblagich har safar
	// 1 dan boshlanadi: "seen[n] ni oldindan oshirib, keyin nomlash"
	// usuli (1) ni o'tkazib yuborardi (test topdi).
	candidate := n
	for k := 1; seen[candidate] > 0; k++ {
		candidate = fmt.Sprintf("%s(%d)%s", stem, k, ext)
	}
	seen[candidate]++
	return candidate
}

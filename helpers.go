package main

import (
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// ---------- fon gorutinlari ----------

// safeGo — goroutine'ni panic'dan himoyalab ishga tushiradi.
//
// Go'da goroutine ichidagi nazoratsiz panic BUTUN PROTSESSNI qulatadi —
// ya'ni bitta Telegram xabari yoki kutilmagan bir holat butun fayl
// almashinuv xizmatini to'xtatardi. Bunday "yon" ishlar uchun shu o'ram
// ishlatiladi: panic log'ga yoziladi, xizmat ishlayveradi.
func safeGo(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("⚠ %s goroutine panic: %v\n%s", name, r, debug.Stack())
			}
		}()
		fn()
	}()
}

// ---------- Formatlash yordamchilari ----------

// maskSecret — maxfiy qiymatni qisman ko'rsatish (masalan bot tokeni).
// To'liq qiymat brauzerga berilmaydi; oxirgi 4 ta belgi qoladi.
func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "••••"
	}
	return "••••" + s[len(s)-4:]
}

// safePreviewContentType — preview (?raw=1) uchun Content-Type.
// Kirish nuqtasi: MIME DB'dan keladi va uni yuklagan kishi tanlaydi
// (http.DetectContentType + Content-Type header + kengaytma). Shuning uchun
// faqat ko'rishga xavfsiz turlar ruxsat etiladi:
//   - text/html va image/svg+xml — DOMENDA SKRIPT BAJARADI (nosniff
//     text/html ga yordam bermaydi) → matn ko'rinishiga o'tkaziladi;
//   - noma'lum tur → attachment bilan yuklab olishga beriladi.
//
// inline=false bo'lsa fayl majburiy yuklab olinadi.
func safePreviewContentType(mime string) (contentType string, inline bool) {
	m := strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0]))
	switch {
	case strings.HasPrefix(m, "image/"):
		// SVG rasm emas — ichida skript bo'lishi mumkin
		if m == "image/svg+xml" {
			return "text/plain; charset=utf-8", true
		}
		return m, true
	case m == "application/pdf":
		return m, true
	case strings.HasPrefix(m, "video/"), strings.HasPrefix(m, "audio/"):
		return m, true
	case strings.HasPrefix(m, "text/"):
		if m == "text/html" {
			return "text/plain; charset=utf-8", true
		}
		return m + "; charset=utf-8", true
	case m == "application/json", m == "application/xml", m == "application/javascript":
		return "text/plain; charset=utf-8", true
	default:
		return "application/octet-stream", false
	}
}

// safeDownloadContentType — yuklab olish (attachment) uchun Content-Type.
// Fayl attachment bo'lib berilsa ham, text/html va image/svg+xml ni o'z
// holicha qaytarish xavfli: ayrim brauzerlar va veb-viewlar attachment'ni
// ham ichida ochadi. Bunday turlar oktet oqimiga o'tkaziladi — brauzer
// faylni baribir nom/kengaytma bo'yicha ochadi.
func safeDownloadContentType(mime string) string {
	m := strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0]))
	switch m {
	case "text/html", "image/svg+xml", "application/xhtml+xml", "":
		return "application/octet-stream"
	}
	if strings.HasPrefix(m, "text/") {
		return m + "; charset=utf-8"
	}
	return m
}

// contentDispositionName — Content-Disposition: ... filename="X" uchun
// X qismini qaytaradi (qavslarsiz). Ikki xato oldini oladi:
//  1. `"` va CR/LF orqali sarlavhani buzish (header injection) — bu
//     belgilar olib tashlanadi;
//  2. yo'l komponentlari (`/`, `\`) nom orqali kirib kelishi.
//
// UTF-8 nomlar saqlanadi — brauzerlar RFC 5987 (filename*) bo'yicha ham
// o'qiydi, lekin oddiy filename ham ko'p holda to'g'ri ishlaydi.
func contentDispositionName(name string) string {
	name = filepath.Base(filepath.ToSlash(name))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '"', r == '\\', r == 0:
			b.WriteByte('_')
		case r < 0x20 || r == 0x7f:
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." {
		return "download"
	}
	return out
}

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

// trustedProxyNets — qaysi manbalardan kelgan X-Forwarded-For sarlavhasiga
// ISHONISH mumkin. Avval istalgan mijoz XFF o'rnatib, o'z IP'sini
// soxtalashta olardi: rate limit, login bloki va audit jurnali aldashlardi.
// (Auditda bu amalda tasdiqlandi: audit'ga soxta 203.0.113.78 yozilgan.)
// TRUSTED_PROXIES env: vergul bilan CIDR yoki IP ro'yxati. Bo'sh bo'lsa —
// XFF umuman o'qilmaydi, haqiqiy ulanish IP'si ishlatiladi.
var trustedProxyNets = parseTrustedProxies(getEnv("TRUSTED_PROXIES", ""))

func parseTrustedProxies(s string) []*net.IPNet {
	var nets []*net.IPNet
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			if ip := net.ParseIP(part); ip != nil {
				if ip.To4() != nil {
					part += "/32"
				} else {
					part += "/128"
				}
			} else {
				log.Printf("⚠ TRUSTED_PROXIES: noto'g'li IP/CIDR e'tiborsiz qoldirildi: %q", part)
				continue
			}
		}
		if _, n, err := net.ParseCIDR(part); err == nil {
			nets = append(nets, n)
		} else {
			log.Printf("⚠ TRUSTED_PROXIES: noto'g'li CIDR e'tiborsiz qoldirildi: %q", part)
		}
	}
	return nets
}

// remoteIP — TCP ulanishdagi haqiqiy IP (portisiz).
func remoteIP(r *http.Request) string {
	ip := r.RemoteAddr
	if i := strings.LastIndex(ip, ":"); i != -1 {
		ip = ip[:i]
	}
	// IPv6 [::1]:8080 ko'rinishi uchun qavslarni tozalash
	ip = strings.Trim(ip, "[]")
	return ip
}

func isTrustedProxy(ip string) bool {
	if len(trustedProxyNets) == 0 {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range trustedProxyNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// clientIP — mijozning haqiqiy IP manzili. X-Forwarded-For faqat so'rov
// ishonchli proksidan kelgan bo'lsa o'qiladi (eng chapdagi, ya'ni eng dastlabki
// mijoz); aks holda aldash oson bo'lgani uchun rad etiladi.
func clientIP(r *http.Request) string {
	rip := remoteIP(r)
	if !isTrustedProxy(rip) {
		return rip
	}
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return rip
	}
	// Ro'yxatning oxiri eng yaqin proksi, boshi — haqiqiy mijoz.
	// Ishonchli proksilar ketma-ketligini orqadan oldinga o'tib, birinchi
	// ishonchsiz (ya'ni haqiqiy mijoz) IP'ni olamiz.
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		cand := strings.TrimSpace(parts[i])
		if cand == "" {
			continue
		}
		if !isTrustedProxy(cand) {
			return cand
		}
	}
	return strings.TrimSpace(parts[0])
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

// ---------- JSON javob ----------

func jsonOut(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// htmlErrPage — HTML sahifada xato ko'rsatish (login kabi HTML sahifalar uchun)
// JSON emas — brauzerda chiroyli xato sahifasi
func htmlErrPage(w http.ResponseWriter, r *http.Request, msgKey string, code int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	// Sarlavha, tugma va <title> ham xabar bilan bir tilda bo'lishi kerak —
	// aks holda ruscha xabar ostida o'zbekcha «Orqaga» tugmasi qoladi
	li := detectLang(r)
	title := errMessages["err.title"][li]
	back := errMessages["err.back"][li]
	msg := i18nErr(r, msgKey)
	page := `<!DOCTYPE html><html lang="` + langCode(li) + `"><head><meta charset="UTF-8">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1"><title>` + title +
		` — FileShare</title><style>body{font-family:Inter,system-ui,sans-serif;background:#0a1128;color:#e6edf7;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}div{text-align:center;padding:40px}h1{font-size:1.2rem;margin-bottom:12px;color:#f87171}p{color:#8ba0c4;font-size:0.9rem}a{color:#5b9dff;text-decoration:none;margin-top:16px;display:inline-block}</style></head><body><div><h1>⚠️ ` +
		title + `</h1><p>` + html.EscapeString(msg) + `</p><a href="/login">` + back + `</a></div></body></html>`
	w.Write([]byte(page))
}

// esc — istalgan foydalanuvchi ma'lumotini HTMLga chiqarishdan oldin himoya.
//
// Admin hisoboti (handleAdminReport) kabi joylarda HTML strings.Builder bilan
// qo'lda yig'iladi. U yerga login, fayl nomi yoki token kabi tashqi ma'lumot
// escape'siz tushsa — stored XSS bo'ladi: LDAP/panel orqali "<img src=x
// onerror=...>" kabi login yaratib, admin hisobotni ochgan paytda skript
// admin sessiyasida ishlaydi.
func esc(s string) string { return html.EscapeString(s) }

// langCode — indeksni brauzer kodi ga aylantiradi (uz|ru|en)
func langCode(i int) string {
	switch i {
	case 1:
		return "ru"
	case 2:
		return "en"
	}
	return "uz"
}

// jsonErr — JSON xato javob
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
	"forbidden":            {"Ruxsat yo'q", "Нет доступа", "Forbidden"},
	"unauthorized":         {"Tizimga kiring", "Войдите в систему", "Please log in"},
	"description_too_long": {"Izoh juda uzun (maks. 200 belgi)", "Комментарий слишком длинный (макс. 200 символов)", "Description too long (max 200 characters)"},
	"login_blocked":        {"Juda ko'p urinish — kutib turing", "Слишком много попыток — подождите", "Too many attempts — please wait"},
	"ip_self_lockout":      {"Bu IP'ni o'chirsangiz, o'zingiz panelga kira olmas qolasiz", "Если удалить этот IP, вы сами не сможете войти в панель", "Removing this IP would lock you out of the panel"},
	"password_too_short":   {"Parol kamida 8 belgidan iborat bo'lishi kerak", "Пароль должен содержать не менее 8 символов", "Password must be at least 8 characters"},
	"rate_limited":         {"Juda ko'p yuklash — 1 soatdan keyin urinib ko'ring", "Слишком много загрузок — попробуйте через час", "Too many uploads — try again in an hour"},
	"login_too_many":       {"Juda ko'p urinish — 5 daqiqadan keyin qayta urinib ko'ring", "Слишком много попыток — попробуйте через 5 минут", "Too many attempts — try again in 5 minutes"},
	"too_many_requests":    {"Juda ko'p so'rov — biroz kutib turing", "Слишком много запросов — подождите немного", "Too many requests — please wait"},
	"err.title":            {"Xato", "Ошибка", "Error"},
	"err.back":             {"← Orqaga", "← Назад", "← Back"},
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
	"reg_short":            {"Login ≥3, parol ≥8 belgi", "Логин ≥3, пароль ≥8 символов", "Username ≥3, password ≥8 chars"},
	"db_error":             {"Serverda xato (ma'lumotlar bazasi) — qayta urinib ko'ring", "Ошибка сервера (база данных) — попробуйте снова", "Server error (database) — please try again"},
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

// renderTmpl — shablonni Content-Type: text/html bilan chiqaradi.
// Go ExecuteTemplate oldidan header o'rnatilmasa, birinchi baytlardan
// sniff qilib text/plain yuboradi — brauzer HTML'ni xom matn ko'rsatadi.
func renderTmpl(w http.ResponseWriter, name string, data interface{}) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// tmpl nil bo'lsa (shablonlar papkasi topilmasa yoki yuklanmasa)
	// ExecuteTemplate nil pointer panic qilardi — ya'ni xizmat butunlay
	// ishlamay, har bir so'rovda protsess qular edi. Bunday holda hech
	// bo'lmasa aniq xato ko'rsatamiz va log'ga yozamiz.
	if tmpl == nil {
		log.Printf("⚠ shablonlar yuklanmagan — %s chiqarib bo'lmadi", name)
		http.Error(w, "Server xatosi: shablonlar topilmadi", http.StatusInternalServerError)
		return
	}
	if err := tmpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("⚠ shablon xatosi (%s): %v", name, err)
	}
}

// jsonErrI18n — Accept-Language'ga qarab JSON xato
func jsonErrI18n(w http.ResponseWriter, r *http.Request, code int, key string) {
	jsonErr(w, code, i18nErr(r, key))
}

// httpErrI18n — Accept-Language'ga qarab HTTP xato
func httpErrI18n(w http.ResponseWriter, r *http.Request, msgKey string, code int) {
	http.Error(w, i18nErr(r, msgKey), code)
}

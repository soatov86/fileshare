package main

import (
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------- Rate limiter ----------

type rateEntry struct {
	count int
	reset time.Time
}

var (
	rateMu    sync.Mutex
	rateTable = map[string]*rateEntry{}
	rateSwept time.Time
)

// limitRatePerHour va limitMaxTotalSize — ish vaqtida o'zgartiriladigan
// chegaralar. Admin panel sozlamalari DB'ga yozilgan, lekin hech qayerda
// o'qilmagan (faqat env'dagi cfg qiymati ishlatilgan) — ya'ni panel'dagi
// "Rate limit" va "Umumiy kvota" maydonlari ta'sir qilmagan. Endi ular
// DB'dan yuklanadi; atomic — sozlamani saqlash vaqtida boshqa goroutine
// o'qishi mumkin (data race).
var (
	limitRatePerHour  atomic.Int64
	limitMaxTotalSize atomic.Int64
)

// loadRuntimeSettings — DB'dagi chegaralarni ishlatiladigan qiymatlarga
// ko'chiradi. Xizmat startida va sozlamalar saqlanganda chaqiriladi.
// Noto'g'ri (0 yoki manfiy) qiymat env boshlang'ichiga qaytadi.
func loadRuntimeSettings() {
	r := parseInt64(db.GetSetting("rate_limit"))
	if r <= 0 {
		r = int64(cfg.RateLimit)
	}
	if r > 1_000_000 {
		r = 1_000_000
	}
	limitRatePerHour.Store(r)

	t := parseInt64(db.GetSetting("max_total_size"))
	if t <= 0 {
		t = cfg.MaxTotalSize
	}
	limitMaxTotalSize.Store(t)
}

// rateSweepLocked — muddati o'tgan rate yozuvlarini tozalaydi.
//
// Avval rateTable HECH QACHON tozalanmasdi: har bir noyob IP yoki
// "ip:endpoint" kaliti yangi yozuv qo'shardi. Katta/aynanmovchi tarmoqda
// (IPv6 manzillari, DHCP havzalari) bu xotirani sekin-asta to'ldirib,
// soatlar/kunlar davomida protsessni OOM qilardi — bitta xizmat butun
// tizim uchun fayl almashinuvni to'xtatar edi.
//
// Chaqiruvchi rateMu ni ushlab turadi.
func rateSweepLocked(now time.Time) {
	if now.Sub(rateSwept) < time.Minute {
		return
	}
	rateSwept = now
	for k, e := range rateTable {
		if now.After(e.reset) {
			delete(rateTable, k)
		}
	}
}

func rateLimitOK(ip string) bool {
	rateMu.Lock()
	defer rateMu.Unlock()
	now := time.Now()
	rateSweepLocked(now)
	e, ok := rateTable[ip]
	if !ok || now.After(e.reset) {
		rateTable[ip] = &rateEntry{count: 1, reset: now.Add(time.Hour)}
		return true
	}
	e.count++
	return e.count <= int(limitRatePerHour.Load())
}

// rateLimitCheck — umumiy rate limiter (turli endpointlar uchun)
// key: "ip:endpoint" — masalan "192.168.1.1:login"
// limit: soatiga maksimal so'rovlar soni
// window: vaqt oynasi (daqiqa)
func rateLimitCheck(key string, limit int, window time.Duration) bool {
	rateMu.Lock()
	defer rateMu.Unlock()
	now := time.Now()
	rateSweepLocked(now)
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
// rateExempt — limitga sanalmas so'rovlar:
//   - statik fayllar (CSS/JS/rasm): bitta sahifa ochilishida o'nlab so'rov bo'ladi,
//     ular limitni "yeb" qo'ymasligi kerak
//   - admin API: panel har 15 sekundda bir necha so'rov yuboradi (stats, shares,
//     server-status, online) — ular oddiy foydalanuvchi limiti bilan bir qozonga
//     tashlansa, admin bir necha daqiqada "Juda ko'p so'rov" ekraniga chiqadi
func rateExempt(path string) bool {
	return strings.HasPrefix(path, "/static/")
}

// rateAdminAPI — admin panelning avtomatik yangilanadigan API'lari
func rateAdminAPI(path string) bool {
	return strings.HasPrefix(path, "/admin/api/")
}

func rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		// Login POST — alohida qattiqroq limit
		if r.Method == "POST" && r.URL.Path == "/login" {
			if !rateLimitCheck(ip+":login", 10, 5*time.Minute) {
				htmlErrPage(w, r, "login_too_many", 429)
				return
			}
		}
		if rateExempt(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		// Admin API — kengroq limit (daqiqada 600)
		if rateAdminAPI(r.URL.Path) {
			if !rateLimitCheck(ip+":admin", 600, time.Minute) {
				jsonErrI18n(w, r, 429, "too_many_requests")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		// Umumiy limit
		key := ip + ":global"
		if !rateLimitCheck(key, 300, time.Minute) {
			htmlErrPage(w, r, "too_many_requests", 429)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- IP allowlist (admin panelga kirish) ----------
//
// Admin panel sozlamalaridagi IP ro'yxati avval yoziladigan va panelda
// ko'rinadigan, lekin HECH QAYERDA tekshirilmaydigan (o'lik) funksiyа edi.
// Endi u /admin* yo'llariga qo'llanadi. Ro'yxat bo'sh bo'lsa — cheklov yo'q
// (paneldagi tavsif shuni va'da qiladi).
//
// Ro'yxat har bir admin so'rovida DB'dan o'qilmasligi uchun 30 soniyalik
// kesh qilinadi; IP qo'shilganda/o'chirilganda darhol tozalanadi.
// ipListFailed — ro'yxatni o'qishda xato bo'lganligi. true bo'lsa,
// ipAllowed FAIL-CLOSED ishlaydi (panel yopiq), chunki bo'sh ro'yxat
// "cheklov yo'q" deb o'qiladi.
var (
	ipListMu     sync.RWMutex
	ipListCached []string
	ipListFailed bool
	ipListLoaded time.Time
	ipListTTL    = 30 * time.Second
)

func ipAllowlist() ([]string, bool) {
	ipListMu.RLock()
	if time.Since(ipListLoaded) < ipListTTL {
		list, failed := ipListCached, ipListFailed
		ipListMu.RUnlock()
		return list, failed
	}
	ipListMu.RUnlock()

	rows, err := db.conn.Query("SELECT ip FROM ip_allowlist")
	if err != nil {
		// FAIL-OPEN XATO EDI: avval bu yerda `return nil` qilinardi,
		// ipAllowed esa bo'sh ro'yxatni "cheklov yo'q" deb o'qiydi. Ya'ni
		// DB vaqtincha band bo'lsa yoki jurnal buzilsa, admin panel BUTUN
		// TASHQI DUNYOGA ochiq qolardi — IP cheklovi bo'lgan holatda ham.
		log.Printf("[IP] allowlist o'qib bo'lmadi, kirish vaqtincha yopiq: %v", err)
		ipListMu.Lock()
		ipListCached, ipListFailed, ipListLoaded = nil, true, time.Now()
		ipListMu.Unlock()
		return nil, true
	}
	defer rows.Close()
	var list []string
	for rows.Next() {
		var ip string
		if rows.Scan(&ip) == nil && ip != "" {
			list = append(list, ip)
		}
	}
	ipListMu.Lock()
	ipListCached, ipListFailed, ipListLoaded = list, false, time.Now()
	ipListMu.Unlock()
	return list, false
}

// invalidateIPAllowlist — IP ro'yxati o'zgarganda chaqiriladi.
func invalidateIPAllowlist() {
	ipListMu.Lock()
	ipListCached, ipListFailed, ipListLoaded = nil, false, time.Time{}
	ipListMu.Unlock()
}

// ipAllowed — berilgan IP admin panelga kira oladimi. Ro'yxat BO'SH bo'lsa
// cheklov yo'q (paneldagi tavsif shuni va'da qiladi), lekin ro'yxatni O'QIB
// BO'LMASA — rad etiladi (fail-closed).
// Ro'yxatda IP yoki CIDR (10.142.33.0/24) yozilgan bo'lishi mumkin.
func ipAllowed(ip string) bool {
	list, failed := ipAllowlist()
	if failed {
		return false
	}
	if len(list) == 0 {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, entry := range list {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, n, err := net.ParseCIDR(entry); err == nil && n.Contains(parsed) {
				return true
			}
			continue
		}
		if strings.TrimSpace(entry) == ip {
			return true
		}
	}
	return false
}

// adminIPMiddleware — admin panel va admin API'ni IP ro'yxati bilan cheklash.
// Login sahifasi cheklanmaydi: oddiy foydalanuvchilar ham shu sahifadan kiradi.
func adminIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/admin") {
			next.ServeHTTP(w, r)
			return
		}
		ip := clientIP(r)
		if !ipAllowed(ip) {
			db.AddAudit("system", "admin_ip_denied", "path="+p, ip)
			http.Error(w, `{"error":"Bu IP admin panelga kira olmaydi"}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loginRateLimit — login uchun alohida rate limit (5 daqiqada 10 ta urinish)
func loginRateLimit(ip string) bool {
	return rateLimitCheck(ip+":login", 10, 5*time.Minute)
}

// ---------- Log ----------

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}

// ---------- Xavfsizlik sarlavhalari ----------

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

// ---------- CSRF ----------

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
			// Ruxsat etilgan hostlar: r.Host va CSRF_HOSTS env.
			// X-Forwarded-Host faqat so'rov ishonchli proksidan kelgan bo'lsa
			// qo'shiladi — aks holda uni soxta qilib, "ruxsat etilganlar"
			// ro'yxatini kengaytirish mumkin edi.
			allowed := map[string]bool{r.Host: true}
			if isTrustedProxy(remoteIP(r)) {
				if fh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fh != "" && !strings.Contains(fh, ",") {
					allowed[fh] = true
				}
			}
			if extra := getEnv("CSRF_HOSTS", ""); extra != "" {
				for _, h := range strings.Split(extra, ",") {
					if h = strings.TrimSpace(h); h != "" {
						allowed[h] = true
					}
				}
			}

			switch {
			case origin != "":
				// Origin/Referer bor — u bizning host bo'lishi SHART.
				if !allowed[origin] {
					http.Error(w, `{"error":"CSRF tekshiruvi rad etildi"}`, http.StatusForbidden)
					return
				}
			case r.Header.Get("Sec-Fetch-Site") != "":
				// Zamonaviy brauzerlar Sec-Fetch-Site yuboradi: Origin/Referer
				// bo'lmasa ham, xatolik (cross-site) holatini shu bildiradi.
				// same-origin va none — ruxsat etiladi (none: manzil satridan).
				if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "same-origin" && sfs != "none" && sfs != "same-site" {
					http.Error(w, `{"error":"CSRF tekshiruvi rad etildi"}`, http.StatusForbidden)
					return
				}
			default:
				// Origin, Referer va Sec-Fetch-Site ham yo'q. Brauzer bunday
				// so'rovni cookie bilan yubormaydi (Origin kamida bo'sh
				// bo'lmagan holda keladi), demak bu — curl/mobil ilova.
				// Cookie sessiyasi SameSite=Lax bilan himoyalangan.
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---------- Statik kesh ----------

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

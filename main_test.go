package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// ---------- safeExt (path traversal himoyasi) ----------

func TestSafeExt(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"photo.jpg", ".jpg"},
		{"document.PDF", ".PDF"},
		{"archive.tar.gz", ".gz"},        // filepath.Ext oxirgi nuqtadan keyisini beradi
		{"../../etc/passwd.txt", ".txt"}, // ext o'zi toza — filename qismi muammo emas
		{"evil;.txt", ".txt"},            // ";" filename'da, ext toza
		{"file.exe.sh", ".sh"},
		{"noext", ""},
		{"a.", ""},                            // juda qisqa
		{"verylongextension.abcdefghijk", ""}, // >10 belgi
		{"file+1.txt", ".txt"},
		{"", ""},
	}
	for _, c := range cases {
		got := safeExt(c.name)
		if got != c.want {
			t.Errorf("safeExt(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSafeExtNoTraversal(t *testing.T) {
	// Hech qanday holatda ../ yoki mutlaq yo'l chiqmasligi kerak
	xavfli := []string{"../../x.txt", "/etc/passwd", "..\\..\\win.txt", "a/../../b.txt"}
	for _, f := range xavfli {
		ext := safeExt(f)
		for _, bad := range []string{"..", "/", "\\", ":"} {
			if strings.Contains(ext, bad) {
				t.Errorf("safeExt(%q) = %q — xavfli belgi %q", f, ext, bad)
			}
		}
	}
}

// ---------- csvField (CSV injection himoyasi) ----------

func TestCsvField(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"oddiy", "oddiy"},
		{"=CMD()", "'=CMD()"},
		{"+cmd", "'+cmd"},
		{"-cmd", "'-cmd"},
		{"@cmd", "'@cmd"},
		{"a,b", "\"a,b\""},
		{"a\"b", "\"a\"\"b\""},
		{"a\nb", "\"a\nb\""},
		{"", ""},
	}
	for _, c := range cases {
		got := csvField(c.in)
		if got != c.want {
			t.Errorf("csvField(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// ---------- ldapTLSConfig ----------

func TestLdapTLSConfig(t *testing.T) {
	cfg := ldapTLSConfig()
	if cfg == nil {
		t.Fatal("ldapTLSConfig() nil qaytardi")
	}
	if cfg.MinVersion != 771 { // tls.VersionTLS12 = 0x0303 = 771
		t.Errorf("MinVersion = %d, want 771 (TLS 1.2)", cfg.MinVersion)
	}
	// CA faylsiz — RootCAs nil (tizim sertifikatları ishlatiladi), lekin SkipVerify EMAS
	if cfg.InsecureSkipVerify {
		t.Error("InsecureSkipVerify true bo'lmasligi kerak")
	}
}

func TestLdapTLSConfigWithCA(t *testing.T) {
	// Vaqtinchalik CA fayl yaratib, ko'rsatib ko'ramiz
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), 0600)

	old := os.Getenv("LDAP_CA_FILE")
	os.Setenv("LDAP_CA_FILE", caPath)
	defer os.Setenv("LDAP_CA_FILE", old)

	cfg := ldapTLSConfig()
	if cfg == nil {
		t.Fatal("nil")
	}
	// Yaroqsiz PEM — pool bo'sh qoladi, lekin func ishlashi kerak (panic EMAS)
	if cfg.InsecureSkipVerify {
		t.Error("InsecureSkipVerify true bo'lmasligi kerak")
	}
}

// ---------- csrfMiddleware ----------

func TestCsrfMiddleware(t *testing.T) {
	handler := csrfMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// GET — tekshirilmaydi
	req := httptest.NewRequest("GET", "/admin", nil)
	req.Host = "192.168.31.131:8443"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Errorf("GET: kod = %d, want 200", w.Code)
	}

	// POST — to'g'ri Origin
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "192.168.31.131:8443"
	req.Header.Set("Origin", "https://192.168.31.131:8443")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Errorf("POST to'g'ri Origin: kod = %d, want 200", w.Code)
	}

	// POST — begona Origin (CSRF hujumi)
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "192.168.31.131:8443"
	req.Header.Set("Origin", "https://evil.example.com")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Errorf("POST begona Origin: kod = %d, want 403", w.Code)
	}

	// POST — X-Forwarded-Host ISHONCHSIZ manbadan: ruxsat berilmaydi.
	// Avval bunday so'rov qabul qilingan, ya'ni hujumchi o'zi yuborgan
	// sarlavha bilan "ruxsat etilgan hostlar" ro'yxatini kengaytirardi.
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "localhost:8443"
	req.Header.Set("Origin", "https://192.168.31.131:8443")
	req.Header.Set("X-Forwarded-Host", "192.168.31.131:8443")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Errorf("POST X-Forwarded-Host (ishonchsiz proksi): kod = %d, want 403", w.Code)
	}

	// POST — X-Forwarded-Host ishonchli proksidan kelsa: ruxsat etiladi
	oldTrusted := trustedProxyNets
	trustedProxyNets = parseTrustedProxies("192.0.2.1")
	defer func() { trustedProxyNets = oldTrusted }()

	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "localhost:8443"
	req.Header.Set("Origin", "https://192.168.31.131:8443")
	req.Header.Set("X-Forwarded-Host", "192.168.31.131:8443")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Errorf("POST X-Forwarded-Host (ishonchli proksi): kod = %d, want 200", w.Code)
	}

	// POST — Origin yo'q, lekin Sec-Fetch-Site: cross-site (CSRF urinishi)
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "192.168.31.131:8443"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Errorf("POST Sec-Fetch-Site cross-site: kod = %d, want 403", w.Code)
	}

	// POST — Origin yo'q, Sec-Fetch-Site: same-origin — ruxsat etiladi
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "192.168.31.131:8443"
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Errorf("POST Sec-Fetch-Site same-origin: kod = %d, want 200", w.Code)
	}

	// POST — Origin yo'q (curl) — o'tadi (SameSite himoya qiladi)
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "192.168.31.131:8443"
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Errorf("POST Origin'siz: kod = %d, want 200", w.Code)
	}

	// POST — faqat Referer bor, to'g'ri
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "192.168.31.131:8443"
	req.Header.Set("Referer", "https://192.168.31.131:8443/admin")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Errorf("POST to'g'ri Referer: kod = %d, want 200", w.Code)
	}

	// POST — begona Referer
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "192.168.31.131:8443"
	req.Header.Set("Referer", "https://evil.example.com/attack")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Errorf("POST begona Referer: kod = %d, want 403", w.Code)
	}
}

// ---------- clientIP / trusted proxies ----------

func TestClientIPIgnoresSpoofedXFF(t *testing.T) {
	// TRUSTED_PROXIES bo'sh (standart) — XFF o'qilmaydi
	oldTrusted := trustedProxyNets
	trustedProxyNets = nil
	defer func() { trustedProxyNets = oldTrusted }()

	req := httptest.NewRequest("POST", "/login", nil)
	req.RemoteAddr = "10.142.55.77:52134"
	req.Header.Set("X-Forwarded-For", "203.0.113.78") // hujumchi tomonidan soxtalan'gan
	if got := clientIP(req); got != "10.142.55.77" {
		t.Errorf("XFF ishonchsiz: clientIP = %q, want 10.142.55.77", got)
	}
}

func TestClientIPWithTrustedProxy(t *testing.T) {
	oldTrusted := trustedProxyNets
	trustedProxyNets = parseTrustedProxies("10.0.0.10, 192.168.31.0/24")
	defer func() { trustedProxyNets = oldTrusted }()

	// Is'honchli proksidan kelgan zanjir: eng chapdagi ishonchsiz IP — mijoz
	req := httptest.NewRequest("POST", "/login", nil)
	req.RemoteAddr = "10.0.0.10:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.10")
	if got := clientIP(req); got != "203.0.113.9" {
		t.Errorf("trusted proksi: clientIP = %q, want 203.0.113.9", got)
	}

	// Ishonchsiz manbadan (trusted ro'yxatidagi tarmoqdan tashqari) kelgan
	// XFF rad etiladi — haqiqiy ulanish IP'si qaytadi
	req2 := httptest.NewRequest("POST", "/login", nil)
	req2.RemoteAddr = "[2001:db8::1]:443"
	req2.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := clientIP(req2); got != "2001:db8::1" {
		t.Errorf("ishonchsiz manba: clientIP = %q, want 2001:db8::1", got)
	}
}

func TestParseTrustedProxies(t *testing.T) {
	oldTrusted := trustedProxyNets
	defer func() { trustedProxyNets = oldTrusted }()

	nets := parseTrustedProxies("10.0.0.10, 192.168.31.0/24, , jaxon, ::1")
	// 3 ta yaroqli (10.0.0.10/32, 192.168.31.0/24, ::1/128), "jaxon" va bo'sh — yo'q
	if len(nets) != 3 {
		t.Fatalf("trusted proxies soni = %d, want 3", len(nets))
	}
	// isTrustedProxy global o'zgaruvchini o'qiydi — uni ham qo'yish kerak
	trustedProxyNets = nets
	if !isTrustedProxy("192.168.31.55") {
		t.Error("192.168.31.55 CIDR ichida bo'lishi kerak")
	}
	if isTrustedProxy("192.168.32.55") {
		t.Error("192.168.32.55 CIDR tashqarisida")
	}
	if isTrustedProxy("8.8.8.8") {
		t.Error("8.8.8.8 ishonchli bo'lmasligi kerak")
	}
}

// ---------- IP allowlist ----------

func TestIPMatches(t *testing.T) {
	cases := []struct{ entry, ip string; want bool }{
		{"10.142.33.5", "10.142.33.5", true},
		{"10.142.33.5", "10.142.33.6", false},
		{"10.142.33.0/24", "10.142.33.199", true},
		{"10.142.33.0/24", "10.142.34.199", false},
		{"", "10.142.33.5", false},
		{"not-an-ip", "10.142.33.5", false},
		{"10.142.33.5", "not-an-ip", false},
	}
	for _, c := range cases {
		if got := ipMatches(c.entry, c.ip); got != c.want {
			t.Errorf("ipMatches(%q, %q) = %v, want %v", c.entry, c.ip, got, c.want)
		}
	}
}

func TestIsValidIPOrCIDR(t *testing.T) {
	valid := []string{"10.0.0.1", "10.0.0.0/24", "2001:db8::1", "2001:db8::/32"}
	invalid := []string{"", "  ", "10.0.0.999", "10.0.0.0/33", "localhost", "10.0.0.1,10.0.0.2"}
	for _, v := range valid {
		if !isValidIPOrCIDR(v) {
			t.Errorf("isValidIPOrCIDR(%q) = false, want true", v)
		}
	}
	for _, v := range invalid {
		if isValidIPOrCIDR(v) {
			t.Errorf("isValidIPOrCIDR(%q) = true, want false", v)
		}
	}
}

// ---------- Maskalash ----------

func TestMaskSecret(t *testing.T) {
	if got := maskSecret(""); got != "" {
		t.Errorf("bo'sh token = %q, want bo'sh", got)
	}
	got := maskSecret("123456:AAF-very-secret-token")
	if got == "123456:AAF-very-secret-token" {
		t.Error("token to'liq qaytdi — mask qilinmagan")
	}
	if !strings.HasSuffix(got, "oken") {
		t.Errorf("mask = %q, oxirgi 4 ta belgi qolishi kerak", got)
	}
	// len() baytlarni olchaydi, mask belgisi (•) esa UTF-8'da 3 bayt —
	// shuning uchun belgilar soni bilan solishtiramiz
	if n := utf8.RuneCountInString(got); n != 8 {
		t.Errorf("mask uzunligi = %d belgi, want 8 (4 nuqta + 4 belgi)", n)
	}
	if maskSecret("abc") != "••••" {
		t.Error("qisqa token ham to'liq yashirilishi kerak")
	}
}

// ---------- formatRemaining ----------

func TestFormatRemaining(t *testing.T) {
	if got := formatRemaining(0); got != "0 daqiqa" {
		t.Errorf("0 = %q", got)
	}
	if got := formatRemaining(30 * time.Second); got != "1 daqiqa" {
		t.Errorf("30s = %q, want 1 daqiqa", got)
	}
	if got := formatRemaining(90 * time.Minute); !strings.Contains(got, "soat") {
		t.Errorf("90 daqiqa = %q, 'soat' bilan ko'rsatilishi kerak", got)
	}
}

// ---------- randomToken ----------

func TestRandomToken(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 1000; i++ {
		tok := randomToken()
		if len(tok) != 32 {
			t.Fatalf("token uzunligi = %d, want 32", len(tok))
		}
		if seen[tok] {
			t.Fatal("token takrorlandi!")
		}
		seen[tok] = true
	}
}

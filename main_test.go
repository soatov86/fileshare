package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---------- safeExt (path traversal himoyasi) ----------

func TestSafeExt(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"photo.jpg", ".jpg"},
		{"document.PDF", ".PDF"},
		{"archive.tar.gz", ".gz"},           // filepath.Ext oxirgi nuqtadan keyisini beradi
		{"../../etc/passwd.txt", ".txt"},    // ext o'zi toza — filename qismi muammo emas
		{"evil;.txt", ".txt"},               // ";" filename'da, ext toza
		{"file.exe.sh", ".sh"},
		{"noext", ""},
		{"a.", ""},                          // juda qisqa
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

	// POST — X-Forwarded-Host orqali ruxsat etilgan host
	req = httptest.NewRequest("POST", "/admin/api/backup", nil)
	req.Host = "localhost:8443"
	req.Header.Set("Origin", "https://192.168.31.131:8443")
	req.Header.Set("X-Forwarded-Host", "192.168.31.131:8443")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Errorf("POST X-Forwarded-Host: kod = %d, want 200", w.Code)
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
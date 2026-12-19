package main

// Audit-4 topilmalarini qayta yaratadigan va tuzatilganini tasdiqlovchi
// testlar. Har bir test izohida "eski xatti-harakat xato edi" deyiladi —
// kod o'qilganda sinovning maqsadi ko'rinsin.

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// auditTestEnv — har testga alohida DB va katalog.
// Go testlari ketma-ket ishlagani uchun global `db` ni almashtirish xavfsiz;
// Cleanup eski holatini qaytaradi.
func auditTestEnv(t *testing.T) string {
	t.Helper()
	oldDB, oldCfg := db, cfg
	dir := t.TempDir()
	nd, err := NewDB(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	db = nd
	cfg.DataDir = dir
	cfg.MaxFileSize = 10 << 20
	cfg.MaxTotalSize = 5 << 30
	cfg.RateLimit = 100000
	cfg.BaseURL = "https://fs.test"
	loadRuntimeSettings()
	t.Cleanup(func() { db, cfg = oldDB, oldCfg })
	return dir
}

// ---------- XSS (admin hisoboti) ----------

func TestEscEscapesHTML(t *testing.T) {
	got := esc(`a<b>&"c"'d`)
	for _, bad := range []string{"<", ">", `"`} {
		if strings.Contains(got, bad) {
			t.Errorf("%q himoyalanmagan: %s", bad, got)
		}
	}
	if !strings.Contains(got, "&lt;") || !strings.Contains(got, "&gt;") {
		t.Errorf("kutilgan entity topilmadi: %s", got)
	}
}

// Admin hisoboti loginni HTMLga escape'siz chiqarardi. LDAP/panel orqali
// "<img src=x onerror=...>" kabi login yaratib, hisobotni ochgan adminning
// sessiyasida skript ishlar edi (stored XSS).
func TestAdminReportEscapesUsernames(t *testing.T) {
	auditTestEnv(t)

	payload := `<img src=x onerror=alert(1)>`
	if _, err := db.CreateUser(payload, "Parol#12345678", false); err != nil {
		t.Fatalf("foydalanuvchi yaratib bo'lmadi (login uzunligi chegarasi?): %v", err)
	}
	if _, err := db.CreateUser("admin", "Parol#12345678", true); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/admin/report", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: loginSessionFor(t, mustUser(t, "admin"))})
	w := httptest.NewRecorder()
	handleAdminReport(w, req)

	if w.Code != 200 {
		t.Fatalf("hisobot kodi = %d (admin seans ishlamayapti)", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "<img src=x onerror=alert(1)>") {
		t.Error("XSS: login hisobotga himoyasiz tushdi")
	}
	if !strings.Contains(body, "&lt;img") {
		t.Error("login HTML entityga aylantirilmagan")
	}
}

// ---------- writeZip: xotira va nomlar ----------

// Eski writeZip har faylni os.ReadFile bilan butunlay xotiraga olardi
// (2 GB limit bilan bir necha fayl = OOM). Endi oqim ishlatiladi —
// biz buni xatti-harakat orqali tekshiramiz: katta fayl to'liq va buzilmasdan
// arxivga tushadi.
func TestWriteZipStreamsLargeFile(t *testing.T) {
	dir := auditTestEnv(t)

	// 6 MB — "katta" yetarli: maqsad xotira emas, ma'lumotning to'liq
	// va buzilmasdan o'tishini tekshirish
	payload := bytes.Repeat([]byte("fileshare-zip-stream-test-0123456789"), 200_000)
	if len(payload) < 6_000_000 {
		t.Fatalf("namuna juda kichik: %d bayt", len(payload))
	}
	if err := os.WriteFile(filepath.Join(dir, "big.bin"), payload, 0644); err != nil {
		t.Fatal(err)
	}

	files := []FileRecord{{OriginalName: "big.bin", StorageName: "big.bin", Size: int64(len(payload))}}
	rec := httptest.NewRecorder()
	if err := writeZip(rec, files, dir); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 1 {
		t.Fatalf("arxivda %d fayl, want 1", len(zr.File))
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("fayl mazmuni buzilgan: %d bayt o'qildi, %d kutilgan", len(got), len(payload))
	}
}

// Arxivdagi nom yo'l komponentlarini saqlamasligi kerak (zip slip):
// "../../etc/passwd" arxivni ochganda papkadan tashqariga chiqaradi.
func TestZipSafeNameBlocksTraversal(t *testing.T) {
	cases := map[string]string{
		"../../etc/passwd":    "passwd",
		"..\\..\\windows.txt": "windows.txt", // Windows mijozdan kelgan yo'l
		"sub/dir/secret.key":  "secret.key",
		"normal.pdf":          "normal.pdf",
		"":                    "file",
		"   ":                 "file",
		"..":                  "_", // nuqtalar o'chiriladi, qolgan belgi xavfsiz
		"C:\\Windows\\a.exe":  "a.exe",
	}
	for in, want := range cases {
		// Har holatga alohida `seen`: ikkita turli nom bir xil
		// qiymatga kelib qolsa ("", "   "), ularni dedupe qilish —
		// to'g'ri xatti-harakat, xato emas
		if got := zipSafeName(in, map[string]int{}); got != want {
			t.Errorf("zipSafeName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Bir xil nomli fayllar arxivda bir-birini o'chirmasligi kerak: ko'pgina
// unzip dasturi bir xil nomli ikkinchi yozuvni ustiga yozadi.
func TestZipSafeNameDeduplicates(t *testing.T) {
	seen := map[string]int{}
	var got []string
	for i := 0; i < 3; i++ {
		got = append(got, zipSafeName("hisobot.txt", seen))
	}
	want := []string{"hisobot.txt", "hisobot(1).txt", "hisobot(2).txt"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d-nchi nom = %q, want %q", i, got[i], want[i])
		}
	}

	// Maxsus holat: "a(1).txt" oldindan band bo'lsa, oddiy qo'shish
	// to'qnashib fayl yo'qotardi
	seen2 := map[string]int{}
	if n := zipSafeName("a.txt", seen2); n != "a.txt" {
		t.Errorf("birinchi nom = %q", n)
	}
	if n := zipSafeName("a(1).txt", seen2); n != "a(1).txt" {
		t.Errorf("ikkinchi nom = %q", n)
	}
	if n := zipSafeName("a.txt", seen2); n != "a(2).txt" {
		t.Errorf("uchinchi nom = %q, want a(2).txt (mavjud a(1).txt bilan to'qnashmasligi kerak)", n)
	}
}

// ---------- IP allowlist: fail-closed ----------

// Ro'yxatni o'qib bo'lmaganda eski kod `nil` qaytarardi, ipAllowed esa bo'sh
// ro'yxatni "cheklov yo'q" deb o'qiydi — ya'ni DB vaqtincha ishlamasa, admin
// panel butun tashqi dunyoga ochilardi.
func TestIPAllowlistFailClosed(t *testing.T) {
	auditTestEnv(t)
	if _, err := db.conn.Exec(`INSERT INTO ip_allowlist (ip, comment) VALUES ('10.0.0.1','test')`); err != nil {
		t.Fatal(err)
	}
	invalidateIPAllowlist()
	t.Cleanup(invalidateIPAllowlist)

	// Normal holat: ro'yxatdagi IP o'tadi, begona yo'q
	if !ipAllowed("10.0.0.1") {
		t.Error("ro'yxatdagi IP rad etildi")
	}
	if ipAllowed("8.8.8.8") {
		t.Error("begona IP o'tdi")
	}

	// Keshda "o'qish xatosi" belgilangan — HATTO ro'yxat to'la bo'lsa ham
	// kirish yopiq bo'lishi kerak
	ipListMu.Lock()
	ipListFailed = true
	ipListLoaded = time.Now()
	ipListMu.Unlock()

	if ipAllowed("10.0.0.1") {
		t.Error("FAIL-OPEN: DB xatosida admin panelga ruxsat berildi")
	}
	if ipAllowed("8.8.8.8") {
		t.Error("FAIL-OPEN: DB xatosida begona IP'ga ruxsat berildi")
	}

	// Xato bartaraf bo'lgach — ish tiklanadi
	invalidateIPAllowlist()
	if !ipAllowed("10.0.0.1") {
		t.Error("xatodan keyin ro'yxat tiklanmadi")
	}
}

// ---------- TOTP: replay himoyasi ----------

// Eski totpValidate bir kodni 30 soniyalik oyna ichida cheksiz marta
// qabul qilardi (RFC 6238 taqiqlaydi): ekranni ko'rgan yoki screenshot'da
// qolgan kodni qayta ishlatish mumkin edi.
func TestTOTPRejectsReplay(t *testing.T) {
	secret, err := generateTotpSecret()
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	if !totpConsume(secret, code) {
		t.Fatal("to'g'ri kod rad etildi")
	}
	if totpConsume(secret, code) {
		t.Error("REPLAY: bir xil kod ikkinchi marta qabul qilindi")
	}

	// Noto'g'ri kod hech qachon o'tmasin
	if totpConsume(secret, "000000") {
		t.Error("noto'g'ri kod qabul qilindi")
	}
	// Bo'sh kod
	if totpConsume(secret, "") || totpConsume("", code) {
		t.Error("bo'sh qiymat qabul qilindi")
	}
}

// Bitta foydalanuvchining kodini sarflash boshqasiga ta'sir qilmasin.
func TestTOTPReplayIsPerSecret(t *testing.T) {
	s1, _ := generateTotpSecret()
	s2, _ := generateTotpSecret()
	c1, _ := totp.GenerateCode(s1, time.Now())
	c2, _ := totp.GenerateCode(s2, time.Now())

	if !totpConsume(s1, c1) {
		t.Fatal("birinchi foydalanuvchi kodi rad etildi")
	}
	if c1 == c2 {
		t.Skip("kodlar tasodifan bir xil — sinov bu holda ma'noga ega emas")
	}
	if !totpConsume(s2, c2) {
		t.Error("ikkinchi foydalanuvchining kodi rad etildi (replay bazasi secret bo'yicha ajralishi kerak)")
	}
}

// ---------- /api/file-desc/ ----------

// Frontend bu endpointni chaqirardi, serverda yo'q edi — izoh qo'shish
// har safar 404 berardi.
func TestFileDescEndpointExists(t *testing.T) {
	dir := auditTestEnv(t)

	owner, err := db.CreateUser("egasi", "Parol#12345678", false)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(24 * time.Hour)
	share, err := db.CreateShare(owner, "", &exp, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.InsertFile(share.ID, "hujjat.pdf", 100, "application/pdf", "x.pdf", 0, ""); err != nil {
		t.Fatal(err)
	}
	var fileID int64
	if err := db.conn.QueryRow("SELECT id FROM files WHERE share_id=?", share.ID).Scan(&fileID); err != nil {
		t.Fatal(err)
	}

	call := func(username string, form string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", fmt.Sprintf("/api/file-desc/%d", fileID), strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if username != "" {
			req.AddCookie(&http.Cookie{Name: "session_token", Value: loginSessionFor(t, mustUser(t, username))})
		}
		w := httptest.NewRecorder()
		handleFileDesc(w, req)
		return w
	}

	// Egasi — muvaffaqiyatli
	w := call("egasi", "description=Yillik+hisobot")
	if w.Code != 200 {
		t.Fatalf("egasi uchun kod = %d, body=%s", w.Code, w.Body.String())
	}
	var desc string
	db.conn.QueryRow("SELECT description FROM files WHERE id=?", fileID).Scan(&desc)
	if desc != "Yillik hisobot" {
		t.Errorf("DB'dagi izoh = %q", desc)
	}

	// Anonim — rad
	if w := call("", "description=boshqa"); w.Code != 401 {
		t.Errorf("anonim uchun kod = %d, want 401", w.Code)
	}

	// Begona foydalanuvchi — rad, izoh o'zgarmasin
	if _, err := db.CreateUser("begona", "Parol#12345678", false); err != nil {
		t.Fatal(err)
	}
	if w := call("begona", "description=jinoyat"); w.Code != 403 {
		t.Errorf("begona uchun kod = %d, want 403", w.Code)
	}
	db.conn.QueryRow("SELECT description FROM files WHERE id=?", fileID).Scan(&desc)
	if desc != "Yillik hisobot" {
		t.Errorf("begona izohni o'zgartirdi: %q", desc)
	}

	// Admin — ruxsat
	if _, err := db.CreateUser("admin2", "Parol#12345678", true); err != nil {
		t.Fatal(err)
	}
	if w := call("admin2", "description=admin+izoh"); w.Code != 200 {
		t.Errorf("admin uchun kod = %d", w.Code)
	}

	// Uzunlik chegarasi
	long := "a"
	for len(long) < 400 {
		long += long
	}
	if w := call("egasi", "description="+long); w.Code != 400 {
		t.Errorf("juda uzun izoh uchun kod = %d, want 400", w.Code)
	}

	// Mavjud bo'lmagan fayl
	req := httptest.NewRequest("POST", "/api/file-desc/999999", strings.NewReader("description=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session_token", Value: loginSessionFor(t, mustUser(t, "egasi"))})
	w2 := httptest.NewRecorder()
	handleFileDesc(w2, req)
	if w2.Code != 404 {
		t.Errorf("mavjud bo'lmagan fayl uchun kod = %d, want 404", w2.Code)
	}
	_ = dir
}

// ---------- yordamchilar ----------

func mustUser(t *testing.T, username string) *UserRecord {
	t.Helper()
	u, err := db.GetUser(username)
	if err != nil {
		t.Fatalf("foydalanuvchi %q topilmadi: %v", username, err)
	}
	return u
}

// loginSessionFor — seans yaratadi va cookie qiymatini qaytaradi.
func loginSessionFor(t *testing.T, u *UserRecord) string {
	t.Helper()
	tok := randomToken()
	if err := db.CreateSession(u.Username, tok); err != nil {
		t.Fatal(err)
	}
	return tok
}

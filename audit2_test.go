package main

// Ikkinchi bosqich audit tuzatishlarini tekshiruvchi testlar.
//
// Bu testlar aynan MA'LUMOT YO'QOLISHI va RUXSAT BYPASS'lariga qaratilgan:
// bunday xatolar "sahifa ochilyapti" tekshiruvida ko'rinmaydi — ular faqat
// aniq holatni qayta yaratganda namoyon bo'ladi.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// newAudit2DB — vaqtincha DB + DataDir. Test oxirida eski holatga qaytadi.
func newAudit2DB(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	oldDBPath, oldDataDir := cfg.DBPath, cfg.DataDir
	oldDB := db

	cfg.DBPath = filepath.Join(dir, "test.db")
	cfg.DataDir = filepath.Join(dir, "data")
	if err := os.MkdirAll(cfg.DataDir, 0755); err != nil {
		t.Fatal(err)
	}
	nd, err := NewDB(cfg.DBPath)
	if err != nil {
		t.Fatalf("DB ochib bo'lmadi: %v", err)
	}
	db = nd

	t.Cleanup(func() {
		nd.conn.Close()
		db, cfg.DBPath, cfg.DataDir = oldDB, oldDBPath, oldDataDir
	})
}

// mustAdmin — admin foydalanuvchi va unga tegishli sessiya cookie qiymati.
func mustAdmin(t *testing.T, name string) *UserRecord {
	t.Helper()
	if _, err := db.CreateUser(name, "parol12345", true); err != nil {
		t.Fatalf("foydalanuvchi yaratilmadi (%s): %v", name, err)
	}
	u, err := db.GetUser(name)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	return u
}

// adminRequest — admin sifatida taniladigan so'rov.
func adminRequest(method, target, username string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: "test-sess-" + username})
	db.CreateSession(username, "test-sess-"+username)
	return req
}

// makePasswordShare — parol bilan himoyalangan, ichida bitta fayl bor share.
func makePasswordShare(t *testing.T, uid int64, password string) *ShareRecord {
	t.Helper()
	exp := time.Now().Add(7 * 24 * time.Hour)
	sh, err := db.CreateShare(uid, password, &exp, 0)
	if err != nil {
		t.Fatalf("share yaratilmadi: %v", err)
	}
	if sh.Token == "" {
		t.Fatal("share token bo'sh")
	}
	return sh
}

// putFile — DataDir'ga fayl qo'yadi va DB'ga yozadi.
func putFile(t *testing.T, shareID int64, storage, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(cfg.DataDir, storage), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertFile(shareID, storage, int64(len(content)), "text/plain", storage, 0, ""); err != nil {
		t.Fatalf("InsertFile: %v", err)
	}
}

// ---------- 1. Parol cookie'sini soxtalashtirib bo'lmaydi ----------

// Eski xatti-harakat: "verified_<token>=yes" cookie'sini hujumchi o'zi
// qo'yib, parolni BILMASDAN fayllarni yuklab olar edi.
func TestSharePasswordCookieCannotBeForged(t *testing.T) {
	newAudit2DB(t)
	u := mustAdmin(t, "egasi1")
	sh := makePasswordShare(t, u.ID, "parol123456")
	putFile(t, sh.ID, "maxfiy.txt", "MAXFIY-MOSLAMA")

	// 1) "yes" cookie — rad etilishi shart
	req := httptest.NewRequest("GET", "/d/"+sh.Token, nil)
	req.AddCookie(&http.Cookie{Name: "verified_" + sh.Token, Value: "yes"})
	rec := httptest.NewRecorder()
	handleDownload(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("XAVFSIZLIK: soxta 'yes' cookie bilan fayl yuklab olindi")
	}
	if !strings.Contains(rec.Body.String(), "MAXFIY") {
		// himoya ishladi; qo'shimcha tekshiruv — mazmun chiqmagan
	}

	// 2) Soxta imzo ham rad etiladi
	req2 := httptest.NewRequest("GET", "/d/"+sh.Token, nil)
	req2.AddCookie(&http.Cookie{Name: "verified_" + sh.Token,
		Value: strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) + ".deadbeef"})
	rec2 := httptest.NewRecorder()
	handleDownload(rec2, req2)
	if rec2.Code == http.StatusOK {
		t.Fatal("XAVFSIZLIK: soxta imzo bilan fayl yuklab olindi")
	}

	// 3) To'g'ri parol bilan tasdiqlangach — kirish bo'lsin
	vreq := httptest.NewRequest("POST", "/api/verify",
		strings.NewReader("token="+sh.Token+"&password=parol123456"))
	vreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vrec := httptest.NewRecorder()
	handleVerifyPassword(vrec, vreq)
	if vrec.Code != http.StatusOK {
		t.Fatalf("to'g'ri parol qabul qilinmadi: %d %s", vrec.Code, vrec.Body.String())
	}
	cookies := vrec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("tasdiq cookie o'rnatilmadi")
	}

	req3 := httptest.NewRequest("GET", "/d/"+sh.Token, nil)
	for _, c := range cookies {
		req3.AddCookie(c)
	}
	rec3 := httptest.NewRecorder()
	handleDownload(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("haqiqiy tasdiqdan keyin ham kirish bo'lmadi: %d", rec3.Code)
	}
	if !strings.Contains(rec3.Body.String(), "MAXFIY-MOSLAMA") {
		t.Fatalf("fayl mazmuni noto'g'ri: %q", rec3.Body.String())
	}
}

// Bitta havolaning tasdig'i boshqa havolada ishlamasligi kerak.
func TestShareVerifyCookieNotTransferable(t *testing.T) {
	newAudit2DB(t)
	u := mustAdmin(t, "egasi2")
	sh1 := makePasswordShare(t, u.ID, "parol123456")
	sh2 := makePasswordShare(t, u.ID, "parol123456")
	putFile(t, sh2.ID, "b.txt", "SIR2")

	exp := time.Now().Add(time.Hour).Unix()
	sig := shareVerifySignature(sh1.Token, exp) // sh1 uchun imzo
	req := httptest.NewRequest("GET", "/d/"+sh2.Token, nil)
	req.AddCookie(&http.Cookie{Name: "verified_" + sh2.Token,
		Value: strconv.FormatInt(exp, 10) + "." + sig})
	rec := httptest.NewRecorder()
	handleDownload(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("XAVFSIZLIK: bir havolaning tasdig'i boshqasida ishlatildi")
	}
}

func TestShareVerifyCookieExpires(t *testing.T) {
	newAudit2DB(t)
	u := mustAdmin(t, "egasi3")
	sh := makePasswordShare(t, u.ID, "parol123456")
	putFile(t, sh.ID, "c.txt", "SIR3")

	exp := time.Now().Add(-time.Minute).Unix() // eskirgan
	req := httptest.NewRequest("GET", "/d/"+sh.Token, nil)
	req.AddCookie(&http.Cookie{Name: "verified_" + sh.Token,
		Value: strconv.FormatInt(exp, 10) + "." + shareVerifySignature(sh.Token, exp)})
	rec := httptest.NewRecorder()
	handleDownload(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("XAVFSIZLIK: eskirgan tasdiq bilan kirish mumkin")
	}
}

// ---------- 2. Parol brutforsi ----------

func TestSharePasswordBruteForceLimited(t *testing.T) {
	newAudit2DB(t)
	const ip = "10.9.9.9"
	token := "bruteforce-token"

	blocked := false
	for i := 0; i < sharePwMaxPerIP+3; i++ {
		if !sharePasswordAttempt(token, ip) {
			blocked = true
			break
		}
		sharePasswordFail(token, ip)
	}
	if !blocked {
		t.Fatalf("brutfors cheklanmadi (%d urinishdan keyin ham ruxsat bor)", sharePwMaxPerIP+3)
	}
	if sharePasswordAttempt(token, ip) {
		t.Fatal("bloklangan IP qayta ruxsat oldi")
	}
	clearSharePasswordAttempts(token, ip)
	if !sharePasswordAttempt(token, ip) {
		t.Fatal("muvaffaqiyatli kirishdan keyin ham bloklangan holda qoldi")
	}
}

// Turli IP'lardan bo'lgan tarqoq hujumda token bo'yicha umumiy limit
// ishlashi kerak.
func TestSharePasswordTokenWideLimit(t *testing.T) {
	newAudit2DB(t)
	token := "tarqoq-hujum"
	for i := 0; i < sharePwMaxPerToken; i++ {
		sharePasswordFail(token, fmt.Sprintf("10.0.%d.%d", i/250, i%250))
	}
	if sharePasswordAttempt(token, "10.77.77.1") {
		t.Fatal("XAVFSIZLIK: token bo'yicha umumiy limit ishlamadi — " +
			"har xil IP'dan cheksiz urinish mumkin")
	}
}

// ---------- 3. Rate limiter / login xotira sizishi ----------

func TestRateTableSweep(t *testing.T) {
	rateMu.Lock()
	saved, savedSwept := rateTable, rateSwept
	rateTable = map[string]*rateEntry{}
	for i := 0; i < 500; i++ {
		rateTable[fmt.Sprintf("10.0.0.%d:x", i)] = &rateEntry{count: 1, reset: time.Now().Add(-time.Hour)}
	}
	rateSwept = time.Time{}
	rateMu.Unlock()
	defer func() {
		rateMu.Lock()
		rateTable, rateSwept = saved, savedSwept
		rateMu.Unlock()
	}()

	rateLimitCheck("192.168.50.50:test", 10, time.Minute)

	rateMu.Lock()
	n := len(rateTable)
	rateMu.Unlock()
	if n > 10 {
		t.Fatalf("eskirgan rate yozuvlari tozalanmadi: %d ta qoldi", n)
	}
}

func TestLoginAttemptsSweep(t *testing.T) {
	loginMu.Lock()
	saved, savedSwept := loginAttempts, loginSwept
	loginAttempts = map[string]*loginAttempt{}
	for i := 0; i < 300; i++ {
		loginAttempts[fmt.Sprintf("10.1.1.%d|eski", i)] = &loginAttempt{
			count: 1, lastSeen: time.Now().Add(-2 * time.Hour),
		}
	}
	loginSwept = time.Time{}
	loginMu.Unlock()
	defer func() {
		loginMu.Lock()
		loginAttempts, loginSwept = saved, savedSwept
		loginMu.Unlock()
	}()

	recordFailedLogin("10.2.2.2", "yangi")

	loginMu.Lock()
	n := len(loginAttempts)
	loginMu.Unlock()
	if n > 10 {
		t.Fatalf("eskirgan login yozuvlari tozalanmadi: %d ta qoldi", n)
	}
}

// ---------- 4. Admin extend — panic bo'lmasligi kerak ----------

func TestAdminExtendWithoutDaysNoPanic(t *testing.T) {
	newAudit2DB(t)
	u := mustAdmin(t, "adminx")
	sh := makePasswordShare(t, u.ID, "")

	req := adminRequest("POST", "/admin/api/share/"+strconv.FormatInt(sh.ID, 10)+"/extend", "adminx")
	rec := httptest.NewRecorder()

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic (protsess qular edi): %v", r)
		}
	}()
	handleAdminShareAction(rec, req)
	if rec.Code >= 500 {
		t.Fatalf("extend xato berdi: %d %s", rec.Code, rec.Body.String())
	}
	// Standart 7 kun qo'shilgan bo'lishi kerak
	got, err := db.GetShareByToken(sh.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.ExpiresAt == nil {
		t.Fatal("muddat o'rnatilmadi")
	}
	if time.Until(*got.ExpiresAt) < 6*24*time.Hour {
		t.Fatalf("muddat ~7 kunga uzaytirilmadi: %v (hozirgi oradan %v)", got.ExpiresAt, time.Until(*got.ExpiresAt))
	}
}

func TestAdminExtendWithDays(t *testing.T) {
	newAudit2DB(t)
	u := mustAdmin(t, "adminy")
	sh := makePasswordShare(t, u.ID, "")

	req := adminRequest("POST", "/admin/api/share/"+strconv.FormatInt(sh.ID, 10)+"/extend/30", "adminy")
	rec := httptest.NewRecorder()
	handleAdminShareAction(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("30 kunlik extend: %d %s", rec.Code, rec.Body.String())
	}
}

// ---------- 5. Orphan tozalash — ma'lumot yo'qolishi ----------

// Yuklanayotgan fayl (diskda bor, DB'da hali yo'q) o'chirilmasligi kerak.
func TestOrphanCleanupKeepsRecentlyUploaded(t *testing.T) {
	newAudit2DB(t)
	u := mustAdmin(t, "egasi5")
	sh := makePasswordShare(t, u.ID, "")
	putFile(t, sh.ID, "dbdagi.txt", "salom")

	// "Yuklanayotgan": diskda bor, DB'da yo'q, endi yaratilgan
	os.WriteFile(filepath.Join(cfg.DataDir, "yuklanmoqchi.bin"), []byte("ma'lumot"), 0644)

	// Haqiqiy orphan: ancha oldin yaratilgan
	old := filepath.Join(cfg.DataDir, "eski-orphan.bin")
	os.WriteFile(old, []byte("axlat"), 0644)
	stale := time.Now().Add(-72 * time.Hour)
	os.Chtimes(old, stale, stale)

	db.CleanupOrphanFiles()

	if _, err := os.Stat(filepath.Join(cfg.DataDir, "yuklanmoqchi.bin")); err != nil {
		t.Fatal("MA'LUMOT YO'QOLDI: yuklanayotgan fayl o'chirildi")
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "dbdagi.txt")); err != nil {
		t.Fatal("MA'LUMOT YO'QOLDI: DB'da bor fayl o'chirildi")
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("haqiqiy orphan o'chirilmadi (tozalash umuman ishlamayapti)")
	}
}

// DB bo'sh bo'lsa — katalogdagi HAMMA fayl o'chirilmasligi kerak.
func TestOrphanCleanupStopsOnEmptyDB(t *testing.T) {
	newAudit2DB(t)
	old := time.Now().Add(-100 * time.Hour)
	for i := 0; i < 30; i++ {
		p := filepath.Join(cfg.DataDir, fmt.Sprintf("fayl%d.dat", i))
		os.WriteFile(p, []byte("x"), 0644)
		os.Chtimes(p, old, old)
	}
	if n := db.CleanupOrphanFiles(); n != 0 {
		t.Fatalf("MA'LUMOT YO'QOLISHI: DB bo'sh bo'lsa ham %d fayl o'chirildi", n)
	}
}

// DATA_DIR noto'g'ri/mount bo'lmagan belgisi — o'chirish to'xtatiladi.
func TestOrphanCleanupStopsOnWrongDataDir(t *testing.T) {
	newAudit2DB(t)
	u := mustAdmin(t, "egasi6")
	sh := makePasswordShare(t, u.ID, "")
	putFile(t, sh.ID, "haqiqiy1.txt", "x")
	putFile(t, sh.ID, "haqiqiy2.txt", "x")

	old := time.Now().Add(-200 * time.Hour)
	for i := 0; i < 60; i++ {
		p := filepath.Join(cfg.DataDir, fmt.Sprintf("begona%d.dat", i))
		os.WriteFile(p, []byte("x"), 0644)
		os.Chtimes(p, old, old)
	}
	if n := db.CleanupOrphanFiles(); n != 0 {
		t.Fatalf("noto'g'ri DATA_DIR'da %d fayl o'chirildi (himoya ishlamadi)", n)
	}
}

// Maxfiy/tizim fayllari (kalit, zaxira, DB) o'chirilmasligi kerak.
func TestOrphanCleanupKeepsSecretFiles(t *testing.T) {
	newAudit2DB(t)
	u := mustAdmin(t, "egasi7")
	sh := makePasswordShare(t, u.ID, "")
	putFile(t, sh.ID, "f1.txt", "x")

	names := []string{".env", "fileshare.db", "fileshare.db.enc_key", "backup.sql.gz", "server.key"}
	old := time.Now().Add(-300 * time.Hour)
	for _, name := range names {
		p := filepath.Join(cfg.DataDir, name)
		os.WriteFile(p, []byte("maxfiy"), 0644)
		os.Chtimes(p, old, old)
	}
	db.CleanupOrphanFiles()
	for _, name := range names {
		if _, err := os.Stat(filepath.Join(cfg.DataDir, name)); err != nil {
			t.Fatalf("maxfiy/tizim fayli o'chirildi: %s", name)
		}
	}
}

// ---------- 6. safeGo: goroutine panic protsessni qulatmaydi ----------

func TestSafeGoRecoversPanic(t *testing.T) {
	done := make(chan bool, 1)
	safeGo("test-panic", func() { panic("kutilmagan holat") })
	safeGo("test-ok", func() { done <- true })
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("safeGo ikkinchi goroutine'ni ishga tushirmadi")
	}
}

// ---------- 7. Ro'yxatdan o'tishda parol uzunligi ----------

func TestRegistrationRejectsShortPassword(t *testing.T) {
	newAudit2DB(t)
	db.SetSetting("registration_enabled", "1")

	post := func(user, pass string) {
		req := httptest.NewRequest("POST", "/register",
			strings.NewReader("username="+user+"&password="+pass))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handleRegisterPage(rec, req)
	}

	post("zaifparol", "abcd")
	if _, err := db.GetUser("zaifparol"); err == nil {
		t.Fatal("4 belgili parol bilan ro'yxatdan o'tdi — zaif parol qabul qilindi")
	}

	post("kuchli_parol", "abcd1234")
	if _, err := db.GetUser("kuchli_parol"); err != nil {
		t.Fatalf("8 belgili parol qabul qilinmadi: %v", err)
	}
}

// ---------- 8. Upload'da begona papkaga joylashtirish (IDOR) ----------

func TestUploadCannotPlantInForeignFolder(t *testing.T) {
	newAudit2DB(t)
	// Bu test mantıqni tekshiradi: GetFolderOwnerID begona papkani
	// aniqlashi kerak — handler shu natijaga qarab folder_id'ni 0 qiladi.
	alice := mustAdmin(t, "alice")
	bob := mustAdmin(t, "bob")

	aliceFolder, err := db.CreateFolder(alice.ID, "maxfiy-papka", "#fff", 0)
	if err != nil {
		t.Fatalf("papka: %v", err)
	}
	owner, err := db.GetFolderOwnerID(aliceFolder)
	if err != nil {
		t.Fatalf("GetFolderOwnerID: %v", err)
	}
	if owner != alice.ID {
		t.Fatalf("papka egasi noto'g'ri: %d (kutilgan %d)", owner, alice.ID)
	}
	if owner == bob.ID {
		t.Fatal("papka Bobga tegishli bo'lib qoldi")
	}
	// Mavjud bo'lmagan papka — xato qaytarishi kerak (handler 0 ga tushiradi)
	if _, err := db.GetFolderOwnerID(999999); err == nil {
		t.Fatal("mavjud bo'lmagan papka uchun xato qaytarilmadi")
	}
}

package main

// Uchinchi bosqich audit tuzatishlari: papka egaligi, foydalanuvchini
// o'chirishni cheklash va Host sarlavhasi ishonchsizligi.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// ---------- Papka egaligi ----------

// Begona papkaga "ichida" papka yaratishga urinish ildizga tushishi kerak.
func TestCreateFolderIgnoresForeignParent(t *testing.T) {
	newAudit2DB(t)
	alice := mustAdmin(t, "alice_p")
	bob := mustAdmin(t, "bob_p")

	aliceFolder, err := db.CreateFolder(alice.ID, "alisening-papkasi", "#fff", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Bob Alisenin papkasini "otasi" qilib papka yaratmoqchi
	bobFolder, err := db.CreateFolder(bob.ID, "bobnik", "#fff", aliceFolder)
	if err != nil {
		t.Fatal(err)
	}
	var parent int64
	if err := db.conn.QueryRow("SELECT parent_id FROM folders WHERE id = ?", bobFolder).Scan(&parent); err != nil {
		t.Fatal(err)
	}
	if parent != 0 {
		t.Fatalf("begona papka 'ota' qabul qilindi: parent_id=%d (0 kutiladi)", parent)
	}

	// O'z papkasiga ruxsat berilishi kerak
	own, err := db.CreateFolder(alice.ID, "ichki", "#fff", aliceFolder)
	if err != nil {
		t.Fatal(err)
	}
	db.conn.QueryRow("SELECT parent_id FROM folders WHERE id = ?", own).Scan(&parent)
	if parent != aliceFolder {
		t.Fatalf("o'z papkasiga yaratish buzildi: parent_id=%d", parent)
	}
	_ = bob
}

// Papkani o'chirish FAQAT o'sha eganing fayl/papkalarini ildizga chiqarishi
// kerak — begona obyektlar tegilmagan holda qolishi kerak.
func TestDeleteFolderDoesNotTouchForeignObjects(t *testing.T) {
	newAudit2DB(t)
	alice := mustAdmin(t, "alice_d")
	bob := mustAdmin(t, "bob_d")

	aliceFolder, _ := db.CreateFolder(alice.ID, "alisa-papka", "#fff", 0)
	bobFolder, _ := db.CreateFolder(bob.ID, "bob-papka", "#fff", 0)

	// Bob papkasini Alisenin papkasining "ichida" deb yozib qo'yamiz
	// (eski ma'lumotlar/noto'g'ri ID holati). Alisa papkasini o'chirganda
	// Bobniki ko'chirilmasligi kerak.
	db.conn.Exec("UPDATE folders SET parent_id = ? WHERE id = ?", aliceFolder, bobFolder)

	// Shuningdek Bobga tegishli fayl ham Alisa papkasida turgan bo'lsin
	bobShare, err := db.CreateShare(bob.ID, "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	storage := "bob-fayl.txt"
	os.WriteFile(filepath.Join(cfg.DataDir, storage), []byte("bobniki"), 0644)
	db.InsertFile(bobShare.ID, storage, 7, "text/plain", storage, aliceFolder, "")

	if err := db.DeleteFolder(aliceFolder); err != nil {
		t.Fatalf("DeleteFolder: %v", err)
	}

	var bobParent int64
	db.conn.QueryRow("SELECT parent_id FROM folders WHERE id = ?", bobFolder).Scan(&bobParent)
	if bobParent != aliceFolder {
		t.Fatalf("Begona papka ko'chirildi: parent_id=%d (begona holicha %d bo'lishi kerak)", bobParent, aliceFolder)
	}

	var fileFolder int64
	db.conn.QueryRow("SELECT folder_id FROM files WHERE storage_name = ?", storage).Scan(&fileFolder)
	if fileFolder != aliceFolder {
		t.Fatalf("Begona fayl ko'chirildi: folder_id=%d", fileFolder)
	}

	// O'z papkasi o'chirilgan bo'lishi kerak
	var n int
	db.conn.QueryRow("SELECT COUNT(*) FROM folders WHERE id = ?", aliceFolder).Scan(&n)
	if n != 0 {
		t.Fatal("papka o'chirilmadi")
	}
}

// O'z papkasidagi fayl/papka ildizga chiqishi kerak (ma'lumot o'chmaydi).
func TestDeleteFolderMovesOwnObjectsToRoot(t *testing.T) {
	newAudit2DB(t)
	alice := mustAdmin(t, "alice_m")
	folder, _ := db.CreateFolder(alice.ID, "papka", "#fff", 0)
	child, _ := db.CreateFolder(alice.ID, "ichki", "#fff", folder)

	sh, _ := db.CreateShare(alice.ID, "", nil, 0)
	storage := "alisening.txt"
	os.WriteFile(filepath.Join(cfg.DataDir, storage), []byte("alisa"), 0644)
	db.InsertFile(sh.ID, storage, 5, "text/plain", storage, folder, "")

	if err := db.DeleteFolder(folder); err != nil {
		t.Fatal(err)
	}

	var fileFolder int64
	db.conn.QueryRow("SELECT folder_id FROM files WHERE storage_name = ?", storage).Scan(&fileFolder)
	if fileFolder != 0 {
		t.Fatalf("o'z fayli ildizga chiqmadi: folder_id=%d", fileFolder)
	}
	var childParent int64
	db.conn.QueryRow("SELECT parent_id FROM folders WHERE id = ?", child).Scan(&childParent)
	if childParent != 0 {
		t.Fatalf("o'z ichki papkasi ildizga chiqmadi: parent_id=%d", childParent)
	}
	// Faylning o'zi o'chib ketmaganmi
	if _, err := os.Stat(filepath.Join(cfg.DataDir, storage)); err != nil {
		t.Fatal("MA'LUMOT YO'QOLDI: fayl diskdan o'chdi")
	}
}

// ---------- Foydalanuvchini o'chirish ----------

func TestCannotDeleteSelfOrLastAdmin(t *testing.T) {
	newAudit2DB(t)
	first := mustAdmin(t, "birinchi_admin")

	// O'zini o'chirish
	req := adminRequest("DELETE", "/admin/api/user/"+strconv.FormatInt(first.ID, 10), "birinchi_admin")
	rec := httptest.NewRecorder()
	handleAdminUserAction(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("admin o'zini o'chirib qo'ydi — panel boshqaruvchisiz qolardi")
	}
	if _, err := db.GetUser("birinchi_admin"); err != nil {
		t.Fatal("o'zini o'chirishga urinishdan keyin admin yo'qoldi")
	}

	// Oxirgi adminni ikkinchi admin ham o'chira olmasligi kerak
	second := mustAdmin(t, "ikkinchi_admin")
	// Endi 2 ta admin bor — birinchi ikkinchisini o'chira OLADI
	req2 := adminRequest("DELETE", "/admin/api/user/"+strconv.FormatInt(second.ID, 10), "birinchi_admin")
	rec2 := httptest.NewRecorder()
	handleAdminUserAction(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("2 ta admin bo'lganda o'chirish kutilardi, kod: %d %s", rec2.Code, rec2.Body.String())
	}

	// Endi yana bitta admin qoldi — uni o'chirish blokdanishi kerak
	third := mustAdmin(t, "uchinchi_admin")
	_ = third
	db.conn.Exec("DELETE FROM users WHERE username = 'uchinchi_admin'")
	req3 := adminRequest("DELETE", "/admin/api/user/"+strconv.FormatInt(first.ID, 10), "birinchi_admin")
	rec3 := httptest.NewRecorder()
	handleAdminUserAction(rec3, req3)
	if rec3.Code == http.StatusOK {
		t.Fatal("oxirgi admin o'chirildi — hech kim tiklay olmas edi")
	}
}

// ---------- Host sarlavhasi (fishing) ----------

func TestHostHeaderNotUsedInURLs(t *testing.T) {
	newAudit2DB(t)

	// 1) BASE_URL sozlangan — doim shu ishlatiladi
	savedBase, savedHosts := cfg.BaseURL, os.Getenv("TRUSTED_HOSTS")
	os.Setenv("TRUSTED_HOSTS", "")
	defer func() {
		cfg.BaseURL = savedBase
		os.Setenv("TRUSTED_HOSTS", savedHosts)
	}()

	cfg.BaseURL = "https://fs.internal.example"
	req := httptest.NewRequest("GET", "/api/upload", nil)
	req.Host = "evil.example"
	if got := publicBaseURL(req); got != "https://fs.internal.example" {
		t.Fatalf("BASE_URL e'tiborga olinmadi: %s", got)
	}

	// 2) BASE_URL yo'q, Host ishonchsiz — BO'SH qaytishi kerak
	cfg.BaseURL = ""
	if got := publicBaseURL(req); got != "" {
		t.Fatalf("XAVFSIZLIK: soxta Host havolaga kirdi: %s", got)
	}

	// 3) Host oq ro'yxatda bo'lsa — ishlatiladi
	os.Setenv("TRUSTED_HOSTS", "fs.uzautomotors.com, fs.internal.example")
	req2 := httptest.NewRequest("GET", "/s/x", nil)
	req2.Host = "fs.uzautomotors.com"
	if got := publicBaseURL(req2); !strings.HasSuffix(got, "fs.uzautomotors.com") {
		t.Fatalf("oq ro'yxatdagi Host qabul qilinmadi: %q", got)
	}
	// Portli holat
	req3 := httptest.NewRequest("GET", "/s/x", nil)
	req3.Host = "fs.uzautomotors.com:8443"
	if got := publicBaseURL(req3); !strings.Contains(got, "fs.uzautomotors.com") {
		t.Fatalf("portli Host noto'g'ri: %q", got)
	}
	// Ro'yxatda yo'q
	req4 := httptest.NewRequest("GET", "/s/x", nil)
	req4.Host = "evil.example"
	if got := publicBaseURL(req4); got != "" {
		t.Fatalf("XAVFSIZLIK: ro'yxatdan tashqari Host qabul qilindi: %q", got)
	}
	// Katta-kichik harf farq qilmasligi kerak
	req5 := httptest.NewRequest("GET", "/s/x", nil)
	req5.Host = "FS.UZAUTOMOTORS.COM"
	if publicBaseURL(req5) == "" {
		t.Fatal("katta harfli Host qabul qilinmadi")
	}
}

// Nisbiy havola: domen noma'lum bo'lsa frontend uni o'z origin'i bilan
// to'ldiradi — hujumchi tanlagan domen bo'lmaydi.
func TestUrlOrRelative(t *testing.T) {
	if got := urlOrRelative("", "abc"); got != "/s/abc" {
		t.Fatalf("nisbiy yo'l noto'g'ri: %q", got)
	}
	if got := urlOrRelative("https://fs.example", "abc"); got != "https://fs.example/s/abc" {
		t.Fatalf("absolyut yo'l noto'g'ri: %q", got)
	}
}

// ---------- Versiyalar zanjiri ----------

// parent_id zanjiri tsiklga kirsa (yoki ildiz topilmasa) versiyalar
// ro'yxati BUTUN foydalanuvchilarning ildiz fayllarini qaytarmasligi
// kerak: avval rootFileID = 0 qolib, so'rov "WHERE id = 0 OR parent_id = 0"
// bo'lib ketardi — begona fayl nomlari va izohlari ochilardi.
func TestGetFileVersionsNoCycleLeak(t *testing.T) {
	newAudit2DB(t)
	alice := mustAdmin(t, "alice_v")
	bob := mustAdmin(t, "bob_v")

	// Alisening ildiz fayllari (bosib ko'rilmasligi kerak)
	ash, _ := db.CreateShare(alice.ID, "", nil, 0)
	for i := 0; i < 3; i++ {
		storage := "alisa-ildiz-" + strconv.Itoa(i) + ".txt"
		os.WriteFile(filepath.Join(cfg.DataDir, storage), []byte("alisa"), 0644)
		db.InsertFile(ash.ID, storage, 5, "text/plain", storage, 0, "ALISENING SIRLI IZOH")
	}

	// Bobning tsikldagi zanjiri: A -> B -> A
	bsh, _ := db.CreateShare(bob.ID, "", nil, 0)
	os.WriteFile(filepath.Join(cfg.DataDir, "bob-a.txt"), []byte("a"), 0644)
	os.WriteFile(filepath.Join(cfg.DataDir, "bob-b.txt"), []byte("b"), 0644)
	db.InsertFile(bsh.ID, "bob-a.txt", 1, "text/plain", "bob-a.txt", 0, "")
	db.InsertFile(bsh.ID, "bob-b.txt", 1, "text/plain", "bob-b.txt", 0, "")
	var aID, bID int64
	db.conn.QueryRow("SELECT id FROM files WHERE storage_name='bob-a.txt'").Scan(&aID)
	db.conn.QueryRow("SELECT id FROM files WHERE storage_name='bob-b.txt'").Scan(&bID)
	db.conn.Exec("UPDATE files SET parent_id = ? WHERE id = ?", bID, aID)
	db.conn.Exec("UPDATE files SET parent_id = ? WHERE id = ?", aID, bID)

	_, err := db.GetFileVersions(aID)
	if err == nil {
		t.Fatal("tsiklli zanjirda xato qaytarilmadi")
	}

	// O'zi ildiz bo'lgan fayl esa ishlayotgan bo'lishi kerak
	var aliceRoot int64
	db.conn.QueryRow("SELECT id FROM files WHERE storage_name LIKE 'alisa-ildiz%' LIMIT 1").Scan(&aliceRoot)
	vers, err := db.GetFileVersions(aliceRoot)
	if err != nil {
		t.Fatalf("oddiy ildiz fayl versiyalari buzildi: %v", err)
	}
	if len(vers) == 0 {
		t.Fatal("versiyalar ro'yxati bo'sh qoldi")
	}
}

// QR kod ishonchsiz Host bilan xato berishi kerak (telefon skaneri
// begona domenga bormasligi uchun).
func TestQRCodeRejectsUntrustedHost(t *testing.T) {
	newAudit2DB(t)
	savedBase, savedHosts := cfg.BaseURL, os.Getenv("TRUSTED_HOSTS")
	cfg.BaseURL = ""
	os.Setenv("TRUSTED_HOSTS", "")
	defer func() {
		cfg.BaseURL = savedBase
		os.Setenv("TRUSTED_HOSTS", savedHosts)
	}()

	req := httptest.NewRequest("GET", "/api/qr/sometoken", nil)
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	handleQRCode(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("XAVFSIZLIK: soxta Host bilan QR kod yaratildi — telefon begona domenga borardi")
	}
	if ct := rec.Header().Get("Content-Type"); strings.Contains(ct, "image") {
		t.Fatal("rasm qaytarildi")
	}
}

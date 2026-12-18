package main

// Telegram xato diagnostikasi testi.
//
// Sabab: panel "Test xabar yuborish" tugmasida har qanday muvaffaqiyatsizlikni
// "Ошибка JSON" deb ko'rsatardi. Haqiqiy holatda token DB'da bo'sh edi —
// foydalanuvchi token kiritmaganini bilolmasdi.
//
// Test tashqi tarmoqqa CHIQMAYDI: tgAPIBase mahalliy soxta serverga
// almashtiriladi (CI'da internet bo'lmasligi mumkin).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tgTestDB(t *testing.T) {
	t.Helper()
	if db == nil {
		var err error
		db, err = NewDB(filepath.Join(t.TempDir(), "t.db"))
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range []string{"tg_token", "tg_chat_id", "tg_enabled", "tg_lang"} {
		db.SetSetting(k, "")
	}
}

// fakeTG — Telegram Bot API'ning javobini taqlid qiladi
func fakeTG(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	old := tgAPIBase
	tgAPIBase = srv.URL
	t.Cleanup(func() { tgAPIBase = old })
	return srv.URL
}

// Sozlanmagan holatlar — har biri ANIQ sabab berishi kerak
func TestSendTelegramErrorMessages(t *testing.T) {
	cases := []struct {
		name    string
		token   string
		chat    string
		enabled string
		want    string
	}{
		{"token_kiritilmagan", "", "176290084", "1", "tokeni kiritilmagan"},
		{"chat_kiritilmagan", "123:ABC", "", "1", "chat ID"},
		{"o_chirilmagan", "123:ABC", "176290084", "0", "o'chirilgan"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tgTestDB(t)
			db.SetSetting("tg_token", tc.token)
			db.SetSetting("tg_chat_id", tc.chat)
			db.SetSetting("tg_enabled", tc.enabled)

			err := sendTelegram("test")
			if err == nil {
				t.Fatal("xato kutilgani yo'q — sozlanmagan holatda yuborildi")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("xato matni tushunarsiz:\n  oldi:     %q\n  tarkibida bo'lsin: %q", err.Error(), tc.want)
			}
			if strings.Contains(strings.ToLower(err.Error()), "json") {
				t.Errorf("eski ma'nosiz xato qaytdi: %q", err.Error())
			}
			t.Logf("foydalanuvchi ko'radigan xato: %v", err)
		})
	}
}

// Telegram API'ning o'zi qaytargan xatolar ham tushunarli bo'lishi kerak
func TestSendTelegramAPIErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"token_notogri", `{"ok":false,"error_code":401,"description":"Unauthorized"}`, "bot tokeni noto'g'ri"},
		{"chat_topilmadi", `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`, "chat topilmadi"},
		{"bot_bloklangan", `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`, "bloklangan"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tgTestDB(t)
			db.SetSetting("tg_token", "123:SECRET-XYZ")
			db.SetSetting("tg_chat_id", "176290084")
			db.SetSetting("tg_enabled", "1")

			fakeTG(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, tc.body)
			})

			err := sendTelegram("test")
			if err == nil {
				t.Fatal("API xatosi yutilib ketdi")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("xato noto'g'ri: %q (kutilgan: %q)", err.Error(), tc.want)
			}
			if strings.Contains(err.Error(), "SECRET-XYZ") {
				t.Errorf("token ochiq chiqdi: %v", err)
			}
		})
	}
}

// Muvaffaqiyatli holat — xato bo'lmasligi va to'g'ri parametr uzatilishi kerak
func TestSendTelegramSuccess(t *testing.T) {
	tgTestDB(t)
	db.SetSetting("tg_token", "123:ABC")
	db.SetSetting("tg_chat_id", "176290084")
	db.SetSetting("tg_enabled", "1")

	var gotChat, gotText, gotPath string
	fakeTG(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = r.ParseForm()
		body := make(map[string]string)
		if r.Body != nil {
			json.NewDecoder(r.Body).Decode(&body)
		}
		gotChat = body["chat_id"]
		gotText = body["text"]
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true,"result":{"message_id":1}}`)
	})

	if err := sendTelegram("Salom <b>dunyo</b>"); err != nil {
		t.Fatalf("muvaffaqiyatli holatda xato: %v", err)
	}
	if gotChat != "176290084" {
		t.Errorf("chat_id noto'g'ri uzatildi: %q", gotChat)
	}
	if !strings.Contains(gotText, "Salom") {
		t.Errorf("matn uzatilmadi: %q", gotText)
	}
	if !strings.Contains(gotPath, "/bot123:ABC/sendMessage") {
		t.Errorf("URL noto'g'ri: %s", gotPath)
	}
}

// Transport xatosida (server o'chirilgan) token qolib ketmasligi kerak
func TestSendTelegramDoesNotLeakToken(t *testing.T) {
	tgTestDB(t)
	secret := "999888777:AAH-QIz-SUPER-SECRET-TOKEN"
	db.SetSetting("tg_token", secret)
	db.SetSetting("tg_chat_id", "176290084")
	db.SetSetting("tg_enabled", "1")

	// tgAPIBase'ni band bo'lmagan portga qo'yamiz -> bog'lanish xatosi
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close()
	old := tgAPIBase
	tgAPIBase = addr
	t.Cleanup(func() { tgAPIBase = old })

	err := sendTelegram("test")
	if err == nil {
		t.Skip("g'ayritabiiy: yopilgan serverga ulanish muvaffaqiyatli")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "SUPER-SECRET") {
		t.Errorf("BOT TOKENI xato matnida chiqdi (panelda ko'rinadi!): %v", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), "json") {
		t.Errorf("ma'nosiz 'JSON' xatosi: %v", err)
	}
	t.Logf("xato (token yashirilgan): %v", err)
}

// Handler xato matnini to'g'ridan-to'g'ri foydalanuvchiga chiqaradi
func TestNotifyTestPropagatesReason(t *testing.T) {
	tgTestDB(t)
	db.SetSetting("tg_enabled", "1")
	db.SetSetting("tg_chat_id", "176290084")
	err := notifyTest()
	if err == nil || !strings.Contains(err.Error(), "tokeni kiritilmagan") {
		t.Errorf("notifyTest sababni bildirmadi: %v", err)
	}
}

// ---------- HTML escape (fayl nomi xabarni buzmasligi kerak) ----------

func TestTgEscape(t *testing.T) {
	cases := map[string]string{
		"hisobot.pdf":        "hisobot.pdf",
		"hisobot<b>.pdf":     "hisobot&lt;b&gt;.pdf",
		"a > b.xlsx":         "a &gt; b.xlsx",
		"A & B":              "A &amp; B",
		"<script>alert(1)</script>": "&lt;script&gt;alert(1)&lt;/script&gt;",
	}
	for in, want := range cases {
		if got := tgEscape(in); got != want {
			t.Errorf("tgEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

// Fayl nomi foydalanuvchi nazoratida: "<b>" li nom xabar formatini buzadi,
// "<script>" li nom esa injeksiya. Ikkalasi ham matn bo'lib qolishi kerak.
func TestNotifyUploadEscapesUserInput(t *testing.T) {
	tgTestDB(t)
	db.SetSetting("tg_token", "123:ABC")
	db.SetSetting("tg_chat_id", "176290084")
	db.SetSetting("tg_enabled", "1")
	db.SetSetting("tg_lang", "uz")

	got := make(chan string, 1)
	fakeTG(t, func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{}
		json.NewDecoder(r.Body).Decode(&body)
		got <- body["text"]
		fmt.Fprint(w, `{"ok":true}`)
	})

	notifyUploadMulti("ms8107", []string{"<script>zarar.pdf"}, "https://fs.local/s/abc", nil)

	select {
	case text := <-got:
		if strings.Contains(text, "<script>") {
			t.Errorf("fayl nomi HTML teg sifatida o'tdi (injeksiya): %q", text)
		}
		if !strings.Contains(text, "&lt;script&gt;") {
			t.Errorf("fayl nomi escape qilinmagan: %q", text)
		}
		if !strings.Contains(text, "ms8107") {
			t.Errorf("login yo'q: %q", text)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("xabar yuborilmadi")
	}
}

// Bir nechta fayl — bitta xabar, "+N" ko'rinishida
func TestNotifyUploadMultipleFiles(t *testing.T) {
	tgTestDB(t)
	db.SetSetting("tg_token", "123:ABC")
	db.SetSetting("tg_chat_id", "176290084")
	db.SetSetting("tg_enabled", "1")
	db.SetSetting("tg_lang", "uz")

	got := make(chan string, 1)
	fakeTG(t, func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{}
		json.NewDecoder(r.Body).Decode(&body)
		got <- body["text"]
		fmt.Fprint(w, `{"ok":true}`)
	})

	notifyUploadMulti("alisher", []string{"bosh.pdf", "ilova1.xlsx", "ilova2.docx"}, "https://fs.local/s/xyz", nil)

	select {
	case text := <-got:
		if !strings.Contains(text, "bosh.pdf (+2)") {
			t.Errorf("ko'p fayl nomi noto'g'ri: %q", text)
		}
		if strings.Contains(text, "ilova1.xlsx") {
			t.Errorf("barcha nomlar terib chiqdi (spam): %q", text)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("xabar yuborilmadi")
	}
}

// ---------- ASOSIY REGRESSION: upload haqiqatan xabar yuboradimi ----------
//
// Bu test bo'lmaganda xato yashirin qoldi: notifyUpload funksiyasi yozilgan
// edi, lekin handler uni chaqirmasdi. "Test xabar yuborish" ishlardi, chunki
// u boshqa yo'l (notifyTest) orqali borardi — shuning uchun muammo sezilmadi.
func TestHandleUploadSendsTelegramNotification(t *testing.T) {
	tgTestDB(t)
	db.SetSetting("tg_token", "123:ABC")
	db.SetSetting("tg_chat_id", "176290084")
	db.SetSetting("tg_enabled", "1")
	db.SetSetting("tg_lang", "uz")
	db.SetSetting("av_enabled", "0")

	dir := t.TempDir()
	oldCfg := cfg
	cfg.DataDir = dir
	cfg.MaxFileSize = 10 << 20
	cfg.MaxTotalSize = 5 << 30
	cfg.BaseURL = "https://fs.test"
	cfg.RateLimit = 1000
	loadRuntimeSettings()
	t.Cleanup(func() { cfg = oldCfg })

	msgs := make(chan string, 4)
	fakeTG(t, func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{}
		json.NewDecoder(r.Body).Decode(&body)
		msgs <- body["text"]
		fmt.Fprint(w, `{"ok":true}`)
	})

	// multipart so'rov: bitta kichik fayl
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("files", "hisobot-2026.txt")
	if err != nil {
		t.Fatal(err)
	}
	fw.Write([]byte("salom dunyo"))
	// expires_days=3 -> muddat qatori ham tekshiriladi
	mw.WriteField("expires_days", "3")
	boundary := mw.Boundary()
	mw.Close()

	req := httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	req.RemoteAddr = "10.142.55.77:41234"
	w := httptest.NewRecorder()

	handleUpload(w, req)

	if w.Code != 200 {
		t.Fatalf("upload javobi: %d, body: %s", w.Code, w.Body.String())
	}

	select {
	case text := <-msgs:
		if !strings.Contains(text, "hisobot-2026.txt") {
			t.Errorf("xabarda fayl nomi yo'q: %q", text)
		}
		if !strings.Contains(text, "/s/") {
			t.Errorf("xabarda havola yo'q: %q", text)
		}
		if !strings.Contains(text, "Muddat") {
			t.Errorf("xabarda muddat yo'q (expires_days=3 berilgan): %q", text)
		}
		t.Logf("upload xabari: %s", strings.ReplaceAll(text, "\n", " | "))
	case <-time.After(4 * time.Second):
		t.Fatal("UPLOAD XABAR YUBORILMADI — notifyUpload handler'dan chaqirilmayapti")
	}
}

// Bildirishnomalar o'chirilgan bo'lsa — yuklash baribir ishlashi va xabar
// ketmasligi kerak
func TestHandleUploadWorksWhenTelegramDisabled(t *testing.T) {
	tgTestDB(t)
	db.SetSetting("tg_token", "123:ABC")
	db.SetSetting("tg_chat_id", "176290084")
	db.SetSetting("tg_enabled", "0")
	db.SetSetting("av_enabled", "0")

	dir := t.TempDir()
	oldCfg := cfg
	cfg.DataDir = dir
	cfg.MaxFileSize = 10 << 20
	cfg.MaxTotalSize = 5 << 30
	cfg.BaseURL = "https://fs.test"
	cfg.RateLimit = 1000
	loadRuntimeSettings()
	t.Cleanup(func() { cfg = oldCfg })

	called := make(chan struct{}, 1)
	fakeTG(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case called <- struct{}{}:
		default:
		}
		fmt.Fprint(w, `{"ok":true}`)
	})

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("files", "test.txt")
	fw.Write([]byte("matn"))
	boundary := mw.Boundary()
	mw.Close()

	req := httptest.NewRequest("POST", "/api/upload", &buf)
	req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	req.RemoteAddr = "10.142.55.77:41235"
	w := httptest.NewRecorder()
	handleUpload(w, req)

	if w.Code != 200 {
		t.Fatalf("o'chirilgan Telegram yuklashni buzmasin: %d %s", w.Code, w.Body.String())
	}
	select {
	case <-called:
		t.Error("bildirishnomalar o'chiq, lekin xabar yuborildi")
	case <-time.After(300 * time.Millisecond):
	}
}

// ---------- notifyExpiredShares ----------
func TestNotifyExpiredSharesSendsBeforeDelete(t *testing.T) {
	tgTestDB(t)
	db.SetSetting("tg_token", "123:ABC")
	db.SetSetting("tg_chat_id", "176290084")
	db.SetSetting("tg_enabled", "1")
	db.SetSetting("tg_lang", "uz")

	// Muddati TUGAGAN share yaratamiz
	share, err := db.CreateShare(0, "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	// expires_at'ni o'tmishga qo'yamiz
	if _, err := db.conn.Exec("UPDATE shares SET expires_at = datetime('now','-1 hour') WHERE id=?", share.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertFile(share.ID, "hisobot.txt", 100, "text/plain", "abc.txt", 0, ""); err != nil {
		t.Fatal(err)
	}

	// DB o'qishi ishlayapti
	exp := db.GetExpiredShares(20)
	if len(exp) != 1 {
		t.Fatalf("GetExpiredShares = %d ta, want 1", len(exp))
	}
	if len(exp[0].Files) != 1 || exp[0].Files[0] != "hisobot.txt" {
		// Diagnostika: GetFilesByShare to'g'ridan-to'g'ri qaytarsin
		fr, ferr := db.GetFilesByShare(exp[0].ID)
		var raw int
		db.conn.QueryRow("SELECT COUNT(*) FROM files WHERE share_id=?", exp[0].ID).Scan(&raw)
		t.Fatalf("fayllar noto'g'ri: %v (GetFilesByShare: %d ta, err=%v, SQL COUNT=%d)",
			exp[0].Files, len(fr), ferr, raw)
	}

	got := make(chan string, 2)
	fakeTG(t, func(w http.ResponseWriter, r *http.Request) {
		body := map[string]string{}
		json.NewDecoder(r.Body).Decode(&body)
		got <- body["text"]
		fmt.Fprint(w, `{"ok":true}`)
	})

	notifyExpiredShares()

	select {
	case text := <-got:
		if !strings.Contains(text, "hisobot.txt") {
			t.Errorf("xabarda fayl nomi yo'q: %q", text)
		}
		if !strings.Contains(text, "muddati tugadi") {
			t.Errorf("xabarda mazmun yo'q: %q", text)
		}
		t.Logf("muddat tugadi xabari: %s", strings.ReplaceAll(text, "\n", " | "))
	case <-time.After(3 * time.Second):
		t.Fatal("muddati tugagan share haqida xabar yuborilmadi")
	}

	// Ikkinchi marta — takrorlanmasligi kerak (o'chirish kechiksa, cron
	// soatiga bir marta ishlaydi: spam bo'lmasligi kerak)
	notifyExpiredShares()
	select {
	case text := <-got:
		t.Errorf("xabar takrorlandi: %q", text)
	case <-time.After(400 * time.Millisecond):
	}

	// Share o'chirilsa — xabar kaliti ham o'chirilishi kerak (aks holda
	// settings jadvali cheksiz o'sadi)
	if err := db.DeleteShare(share.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	db.conn.QueryRow("SELECT COUNT(*) FROM settings WHERE key LIKE 'tg_expired_notified_%'").Scan(&n)
	if n != 0 {
		t.Errorf("o'chirilgan share kaliti qoldi: %d ta", n)
	}
}

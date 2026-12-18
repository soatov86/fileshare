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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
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

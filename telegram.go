package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Telegram bot — muddat ogohlantirishlari va bildirishnomalar

type tgConfig struct {
	Token   string
	ChatID  string
	Enabled bool
	BaseURL string
}

func getTGConfig() tgConfig {
	return tgConfig{
		Token:   db.GetSetting("tg_token"),
		ChatID:  db.GetSetting("tg_chat_id"),
		Enabled: db.GetSetting("tg_enabled") == "1",
		BaseURL: cfg.BaseURL,
	}
}

// sendTelegram — Telegram Bot API orqali xabar yuborish
func sendTelegram(text string) error {
	cfg := getTGConfig()
	if !cfg.Enabled || cfg.Token == "" || cfg.ChatID == "" {
		return fmt.Errorf("telegram sozlanmagan")
	}

	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", cfg.Token)
	payload := map[string]string{
		"chat_id":    cfg.ChatID,
		"text":       text,
		"parse_mode": "HTML",
	}
	body, _ := json.Marshal(payload)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(apiURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("telegram xato: %d", resp.StatusCode)
	}
	return nil
}

// ---------- Bildirishnoma shablonlari ----------

// tgLang — Telegram xabarlar tili (DB sozlamasidan, default uz)
func tgLang() string {
	l := db.GetSetting("tg_lang")
	if l != "ru" && l != "en" {
		return "uz"
	}
	return l
}

func notifyUpload(username, fileName, shareURL string, expiresAt *time.Time) {
	var msg string
	switch tgLang() {
	case "ru":
		msg = fmt.Sprintf("📁 <b>Загружен новый файл</b>\n\n👤 Кто: %s\n📄 Файл: %s\n🔗 Ссылка: %s", username, fileName, shareURL)
		if expiresAt != nil {
			msg += fmt.Sprintf("\n⏰ Срок: %s", expiresAt.Format("2006-01-02 15:04"))
		}
	case "en":
		msg = fmt.Sprintf("📁 <b>New file uploaded</b>\n\n👤 Who: %s\n📄 File: %s\n🔗 Link: %s", username, fileName, shareURL)
		if expiresAt != nil {
			msg += fmt.Sprintf("\n⏰ Expiry: %s", expiresAt.Format("2006-01-02 15:04"))
		}
	default:
		msg = fmt.Sprintf("📁 <b>Yangi fayl yuklandi</b>\n\n👤 Kim: %s\n📄 Fayl: %s\n🔗 Havola: %s", username, fileName, shareURL)
		if expiresAt != nil {
			msg += fmt.Sprintf("\n⏰ Muddat: %s", expiresAt.Format("2006-01-02 15:04"))
		}
	}
	if err := sendTelegram(msg); err != nil {
		log.Printf("TG xato (upload): %v", err)
	}
}

func notifyExpiring(token, fileName, shareURL string, hoursLeft int) {
	var msg string
	switch tgLang() {
	case "ru":
		msg = fmt.Sprintf("⚠️ <b>Срок ссылки скоро истечёт!</b>\n\n📄 Файл: %s\n⏰ Осталось: %d ч.\n🔗 %s", fileName, hoursLeft, shareURL)
	case "en":
		msg = fmt.Sprintf("⚠️ <b>Link expiry approaching!</b>\n\n📄 File: %s\n⏰ Remaining: %d h\n🔗 %s", fileName, hoursLeft, shareURL)
	default:
		msg = fmt.Sprintf("⚠️ <b>Havola muddati yaqinlashmoqda!</b>\n\n📄 Fayl: %s\n⏰ Qoldi: %d soat\n🔗 %s", fileName, hoursLeft, shareURL)
	}
	if err := sendTelegram(msg); err != nil {
		log.Printf("TG xato (expiring): %v", err)
	}
}

func notifyExpired(token, fileName string) {
	var msg string
	switch tgLang() {
	case "ru":
		msg = fmt.Sprintf("🚫 <b>Срок ссылки истёк</b>\n\n📄 Файл: %s\n🔗 /s/%s", fileName, token)
	case "en":
		msg = fmt.Sprintf("🚫 <b>Link expired</b>\n\n📄 File: %s\n🔗 /s/%s", fileName, token)
	default:
		msg = fmt.Sprintf("🚫 <b>Havola muddati tugadi</b>\n\n📄 Fayl: %s\n🔗 /s/%s", fileName, token)
	}
	if err := sendTelegram(msg); err != nil {
		log.Printf("TG xato (expired): %v", err)
	}
}

func notifyTest() error {
	var msg string
	switch tgLang() {
	case "ru":
		msg = "✅ <b>FileShare Telegram bot работает!</b>\n\nУведомления будут приходить сюда."
	case "en":
		msg = "✅ <b>FileShare Telegram bot is working!</b>\n\nNotifications will arrive here."
	default:
		msg = "✅ <b>FileShare Telegram bot ishlayapti!</b>\n\nBildirishnomalar shu yerda keladi."
	}
	return sendTelegram(msg)
}

// ---------- Cron: muddatni tekshirish ----------

func startExpiryChecker() {
	for {
		time.Sleep(1 * time.Hour)
		checkExpiringShares()
	}
}

func checkExpiringShares() {
	cfg := getTGConfig()
	if !cfg.Enabled {
		return
	}

	baseURL := cfg.BaseURL
	if baseURL == "" {
		baseURL = "https://" + getHost()
	}

	// 24-48 soat ichida tugayotgan havolalar
	shares, err := db.GetSharesExpiringSoon(48)
	if err != nil {
		return
	}

	for _, s := range shares {
		if s.ExpiresAt == nil {
			continue
		}
		hoursLeft := int(time.Until(*s.ExpiresAt).Hours())
		if hoursLeft < 0 || hoursLeft > 48 {
			continue
		}

		// Oldin xabar yuborilganmi?
		key := fmt.Sprintf("tg_notified_%d", s.ID)
		if db.GetSetting(key) != "" {
			continue
		}

		files, _ := db.GetFilesByShare(s.ID)
		var fileName string
		switch tgLang() {
		case "ru":
			fileName = "несколько файлов"
		case "en":
			fileName = "several files"
		default:
			fileName = "bir necha fayl"
		}
		if len(files) > 0 {
			fileName = files[0].OriginalName
			if len(files) > 1 {
				fileName = fmt.Sprintf("%s (+%d)", files[0].OriginalName, len(files)-1)
			}
		}

		notifyExpiring(s.Token, fileName, baseURL+"/s/"+s.Token, hoursLeft)
		db.SetSetting(key, "1")
	}
}

func getHost() string {
	// BASE_URL env berilmagan bo'lsa — serverning tashqi manzili
	// (TLS_PORT=8443 bilan HTTPS ishlaydi, shuning uchun https sxema)
	if h := getEnv("BASE_URL", ""); h != "" {
		return strings.TrimPrefix(strings.TrimPrefix(h, "https://"), "http://")
	}
	port := getEnv("TLS_PORT", "")
	if port == "" {
		port = getEnv("PORT", "8080")
	}
	return "192.168.31.131:" + port
}

// ---------- Telegram webhook handler (ixtiyoriy) ----------

// webhookSecret — webhook'ni chaqira oladigan tomonni aniqlash uchun
// maxfiy kalit. Telegram setWebhook'da "secret_token" beriladi va u
// har bir so'rovda X-Telegram-Bot-Api-Secret-Token sarlavhasida qaytadi.
//
// Avval bu endpoint BUTUNLAY ochiq edi: istalgan kishi POST orqali
// foydalanuvchi chat_id'sini bilib /status yordamida ma'lumot ola olardi.
// Hozircha server setWebhook'ni umuman chaqirmaydi, shuning uchun kalit
// o'rnatilmagan bo'lsa endpoint o'chirilgan hisoblanadi (404).
func webhookSecret() string {
	if s := db.GetSetting("tg_webhook_secret"); s != "" {
		return s
	}
	return getEnv("TG_WEBHOOK_SECRET", "")
}

func handleTelegramWebhook(w http.ResponseWriter, r *http.Request) {
	secret := webhookSecret()
	if secret == "" {
		// Kalit sozlanmagan — eshikni ochiq qoldirmaymiz
		http.NotFound(w, r)
		return
	}
	got := r.Header.Get("X-Telegram-Bot-Api-Secret-Token")
	if got == "" {
		got = r.URL.Query().Get("secret")
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(secret)) != 1 {
		http.NotFound(w, r) // mavjudligini ham bilmasligi uchun 404
		return
	}

	// Bot token tekshiruvi
	cfg := getTGConfig()
	if cfg.Token == "" {
		jsonErrI18n(w, r, 401, "token_not_set")
		return
	}

	var update map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
		jsonErrI18n(w, r, 400, "json_error")
		return
	}

	// /start yoki /status buyrug'i
	if msg, ok := update["message"].(map[string]interface{}); ok {
		if text, ok := msg["text"].(string); ok {
			chatID := ""
			if from, ok := msg["from"].(map[string]interface{}); ok {
				if id, ok := from["id"].(float64); ok {
					chatID = fmt.Sprintf("%.0f", id)
				}
			}
			switch text {
			case "/start":
				var startMsg string
				switch tgLang() {
				case "ru":
					startMsg = "👋 Привет! Я бот FileShare.\n\nУведомления об истечении срока вы получите здесь."
				case "en":
					startMsg = "👋 Hello! I am the FileShare bot.\n\nYou will receive expiry notifications here."
				default:
					startMsg = "👋 Salom! Men FileShare botiman.\n\nMuddat ogohlantirishlarini shu yerda olasiz."
				}
				sendTelegramTo(chatID, startMsg)
			case "/status":
				stats, _ := db.GetStats()
				var statusMsg string
				switch tgLang() {
				case "ru":
					statusMsg = fmt.Sprintf("📊 Статус:\nФайлов: %d\nРазмер: %s\nЗагрузок: %d",
						stats["total_files"], humanSize(stats["total_size"]), stats["total_downloads"])
				case "en":
					statusMsg = fmt.Sprintf("📊 Status:\nFiles: %d\nSize: %s\nDownloads: %d",
						stats["total_files"], humanSize(stats["total_size"]), stats["total_downloads"])
				default:
					statusMsg = fmt.Sprintf("📊 Holat:\nFayllar: %d\nHajm: %s\nYuklab olishlar: %d",
						stats["total_files"], humanSize(stats["total_size"]), stats["total_downloads"])
				}
				sendTelegramTo(chatID, statusMsg)
			}
		}
	}

	w.WriteHeader(200)
}

func sendTelegramTo(chatID, text string) error {
	cfg := getTGConfig()
	if cfg.Token == "" {
		return fmt.Errorf("token yo'q")
	}
	apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", cfg.Token)
	payload := map[string]string{"chat_id": chatID, "text": text, "parse_mode": "HTML"}
	body, _ := json.Marshal(payload)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(apiURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// handleTelegramAdmin — Telegram sozlamalari API (GET/POST/save/test)
func handleTelegramAdmin(w http.ResponseWriter, r *http.Request) {
	if requireAdmin(w, r) == nil {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/tg/")

	switch {
	case r.Method == "GET" && rest == "":
		// Sozlamalarni olish. Bot tokeni TOLIQ qaytarilmaydi: bu javob
		// brauzerda ko'rinadi (DevTools, kesh, ekran). Faqat oxirgi 4 ta
		// belgi — tanish uchun yetarli; saqlashda maydon bo'sh qolsa,
		// eski token o'zgarmaydi (POST save `v != ""` ni tekshiradi).
		jsonOut(w, map[string]string{
			"token":          maskSecret(db.GetSetting("tg_token")),
			"chat_id":        db.GetSetting("tg_chat_id"),
			"enabled":        db.GetSetting("tg_enabled"),
			"lang":           db.GetSetting("tg_lang"),
			"webhook_secret": maskSecret(webhookSecret()),
		})
	case r.Method == "POST" && rest == "save":
		r.ParseForm()
		if v := r.FormValue("token"); v != "" {
			db.SetSetting("tg_token", v)
		}
		if v := r.FormValue("chat_id"); v != "" {
			db.SetSetting("tg_chat_id", v)
		}
		db.SetSetting("tg_enabled", r.FormValue("enabled"))
		if v := r.FormValue("lang"); v != "" {
			db.SetSetting("tg_lang", v)
		}
		// Webhook kaliti: "generate" — yangi tasodifiy kalit; bo'sh —
		// o'zgarmaydi; boshqa matn — shu qiymat qo'yiladi.
		switch v := r.FormValue("webhook_secret"); v {
		case "":
			// o'zgartirmaymiz
		case "generate":
			// randomToken() — crypto/rand asosidagi 32 belgili hex
			db.SetSetting("tg_webhook_secret", randomToken()+randomToken())
		default:
			db.SetSetting("tg_webhook_secret", v)
		}
		db.AddAudit("admin", "telegram_update", fmt.Sprintf("enabled=%s", r.FormValue("enabled")), clientIP(r))
		jsonOut(w, map[string]bool{"ok": true})
	case r.Method == "POST" && rest == "test":
		if err := notifyTest(); err != nil {
			jsonErrI18n(w, r, 400, "json_error")
			return
		}
		db.AddAudit("admin", "telegram_test", "", clientIP(r))
		jsonOut(w, map[string]bool{"ok": true})
	default:
		jsonErrI18n(w, r, 404, "not_found_generic")
	}
}

// URL escape yordamchisi (havolalarni xabarga qo'shishda)
func escapeURL(u string) string {
	return url.QueryEscape(u)
}

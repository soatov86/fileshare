package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Telegram bot — muddat ogohlantirishlari va bildirishnomalar

// tgAPIBase — Bot API manzili. Testda mahalliy soxta serverga almashtiriladi,
// shuning uchun sinovlar tashqi tarmoqqa chiqmaydi (CI'da internet bo'lmasligi
// mumkin). Ishga tushirishda o'zgartirilmaydi.
var tgAPIBase = "https://api.telegram.org"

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

// sendTelegram — Telegram Bot API orqali xabar yuborish.
//
// Xato matni foydalanuvchiga ko'rsatiladi (admin panel), shuning uchun u
// ANIQ bo'lishi kerak: avval bu funksiya "telegram sozlanmagan" deb qaytardi
// va panel buni "Ошибка JSON" deb ko'rsatardi — token kiritilmaganligi
// yashirilib qolardi.
//
// MAXFIYLIK: xato matnida bot tokeni bo'lmasligi kerak — apiURL tokenni
// o'z ichiga olgani uchun har qanday transport xatosi to'g'ridan-to'g'ri
// qaytarilmaydi (token'ni almashtiramiz).
func sendTelegram(text string) error {
	cfg := getTGConfig()
	switch {
	case !cfg.Enabled:
		return fmt.Errorf("bildirishnomalar o'chirilgan (yoqilgan tugmasini bosing)")
	case cfg.Token == "":
		return fmt.Errorf("bot tokeni kiritilmagan — @BotFather'dan oling va 'Saqlash' tugmasini bosing")
	case cfg.ChatID == "":
		return fmt.Errorf("chat ID kiritilmagan")
	}

	apiURL := fmt.Sprintf("%s/bot%s/sendMessage", tgAPIBase, cfg.Token)
	payload := map[string]string{
		"chat_id":    cfg.ChatID,
		"text":       text,
		"parse_mode": "HTML",
	}
	body, _ := json.Marshal(payload)

	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Post(apiURL, "application/json", bytes.NewReader(body))
	if err != nil {
		// Transport xatosi (DNS, taym-aut, TLS). Ko'pincha "internet yo'q"
		// yoki api.telegram.org bloklangan degani.
		return fmt.Errorf("api.telegram.org ga bo'linmadi: %s", redactToken(err.Error(), cfg.Token))
	}
	defer resp.Body.Close()

	// Javobni o'qiymiz: Telegram xatoni ham 200 emas, ham 400 kod bilan
	// qaytaradi, lekin har doim JSON tanasida "description" beradi.
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	var tr struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
		ErrorCode   int    `json:"error_code"`
	}
	_ = json.Unmarshal(raw, &tr)

	if !tr.OK {
		msg := tr.Description
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		// Eng ko'p uchraydigan ikki holatni tushuntiramiz
		switch {
		case strings.Contains(msg, "Unauthorized") || tr.ErrorCode == 401:
			return fmt.Errorf("bot tokeni noto'g'ri yoki bekor qilingan")
		case strings.Contains(msg, "chat not found"):
			return fmt.Errorf("chat topilmadi — ID to'g'riligini tekshiring va botga bir marta /start yuboring")
		case strings.Contains(msg, "bot was blocked"):
			return fmt.Errorf("bot siz tomoningizdan bloklangan")
		}
		return fmt.Errorf("%s", redactToken(msg, cfg.Token))
	}
	return nil
}

// redactToken — xato matnida token qolib ketmasligi kafolatlanadi
func redactToken(s, token string) string {
	if token != "" {
		s = strings.ReplaceAll(s, token, "••••")
	}
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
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

// tgEscape — Telegram parse_mode=HTML uchun matnni himoyalaydi.
//
// Bu muhim: fayl nomi va login foydalanuvchi nazorati ostida. "hisobot<b>.pdf"
// yoki "a > b.xlsx" kabi nom xabar formatini buzadi, "<script>" kabi nom esa
// HTML injeksiyasiga yo'l qo'yadi (Telegram matnni teg sifatida o'qiydi).
func tgEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// tgFileLabel — bir yoki bir nechta fayl nomi uchun ixchama yozuv
func tgFileLabel(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return tgEscape(names[0])
	default:
		return fmt.Sprintf("%s (+%d)", tgEscape(names[0]), len(names)-1)
	}
}

func notifyUpload(username, fileName, shareURL string, expiresAt *time.Time) {
	notifyUploadMulti(username, []string{fileName}, shareURL, expiresAt)
}

// notifyUploadMulti — bir share'ga bir nechta fayl yuklanganda bitta xabar
// (eski xatti-harakat: har faylga alohida xabar — spam bo'lardi)
func notifyUploadMulti(username string, fileNames []string, shareURL string, expiresAt *time.Time) {
	// MAXFIYLIK: username fayl nomi foydalanuvchi nazoratida — escape shart
	user := tgEscape(username)
	files := tgFileLabel(fileNames)
	link := tgEscape(shareURL)

	var msg string
	switch tgLang() {
	case "ru":
		msg = fmt.Sprintf("📁 <b>Загружен новый файл</b>\n\n👤 Кто: %s\n📄 Файл: %s\n🔗 Ссылка: %s", user, files, link)
		if expiresAt != nil {
			msg += fmt.Sprintf("\n⏰ Срок: %s", expiresAt.Format("2006-01-02 15:04"))
		}
	case "en":
		msg = fmt.Sprintf("📁 <b>New file uploaded</b>\n\n👤 Who: %s\n📄 File: %s\n🔗 Link: %s", user, files, link)
		if expiresAt != nil {
			msg += fmt.Sprintf("\n⏰ Expiry: %s", expiresAt.Format("2006-01-02 15:04"))
		}
	default:
		msg = fmt.Sprintf("📁 <b>Yangi fayl yuklandi</b>\n\n👤 Kim: %s\n📄 Fayl: %s\n🔗 Havola: %s", user, files, link)
		if expiresAt != nil {
			msg += fmt.Sprintf("\n⏰ Muddat: %s", expiresAt.Format("2006-01-02 15:04"))
		}
	}
	if err := sendTelegram(msg); err != nil {
		log.Printf("TG xato (upload): %v", err)
	}
}

func notifyExpiring(token, fileName, shareURL string, hoursLeft int) {
	f, link := tgEscape(fileName), tgEscape(shareURL)
	var msg string
	switch tgLang() {
	case "ru":
		msg = fmt.Sprintf("⚠️ <b>Срок ссылки скоро истечёт!</b>\n\n📄 Файл: %s\n⏰ Осталось: %d ч.\n🔗 %s", f, hoursLeft, link)
	case "en":
		msg = fmt.Sprintf("⚠️ <b>Link expiry approaching!</b>\n\n📄 File: %s\n⏰ Remaining: %d h\n🔗 %s", f, hoursLeft, link)
	default:
		msg = fmt.Sprintf("⚠️ <b>Havola muddati yaqinlashmoqda!</b>\n\n📄 Fayl: %s\n⏰ Qoldi: %d soat\n🔗 %s", f, hoursLeft, link)
	}
	if err := sendTelegram(msg); err != nil {
		log.Printf("TG xato (expiring): %v", err)
	}
}

func notifyExpired(token, fileName string) {
	f := tgEscape(fileName)
	var msg string
	switch tgLang() {
	case "ru":
		msg = fmt.Sprintf("🚫 <b>Срок ссылки истёк</b>\n\n📄 Файл: %s\n🔗 /s/%s", f, tgEscape(token))
	case "en":
		msg = fmt.Sprintf("🚫 <b>Link expired</b>\n\n📄 File: %s\n🔗 /s/%s", f, tgEscape(token))
	default:
		msg = fmt.Sprintf("🚫 <b>Havola muddati tugadi</b>\n\n📄 Fayl: %s\n🔗 /s/%s", f, tgEscape(token))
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

// notifyExpiredShares — muddati tugagan sharelarni O'CHIRISHDAN OLDIN
// xabar qiladi. DeleteExpired chaqiruvida fayllar DB'dan ketadi va nomni
// keyin aniqlab bo'lmaydi — shuning uchun avval o'qiladi.
//
// Bu funksiya avval UMUMAN CHAQIRILMASDI: notifyExpired ta'riflangan, lekin
// bog'lanmagan edi ("o'lik kod").
func notifyExpiredShares() {
	cfg := getTGConfig()
	if !cfg.Enabled || cfg.Token == "" || cfg.ChatID == "" {
		return
	}
	// Bir share uchun bitta xabar. Aks holda o'chirish amalga oshmay qolgan
	// share soatiga bir marta qayta-qayta xabar qilardi.
	for _, s := range db.GetExpiredShares(20) {
		key := fmt.Sprintf("tg_expired_notified_%d", s.ID)
		if db.GetSetting(key) != "" {
			continue
		}
		name := tgFileLabel(s.Files)
		if name == "" {
			name = "—"
		}
		notifyExpired(s.Token, name)
		db.SetSetting(key, "1")
	}
}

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
	apiURL := fmt.Sprintf("%s/bot%s/sendMessage", tgAPIBase, cfg.Token)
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
		// Eski kod har qanday muvaffaqiyatsizlikni "json_error" ("Ошибка
		// JSON") deb qaytardi — haqiqiy sabab (token kiritilmagan, internet
		// yo'q, chat topilmadi) yashirilib qolardi.
		if err := notifyTest(); err != nil {
			db.AddAudit("admin", "telegram_test_failed", err.Error(), clientIP(r))
			jsonErr(w, 400, err.Error())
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

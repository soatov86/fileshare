package main

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"net/http"
	"time"

	"github.com/pquerna/otp/totp"
	qrcode "github.com/skip2/go-qrcode"
)

// generateTotpSecret — yangi TOTP secret (base32, 20 bayt = 160 bit)
func generateTotpSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// totpValidate — TOTP kodini tekshirish (30 soniya oyna, ±1 drift)
func totpValidate(secret, code string) bool {
	return totp.Validate(code, secret)
}

// totpQRCodePNG — QR kodni PNG sifatida yaratish (otoptik URI)
func totpQRCodePNG(username, secret string) ([]byte, error) {
	uri := fmt.Sprintf("otpauth://totp/FileShare:%s?secret=%s&issuer=FileShare&period=30&digits=6&algorithm=SHA1",
		username, secret)
	png, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		return nil, err
	}
	return png, nil
}

// ---------- 2FA handlerlar ----------

// handle2FASetup — secret yaratish + QR kod (PNG) qaytarish
func handle2FASetup(w http.ResponseWriter, r *http.Request) {
	u := requireAdmin(w, r)
	if u == nil {
		return
	}
	secret, err := generateTotpSecret()
	if err != nil {
		jsonErrI18n(w, r, 500, "json_error")
		return
	}
	// Secret'ni vaqtincha saqlash (enable qilguncha)
	if err := db.SetUserTotpSecret(u.Username, secret); err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	png, err := totpQRCodePNG(u.Username, secret)
	if err != nil {
		jsonErrI18n(w, r, 500, "json_error")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(png)
}

// handle2FAEnable — kodni tekshirib, 2FA ni yoqish
func handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	u := requireAdmin(w, r)
	if u == nil {
		return
	}
	if r.Method != "POST" {
		jsonErrI18n(w, r, 405, "method_not_allowed")
		return
	}
	code := r.FormValue("code")
	if u.TotpSecret == "" {
		jsonErrI18n(w, r, 400, "2fa_not_setup")
		return
	}
	if !totpValidate(u.TotpSecret, code) {
		db.AddAudit(u.Username, "2fa_enable_failed", "kod noto'g'ri", clientIP(r))
		jsonErrI18n(w, r, 400, "2fa_bad_code")
		return
	}
	if err := db.EnableUserTotp(u.Username); err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	db.AddAudit(u.Username, "2fa_enable", "", clientIP(r))
	jsonOut(w, map[string]bool{"ok": true})
}

// handle2FADisable — 2FA ni o'chirish (parol + TOTP kod talab qilinadi)
func handle2FADisable(w http.ResponseWriter, r *http.Request) {
	u := requireAdmin(w, r)
	if u == nil {
		return
	}
	if r.Method != "POST" {
		jsonErrI18n(w, r, 405, "method_not_allowed")
		return
	}
	code := r.FormValue("code")
	if !u.TotpEnabled || !totpValidate(u.TotpSecret, code) {
		jsonErrI18n(w, r, 400, "2fa_bad_code")
		return
	}
	if err := db.DisableUserTotp(u.Username); err != nil {
		jsonErrI18n(w, r, 500, "db_error")
		return
	}
	db.AddAudit(u.Username, "2fa_disable", "", clientIP(r))
	jsonOut(w, map[string]bool{"ok": true})
}

// handle2FAStatus — 2FA holati
func handle2FAStatus(w http.ResponseWriter, r *http.Request) {
	u := requireAdmin(w, r)
	if u == nil {
		return
	}
	jsonOut(w, map[string]interface{}{"enabled": u.TotpEnabled})
}

// handle2FASecret — joriy secret matni (qo'lda kiritish uchun, faqat setup bosqichida)
func handle2FASecret(w http.ResponseWriter, r *http.Request) {
	u := requireAdmin(w, r)
	if u == nil {
		return
	}
	if u.TotpEnabled {
		jsonErrI18n(w, r, 403, "2fa_not_setup")
		return
	}
	jsonOut(w, map[string]string{"secret": u.TotpSecret})
}

// verifyTotpForLogin — login oqimida 2FA tekshiruvi
func verifyTotpForLogin(username, code string) bool {
	u, err := db.GetUser(username)
	if err != nil || !u.TotpEnabled || u.TotpSecret == "" {
		return false
	}
	return totpValidate(u.TotpSecret, code)
}

// totpPeriodRemaining — joriy kod qancha vaqt yashashi (QR sahifasi uchun)
func totpPeriodRemaining() int {
	return 30 - int(time.Now().Unix())%30
}

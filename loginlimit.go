package main

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// Login cheklash — parol taxmin qilish (brute-force)dan himoya
// Qoidalar: 5 ta noto'g'ri urinish → 15 daqiqa blok (IP + login bo'yicha)

const (
	loginMaxAttempts   = 5
	loginBlockDuration = 15 * time.Minute
)

type loginAttempt struct {
	count    int
	blockedT time.Time // blok tugash vaqti
}

var (
	loginMu       sync.Mutex
	loginAttempts = map[string]*loginAttempt{}
)

func attemptKey(ip, username string) string {
	return ip + "|" + strings.ToLower(username)
}

// isLoginBlocked — bloklanganmi va qancha qoldi
func isLoginBlocked(ip, username string) (bool, time.Duration) {
	loginMu.Lock()
	defer loginMu.Unlock()
	key := attemptKey(ip, username)
	a, ok := loginAttempts[key]
	if !ok || a.count < loginMaxAttempts {
		return false, 0
	}
	if time.Now().After(a.blockedT) {
		// Blok tugagan — tozalash
		delete(loginAttempts, key)
		return false, 0
	}
	return true, time.Until(a.blockedT)
}

// recordFailedLogin — noto'g'ri urinishni qayd etish
func recordFailedLogin(ip, username string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	key := attemptKey(ip, username)
	a, ok := loginAttempts[key]
	if !ok {
		a = &loginAttempt{}
		loginAttempts[key] = a
	}
	a.count++
	if a.count >= loginMaxAttempts {
		a.blockedT = time.Now().Add(loginBlockDuration)
		log.Printf("🔒 Login bloklandi: %s (IP: %s) — %d ta urinish", username, ip, a.count)
		db.AddAudit("system", "login_blocked", fmt.Sprintf("user=%s ip=%s", username, ip), ip)
	}
}

// clearLoginAttempts — muvaffaqiyatli kirishdan keyin tozalash
func clearLoginAttempts(ip, username string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	delete(loginAttempts, attemptKey(ip, username))
}

// formatRemaining — qolgan vaqtni o'qishga qulay qilish
func formatRemaining(d time.Duration) string {
	if d <= 0 {
		return "0 daqiqa"
	}
	m := int(d.Minutes()) + 1
	if m >= 60 {
		h := m / 60
		if rem := m % 60; rem > 0 {
			return fmt.Sprintf("%d soat %d daqiqa", h, rem)
		}
		return fmt.Sprintf("%d soat", h)
	}
	return fmt.Sprintf("%d daqiqa", m)
}

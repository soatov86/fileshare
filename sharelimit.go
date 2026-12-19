package main

// Share parolini taxmin qilishdan (brute-force) himoya.
//
// Nega alohida: /api/verify — parolni tekshiradigan ochiq endpoint. Unda
// hech qanday limit yo'q edi, faqat global so'rov limiti ishlar edi.
// Havolani olgan har qanday kishi 4 belgili raqamli parolni bir necha
// daqiqada topishi mumkin edi. Limit shuningdek bcrypt'tan keladigan
// CPU DoS'dan ham himoya qiladi (har tekshiruv ~50-100 ms).
//
// Ikkita o'lchov:
//   - IP + token: bitta manzil bitta havolaga ko'p urina olmaydi
//   - token:      bitta havolaga JAMI urinishlar (tarqoq IP'li hujumda ham
//                 hisob yo'qolmasin)

import (
	"log"
	"sync"
	"time"
)

const (
	sharePwMaxPerIP    = 8                // bitta IP — bitta havolaga
	sharePwMaxPerToken = 25               // bitta havolaga jami
	sharePwBlockWindow = 15 * time.Minute // blok davomiyligi
	sharePwEntryTTL    = time.Hour        // yozuv xotirada qancha turadi
)

type sharePwEntry struct {
	count    int
	blockedT time.Time
	lastSeen time.Time
}

var (
	sharePwMu    sync.Mutex
	sharePwByIP  = map[string]*sharePwEntry{}
	sharePwByTkn = map[string]*sharePwEntry{}
	sharePwSwept time.Time
)

// sharePwBlocked — berilgan hisoblagich blokdami. Blok muddati o'tgan
// bo'lsa yozuv o'chiriladi va false qaytadi.
func sharePwBlocked(m map[string]*sharePwEntry, key string, limit int, now time.Time) bool {
	e, ok := m[key]
	if !ok {
		return false
	}
	if e.count < limit {
		return false
	}
	if now.Before(e.blockedT) {
		return true
	}
	delete(m, key) // blok tugagan
	return false
}

// sharePasswordAttempt — urinishga ruxsat beriladimi (parolni hali
// tekshirmaydi).
func sharePasswordAttempt(token, ip string) bool {
	sharePwMu.Lock()
	defer sharePwMu.Unlock()

	now := time.Now()
	sharePwSweepLocked(now)
	if sharePwBlocked(sharePwByIP, ip, sharePwMaxPerIP, now) {
		return false
	}
	if sharePwBlocked(sharePwByTkn, token, sharePwMaxPerToken, now) {
		return false
	}
	return true
}

// sharePasswordFail — noto'g'ri parolni qayd etadi.
func sharePasswordFail(token, ip string) {
	sharePwMu.Lock()
	defer sharePwMu.Unlock()

	now := time.Now()
	bump := func(m map[string]*sharePwEntry, key string, limit int) bool {
		e, ok := m[key]
		if !ok {
			e = &sharePwEntry{}
			m[key] = e
		}
		e.count++
		e.lastSeen = now
		if e.count >= limit {
			e.blockedT = now.Add(sharePwBlockWindow)
			return true
		}
		return false
	}
	blocked := bump(sharePwByIP, ip, sharePwMaxPerIP)
	blocked = bump(sharePwByTkn, token, sharePwMaxPerToken) || blocked

	if blocked {
		log.Printf("🔒 Share paroli bloklandi (token=%s…, IP=%s)", safeTokenPrefix(token), ip)
		db.AddAudit("system", "share_password_blocked", "token="+safeTokenPrefix(token), ip)
	}
}

// clearSharePasswordAttempts — muvaffaqiyatli kirishdan keyin tozalash.
func clearSharePasswordAttempts(token, ip string) {
	sharePwMu.Lock()
	defer sharePwMu.Unlock()
	delete(sharePwByIP, ip)
	delete(sharePwByTkn, token)
}

// sharePwSweepLocked — eskirgan yozuvlarni tozalaydi (sharePwMu ushlab
// turilganda chaqiriladi).
//
// Bu muhim: hisoblagichlar umuman tozalanmasa, xotira har urinish bilan
// o'sib borardi va uzoq vaqtda protsess OOM bo'lardi.
func sharePwSweepLocked(now time.Time) {
	if now.Sub(sharePwSwept) < time.Minute {
		return
	}
	sharePwSwept = now
	for _, m := range []map[string]*sharePwEntry{sharePwByIP, sharePwByTkn} {
		for k, e := range m {
			if now.Sub(e.lastSeen) > sharePwEntryTTL {
				delete(m, k)
			}
		}
	}
}

// safeTokenPrefix — jurnal va audit uchun tokenning bir qismi.
// To'liq token amalda HAVOLA hisoblanadi: uni log'ga yozish — havolani
// ochish bilan bir xil ma'noga ega, shuning uchun to'liq ko'rsatilmaydi.
func safeTokenPrefix(t string) string {
	if len(t) <= 8 {
		return "••••"
	}
	return t[:8] + "…"
}

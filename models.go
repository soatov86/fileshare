package main

import "time"

type UserRecord struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	IsAdmin      bool      `json:"is_admin"`
	FullName     string    `json:"full_name"`
	Phone        string    `json:"phone"`
	Department   string    `json:"department"`
	Position     string    `json:"position"`
	TotpSecret   string    `json:"-"`
	TotpEnabled  bool      `json:"totp_enabled"`
	CreatedAt    time.Time `json:"created_at"`
	// AuthSource — foydalanuvchi qayerdan kirishi: "local" (shu tizimdagi
	// parol) yoki "ldap" (AD). Panelda parolni almashtirishda ogohlantirish
	// uchun kerak: LDAP foydalanuvchisi uchun bu parol faqat AD javob
	// bermaganda ishlatiladigan zaxira hisoblanadi.
	AuthSource string `json:"auth_source"`
	// HasLocalPassword — parol o'rnatilganmi (LDAP orqali yaratilgan
	// akkauntlarda tasodifiy qiymat, ya'ni amaliyotda kirib bo'lmaydi).
	HasLocalPassword bool `json:"has_local_password"`
}

type ShareRecord struct {
	ID            int64      `json:"id"`
	Token         string     `json:"token"`
	UserID        int64      `json:"user_id"`
	HasPassword   bool       `json:"has_password"`
	PasswordHash  string     `json:"-"`
	ExpiresAt     *time.Time `json:"expires_at"`
	MaxDownloads  int        `json:"max_downloads"`
	DownloadCount int        `json:"download_count"`
	CreatedAt     time.Time  `json:"created_at"`
}

type FileRecord struct {
	ID           int64     `json:"id"`
	ShareID      int64     `json:"share_id"`
	OriginalName string    `json:"original_name"`
	Size         int64     `json:"size"`
	MimeType     string    `json:"mime_type"`
	StorageName  string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	Description  string    `json:"description"`
	Version      int       `json:"version"`
	ParentID     int64     `json:"parent_id"`
	FolderID     int64     `json:"folder_id"`
}

type DownloadLog struct {
	ID           int64     `json:"id"`
	ShareID      int64     `json:"share_id"`
	FileID       int64     `json:"file_id"`
	IP           string    `json:"ip"`
	UserAgent    string    `json:"user_agent"`
	DownloadedAt time.Time `json:"downloaded_at"`
}

type DailyStat struct {
	Date      string `json:"date"`
	Count     int64  `json:"count"`
	Size      int64  `json:"size"`
	Downloads int64  `json:"downloads"`
}

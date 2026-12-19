package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// ---------- Shifrlash (LDAP parol uchun) ----------

// getEncryptionKey — DB papkasidan yoki env'dan kalit oladi
func getEncryptionKey() []byte {
	// 1. Env o'zgaruvchisi (ustuvorlik)
	if k := os.Getenv("FILESHARE_ENC_KEY"); k != "" {
		b, err := hex.DecodeString(k)
		if err == nil && len(b) == 32 {
			return b
		}
	}
	// 2. DB fayli yotgan papkadagi .enc_key fayli.
	//    Avval yo'li nisbiy edi ("fileshare.db.enc_key") — xizmat boshqa
	//    papkadan ishga tushsa kalit topilmay, YANGI kalit yaratilardi va
	//    shifrlangan LDAP paroli/TOTP secret'i ochib bo'lmay qolardi.
	keyPath := "fileshare.db.enc_key"
	if dbPath := os.Getenv("DB_PATH"); dbPath != "" {
		keyPath = dbPath + ".enc_key"
	}
	if data, err := os.ReadFile(keyPath); err == nil {
		b, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err == nil && len(b) == 32 {
			return b
		}
		// Fayl bor lekin buzilgan/ noto'g'ri uzunlikda — ESKI qiymatni
		// yozib yubormaslik uchun ogohlantiramiz (yangi kalit eski
		// shifrlangan ma'lumotni ocholmaydi).
		log.Printf("⚠ %s o'qildi, ammo kalit yaroqsiz (%d bayt kutilgan 32) — yangi kalit yaratiladi, eski shifrlangan qiymatlar ochilmaydi", keyPath, len(b))
	} else if !os.IsNotExist(err) {
		log.Printf("⚠ %s o'qib bo'lmadi: %v", keyPath, err)
	}
	// 3. Yangi kalit yaratish va saqlash
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Printf("⚠ Shifrlash kaliti yaratib bo'lmadi: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(b)), 0600); err != nil {
		log.Printf("⚠ Shifrlash kaliti %s ga saqlanmadi: %v — kalit faqat xotirada, restart'dan keyin shifrlangan qiymatlar yo'qoladi", keyPath, err)
	}
	return b
}

// encryptString — matnni AES-GCM bilan shifrlash
func encryptString(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key := getEncryptionKey()
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return "enc:" + hex.EncodeToString(ciphertext), nil
}

// decryptString — shifrlangan matnni ochish
func decryptString(encrypted string) (string, error) {
	if encrypted == "" {
		return "", nil
	}
	// Agar "enc:" prefiksi bo'lmasa — eski ochiq matn (fallback)
	if len(encrypted) < 4 || encrypted[:4] != "enc:" {
		return encrypted, nil
	}
	data, err := hex.DecodeString(encrypted[4:])
	if err != nil {
		return "", err
	}
	key := getEncryptionKey()
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("shifrlangan matn juda qisqa")
	}
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

type DB struct {
	conn *sql.DB
}

func NewDB(path string) (*DB, error) {
	conn, err := sql.Open("sqlite", path+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, err
	}

	schema := `
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		is_admin BOOLEAN DEFAULT 0,
		full_name TEXT DEFAULT '',
		phone TEXT DEFAULT '',
		department TEXT DEFAULT '',
		position TEXT DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS shares (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token TEXT UNIQUE NOT NULL,
		user_id INTEGER,
		password_hash TEXT DEFAULT '',
		expires_at DATETIME,
		max_downloads INTEGER DEFAULT 0,
		download_count INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(user_id) REFERENCES users(id)
	);
	CREATE TABLE IF NOT EXISTS files (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		share_id INTEGER NOT NULL,
		original_name TEXT NOT NULL,
		size INTEGER NOT NULL,
		mime_type TEXT DEFAULT '',
		storage_name TEXT NOT NULL,
		description TEXT DEFAULT '',
		version INTEGER DEFAULT 1,
		parent_id INTEGER DEFAULT 0,
		folder_id INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(share_id) REFERENCES shares(id)
	);
	CREATE TABLE IF NOT EXISTS download_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		share_id INTEGER NOT NULL,
		file_id INTEGER,
		ip TEXT DEFAULT '',
		user_agent TEXT DEFAULT '',
		downloaded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(share_id) REFERENCES shares(id)
	);
	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_shares_token ON shares(token);
	CREATE INDEX IF NOT EXISTS idx_files_share ON files(share_id);
	CREATE INDEX IF NOT EXISTS idx_logs_share ON download_logs(share_id);
	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT DEFAULT '',
		action TEXT NOT NULL,
		detail TEXT DEFAULT '',
		ip TEXT DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS folders (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		name TEXT NOT NULL,
		color TEXT DEFAULT '#6366f1',
		parent_id INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(user_id) REFERENCES users(id)
	);
	CREATE TABLE IF NOT EXISTS ip_allowlist (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ip TEXT UNIQUE NOT NULL,
		comment TEXT DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS sessions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL,
		token TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(username, token)
	);
	CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username);
	`
	if _, err := conn.Exec(schema); err != nil {
		return nil, err
	}

	// Migratsiya: folders jadvaliga parent_id ustuni (mavjud DB uchun)
	var colCount int
	conn.QueryRow("SELECT COUNT(*) FROM pragma_table_info('folders') WHERE name='parent_id'").Scan(&colCount)
	if colCount == 0 {
		conn.Exec("ALTER TABLE folders ADD COLUMN parent_id INTEGER DEFAULT 0")
	}

	// Migratsiya: users jadvaliga LDAP atributlari (mavjud DB uchun)
	conn.QueryRow("SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='full_name'").Scan(&colCount)
	if colCount == 0 {
		conn.Exec("ALTER TABLE users ADD COLUMN full_name TEXT DEFAULT ''")
		conn.Exec("ALTER TABLE users ADD COLUMN phone TEXT DEFAULT ''")
		conn.Exec("ALTER TABLE users ADD COLUMN department TEXT DEFAULT ''")
		conn.Exec("ALTER TABLE users ADD COLUMN position TEXT DEFAULT ''")
	}

	// Migratsiya: users jadvaliga 2FA ustunlari
	conn.QueryRow("SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='totp_secret'").Scan(&colCount)
	if colCount == 0 {
		conn.Exec("ALTER TABLE users ADD COLUMN totp_secret TEXT DEFAULT ''")
		conn.Exec("ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0")
	}

	// Migratsiya: parol manbai va holati. Admin panelda "parolni almashtirish"
	// funksiyasi uchun kerak:
	//   auth_source  — foydalanuvchi oxirgi marta qayerdan kirgan (local|ldap);
	//                  LDAP foydalanuvchisi uchun bu yerdagi parol faqat AD
	//                  javob bermaganda ishlatiladigan ZAXIRA hisoblanadi,
	//                  shuning uchun panelda ogohlantirish ko'rsatiladi.
	//   password_set — parol amalda o'rnatilganmi. LDAP orqali birinchi
	//                  kirishda akkaunt tasodifiy parol bilan yaratiladi, ya'ni
	//                  lokal parol yo'q — 0 holatida "Parol o'rnatilmagan".
	// Mavjud yozuvlar: LDAP atributlari (full_name) to'ldirilgan foydalanuvchi
	// LDAP orqali kirgan deb hisoblanadi.
	conn.QueryRow("SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='auth_source'").Scan(&colCount)
	if colCount == 0 {
		conn.Exec("ALTER TABLE users ADD COLUMN auth_source TEXT DEFAULT 'local'")
		conn.Exec("ALTER TABLE users ADD COLUMN password_set INTEGER DEFAULT 1")
		conn.Exec(`UPDATE users SET auth_source = 'ldap'
		           WHERE COALESCE(full_name,'') <> '' OR COALESCE(department,'') <> ''`)
		// LDAP orqali yaratilgan, paroli o'rnatilmagan akkauntlar
		conn.Exec(`UPDATE users SET password_set = 0 WHERE auth_source = 'ldap'`)
	}

	// Migratsiya: files jadvaliga versiya/papka ustunlari.
	// Bu ustunlar kodda ishlatiladi (InsertFile, GetFile, GetFolderFiles),
	// lekin ular CREATE TABLE'ga keyin qo'shilgan — eski va "yangi" bazalarda
	// bo'lmasligi mumkin, shuning uchun bu yerda kafolatlanadi.
	for _, c := range []struct{ name, ddl string }{
		{"description", "ALTER TABLE files ADD COLUMN description TEXT DEFAULT ''"},
		{"version", "ALTER TABLE files ADD COLUMN version INTEGER DEFAULT 1"},
		{"parent_id", "ALTER TABLE files ADD COLUMN parent_id INTEGER DEFAULT 0"},
		{"folder_id", "ALTER TABLE files ADD COLUMN folder_id INTEGER DEFAULT 0"},
	} {
		conn.QueryRow("SELECT COUNT(*) FROM pragma_table_info('files') WHERE name=?", c.name).Scan(&colCount)
		if colCount == 0 {
			if _, err := conn.Exec(c.ddl); err != nil {
				conn.Close()
				return nil, fmt.Errorf("files migratsiyasi (%s): %w", c.name, err)
			}
		}
	}

	// Migratsiya: audit_logs ustun nomlari. Dastlab user_name/details deb
	// yaratilgan, kod esa username/detail deb yozadi va o'qiydi.
	// Eski nomli ustun topilsa — yangi ustun qo'shib, ma'lumot ko'chiriladi.
	if err := migrateAuditColumns(conn); err != nil {
		conn.Close()
		return nil, err
	}

	// So'rovlar ko'p bo'lgan ustunlarga indekslar
	for _, idx := range []string{
		"CREATE INDEX IF NOT EXISTS idx_shares_user ON shares(user_id)",
		"CREATE INDEX IF NOT EXISTS idx_shares_expires ON shares(expires_at)",
		"CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token)",
		"CREATE INDEX IF NOT EXISTS idx_files_folder ON files(folder_id)",
		"CREATE INDEX IF NOT EXISTS idx_files_parent ON files(parent_id)",
		"CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at)",
	} {
		if _, err := conn.Exec(idx); err != nil {
			log.Printf("[DB] indeks yaratib bo'lmadi: %v", err)
		}
	}

	d := &DB{conn: conn}
	// Eski (Go formatidagi) expires_at yozuvlarini tuzatamiz — aks holda
	// ular muddat bo'yicha solishtiruvlarga tushmay qoladi.
	d.normalizeTimestamps()
	return d, nil
}

// migrateAuditColumns — audit_logs'dagi eski ustun nomlarini (user_name,
// details) kod kutadigan nomlarga (username, detail) o'tkazadi. Ma'lumot
// saqlanadi: eski ustundan yangisiga ko'chiriladi.
func migrateAuditColumns(conn *sql.DB) error {
	has := func(col string) bool {
		var n int
		conn.QueryRow("SELECT COUNT(*) FROM pragma_table_info('audit_logs') WHERE name=?", col).Scan(&n)
		return n > 0
	}
	// Yangi nomlar yo'q bo'lsa — qo'shamiz
	if !has("username") {
		if has("user_name") {
			if _, err := conn.Exec("ALTER TABLE audit_logs ADD COLUMN username TEXT DEFAULT ''"); err != nil {
				return fmt.Errorf("audit_logs.username: %w", err)
			}
			if _, err := conn.Exec("UPDATE audit_logs SET username = user_name WHERE username = '' OR username IS NULL"); err != nil {
				return fmt.Errorf("audit_logs.username ko'chirish: %w", err)
			}
		} else if _, err := conn.Exec("ALTER TABLE audit_logs ADD COLUMN username TEXT DEFAULT ''"); err != nil {
			return fmt.Errorf("audit_logs.username: %w", err)
		}
	}
	if !has("detail") {
		if has("details") {
			if _, err := conn.Exec("ALTER TABLE audit_logs ADD COLUMN detail TEXT DEFAULT ''"); err != nil {
				return fmt.Errorf("audit_logs.detail: %w", err)
			}
			if _, err := conn.Exec("UPDATE audit_logs SET detail = details WHERE detail = '' OR detail IS NULL"); err != nil {
				return fmt.Errorf("audit_logs.detail ko'chirish: %w", err)
			}
		} else if _, err := conn.Exec("ALTER TABLE audit_logs ADD COLUMN detail TEXT DEFAULT ''"); err != nil {
			return fmt.Errorf("audit_logs.detail: %w", err)
		}
	}
	return nil
}

func (db *DB) Close() { db.conn.Close() }

// ---------- Users ----------

func (db *DB) CreateUser(username, password string, isAdmin bool) (int64, error) {
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	res, err := db.conn.Exec("INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)",
		username, string(hash), isAdmin)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// CreateLDAPUser — LDAP (AD) orqali birinchi marta kirgan foydalanuvchi uchun
// lokal yozuv. Parol tasodifiy, ya'ni amaliyotda lokal parol bilan kirib
// bo'lmaydi: password_set = 0. auth_source = 'ldap'.
func (db *DB) CreateLDAPUser(username string) (int64, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(randomToken()+randomToken()), bcrypt.DefaultCost)
	if err != nil {
		return 0, err
	}
	res, err := db.conn.Exec(`INSERT INTO users (username, password_hash, is_admin, auth_source, password_set)
		VALUES (?, ?, 0, 'ldap', 0)`, username, string(hash))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetUserByID — ID bo'yicha foydalanuvchi (TOTP secret o'qilmaydi, xavfsizlik
// uchun; parol almashtirishda faqat username/rol kerak).
func (db *DB) GetUserByID(id int64) (*UserRecord, error) {
	u := &UserRecord{}
	var hash string
	var isAdmin, totpEnabled, passwordSet int
	err := db.conn.QueryRow(`SELECT id, username, password_hash, is_admin,
		COALESCE(full_name,''), COALESCE(phone,''), COALESCE(department,''), COALESCE(position,''),
		'', COALESCE(totp_enabled,0), created_at, COALESCE(auth_source,'local'), COALESCE(password_set,1)
		FROM users WHERE id = ?`, id).
		Scan(&u.ID, &u.Username, &hash, &isAdmin, &u.FullName, &u.Phone, &u.Department, &u.Position,
			&u.TotpSecret, &totpEnabled, &u.CreatedAt, &u.AuthSource, &passwordSet)
	if err != nil {
		return nil, err
	}
	u.IsAdmin = isAdmin == 1
	u.TotpEnabled = totpEnabled == 1
	u.HasLocalPassword = passwordSet == 1
	u.PasswordHash = hash
	return u, nil
}

// SetPassword — foydalanuvchi parolini yangilaydi va password_set=1 qo'yadi.
// Parol bcrypt bilan hashlanadi (CreateUser bilan bir xil).
func (db *DB) SetPassword(userID int64, newPassword string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = db.conn.Exec("UPDATE users SET password_hash = ?, password_set = 1 WHERE id = ?", string(hash), userID)
	return err
}

// MarkAuthSource — oxirgi kirish manbasini yozib borish (local|ldap).
// Bu ma'lumot admin panelda "bu foydalanuvchi AD orqali kiradi, bu yerdagi
// parol faqat zaxira" degan ogohlantirish uchun ishlatiladi.
func (db *DB) MarkAuthSource(username, source string) {
	db.conn.Exec("UPDATE users SET auth_source = ? WHERE username = ?", source, username)
}

// MarkPasswordSet — parol amalda o'rnatilganligini belgilash (ro'yxatdan
// o'tish va parol almashtirishda chaqiriladi).
func (db *DB) MarkPasswordSet(username string) {
	db.conn.Exec("UPDATE users SET password_set = 1 WHERE username = ?", username)
}

func (db *DB) GetUser(username string) (*UserRecord, error) {
	u := &UserRecord{}
	var hash string
	var isAdmin int
	var totpEnabled int
	var createdAt time.Time
	err := db.conn.QueryRow("SELECT id, username, password_hash, is_admin, COALESCE(full_name,''), COALESCE(phone,''), COALESCE(department,''), COALESCE(position,''), COALESCE(totp_secret,''), COALESCE(totp_enabled,0), created_at FROM users WHERE username = ?", username).
		Scan(&u.ID, &u.Username, &hash, &isAdmin, &u.FullName, &u.Phone, &u.Department, &u.Position, &u.TotpSecret, &totpEnabled, &createdAt)
	if err != nil {
		return nil, err
	}
	u.IsAdmin = isAdmin == 1
	u.TotpEnabled = totpEnabled == 1
	u.CreatedAt = createdAt
	// Eski kod bu yerda `bcrypt.CompareHashAndPassword(hash, "")` chaqirardi
	// (natijasi ishlatilmas, "empty password check skipped" izohi bilan).
	// GetUser HAR BIR HTTP so'rovda getSessionUser orqali ishlaydi,
	// bcrypt'ning o'zi esa ataylab sekin (~50-100 ms) — ya'ni oddiy
	// bir necha o'n so'rov server CPU'sini to'ldirar edi. Behuda ish —
	// olib tashlandi.
	u.PasswordHash = hash
	// TOTP secret DB'da shifrlangan; decryptString "enc:" prefiksi bo'lmagan
	// eski (ochiq) yozuvlarni o'zgarishsiz qaytaradi.
	if u.TotpSecret != "" {
		if plain, derr := decryptString(u.TotpSecret); derr == nil {
			u.TotpSecret = plain
		} else {
			log.Printf("[DB] %s uchun TOTP secret ochib bo'lmadi: %v", u.Username, derr)
			u.TotpSecret = ""
		}
	}
	return u, nil
}

// ---------- 2FA (TOTP) ----------

// SetUserTotpSecret — foydalanuvchiga TOTP secret o'rnatish (setup bosqichi).
// Secret DB'da shifrlangan saqlanadi (LDAP bind paroli kabi) — ochiq matn
// holda baza fayliga kirish olgan kishi 2FA'ni qayta tiklay olardi.
func (db *DB) SetUserTotpSecret(username, secret string) error {
	enc, err := encryptString(secret)
	if err != nil {
		return err
	}
	_, err = db.conn.Exec("UPDATE users SET totp_secret = ? WHERE username = ?", enc, username)
	return err
}

// EnableUserTotp — 2FA ni yoqish (kod tekshirilgandan keyin)
func (db *DB) EnableUserTotp(username string) error {
	_, err := db.conn.Exec("UPDATE users SET totp_enabled = 1 WHERE username = ?", username)
	return err
}

// DisableUserTotp — 2FA ni o'chirish
func (db *DB) DisableUserTotp(username string) error {
	_, err := db.conn.Exec("UPDATE users SET totp_enabled = 0, totp_secret = '' WHERE username = ?", username)
	return err
}

// UpdateUserLDAPAttributes — LDAP'dan kelgan atributlarni saqlash
func (db *DB) UpdateUserLDAPAttributes(username, fullName, phone, department, position string) error {
	_, err := db.conn.Exec("UPDATE users SET full_name=?, phone=?, department=?, position=? WHERE username=?",
		fullName, phone, department, position, username)
	return err
}

func (db *DB) CheckPassword(username, password string) (*UserRecord, error) {
	u, err := db.GetUser(username)
	if err != nil {
		return nil, err
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, fmt.Errorf("parol noto'g'ri")
	}
	return u, nil
}

// ---------- Sessions ----------

// GetUserByUsername — username bo'yicha user (eski cookie fallback uchun)
func (db *DB) GetUserByUsername(username string) (*UserRecord, error) {
	return db.GetUser(username)
}

// GetSessionUser — token bo'yicha username topish
// sessionMaxAge — sessiyaning maksimal umri. Cookie ham shu muddatga
// o'rnatilgan (auth.go). Avval bu yerda umr umuman tekshirilmastan token
// qabul qilingan: brauzer cookie'ni 7 kundan keyin yubormasa ham, DB'dagi
// yozuv 30 kun tozalangan, ya'ni o'g'irlangan token 30 kun ishlagan.
const sessionMaxAge = 7 * 24 * time.Hour

func (db *DB) GetSessionUser(token string) (string, bool) {
	var username string
	// Muddat SQL tomonida tekshiriladi: created_at CURRENT_TIMESTAMP bilan
	// yozilgan, demak datetime('now') bilan bir xil shkala (UTC). Go
	// tomonida solishtirish server soat zonasiga bog'liq bo'lib qolardi.
	err := db.conn.QueryRow(
		`SELECT username FROM sessions
		 WHERE token = ? AND created_at >= datetime('now', ?)`,
		token, fmt.Sprintf("-%d days", int(sessionMaxAge.Hours()/24))).
		Scan(&username)
	if err != nil {
		// Eskirgan yozuvni ham o'chiramiz (topilmasa — xato emas)
		db.conn.Exec("DELETE FROM sessions WHERE token = ?", token)
		return "", false
	}
	return username, true
}

// TouchSessionByUsername — eski usul cookie uchun last_seen yangilash
func (db *DB) TouchSessionByUsername(username string) {
	db.conn.Exec("UPDATE sessions SET last_seen = datetime('now') WHERE username = ?", username)
}

// CreateSession — yangi sessiya tokeni yaratadi (login'da chaqiriladi)
func (db *DB) CreateSession(username, token string) error {
	db.conn.Exec(`INSERT INTO sessions (username, token, created_at, last_seen) VALUES (?, ?, datetime('now'), datetime('now'))
		ON CONFLICT(username, token) DO UPDATE SET last_seen = datetime('now')`, username, token)
	return nil
}

// ValidateSession — token yaroqlimi tekshiradi
func (db *DB) ValidateSession(username, token string) bool {
	var count int
	db.conn.QueryRow("SELECT COUNT(*) FROM sessions WHERE username = ? AND token = ?", username, token).Scan(&count)
	return count > 0
}

// DeleteSession — sessiyani bekor qiladi (logout'da chaqiriladi)
func (db *DB) DeleteSession(username, token string) {
	db.conn.Exec("DELETE FROM sessions WHERE username = ? AND token = ?", username, token)
}

// TouchSession — oxirgi faollik vaqtini yangilash
func (db *DB) TouchSession(username, token string) {
	db.conn.Exec("UPDATE sessions SET last_seen = datetime('now') WHERE username = ? AND token = ?", username, token)
}

// RevokeAllSessions — foydalanuvchining barcha sessiyalarini bekor qilish
func (db *DB) RevokeAllSessions(username string) int {
	res, err := db.conn.Exec("DELETE FROM sessions WHERE username = ?", username)
	if err != nil {
		return 0
	}
	n, _ := res.RowsAffected()
	return int(n)
}

// GetOnlineUsers — oxirgi 5 daqiqada faol bo'lgan sessiyalar
func (db *DB) GetOnlineUsers() ([]map[string]interface{}, error) {
	rows, err := db.conn.Query(`SELECT username, COUNT(*) as sessions, MAX(last_seen) as last_seen FROM sessions WHERE last_seen >= datetime('now', '-5 minutes') GROUP BY username ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []map[string]interface{}
	for rows.Next() {
		var username string
		var sessions int
		var lastSeen string
		rows.Scan(&username, &sessions, &lastSeen)
		users = append(users, map[string]interface{}{
			"username": username, "sessions": sessions, "last_seen": lastSeen,
		})
	}
	return users, nil
}

// CleanupOldSessions — 30 kundan eski sessiyalarni o'chirish
func (db *DB) CleanupOldSessions() {
	db.conn.Exec("DELETE FROM sessions WHERE last_seen < datetime('now', '-30 days')")
}

func (db *DB) GetAllUsers() ([]UserRecord, error) {
	// Ro'yxat uchida TOTP secret kerak emas — umuman o'qilmaydi
	// ('' afzallik tanlanadi, Scan tartibi saqlanadi)
	rows, err := db.conn.Query(`SELECT id, username, password_hash, is_admin,
		COALESCE(full_name,''), COALESCE(phone,''), COALESCE(department,''), COALESCE(position,''),
		'', COALESCE(totp_enabled,0), created_at,
		COALESCE(auth_source,'local'), COALESCE(password_set,1)
		FROM users ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []UserRecord
	for rows.Next() {
		u := UserRecord{}
		var hash string
		var isAdmin int
		var totpEnabled int
		var passwordSet int
		err := rows.Scan(&u.ID, &u.Username, &hash, &isAdmin, &u.FullName, &u.Phone, &u.Department, &u.Position, &u.TotpSecret, &totpEnabled, &u.CreatedAt,
			&u.AuthSource, &passwordSet)
		if err != nil {
			continue
		}
		u.IsAdmin = isAdmin == 1
		u.TotpEnabled = totpEnabled == 1
		u.PasswordHash = hash
		u.HasLocalPassword = passwordSet == 1
		users = append(users, u)
	}
	return users, nil
}

func (db *DB) DeleteUser(id int64) error {
	// Sessiyalarni ham o'chirish kerak: aks holda o'chirilgan foydalanuvchining
	// cookie'si (username bo'yicha tekshirilgani uchun) qayta ro'yxatdan
	// o'tgan xuddi shu nomli yangi akkauntga kirib qolishi mumkin.
	var username string
	if err := db.conn.QueryRow("SELECT username FROM users WHERE id = ?", id).Scan(&username); err == nil {
		db.conn.Exec("DELETE FROM sessions WHERE username = ?", username)
	}
	_, err := db.conn.Exec("DELETE FROM users WHERE id = ?", id)
	return err
}

// ---------- Shares ----------

func randomToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// safeExt — fayl kengaytmasini tozalash (path traversal himoyasi).
// Faqat harf/raqam/-/_/, nuqta bilan boshlanadigan, 10 belgidan uzun bo'lmagan ext.
func safeExt(filename string) string {
	ext := filepath.Ext(filename)
	if len(ext) > 10 || len(ext) < 2 {
		return ""
	}
	for _, c := range ext[1:] {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '+') {
			return ""
		}
	}
	return ext
}

func (db *DB) CreateShare(userID int64, password string, expiresAt *time.Time, maxDownloads int) (*ShareRecord, error) {
	token := randomToken()
	var passwordHash string
	if password != "" {
		hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		passwordHash = string(hash)
	}
	// Diqqat: string sifatida yozamiz (sqliteTime) — Go time.Time'ni
	// to'g'ridan-to'g'ri berish SQLite formatiga mos kelmaydigan satr
	// hosil qiladi va datetime() bilan solishtirish ishlamaydi.
	// Batafsil: ExtendShare izohi.
	var expires sql.NullString
	if expiresAt != nil {
		expires = sql.NullString{String: sqliteTime(*expiresAt), Valid: true}
	}
	res, err := db.conn.Exec(`INSERT INTO shares (token, user_id, password_hash, expires_at, max_downloads) VALUES (?, ?, ?, ?, ?)`,
		token, userID, passwordHash, expires, maxDownloads)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &ShareRecord{
		ID: id, Token: token, UserID: userID,
		HasPassword: passwordHash != "", PasswordHash: passwordHash,
		ExpiresAt: expiresAt, MaxDownloads: maxDownloads, CreatedAt: time.Now(),
	}, nil
}

// GetShareByID — ID bo'yicha share (izoh tahririda huquq tekshirish uchun).
func (db *DB) GetShareByID(id int64) (*ShareRecord, error) {
	s := &ShareRecord{}
	var passwordHash string
	var expires sql.NullTime
	err := db.conn.QueryRow(`SELECT id, token, user_id, password_hash, expires_at, max_downloads, download_count, created_at FROM shares WHERE id = ?`, id).
		Scan(&s.ID, &s.Token, &s.UserID, &passwordHash, &expires, &s.MaxDownloads, &s.DownloadCount, &s.CreatedAt)
	if err != nil {
		return nil, err
	}
	s.HasPassword = passwordHash != ""
	s.PasswordHash = passwordHash
	if expires.Valid {
		s.ExpiresAt = &expires.Time
	}
	return s, nil
}

func (db *DB) GetShareByToken(token string) (*ShareRecord, error) {
	s := &ShareRecord{}
	var passwordHash string
	var expires sql.NullTime
	var createdAt time.Time
	err := db.conn.QueryRow(`SELECT id, token, user_id, password_hash, expires_at, max_downloads, download_count, created_at FROM shares WHERE token = ?`, token).
		Scan(&s.ID, &s.Token, &s.UserID, &passwordHash, &expires, &s.MaxDownloads, &s.DownloadCount, &createdAt)
	if err != nil {
		return nil, err
	}
	s.HasPassword = passwordHash != ""
	s.PasswordHash = passwordHash
	if expires.Valid {
		s.ExpiresAt = &expires.Time
	}
	s.CreatedAt = createdAt
	return s, nil
}

func (db *DB) GetSharesByUser(userID int64) ([]ShareRecord, error) {
	rows, err := db.conn.Query(`SELECT id, token, user_id, password_hash, expires_at, max_downloads, download_count, created_at FROM shares WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var shares []ShareRecord
	for rows.Next() {
		s := ShareRecord{}
		var passwordHash string
		var expires sql.NullTime
		err := rows.Scan(&s.ID, &s.Token, &s.UserID, &passwordHash, &expires, &s.MaxDownloads, &s.DownloadCount, &s.CreatedAt)
		if err != nil {
			continue
		}
		s.HasPassword = passwordHash != ""
		if expires.Valid {
			s.ExpiresAt = &expires.Time
		}
		shares = append(shares, s)
	}
	return shares, nil
}

func (db *DB) GetAllShares() ([]ShareRecord, error) {
	rows, err := db.conn.Query(`SELECT id, token, user_id, password_hash, expires_at, max_downloads, download_count, created_at FROM shares ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var shares []ShareRecord
	for rows.Next() {
		s := ShareRecord{}
		var passwordHash string
		var expires sql.NullTime
		err := rows.Scan(&s.ID, &s.Token, &s.UserID, &passwordHash, &expires, &s.MaxDownloads, &s.DownloadCount, &s.CreatedAt)
		if err != nil {
			continue
		}
		s.HasPassword = passwordHash != ""
		if expires.Valid {
			s.ExpiresAt = &expires.Time
		}
		shares = append(shares, s)
	}
	return shares, nil
}

// TryConsumeDownload — yuklab olishni ATOMIK ravishda band qiladi.
// Avval o'qib keyin oshirish (check-then-act) poygaga olib keladi: bir
// vaqtda kelgan so'rovlar bir xil download_count'ni o'qib, limitdan oshib
// ketadi. Bu yerda shart UPDATE ichida tekshiriladi va necha qator
// yangilanganini qaytaramiz.
// true — yuklab olish band qilindi; false — limit tugagan yoki xato.
func (db *DB) TryConsumeDownload(id int64) bool {
	res, err := db.conn.Exec(
		`UPDATE shares SET download_count = download_count + 1
		 WHERE id = ? AND (max_downloads = 0 OR download_count < max_downloads)`, id)
	if err != nil {
		log.Printf("[DB] TryConsumeDownload: %v", err)
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// sqliteTime — vaqtni SQLite'ning o'zi tushunadigan ko'rinishga keltiradi.
//
// JUDA MUHIM. Avval `expires_at` ga Go `time.Time` to'g'ridan-to'g'ri
// berilar edi va haydovchi uni "2026-12-26 02:16:35.870094046 +0000 UTC"
// ko'rinishida yozar edi. SQLite'ning datetime()/date() funksiyalari esa
// "2006-01-02 15:04:05" formatini kutadi va boshqa format uchun NULL
// qaytaradi. Oqibatda:
//
//	ExtendShare:  expires_at = datetime("<Go formati>", '+7 days')  ->  NULL
//
// Ya'ni muddatni uzaytirish har safar havolani UMRBOD (expires_at = NULL)
// qilib qo'yar edi — muddat tugashi, uni tozalash va muddati tugayotgani
// haqidagi ogohlantirish ham shu ustunda ishlaydi, ya'ni bunday havola
// hech qachon o'chirilmas edi. Xato o'zini ko'rsatmasdi: UPDATE muvaffaqiyatli
// deb qaytardi.
const sqliteTimeLayout = "2006-01-02 15:04:05"

func sqliteTime(t time.Time) string {
	return t.UTC().Format(sqliteTimeLayout)
}

// parseDBTime — DB'dagi vaqtni turli formatlarda o'qiydi.
// Eski yozuvlar (Go formati) ham, SQLite formati ham keladi.
func parseDBTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		sqliteTimeLayout,
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02T15:04:05Z07:00",
		"2006-01-02 15:04:05.999999999+00:00",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// normalizeTimestamps — mavjud yozuvlarni SQLite formatiga keltiradi.
//
// Xato tuzatilgunga qadar yaratilgan share'larning `expires_at` maydoni
// Go formatida qolgan: ularni datetime() bilan solishtirib bo'lmaydi va
// ExtendShare ularda ham NULL beradi. Bir marta, ishga tushishda
// tozalanadi.
func (db *DB) normalizeTimestamps() {
	rows, err := db.conn.Query("SELECT id, expires_at FROM shares WHERE expires_at IS NOT NULL")
	if err != nil {
		return
	}
	type row struct {
		id  int64
		raw string
	}
	var bad []row
	for rows.Next() {
		var id int64
		var raw sql.NullString
		if rows.Scan(&id, &raw) != nil {
			continue
		}
		if !raw.Valid {
			continue
		}
		// SQLite formati allaqachon to'g'ri — tegmaymiz
		if _, err := time.Parse(sqliteTimeLayout, raw.String); err == nil {
			continue
		}
		if t, ok := parseDBTime(raw.String); ok {
			bad = append(bad, row{id, sqliteTime(t)})
		}
	}
	rows.Close()

	for _, r := range bad {
		if _, err := db.conn.Exec("UPDATE shares SET expires_at = ? WHERE id = ?", r.raw, r.id); err != nil {
			log.Printf("⚠ expires_at normalizatsiyasi (id=%d) xato: %v", r.id, err)
		}
	}
	if len(bad) > 0 {
		log.Printf("🧹 %d ta share'ning expires_at maydoni SQLite formatiga keltirildi", len(bad))
	}
}

// ExtendShare — havola muddatini days kunga uzaytiradi.
//
// Avval bu SQL tomonida `datetime(...)` orqali hisoblanar edi va yuqoridagi
// format xatosi tufayli expires_at ni NULL ga aylantirar edi. Endi hisob
// Go tomonida bajariladi va natija aniq SQLite formatida yoziladi.
func (db *DB) ExtendShare(id int64, days int) error {
	// Salbiy/noto'g'ri qiymatlar muddatni orqaga surib, havolani darhol
	// yopib qo'ymasligi kerak.
	if days <= 0 {
		days = 7
	}
	if days > 3650 {
		days = 3650
	}

	var raw sql.NullString
	if err := db.conn.QueryRow("SELECT expires_at FROM shares WHERE id = ?", id).Scan(&raw); err != nil {
		return err
	}
	base := time.Now().UTC()
	// Uzaytirish JORIY muddatdan boshlanadi (agar u kelajakda bo'lsa),
	// aks holda hozirgi vaqtdan.
	if raw.Valid {
		if t, ok := parseDBTime(raw.String); ok && t.After(base) {
			base = t
		}
	}
	_, err := db.conn.Exec("UPDATE shares SET expires_at = ? WHERE id = ?", sqliteTime(base.AddDate(0, 0, days)), id)
	return err
}

func (db *DB) DeleteShare(id int64) error {
	// Fayllarni OLIN, lekin DISKDAN KEYIN o'chiramiz.
	//
	// Oldin tartib teskari edi (disk -> DB). Agar jarayon os.Remove'dan keyin,
	// DELETE'dan oldin uzilsa (restart, panic), diskda fayl qolmas, DB'da esa
	// yozuv qolardi — panelda ko'rinadigan, lekin 404 beradigan "yetim yozuv".
	// Hozirgi tartibda uzilish bo'lsa diskda ortiqcha FAYL qoladi, uni esa
	// CleanupOrphanFiles soatiga bir marta tozalaydi (ya'ni o'z-o'zidan tuzaladi).
	rows, err := db.conn.Query("SELECT storage_name FROM files WHERE share_id = ?", id)
	if err != nil {
		return err
	}
	storageNames := make([]string, 0, 4)
	for rows.Next() {
		var sn string
		if err := rows.Scan(&sn); err == nil && sn != "" {
			storageNames = append(storageNames, sn)
		}
	}
	rows.Close()

	if _, err := db.conn.Exec("DELETE FROM download_logs WHERE share_id = ?", id); err != nil {
		return err
	}
	if _, err := db.conn.Exec("DELETE FROM files WHERE share_id = ?", id); err != nil {
		return err
	}
	if _, err := db.conn.Exec("DELETE FROM shares WHERE id = ?", id); err != nil {
		return err
	}
	// Telegram xabar kalitlari ham o'chiriladi — aks holda settings jadvali
	// har o'chirilgan share hisobiga o'sib borardi
	db.ClearShareNotifyFlags(id)

	for _, sn := range storageNames {
		if err := os.Remove(cfg.DataDir + "/" + sn); err != nil && !os.IsNotExist(err) {
			// DB tozalangan, fayl qoldi — keyingi CleanupOrphanFiles oladi
			log.Printf("⚠ Fayl o'chirilmadi %s: %v", sn, err)
		}
	}
	return nil
}

// DeleteOrphanRows — DB'da bor, diskda yo'q fayl yozuvlarini tozalash.
// dryRun=true bo'lsa faqat sanaydi, o'chirmaydi. Ichida bitta ham tirik fayli
// qolmagan share'lar ham o'chiriladi (aks holda panelda bo'sh havola turadi).
// Qaytaradi: (o'chirilgan/qoplanadigan fayl yozuvlari, share'lar, umumiy hajm)
func (db *DB) DeleteOrphanRows(dryRun bool) (files, shares int, bytes int64, err error) {
	const gracePeriod = 24 * time.Hour

	rows, err := db.conn.Query(
		"SELECT id, share_id, storage_name, size, created_at FROM files")
	if err != nil {
		return 0, 0, 0, err
	}
	type orphan struct {
		id   int64
		sid  int64
		size int64
	}
	var orphans []orphan
	var skippedYoung int
	alive := 0
	aliveByShare := map[int64]int{}
	for rows.Next() {
		var id, sid, size int64
		var sn, createdAt string
		if err := rows.Scan(&id, &sid, &sn, &size, &createdAt); err != nil {
			continue
		}
		_, statErr := os.Stat(cfg.DataDir + "/" + sn)
		if sn != "" && statErr == nil {
			alive++
			aliveByShare[sid]++
			continue
		}
		// Endigina yuklangan fayl hali diskka yetib bormagan bo'lishi mumkin —
		// unga tegmaymiz, keyingi sikl ko'radi.
		if t, perr := time.Parse("2006-01-02 15:04:05", createdAt); perr == nil &&
			time.Since(t) < gracePeriod {
			skippedYoung++
			continue
		}
		orphans = append(orphans, orphan{id, sid, size})
	}
	rows.Close()

	if len(orphans) == 0 {
		return 0, 0, 0, nil
	}

	// HIMOYA: agar deyarli hamma yozuv "yetim" ko'rinsa va diskda hammasi
	// yo'qqa chiqsa — bu odatda DATA_DIR mount bo'lmagani yoki noto'g'ri
	// yo'l, ma'lumot yo'qolishi emas. Bunday holda o'chirmaymiz.
	if !dryRun && alive == 0 && len(orphans) > 5 {
		return 0, 0, 0, fmt.Errorf(
			"%d ta yozuvning hech biri diskda topilmadi (diskda 0 fayl) — "+
				"DATA_DIR noto'g'ri yoki mount bo'lmagan bo'lishi mumkin, o'chirish BEKOR QILINDI",
			len(orphans))
	}

	// Faqat o'sha share'larni olamizki, ularda umuman tirik fayl qolmagan
	deadShareSet := map[int64]bool{}
	for _, o := range orphans {
		if aliveByShare[o.sid] == 0 {
			deadShareSet[o.sid] = true
		}
	}

	if dryRun {
		for _, o := range orphans {
			bytes += o.size
		}
		return len(orphans), len(deadShareSet), bytes, nil
	}
	if skippedYoung > 0 {
		log.Printf("ℹ %d ta yaqinda yaratilgan yozuvga tegilmadi (24 soatlik grace)", skippedYoung)
	}

	// Bitma-bit: fayllar, keyin ularning share'lari
	ids := make([]interface{}, 0, len(orphans))
	for _, o := range orphans {
		ids = append(ids, o.id)
		bytes += o.size
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := append([]interface{}{}, ids...)
	res, err := db.conn.Exec("DELETE FROM files WHERE id IN ("+placeholders+")", args...)
	if err != nil {
		return 0, 0, 0, err
	}
	files64, _ := res.RowsAffected()
	files = int(files64)

	for sid := range deadShareSet {
		db.conn.Exec("DELETE FROM download_logs WHERE share_id = ?", sid)
		if _, err := db.conn.Exec("DELETE FROM shares WHERE id = ?", sid); err == nil {
			shares++
		}
	}
	return files, shares, bytes, nil
}

// CleanupOrphanFiles — DB'da yo'q, diskda bor fayllarni o'chirish
// (AV bloklangan, copy xato bo'lgan yoki qo'lda o'chirilgan share'lardan qolgan)
//
// UCHTA HIMOYA (bularsiz ma'lumot yo'qotish xavfi bor edi):
//
//  1. YUKLANAYOTGAN FAYL. Upload atomik emas: fayl diskka yoziladi, keyin
//     DB'ga qo'shiladi. Shu ikki lahzada fayl "DB'da yo'q, diskda bor"
//     ko'rinadi — tozalagich ishga tushsa, foydalanuvchi hali yuklab
//     bo'lmagan faylini yo'qotardi. Shuning uchun oxirgi o'zgartirilganiga
//     orphanGrace dan kam vaqt o'tgan faylga tegmaymiz.
//
//  2. BO'SH DB. Agar DB'da umuman fayl yozuvi bo'lmasa, "orphan"ni
//     aniqlab bo'lmaydi va katalogdagi HAMMA fayl o'chirilardi (masalan
//     DB qayta tiklangan, disk esa eski holatida). Bunday holda
//     to'xtaymiz.
//
//  3. NOTO'G'RI/MOUNT BO'LMAGAN DATA_DIR. O'chiriladigan fayllar soni
//     DB'dagilardan bir necha barobar ko'p bo'lsa — bu odatda yo'l
//     xatoligi. O'chirmay, log'ga yozamiz.
func (db *DB) CleanupOrphanFiles() int {
	// 1-himoya uchun vaqt chegarasi: katta fayl yuklash bir necha daqiqa
	// davom etishi mumkin (2 GB), shuning uchun 1 soat — ishonchli chegarа.
	const orphanGrace = 60 * time.Minute

	rows, err := db.conn.Query("SELECT storage_name FROM files")
	if err != nil {
		return 0
	}
	dbFiles := make(map[string]bool)
	for rows.Next() {
		var sn string
		rows.Scan(&sn)
		dbFiles[sn] = true
	}
	rows.Close()

	// 2-himoya: DB'da fayl yozuvi yo'q — katalogni "tozalash" xavfli
	if len(dbFiles) == 0 {
		return 0
	}

	entries, err := os.ReadDir(cfg.DataDir)
	if err != nil {
		return 0
	}

	// Avval ro'yxatni tuzamiz, keyin o'chiramiz — 3-himoya uchun
	var victims []string
	now := time.Now()
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if dbFiles[name] {
			continue
		}
		// Maxfiy/tizim fayllarini hech qachon o'chirmaymiz: ular DataDir
		// ichida bo'lishi mumkin (zaxira, kalit, config) va DB'da yo'q.
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".db") ||
			strings.HasSuffix(name, ".key") || strings.HasSuffix(name, ".env") ||
			strings.HasSuffix(name, ".enc_key") || strings.HasSuffix(name, ".bak") ||
			strings.HasSuffix(name, ".gz") {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) < orphanGrace {
			continue // 1-himoya: yuklanayotgan yoki endigina yaratilgan
		}
		victims = append(victims, name)
	}

	// 3-himoya
	if len(victims) > 2*len(dbFiles) && len(victims) > 20 {
		log.Printf("⚠ Orphan tozalash BEKOR QILINDI: %d fayl DB'da yo'q, "+
			"lekin DB'da faqat %d fayl bor — DATA_DIR noto'g'ri yoki mount "+
			"bo'lmagan bo'lishi mumkin (%s)", len(victims), len(dbFiles), cfg.DataDir)
		return 0
	}

	removed := 0
	for _, name := range victims {
		if os.Remove(filepath.Join(cfg.DataDir, name)) == nil {
			removed++
		}
	}
	return removed
}

// ---------- Files ----------

func (db *DB) InsertFile(shareID int64, name string, size int64, mime, storageName string, folderID int64, description string) error {
	_, err := db.conn.Exec(`INSERT INTO files (share_id, original_name, size, mime_type, storage_name, folder_id, description) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		shareID, name, size, mime, storageName, folderID, description)
	return err
}

func (db *DB) GetFilesByShare(shareID int64) ([]FileRecord, error) {
	rows, err := db.conn.Query("SELECT id, share_id, original_name, size, mime_type, storage_name, created_at FROM files WHERE share_id = ?", shareID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var files []FileRecord
	for rows.Next() {
		f := FileRecord{}
		err := rows.Scan(&f.ID, &f.ShareID, &f.OriginalName, &f.Size, &f.MimeType, &f.StorageName, &f.CreatedAt)
		if err != nil {
			continue
		}
		files = append(files, f)
	}
	return files, nil
}

// UpdateFileDescription — fayl izohini yangilaydi. Faqat bitta maydon,
// shuning uchun boshqa ustunlarga tegmaydi.
func (db *DB) UpdateFileDescription(fileID int64, description string) error {
	res, err := db.conn.Exec("UPDATE files SET description = ? WHERE id = ?", description, fileID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetShareIDForFile — fayl qaysi share'ga tegishli (huquq tekshiruvi uchun).
func (db *DB) GetShareIDForFile(fileID int64) (int64, error) {
	var id int64
	err := db.conn.QueryRow("SELECT share_id FROM files WHERE id = ?", fileID).Scan(&id)
	return id, err
}

func (db *DB) GetFile(id int64) (*FileRecord, error) {
	f := &FileRecord{}
	err := db.conn.QueryRow("SELECT id, share_id, original_name, size, mime_type, storage_name, created_at, COALESCE(description,''), version, COALESCE(parent_id,0), COALESCE(folder_id,0) FROM files WHERE id = ?", id).
		Scan(&f.ID, &f.ShareID, &f.OriginalName, &f.Size, &f.MimeType, &f.StorageName, &f.CreatedAt, &f.Description, &f.Version, &f.ParentID, &f.FolderID)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (db *DB) GetFileByStorage(storageName string) (*FileRecord, error) {
	f := &FileRecord{}
	err := db.conn.QueryRow("SELECT id, share_id, original_name, size, mime_type, storage_name, created_at FROM files WHERE storage_name = ?", storageName).
		Scan(&f.ID, &f.ShareID, &f.OriginalName, &f.Size, &f.MimeType, &f.StorageName, &f.CreatedAt)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// GetFileVersions — faylning barcha versiyalarini qaytaradi (oxirgi versiya birinchi)
func (db *DB) GetFileVersions(fileID int64) ([]FileRecord, error) {
	// Avval joriy faylni topamiz
	var parentID int64
	if err := db.conn.QueryRow("SELECT COALESCE(parent_id, 0) FROM files WHERE id = ?", fileID).Scan(&parentID); err != nil {
		return nil, err
	}
	// Agar bu root bo'lsa — parent_id = 0, barcha bolalar + o'zi
	// Agar bu bola bo'lsa — root'ni topib, barcha versiyalarni olamiz
	rootFileID := fileID
	if parentID != 0 {
		rootFileID = 0
		currentID := fileID
		seen := map[int64]bool{fileID: true}
		for i := 0; i < 50; i++ { // himoya: cheksiz sikl
			var pid int64
			if err := db.conn.QueryRow("SELECT COALESCE(parent_id, 0) FROM files WHERE id = ?", currentID).Scan(&pid); err != nil {
				break
			}
			if pid == 0 {
				rootFileID = currentID
				break
			}
			// parent_id zanjiri tsiklga kirsa (A->B->A: qo'lda tahrirlangan
			// yoki buzilgan ma'lumot) oldin cheklangan takrorlarsiz 0 da
			// qolardi. So'rov esa "WHERE id = 0 OR parent_id = 0" bo'lib,
			// BUTUN foydalanuvchilarning ildiz fayllarini qaytarardi —
			// ya'ni versiyalar ro'yxati orqali begona fayl nomlari va
			// izohlari ochilardi. Endi tsikl aniqlansa xato qaytamiz.
			if seen[pid] {
				return nil, fmt.Errorf("fayl versiyalari zanjirida tsikl (id=%d)", pid)
			}
			seen[pid] = true
			currentID = pid
		}
		if rootFileID == 0 {
			// Root topilmadi (chuqurlik chegarasi yoki buzilgan zanjir) —
			// 0 bilan so'rov yubormaymiz: u barcha ildiz fayllarni
			// qaytarardi.
			return nil, fmt.Errorf("fayl versiyalari ildizini topib bo'lmadi (id=%d)", fileID)
		}
	}
	rows, err := db.conn.Query(`SELECT id, share_id, original_name, size, mime_type, storage_name, created_at, COALESCE(description,''), version, COALESCE(parent_id,0), COALESCE(folder_id,0) FROM files WHERE id = ? OR parent_id = ? ORDER BY version DESC`, rootFileID, rootFileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var files []FileRecord
	for rows.Next() {
		var f FileRecord
		err := rows.Scan(&f.ID, &f.ShareID, &f.OriginalName, &f.Size, &f.MimeType, &f.StorageName, &f.CreatedAt, &f.Description, &f.Version, &f.ParentID, &f.FolderID)
		if err != nil {
			continue
		}
		files = append(files, f)
	}
	return files, nil
}

// ---------- Download logs ----------

func (db *DB) LogDownload(shareID, fileID int64, ip, ua string) {
	db.conn.Exec("INSERT INTO download_logs (share_id, file_id, ip, user_agent) VALUES (?, ?, ?, ?)", shareID, fileID, ip, ua)
}

func (db *DB) GetDownloadLogs(shareID int64, limit int) ([]DownloadLog, error) {
	rows, err := db.conn.Query(`SELECT id, share_id, file_id, ip, user_agent, downloaded_at FROM download_logs WHERE share_id = ? ORDER BY downloaded_at DESC LIMIT ?`, shareID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var logs []DownloadLog
	for rows.Next() {
		l := DownloadLog{}
		err := rows.Scan(&l.ID, &l.ShareID, &l.FileID, &l.IP, &l.UserAgent, &l.DownloadedAt)
		if err != nil {
			continue
		}
		logs = append(logs, l)
	}
	return logs, nil
}

// ---------- Stats ----------

func (db *DB) GetStats() (map[string]int64, error) {
	stats := make(map[string]int64)
	var totalFiles, totalSize, totalDownloads, expiredShares, totalUsers int64
	db.conn.QueryRow("SELECT COUNT(*) FROM files").Scan(&totalFiles)
	db.conn.QueryRow("SELECT COALESCE(SUM(size), 0) FROM files").Scan(&totalSize)
	db.conn.QueryRow("SELECT COALESCE(SUM(download_count), 0) FROM shares").Scan(&totalDownloads)
	db.conn.QueryRow("SELECT COUNT(*) FROM shares WHERE expires_at IS NOT NULL AND expires_at < datetime('now')").Scan(&expiredShares)
	db.conn.QueryRow("SELECT COUNT(*) FROM users").Scan(&totalUsers)
	stats["total_files"] = totalFiles
	stats["total_size"] = totalSize
	stats["total_downloads"] = totalDownloads
	stats["expired_shares"] = expiredShares
	stats["total_users"] = totalUsers
	return stats, nil
}

func (db *DB) GetDailyUploads(days int) ([]DailyStat, error) {
	rows, err := db.conn.Query(`SELECT date(created_at) as d, COUNT(*), COALESCE(SUM(size),0) FROM files WHERE created_at >= date('now', ?) GROUP BY d ORDER BY d`, fmt.Sprintf("-%d days", days))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stats []DailyStat
	for rows.Next() {
		var s DailyStat
		rows.Scan(&s.Date, &s.Count, &s.Size)
		stats = append(stats, s)
	}
	return stats, nil
}

// GetDailyActivity — kunlik yuklash (fayllar) va yuklab olishlar soni
func (db *DB) GetDailyActivity(days int) ([]DailyStat, error) {
	rows, err := db.conn.Query(`
		SELECT d.date,
		       COALESCE(u.cnt, 0), COALESCE(u.sz, 0),
		       COALESCE(dl.cnt, 0)
		FROM (
			SELECT date(created_at) as date FROM files WHERE created_at >= date('now', ?)
			UNION
			SELECT date(downloaded_at) as date FROM download_logs WHERE downloaded_at >= date('now', ?)
		) d
		LEFT JOIN (
			SELECT date(created_at) as date, COUNT(*) cnt, COALESCE(SUM(size),0) sz
			FROM files WHERE created_at >= date('now', ?) GROUP BY date(created_at)
		) u ON u.date = d.date
		LEFT JOIN (
			SELECT date(downloaded_at) as date, COUNT(*) cnt
			FROM download_logs WHERE downloaded_at >= date('now', ?) GROUP BY date(downloaded_at)
		) dl ON dl.date = d.date
		ORDER BY d.date`,
		fmt.Sprintf("-%d days", days), fmt.Sprintf("-%d days", days),
		fmt.Sprintf("-%d days", days), fmt.Sprintf("-%d days", days))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stats []DailyStat
	for rows.Next() {
		var s DailyStat
		rows.Scan(&s.Date, &s.Count, &s.Size, &s.Downloads)
		stats = append(stats, s)
	}
	return stats, nil
}

// ---------- Settings ----------

func (db *DB) GetSetting(key string) string {
	var val string
	db.conn.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&val)
	return val
}

func (db *DB) SetSetting(key, value string) {
	db.conn.Exec("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value)
}

// ---------- Cleanup ----------

// ExpiredShareInfo — muddati tugagan share haqida qisqacha ma'lumot.
// DeleteExpired chaqiruvidan OLDIN olinadi: o'chirilgach fayl nomini
// aniqlab bo'lmaydi, Telegram xabari esa nomni talab qiladi.
type ExpiredShareInfo struct {
	ID    int64
	Token string
	Files []string
}

func (db *DB) GetExpiredShares(limit int) []ExpiredShareInfo {
	if limit <= 0 {
		limit = 20
	}
	rows, err := db.conn.Query(`SELECT id, token FROM shares
		WHERE expires_at IS NOT NULL AND expires_at < datetime('now')
		ORDER BY expires_at LIMIT ?`, limit)
	if err != nil {
		return nil
	}

	// DIQQAT: fayllarni rows YOPILGACH o'qiymiz. Avval bu yerda
	// GetFilesByShare chaqirilardi — ochiq rows ustida ikkinchi so'rov
	// connection pool'da bloklanib, xato qaytardi va xabarda fayl nomi
	// bo'sh chiqardi (test topdi).
	var out []ExpiredShareInfo
	for rows.Next() {
		var s ExpiredShareInfo
		if rows.Scan(&s.ID, &s.Token) != nil {
			continue
		}
		out = append(out, s)
	}
	rows.Close()

	for i := range out {
		if fr, err := db.GetFilesByShare(out[i].ID); err == nil {
			for _, f := range fr {
				out[i].Files = append(out[i].Files, f.OriginalName)
			}
		}
	}
	return out
}

func (db *DB) DeleteExpired() int {
	rows, err := db.conn.Query("SELECT id FROM shares WHERE expires_at IS NOT NULL AND expires_at < datetime('now')")
	if err != nil {
		return 0
	}
	// Avval ID'larni yig'ib olamiz: DeleteShare ichida ham so'rov/DELETE
	// bajariladi, ochiq rows ustida esa bu nozik (GetExpiredShares'da shu
	// naqsh fayllarni o'qib bo'lmasligiga olib keldi — test topdi).
	ids := make([]int64, 0, 8)
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()

	count := 0
	for _, id := range ids {
		if db.DeleteShare(id) == nil {
			count++
		}
	}
	return count
}

// ClearShareNotifyFlags — share o'chirilgach Telegram xabar kalitlarini
// ham o'chiradi. Aks holda settings jadvali o'chirilgan sharelar hisobiga
// cheksiz o'sib borardi.
func (db *DB) ClearShareNotifyFlags(shareID int64) {
	db.conn.Exec(`DELETE FROM settings WHERE key IN ('tg_notified_' || ?, 'tg_expired_notified_' || ?)`,
		strconv.FormatInt(shareID, 10), strconv.FormatInt(shareID, 10))
}

// ---------- Backup ----------
//
// Eski (db.conn.Exec("VACUUM INTO fileshare.db.bak")) usul olib tashlandi:
// u bitta fayl ustiga yozardi, ochib ko'rilmasdi va eskilari tozalanmasdi.
// Zaxira endi backup.go'da: createBackup / verifyBackup / rotateBackups.

// ---------- Audit ----------

func (db *DB) AddAudit(userName, action, details, ip string) {
	db.conn.Exec("INSERT INTO audit_logs (username, action, detail, ip) VALUES (?, ?, ?, ?)", userName, action, details, ip)
}

// getImgSetting — rasm siqish sozlamasini DB'dan olish (default bilan)
func getImgSetting(key, defaultVal string) string {
	v := db.GetSetting(key)
	if v == "" {
		return defaultVal
	}
	return v
}

func (db *DB) GetAuditLogs(limit int) ([]map[string]interface{}, error) {
	rows, err := db.conn.Query("SELECT id, username, action, detail, ip, created_at FROM audit_logs ORDER BY id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var logs []map[string]interface{}
	for rows.Next() {
		var id int64
		var user, action, detail, ip, createdAt string
		rows.Scan(&id, &user, &action, &detail, &ip, &createdAt)
		logs = append(logs, map[string]interface{}{
			"id": id, "user_name": user, "action": action, "details": detail, "ip": ip, "created_at": createdAt,
		})
	}
	return logs, nil
}

// GetAuditLogsFiltered — filtr + sahifalash bilan audit yozuvlari
func (db *DB) GetAuditLogsFiltered(filter map[string]string, limit, offset int) ([]map[string]interface{}, int, error) {
	where := []string{"1=1"}
	args := []interface{}{}
	if u := filter["user"]; u != "" {
		where = append(where, "username LIKE ?")
		args = append(args, "%"+u+"%")
	}
	if a := filter["action"]; a != "" {
		where = append(where, "action = ?")
		args = append(args, a)
	}
	if d := filter["date"]; d != "" {
		where = append(where, "date(created_at) = ?")
		args = append(args, d)
	}
	if ip := filter["ip"]; ip != "" {
		where = append(where, "ip LIKE ?")
		args = append(args, "%"+ip+"%")
	}
	w := strings.Join(where, " AND ")

	var total int
	db.conn.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE "+w, args...).Scan(&total)

	rows, err := db.conn.Query("SELECT id, username, action, detail, ip, created_at FROM audit_logs WHERE "+w+" ORDER BY id DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var logs []map[string]interface{}
	for rows.Next() {
		var id int64
		var user, action, detail, ip, createdAt string
		rows.Scan(&id, &user, &action, &detail, &ip, &createdAt)
		logs = append(logs, map[string]interface{}{
			"id": id, "user_name": user, "action": action, "details": detail, "ip": ip, "created_at": createdAt,
		})
	}
	return logs, total, nil
}

// GetAuditActions — mavjud unikal amallar (filtr uchun)
func (db *DB) GetAuditActions() ([]string, error) {
	rows, err := db.conn.Query("SELECT DISTINCT action FROM audit_logs ORDER BY action")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var actions []string
	for rows.Next() {
		var a string
		rows.Scan(&a)
		actions = append(actions, a)
	}
	return actions, nil
}

// RotateAuditLogs — eski yozuvlarni o'chirish (kun bo'yicha)
func (db *DB) RotateAuditLogs(days int) (int64, error) {
	res, err := db.conn.Exec("DELETE FROM audit_logs WHERE created_at < datetime('now', ?)", fmt.Sprintf("-%d days", days))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// GetSharesExpiringSoon — yaqin vaqtda tugaydigan havolalar
func (db *DB) GetSharesExpiringSoon(hours int) ([]ShareRecord, error) {
	rows, err := db.conn.Query(`SELECT id, token, COALESCE(user_id,0), CASE WHEN password_hash != '' THEN 1 ELSE 0 END, expires_at, max_downloads, download_count, created_at FROM shares WHERE expires_at IS NOT NULL AND expires_at BETWEEN datetime('now') AND datetime('now', ?)`, fmt.Sprintf("+%d hours", hours))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var shares []ShareRecord
	for rows.Next() {
		var s ShareRecord
		var expiresAt *time.Time
		var hasPw int
		rows.Scan(&s.ID, &s.Token, &s.UserID, &hasPw, &expiresAt, &s.MaxDownloads, &s.DownloadCount, &s.CreatedAt)
		s.HasPassword = hasPw == 1
		s.ExpiresAt = expiresAt
		shares = append(shares, s)
	}
	return shares, nil
}

// ---------- Folders (kataloglar) ----------

func (db *DB) CreateFolder(userID int64, name, color string, parentID int64) (int64, error) {
	if color == "" {
		color = "#8b5cf6"
	}
	// parent_id — foydalanuvchi yuboradigan qiymat. Uning egaligi
	// tekshirilmasa, begona papkaning ID'sini berib, o'sha papkaning
	// "ichida" papka yaratish mumkin edi; o'sha papkani ochganda begona
	// papka nom ko'rinardi. Begona/yo'q parent — ildizga tushadi.
	if parentID > 0 {
		var pOwner int64
		if err := db.conn.QueryRow("SELECT user_id FROM folders WHERE id = ?", parentID).Scan(&pOwner); err != nil || pOwner != userID {
			parentID = 0
		}
	}
	res, err := db.conn.Exec("INSERT INTO folders (user_id, name, color, parent_id) VALUES (?, ?, ?, ?)", userID, name, color, parentID)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (db *DB) GetFolders(userID int64, parentID int64) ([]map[string]interface{}, error) {
	rows, err := db.conn.Query("SELECT id, user_id, name, color, COALESCE(parent_id,0), created_at FROM folders WHERE user_id = ? AND COALESCE(parent_id,0) = ? ORDER BY created_at DESC", userID, parentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var folders []map[string]interface{}
	for rows.Next() {
		var id, uid, pid int64
		var name, color, createdAt string
		rows.Scan(&id, &uid, &name, &color, &pid, &createdAt)
		folders = append(folders, map[string]interface{}{
			"id": id, "user_id": uid, "name": name, "color": color, "parent_id": pid, "created_at": createdAt,
		})
	}
	if folders == nil {
		folders = []map[string]interface{}{}
	}
	return folders, nil
}

// DeleteFolder — papkani o'chiradi, ichidagilarni o'chirmay ildizga chiqaradi.
//
// Diqqat: ichidagi fayl va papkalarni "ildizga ko'chirish" FAQAT shu papka
// egasining obyektlariga tegishi kerak. Avval `parent_id = ?` bo'lgan
// HAMMA papka ko'chirilardi — ya'ni boshqa foydalanuvchining papkasi (ID
// tasodifan to'g'ri kelib qolsa yoki eski ma'lumotlarda qolgan bo'lsa)
// egasining ko'rinadigan daraxtidan yo'qolardi: fayllari joyida, lekin
// foydalanuvchi ularni topa olmas edi.
func (db *DB) DeleteFolder(id int64) error {
	var owner int64
	if err := db.conn.QueryRow("SELECT user_id FROM folders WHERE id = ?", id).Scan(&owner); err != nil {
		return err
	}
	// Katalogdagi fayllarni katalogsiz qilamiz (o'chirmaymiz)
	db.conn.Exec("UPDATE files SET folder_id = 0 WHERE folder_id = ? AND share_id IN (SELECT id FROM shares WHERE user_id = ?)", id, owner)
	// Ichki papkalarni ham faqat o'sha eganingki ildizga ko'chiramiz
	db.conn.Exec("UPDATE folders SET parent_id = 0 WHERE parent_id = ? AND user_id = ?", id, owner)
	_, err := db.conn.Exec("DELETE FROM folders WHERE id = ?", id)
	return err
}

// GetFolderOwnerID — papkaning egasi (users.id). Papka topilmasa sql.ErrNoRows.
func (db *DB) GetFolderOwnerID(id int64) (int64, error) {
	var uid int64
	err := db.conn.QueryRow("SELECT user_id FROM folders WHERE id = ?", id).Scan(&uid)
	return uid, err
}

// GetFileOwnerID — fayl egasi: fayl qaysi share'ga tegishli bo'lsa, o'sha
// share egasi. Topilmasa sql.ErrNoRows.
func (db *DB) GetFileOwnerID(fileID int64) (int64, error) {
	var uid sql.NullInt64
	err := db.conn.QueryRow(`SELECT s.user_id FROM files f JOIN shares s ON s.id = f.share_id WHERE f.id = ?`, fileID).Scan(&uid)
	if err != nil {
		return 0, err
	}
	return uid.Int64, nil
}

func (db *DB) GetFolderFiles(folderID int64) ([]FileRecord, error) {
	rows, err := db.conn.Query(`SELECT id, share_id, original_name, size, mime_type, storage_name, created_at, COALESCE(description,''), version, COALESCE(parent_id,0), folder_id FROM files WHERE folder_id = ? ORDER BY created_at DESC`, folderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var files []FileRecord
	for rows.Next() {
		var f FileRecord
		rows.Scan(&f.ID, &f.ShareID, &f.OriginalName, &f.Size, &f.MimeType, &f.StorageName, &f.CreatedAt, &f.Description, &f.Version, &f.ParentID, &f.FolderID)
		files = append(files, f)
	}
	if files == nil {
		files = []FileRecord{}
	}
	return files, nil
}

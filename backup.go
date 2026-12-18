package main

import (
	"compress/gzip"
	"database/sql"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Zaxira (backup) — fileshare.db uchun kunlik, izchil nusxa.
//
// Nega VACUUM INTO: DB WAL rejimida ishlaydi, shuning uchun faylni shunchaki
// nusxalash yarim yozilgan holatni berishi mumkin. VACUUM INTO SQLite tomonidan
// bir butun, izchil nusxa yaratadi va shu bilan hajmni ham qisqartiradi.
//
// Ishlatish:
//   fileshare -backup                -> <DATA_DIR>/../backups
//   fileshare -backup /orqa/papka    -> ko'rsatilgan papkaga
//
// systemd orqali kuniga bir marta ishga tushiriladi (fileshare-backup.timer).

// defaultBackupDir — DATA_DIR qo'shni papkasidagi backups
func defaultBackupDir() string {
	base := cfg.DataDir
	if base == "" {
		base = "./data"
	}
	return filepath.Join(filepath.Dir(base), "backups")
}

// createBackup — DB'dan gzip'langan nusxa yasaydi va qaytaradi.
// maxKeep > 0 bo'lsa, shundan ortiq eski nusxalarni o'chiradi.
func createBackup(db *sql.DB, dir string, maxKeep int) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("zaxira papkasini yaratib bo'lmadi: %w", err)
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	tmp := filepath.Join(dir, ".fileshare-"+stamp+".db.tmp")
	final := filepath.Join(dir, fmt.Sprintf("fileshare-%s.db.gz", stamp))

	// VACUUM INTO vaqtinchalik faylga yoziladi: jarayon oralig'ida
	// yarim qolgan fayl "muvaffaqiyatli zaxira" deb ko'rinmasligi uchun.
	if _, err := db.Exec("VACUUM INTO ?", tmp); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("VACUUM INTO xato: %w", err)
	}

	// Siqish (matnli SQL, ~5-10 barobar kichrayadi)
	src, err := os.Open(tmp)
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	defer src.Close()

	dst, err := os.OpenFile(final, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	gz := gzip.NewWriter(dst)
	gz.Name = filepath.Base(final)[:len(filepath.Base(final))-3] // .gz siz
	if _, err := io.Copy(gz, src); err != nil {
		gz.Close()
		dst.Close()
		os.Remove(tmp)
		os.Remove(final)
		return "", fmt.Errorf("siqish xato: %w", err)
	}
	if err := gz.Close(); err != nil {
		dst.Close()
		os.Remove(tmp)
		os.Remove(final)
		return "", err
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp)
		os.Remove(final)
		return "", err
	}
	os.Remove(tmp)

	// Nusxa haqiqatan ochilishini tekshirish — buzilgan fayldan zaxira yo'q
	if err := verifyBackup(final); err != nil {
		return final, err
	}

	if maxKeep > 0 {
		if err := rotateBackups(dir, maxKeep); err != nil {
			log.Printf("⚠ Zaxira rotatsiyasi: %v", err)
		}
	}
	return final, nil
}

// verifyBackup — nusxa haqiqatan ochiladigan, yaroqli SQLite bazasi ekanini
// tekshiradi. VACUUM INTO natijasi MATN DUMP EMAS, balki binar SQLite fayli,
// shuning uchun "CREATE TABLE" qidirish ma'nosiz — header va integrity_check
// ishlatiladi. Buzilgan yoki bo'sh fayl "muvaffaqiyatli zaxira" bo'lib
// qolmasin.
func verifyBackup(gzPath string) error {
	f, err := os.Open(gzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("arxivni ochib bo'lmadi: %w", err)
	}
	defer gz.Close()

	// Tekshirish uchun vaqtinchalik faylga chiqaramiz (integrity_check fayl
	// ochilishini talab qiladi).
	tmp, err := os.CreateTemp("", "fs-verify-*.db")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)

	n, err := io.Copy(tmp, gz)
	if cerr := tmp.Close(); cerr != nil {
		return cerr
	}
	if err != nil {
		return fmt.Errorf("arxivni o'qib bo'lmadi: %w", err)
	}
	if n < 512 {
		return fmt.Errorf("zaxira juda kichik (%d bayt) — buzilgan", n)
	}

	v, err := sql.Open("sqlite", "file:"+name+"?mode=ro&_journal_mode=delete")
	if err != nil {
		return fmt.Errorf("zaxirani ochib bo'lmadi: %w", err)
	}
	defer v.Close()

	var ok string
	if err := v.QueryRow("PRAGMA integrity_check").Scan(&ok); err != nil {
		return fmt.Errorf("integrity_check bajarilmadi: %w", err)
	}
	if ok != "ok" {
		return fmt.Errorf("zaxira buzilgan: integrity_check = %s", ok)
	}
	// Jadvallar soni — bo'sh bazadan zaxira yasalmaganini ko'rsatadi
	var tables int
	if err := v.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table'").Scan(&tables); err != nil {
		return fmt.Errorf("jadvallarni sanab bo'lmadi: %w", err)
	}
	if tables < 5 {
		return fmt.Errorf("zaxirada jadvallar yo'q (%d) — noto'g'ri DB nusxasi", tables)
	}
	return nil
}

// rotateBackups — eng yangi maxKeep ta nusxani qoldiradi
func rotateBackups(dir string, maxKeep int) error {
	entries, err := filepath.Glob(filepath.Join(dir, "fileshare-*.db.gz"))
	if err != nil {
		return err
	}
	if len(entries) <= maxKeep {
		return nil
	}
	// Sana faylnomada (20060102-150405), shuning uchun leksik tartib = xronologik
	sort.Strings(entries)
	for _, old := range entries[:len(entries)-maxKeep] {
		if err := os.Remove(old); err != nil && !os.IsNotExist(err) {
			log.Printf("⚠ Eski zaxirani o'chirib bo'lmadi %s: %v", old, err)
		} else {
			log.Printf("🧹 Eski zaxira o'chirildi: %s", filepath.Base(old))
		}
	}
	return nil
}

// runBackupCLI — "fileshare -backup [/papka]" rejimi (xizmatni ishga tushirmaydi)
func runBackupCLI() {
	requireDBFile()
	dbPath := cfg.DBPath
	dir := defaultBackupDir()
	if len(os.Args) > 2 && strings.TrimSpace(os.Args[2]) != "" {
		dir = strings.TrimSpace(os.Args[2])
	}
	keep := int(parseInt64(getEnv("BACKUP_KEEP", "14")))
	if keep < 1 {
		keep = 14
	}

	d, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		fmt.Fprintln(os.Stderr, "DB ochib bo'lmadi:", err)
		os.Exit(1)
	}
	defer d.Close()

	start := time.Now()
	file, err := createBackup(d, dir, keep)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Zaxira xatosi:", err)
		os.Exit(1)
	}
	st, _ := os.Stat(file)
	size := int64(0)
	if st != nil {
		size = st.Size()
	}
	fmt.Printf("OK: %s (%.1f KB, %v)\n", file, float64(size)/1024, time.Since(start).Round(time.Millisecond))
}

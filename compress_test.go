package main

// Rasm siqish testi.
//
// Asosiy sinov — ma'lumot yo'qolishi. Eski compressImage PNG→JPEG o'tishda
// faylni avval Rename bilan .jpg ga ko'chirardi, keyin yozardi. Siqilgan
// hajm aslidan KATTA chiqsa: `os.Remove(newPath)` asl faylni o'chirardi,
// `os.Rename(newPath, path)` esa allaqachon yo'q faylga urinardi — fayl
// butunlay yo'qolardi (DB'da esa 404 beradigan yozuv qolardi).

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

// noisePNG — siqishga chidamli (JPEG'da KATTA chiqadigan) rasm: tasodifiy
// pikseller. Bunday PNG'ni JPEG'ga siqish odatda hajmni oshiradi — aynan
// xato yo'lni ochadi.
func noisePNG(t *testing.T, size int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	seed := uint32(1)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			seed = seed*1664525 + 1013904223
			img.Set(x, y, color.RGBA{
				R: uint8(seed >> 24), G: uint8(seed >> 16),
				B: uint8(seed >> 8), A: 255,
			})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// flatPNG — tekis rangli, JPEG'da kichik chiqadigan rasm (muvaffaqiyatli
// siqish yo'lini sinash uchun)
func flatPNG(t *testing.T, size int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	white := color.NRGBA{255, 255, 255, 255}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			img.Set(x, y, white)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// gradientJPEG — sifati yuqori (100) yozilgan gradient JPEG. Qayta
// siqilganda (quality 40) ANIQ kichrayadi — muvaffaqiyatli yo'lni sinash
// uchun ishonchli material (PNG'dagi kabi muhitga bog'liq emas).
func gradientJPEG(t *testing.T, size, quality int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			img.Set(x, y, color.RGBA{
				R: uint8(x % 256), G: uint8(y % 256),
				B: uint8((x + y) / 3 % 256), A: 255,
			})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// imgSettings — testda DB'ga bog'liq bo'lmaslik uchun sozlamalarni vaqtincha
// qo'yish (getImgSetting db.GetSetting'ni chaqiradi, db nil bo'lsa panic)
func withImgSettings(t *testing.T, quality, maxDim, thresholdKB string) {
	t.Helper()
	if db == nil {
		var err error
		db, err = NewDB(filepath.Join(t.TempDir(), "t.db"))
		if err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{
		"img_quality":   quality,
		"img_max_dim":   maxDim,
		"img_threshold": thresholdKB,
	} {
		db.SetSetting(k, v)
	}
}

// ENG MUHIM SI NOV: siqilgan fayl katta chiqsa — asl fayl o'rmida qolishi,
// yo'qolmasligi kerak.
func TestCompressKeepsOriginalWhenCompressionGrowsFile(t *testing.T) {
	withImgSettings(t, "82", "2560", "1") // threshold 1 KB — katta rasm siqiladi

	dir := t.TempDir()
	oldDataDir := cfg.DataDir
	cfg.DataDir = dir
	t.Cleanup(func() { cfg.DataDir = oldDataDir })

	orig := noisePNG(t, 220) // shovqinli: JPEG versiyasi kattaroq chiqadi
	path := filepath.Join(dir, "img.png")
	if err := os.WriteFile(path, orig, 0644); err != nil {
		t.Fatal(err)
	}

	finalPath, size, compressed, err := compressImage(path)
	if err != nil {
		t.Fatalf("compressImage xato berdi: %v", err)
	}

	// Qaysi yo'l qaytarilishidan qat'iy NAFI — asl mazmun saqlanishi shart:
	// (1) fayl diskda bor, (2) hajmi DB'dagi hajmga mos.
	if _, err := os.Stat(finalPath); err != nil {
		t.Fatalf("FAYL YO'QOLDI (%s): %v", finalPath, err)
	}
	st, err := os.Stat(finalPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != size {
		t.Errorf("qaytarilgan hajm (%d) diskdagi fayl (%d) mos emas — DB'da noto'g'ri hajm qoladi",
			size, st.Size())
	}

	if compressed {
		if st.Size() >= int64(len(orig)) {
			t.Errorf("compressed=true, lekin fayl kichraymagan: %d -> %d", len(orig), st.Size())
		}
		t.Logf("siqildi: %d -> %d (%s)", len(orig), st.Size(), filepath.Base(finalPath))
	} else {
		// Siqilmagan bo'lsa — asl fayl o'zgartirilmagan holida turishi kerak
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("asl fayl topilmadi (compressed=false): %v", err)
		}
		if !bytes.Equal(after, orig) {
			t.Errorf("siqilmagan holatda asl fayl mazmuni o'zgardi (%d -> %d bayt)", len(orig), len(after))
		}
		t.Logf("siqilmadi (katta chiqdi), asl fayl saqlandi: %d bayt", len(after))
	}
}

// Muvaffaqiyatli siqish yo'li: JPEG (sifati yuqori yozilgan) qayta siqilganda
// kichrayadi, qaytarilgan yo'l mavjud va hajmi mos.
func TestCompressSuccessPath(t *testing.T) {
	withImgSettings(t, "40", "2560", "1")

	dir := t.TempDir()
	oldDataDir := cfg.DataDir
	cfg.DataDir = dir
	t.Cleanup(func() { cfg.DataDir = oldDataDir })

	orig := gradientJPEG(t, 700, 100)
	path := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(path, orig, 0644); err != nil {
		t.Fatal(err)
	}

	finalPath, size, compressed, err := compressImage(path)
	if err != nil {
		t.Fatalf("compressImage xato berdi: %v", err)
	}
	if !compressed {
		t.Fatalf("rasm siqilmadi — muvaffaqiyatli yo'l sinovdan o'tmadi (orig=%d)", len(orig))
	}
	st, err := os.Stat(finalPath)
	if err != nil {
		t.Fatalf("qaytarilgan fayl yo'q: %s (%v)", finalPath, err)
	}
	if st.Size() != size {
		t.Errorf("hajm mos emas: qaytarildi %d, diskda %d", size, st.Size())
	}
	if finalPath != path {
		t.Errorf("JPEG nomiga tegmasligi kerak: %s -> %s", path, finalPath)
	}
	t.Logf("muvaffaqiyatli: %d -> %d bayt", len(orig), st.Size())
}

// Kichik fayl — umuman tegilmasligi kerak
func TestCompressSkipsSmallFile(t *testing.T) {
	withImgSettings(t, "82", "2560", "500") // threshold 500 KB

	dir := t.TempDir()
	oldDataDir := cfg.DataDir
	cfg.DataDir = dir
	t.Cleanup(func() { cfg.DataDir = oldDataDir })

	orig := flatPNG(t, 100)
	path := filepath.Join(dir, "small.png")
	if err := os.WriteFile(path, orig, 0644); err != nil {
		t.Fatal(err)
	}
	finalPath, size, compressed, err := compressImage(path)
	if err != nil {
		t.Fatal(err)
	}
	if compressed {
		t.Error("kichik fayl siqildi — threshold ishlamadi")
	}
	if finalPath != path {
		t.Errorf("nom o'zgardi: %s", finalPath)
	}
	if size != int64(len(orig)) {
		t.Errorf("hajm noto'g'ri: %d, kutilgan %d", size, len(orig))
	}
}

// Rasm bo'lmagan fayl — o'zgartirmaslik
func TestCompressIgnoresNonImage(t *testing.T) {
	withImgSettings(t, "82", "2560", "0")
	dir := t.TempDir()
	oldDataDir := cfg.DataDir
	cfg.DataDir = dir
	t.Cleanup(func() { cfg.DataDir = oldDataDir })

	path := filepath.Join(dir, "hujjat.txt")
	if err := os.WriteFile(path, []byte("matn"), 0644); err != nil {
		t.Fatal(err)
	}
	finalPath, _, compressed, err := compressImage(path)
	if err != nil {
		t.Fatal(err)
	}
	if compressed || finalPath != path {
		t.Errorf("rasm bo'lmagan faylga tegildi: %s compressed=%v", finalPath, compressed)
	}
}

// Buzilgan rasm — panic bo'lmasligi va fayl o'rnida qolishi kerak
func TestCompressBrokenImage(t *testing.T) {
	withImgSettings(t, "82", "2560", "0")
	dir := t.TempDir()
	oldDataDir := cfg.DataDir
	cfg.DataDir = dir
	t.Cleanup(func() { cfg.DataDir = oldDataDir })

	path := filepath.Join(dir, "broken.png")
	junk := bytes.Repeat([]byte{0xFF, 0xD8, 0x00, 0x41}, 20000)
	if err := os.WriteFile(path, junk, 0644); err != nil {
		t.Fatal(err)
	}
	finalPath, _, compressed, err := compressImage(path)
	if err != nil {
		t.Fatalf("buzilgan rasm xato qaytardi (panic o'rniga): %v", err)
	}
	if compressed {
		t.Error("buzilgan rasm 'siqildi' deb belgilandi")
	}
	if _, err := os.Stat(finalPath); err != nil {
		t.Errorf("buzilgan fayl yo'qoldi: %v", err)
	}
}

// compressUploadedFile — qaytarilgan nom DB'ga yozish uchun yaroqli bo'lishi
// kerak (storage_name data/ ichida mavjud faylga ishora qilishi shart)
func TestCompressUploadedFileReturnsExistingName(t *testing.T) {
	withImgSettings(t, "60", "2560", "1")
	dir := t.TempDir()
	oldDataDir := cfg.DataDir
	cfg.DataDir = dir
	t.Cleanup(func() { cfg.DataDir = oldDataDir })

	storage := "abc123.png"
	if err := os.WriteFile(filepath.Join(dir, storage), flatPNG(t, 600), 0644); err != nil {
		t.Fatal(err)
	}
	finalName, size, compressed := compressUploadedFile(storage, "rasm.png")
	if finalName == "" {
		t.Fatal("bo'sh nom qaytarildi")
	}
	if _, err := os.Stat(filepath.Join(dir, finalName)); err != nil {
		t.Errorf("DB'ga yoziladigan nom diskda yo'q (%s): %v — bu 404 degani", finalName, err)
	}
	if compressed && size <= 0 {
		t.Errorf("siqilgan, lekin hajm %d", size)
	}
	t.Logf("storage: %s -> %s (%d bayt, siqilgan=%v)", storage, finalName, size, compressed)
}

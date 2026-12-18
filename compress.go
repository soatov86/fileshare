package main

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/image/webp"
)

// Rasm siqish — yuklangan rasmlarni avtomatik siqish
// Maqsad: diskni tejalish, sifatni saqlash
// Sozlamalar: Admin → Sozlamalar → Rasm siqish (DB'da saqlanadi)

// compressImage — faylni siqish. Rasm bo'lmasa — o'zgarmas qaytaradi.
//
// Qaytarish: (yakuniy fayl yo'li, hajm, siqilganmi, xato).
// Birinchi qiymat majburiy qaytariladi, chunki PNG→JPEG o'tishda fayl nomi
// o'zgaradi — chaqiruvchi uni taxmin qilmasligi kerak (eski kod
// `filepath.Ext(path) != ".jpg"` bilan tekshirib, DB'dagi storage_name'ni
// ba'zan yangilamas edi; natijada panelda ko'rinadigan fayl 404 berardi).
func compressImage(path string) (string, int64, bool, error) {
	ext := strings.ToLower(filepath.Ext(path))

	// Faqat rasm turlari
	switch ext {
	case ".jpg", ".jpeg", ".png", ".webp":
	default:
		return path, 0, false, nil
	}

	// DB'dan sozlamalarni olish
	quality := 82
	if v := getImgSetting("img_quality", ""); v != "" {
		if q, err := strconv.Atoi(v); err == nil && q >= 1 && q <= 100 {
			quality = q
		}
	}
	maxDim := 2560
	if v := getImgSetting("img_max_dim", ""); v != "" {
		if d, err := strconv.Atoi(v); err == nil && d >= 256 && d <= 7680 {
			maxDim = d
		}
	}
	thresholdKB := 100
	if v := getImgSetting("img_threshold", ""); v != "" {
		if t, err := strconv.Atoi(v); err == nil && t >= 0 {
			thresholdKB = t
		}
	}

	// Faylni o'qish
	data, err := os.ReadFile(path)
	if err != nil {
		return path, 0, false, err
	}

	origSize := int64(len(data))

	// O'lchami kichik bo'lsa — siqish shart emas
	if origSize < int64(thresholdKB)*1024 {
		return path, origSize, false, nil
	}

	// Dekodlash
	var img image.Image
	switch ext {
	case ".jpg", ".jpeg":
		img, err = jpeg.Decode(bytes.NewReader(data))
	case ".png":
		img, err = png.Decode(bytes.NewReader(data))
	case ".webp":
		img, err = webp.Decode(bytes.NewReader(data))
	}
	if err != nil {
		return path, origSize, false, nil // buzilgan fayl — o'zgartirmaslik
	}

	// O'lchamni kamaytirish (agar katta bo'lsa)
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	if w > maxDim || h > maxDim {
		img = resizeImage(img, maxDim)
		bounds = img.Bounds()
		w, h = bounds.Dx(), bounds.Dy()
	}

	// Siqilgan faylni yaratish.
	//
	// DIQQAT — bu yerda avval MA'LUMOT YO'QOLISHI xatosi bor edi: PNG→JPEG
	// o'tishda fayl avval Rename bilan .jpg ga ko'chirilardi, keyin yozilardi,
	// agar siqilgan hajm aslidan KATTA chiqsa esa `os.Remove(newPath)` asl
	// faylni o'chirar, undan keyingi `os.Rename(newPath, path)` esa allaqachon
	// yo'q bo'lgan faylga urinardi (izoh "asl fayl joyida" derdi, lekin u
	// yo'q edi). Natijada fayl butunlay yo'qolardi, DB'da esa 404 beradigan
	// yozuv qolardi.
	//
	// Yangi qoida: asl fayl faqat yangi fayl muvaffaqiyatli yozilganidan
	// KEYIN o'chiriladi. Siqish foyda bermasa — hech narsaga tegilmaydi.
	// PNG → JPEG konversiyasi OLIB TASHLANDI. Sabablari:
	//
	//  1. U amalda O'LIK edi: hasAlpha() `case *image.RGBA: return true`
	//     degani uchun PNG dekodlangan rasm deyarli har doim "alpha bor"
	//     hisoblanardi va konversiya hech qachon bajarilmas edi.
	//  2. U xavfli edi: faollashsa yuqoridagi ma'lumot yo'qolishi xatosini
	//     keltirib chiqarardi, shuningdek shaffof fonli PNG'larda fon
	//     qora/oq bo'lib buzilardi (ziyonsiz almashtirish emas).
	//
	// Shuning uchun PNG PNG bo'lib qoladi (shaffoflik saqlanadi), JPEG va
	// WEBP esa JPEG sifatida qayta siqiladi. Fayl nomi endi O'ZGARMAYDI —
	// DB'dagi storage_name har doim diskdagi faylga mos qoladi.
	var buf bytes.Buffer
	target := path
	switch ext {
	case ".png":
		if err := png.Encode(&buf, img); err != nil {
			return path, origSize, false, nil
		}
	default: // .jpg, .jpeg, .webp
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
			return path, origSize, false, nil
		}
	}

	newSize := int64(len(buf.Bytes()))

	// Siqilgan fayl aslidan katta bo'lsa — HICH NARSAGA TEGILMAYMIZ
	if newSize >= origSize {
		return path, origSize, false, nil
	}

	// Avval yangi faylni yozamiz (kerak bo'lsa alohida nomga)
	if err := os.WriteFile(target, buf.Bytes(), 0644); err != nil {
		if target != path {
			os.Remove(target) // yarim yozilgan nusxani qoldirmaymiz
		}
		return path, origSize, false, nil
	}
	// Yozilganini tasdiqlaymiz
	if st, err := os.Stat(target); err != nil || st.Size() != newSize {
		if target != path {
			os.Remove(target)
		}
		return path, origSize, false, nil
	}
	// Endigina asl faylni o'chirish XAVFSIZ
	if target != path {
		if err := os.Remove(path); err != nil {
			log.Printf("⚠ Rasm siqildi, lekin eski nusxa o'chirilmadi (%s): %v", filepath.Base(path), err)
		}
	}

	log.Printf("🗜 Rasm siqildi: %s → %s (%s → %s)", filepath.Base(path), filepath.Base(target),
		humanSize(origSize), humanSize(newSize))
	return target, newSize, true, nil
}

// resizeImage — rasmni maksimal o'lchamgacha kamaytirish (bilinear, sodda)
func resizeImage(img image.Image, maxDim int) image.Image {
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()

	// Masshtab
	scale := 1.0
	if w > h {
		if w > maxDim {
			scale = float64(maxDim) / float64(w)
		}
	} else {
		if h > maxDim {
			scale = float64(maxDim) / float64(h)
		}
	}
	if scale >= 1.0 {
		return img
	}

	newW := int(float64(w) * scale)
	newH := int(float64(h) * scale)

	dst := image.NewRGBA(image.Rect(0, 0, newW, newH))
	src := img

	for y := 0; y < newH; y++ {
		for x := 0; x < newW; x++ {
			// Source koordinatalari
			sx := int(float64(x) / scale)
			sy := int(float64(y) / scale)
			if sx >= w {
				sx = w - 1
			}
			if sy >= h {
				sy = h - 1
			}
			dst.Set(x, y, src.At(sx, sy))
		}
	}
	return dst
}

// hasAlpha — rasmda shaffoflik bormi
func hasAlpha(img image.Image) bool {
	switch img.(type) {
	case *image.RGBA:
		// RGBA da alpha bor, lekin hammasi 255 bo'lishi mumkin — tekshirish qimmat
		// Xavfsizroq: PNG bo'lsa alpha deb hisoblaymiz
		return true
	}
	return false
}

// compressUploadedFile — upload paytida chaqiriladi
// Qaytarish: (yangi storage nomi, yangi hajm, siqilganmi)
//
// Yakuniy nomni compressImage o'zi aytadi: eski kod nomni `os.Stat` bilan
// "taxmin" qilardi va noto'g'ri bo'lsa DB'ga eski (endik mavjud bo'lmagan)
// nom yozilardi.
func compressUploadedFile(storageName, originalName string) (string, int64, bool) {
	path := filepath.Join(cfg.DataDir, storageName)
	finalPath, newSize, compressed, err := compressImage(path)
	if err != nil {
		return storageName, 0, false
	}
	if !compressed {
		return storageName, newSize, false
	}
	finalName, err := filepath.Rel(cfg.DataDir, finalPath)
	if err != nil || strings.Contains(finalName, "..") {
		// kutilmagan holat — xavfsiz variant: eski nom
		return storageName, newSize, true
	}
	return filepath.ToSlash(finalName), newSize, true
}

var _ = fmt.Sprintf // import saqlash uchun

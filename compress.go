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
// Qaytarish: (yangi hajm, siqilganmi, xato)
func compressImage(path string) (int64, bool, error) {
	ext := strings.ToLower(filepath.Ext(path))

	// Faqat rasm turlari
	switch ext {
	case ".jpg", ".jpeg", ".png", ".webp":
	default:
		return 0, false, nil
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
		return 0, false, err
	}

	origSize := int64(len(data))

	// O'lchami kichik bo'lsa — siqish shart emas
	if origSize < int64(thresholdKB)*1024 {
		return origSize, false, nil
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
		return origSize, false, nil // buzilgan fayl — o'zgartirmaslik
	}

	// O'lchamni kamaytirish (agar katta bo'lsa)
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	if w > maxDim || h > maxDim {
		img = resizeImage(img, maxDim)
		bounds = img.Bounds()
		w, h = bounds.Dx(), bounds.Dy()
	}

	// Siqilgan faylni yaratish
	var buf bytes.Buffer
	if ext == ".png" {
		// PNG — transparentlik mumkin, lekin JPEG sifatli siqish afzal
		// Agar rasmda alpha bor bo'lsa — PNG sifatida, yo'q bo'lsa JPEG
		if hasAlpha(img) {
			if err := png.Encode(&buf, img); err != nil {
				return origSize, false, nil
			}
		} else {
			if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
				return origSize, false, nil
			}
			// PNG dan JPEG ga o'tish — fayl nomini yangilash kerak
			newPath := strings.TrimSuffix(path, filepath.Ext(path)) + ".jpg"
			if err := os.Rename(path, newPath); err != nil {
				return origSize, false, nil
			}
			if err := os.WriteFile(newPath, buf.Bytes(), 0644); err != nil {
				return origSize, false, nil
			}
			newSize := int64(len(buf.Bytes()))
			if newSize < origSize {
				return newSize, true, nil
			}
			// Siqilgan katta bo'lsa — asl faylni qaytarish
			os.Remove(newPath)
			os.Rename(newPath, path) // nomni qaytarish (rename xato bo'lsa ham asl fayl joyida)
			return origSize, false, nil
		}
	} else {
		if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
			return origSize, false, nil
		}
	}

	newSize := int64(len(buf.Bytes()))

	// Siqilgan fayl aslidan katta bo'lsa — o'zgartirmaslik
	if newSize >= origSize {
		return origSize, false, nil
	}

	// Yozish
	if err := os.WriteFile(path, buf.Bytes(), 0644); err != nil {
		return origSize, false, nil
	}

	log.Printf("🗜 Rasm siqildi: %s (%s → %s)", filepath.Base(path), humanSize(origSize), humanSize(newSize))
	return newSize, true, nil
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
func compressUploadedFile(storageName, originalName string) (string, int64, bool) {
	path := filepath.Join(cfg.DataDir, storageName)
	newSize, compressed, err := compressImage(path)
	if err != nil {
		return storageName, 0, false
	}
	if !compressed {
		return storageName, newSize, false
	}
	// PNG → JPEG o'tgan bo'lsa, nom o'zgargan bo'lishi mumkin
	finalName := storageName
	if strings.ToLower(filepath.Ext(path)) != ".jpg" && strings.ToLower(filepath.Ext(path)) != ".jpeg" {
		// Fayl mavjudligini tekshirish
		if _, err := os.Stat(path); os.IsNotExist(err) {
			// PNG dan JPEG ga o'tgan — yangi nom
			finalName = strings.TrimSuffix(storageName, filepath.Ext(storageName)) + ".jpg"
		}
	}
	return finalName, newSize, true
}

var _ = fmt.Sprintf // import saqlash uchun

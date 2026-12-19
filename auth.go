package main

import (
	"log"
	"net/http"
	"regexp"
	"strings"
)

// ---------- Sessiya ----------

func getSessionUser(r *http.Request) *UserRecord {
	cookie, err := r.Cookie("session_token")
	if err != nil {
		return nil
	}
	// Xavfsiz: cookie qiymati FAQAT DB'dagi sessiya tokeni bo'lishi mumkin.
	// (Eski «username = token» fallback'i olib tashlandi — u orqali
	// session_token: admin cookie qo'yib admin bo'lib kirish mumkin edi)
	username, ok := db.GetSessionUser(cookie.Value)
	if !ok {
		return nil
	}
	u, err := db.GetUser(username)
	if err != nil {
		return nil
	}
	db.TouchSession(username, cookie.Value)
	return u
}

func requireLogin(w http.ResponseWriter, r *http.Request) *UserRecord {
	u := getSessionUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", 302)
		return nil
	}
	return u
}

func requireAdmin(w http.ResponseWriter, r *http.Request) *UserRecord {
	u := requireLogin(w, r)
	if u == nil {
		return nil
	}
	if !u.IsAdmin {
		jsonErrI18n(w, r, 403, "no_permission")
		return nil
	}
	return u
}

// ---------- Auth handlerlar ----------

func handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		username := r.FormValue("username")
		password := r.FormValue("password")

		// Brute-force himoyasi: IP + login bo'yicha 5 ta noto'g'ri urinish
		// → 15 daqiqa blok (loginlimit.go). Avval bu funksiyalar yozilgan
		// bo'lib, hech qayerda chaqirilmagan — blok umuman ishlamagan.
		ip := clientIP(r)
		if blocked, waitLeft := isLoginBlocked(ip, username); blocked {
			// Audit yozuvi recordFailedLogin'da allaqachon bor — bu yerda
			// takror yozsak, blok davridagi har bir urinish jurnalni to'ldiradi
			renderTmpl(w, "login.html", map[string]interface{}{
				"Error":      i18nErr(r, "login_blocked") + " (" + formatRemaining(waitLeft) + ")",
				"RegEnabled": db.GetSetting("registration_enabled") != "0",
			})
			return
		}

		var u *UserRecord
		var err error

		// LDAP tekshiruvi (agar yoqilgan bo'lsa)
		if ldapEnabled() {
			ldapURL := db.GetSetting("ldap_url")
			ldapBase := db.GetSetting("ldap_base")
			ldapUserDomain := db.GetSetting("ldap_user_domain")
			// Parolni va PII ni log'ga yozmaymiz (eski log user/url/base ni
			// ochiq yuborardi).
			log.Printf("[LDAP] login attempt: user=%s", sanitizeLogLine(username))
			if ldapURL != "" {
				ldapOK := false

				// 1-usul: sAMAccountName bilan to'g'ridan-to'g'ri bind (AD: DOMAIN\user yoki user)
				_, e := ldapBind(ldapURL, username, password)
				if e == nil {
					ldapOK = true
				} else {
					log.Printf("[LDAP] sAMAccountName bind failed: %v", e)
				}

				// 2-usul: DOMAIN\username (down-level)
				if !ldapOK && ldapUserDomain != "" && !strings.Contains(username, "\\") {
					dom := ldapUserDomain
					if idx := strings.Index(dom, "."); idx > 0 {
						dom = dom[:idx] // uzautomotors.com -> uzautomotors
					}
					_, e = ldapBind(ldapURL, dom+"\\"+username, password)
					if e == nil {
						ldapOK = true
					} else {
						log.Printf("[LDAP] DOMAIN\\user bind failed: %v", e)
					}
				}

				// 3-usul: UPN (user@domain.com)
				if !ldapOK && ldapUserDomain != "" && !strings.Contains(username, "@") {
					_, e = ldapBind(ldapURL, username+"@"+ldapUserDomain, password)
					if e == nil {
						ldapOK = true
					} else {
						log.Printf("[LDAP] UPN bind failed: %v", e)
					}
				}

				// 4-usul: to'liq DN (CN=username,base)
				if !ldapOK && ldapBase != "" {
					var userDN string
					// Login DN komponentlariga chiqmasligi uchun RFC 4514
					// bo'yicha escape qilinadi: avval "CN=a,DC=x" ko'rinishidagi
					// kiritilgan login DN'ni buzib, boshqa obyektga bind
					// qilish mumkin edi.
					if strings.Contains(ldapBase, "{username}") {
						userDN = strings.Replace(ldapBase, "{username}", escapeLDAPDN(username), 1)
					} else {
						userDN = "CN=" + escapeLDAPDN(username) + "," + ldapBase
					}
					_, e = ldapBind(ldapURL, userDN, password)
					if e == nil {
						ldapOK = true
					} else {
						log.Printf("[LDAP] CN DN bind failed: %v", e)
					}
				}

				if ldapOK {
					log.Printf("[LDAP] SUCCESS: user=%s", username)
					// Kirish manbai — admin panelda parol almashtirish
					// ogohlantirishi uchun ("bu foydalanuvchi AD orqali kiradi")
					db.MarkAuthSource(username, "ldap")
					// LDAP muvaffaqiyatli — lokal foydalanuvchini topish yoki yaratish
					u, err = db.GetUser(username)
					if err != nil {
						_, createErr := db.CreateLDAPUser(username)
						if createErr == nil {
							u, err = db.GetUser(username)
						} else {
							err = createErr
						}
					}
					// Eski o'chirilgan hisob bo'lsa (username band) — qayta yaratish
					if err != nil && u == nil {
						db.conn.Exec("UPDATE users SET username = username || '-old-' || CAST(id AS TEXT) WHERE username = ?", username)
						_, createErr := db.CreateLDAPUser(username)
						if createErr == nil {
							u, err = db.GetUser(username)
						} else {
							err = createErr
						}
					}
					// LDAP atributlarini olish va saqlash
					if err == nil && u != nil {
						ldapURL := db.GetSetting("ldap_url")
						ldapBase := db.GetSetting("ldap_base")
						ldapBindDN := db.GetSetting("ldap_bind_dn")
						ldapBindPW, _ := decryptString(db.GetSetting("ldap_bind_password"))
						if ldapURL != "" && ldapBase != "" && ldapBindDN != "" {
							// LDAP filter: (sAMAccountName=username) — qiymat
							// RFC 4515 bo'yicha escape qilinadi (LDAP injection)
							ldapFilter := "(sAMAccountName=" + escapeLDAPFilter(username) + ")"
							log.Printf("[LDAP] searching attributes for %s", sanitizeLogLine(username))

							// Use ldapsearch command (more reliable than manual BER parsing)
							attrs, searchErr := ldapSearchViaCommand(ldapURL, ldapBindDN, ldapBindPW, ldapBase, ldapFilter, []string{"displayName", "telephoneNumber", "department", "title"})
							if searchErr != nil {
								log.Printf("[LDAP] attribute search error: %v", searchErr)
							}
							// Xavfsizlik: atributlarning O'ZI log'ga yozilmaydi.
							// displayName/telephoneNumber — xodimning shaxsiy
							// ma'lumoti (shartli PII). Jurnal ko'pincha keng
							// doiraga ochiq yoki log yig'uv tizimga uzatiladi,
							// holbuki bu ma'lumot allaqachon DB'da saqlanadi va
							// kerak bo'lsa shu yerdan olinadi.
							if searchErr == nil && len(attrs) > 0 {
								fullName := attrs["displayName"]
								phone := attrs["telephoneNumber"]
								department := attrs["department"]
								position := attrs["title"]
								db.UpdateUserLDAPAttributes(username, fullName, phone, department, position)
								log.Printf("[LDAP] attributes saved for %s (%d ta maydon to'ldirildi)",
									sanitizeLogLine(username), len(attrs))
							} else if searchErr != nil {
								log.Printf("[LDAP] attribute search failed: %v", searchErr)
							}
						}
					}
				}
			}
		}

		// LDAP ishlamasa yoki yoqilmagan bo'lsa — oddiy parol tekshiruvi
		if err != nil || u == nil {
			u, err = db.CheckPassword(username, password)
			if err == nil && u != nil {
				// Lokal parol bilan kirdi — panelda "lokal parol" holati
				db.MarkAuthSource(username, "local")
			}
		}

		if err != nil {
			recordFailedLogin(ip, username)
			db.AddAudit(username, "login_failed", "", ip)
			renderTmpl(w, "login.html", map[string]interface{}{"Error": i18nErr(r, "login_wrong"), "RegEnabled": db.GetSetting("registration_enabled") != "0"})
			return
		}

		// 2FA tekshiruvi — agar foydalanuvchida yoqilgan bo'lsa
		if u.TotpEnabled {
			totpCode := r.FormValue("totp_code")
			if totpCode == "" {
				// Kod kiritilmagan — 2FA sahifasini ko'rsatish
				renderTmpl(w, "login.html", map[string]interface{}{
					"Show2FA":    true,
					"Username":   u.Username,
					"RegEnabled": db.GetSetting("registration_enabled") != "0",
				})
				return
			}
			if !verifyTotpForLogin(u.Username, totpCode) {
				// 2FA kodini taxmin qilish ham urinishlar hisobiga kiradi
				recordFailedLogin(ip, username)
				db.AddAudit(u.Username, "login_failed", "2fa kod noto'g'ri", ip)
				renderTmpl(w, "login.html", map[string]interface{}{
					"Show2FA":    true,
					"Username":   u.Username,
					"Error":      i18nErr(r, "2fa_bad_code"),
					"RegEnabled": db.GetSetting("registration_enabled") != "0",
				})
				return
			}
		}

		// Muvaffaqiyatli kirish — urinishlar hisoblagichi tozalanadi
		clearLoginAttempts(ip, username)

		// Yangi sessiya tokeni yaratish
		sessionToken := randomToken() + randomToken()
		db.CreateSession(u.Username, sessionToken)
		db.AddAudit(u.Username, "login", "", ip)
		http.SetCookie(w, &http.Cookie{Name: "session_token", Value: sessionToken, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 86400 * 7})
		http.Redirect(w, r, "/dashboard", 302)
		return
	}
	renderTmpl(w, "login.html", map[string]interface{}{"RegEnabled": db.GetSetting("registration_enabled") != "0"})
}

func handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		if db.GetSetting("registration_enabled") == "0" {
			renderTmpl(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_disabled")})
			return
		}
		username := r.FormValue("username")
		password := r.FormValue("password")
		// Parol uzunligi — admin/CLI tomonidagi talab bilan BIR XIL (8).
		// Avval 4 belgi yetarli edi: bu ichki tarmoqdagi hisoblar uchun
		// juda zaif (4 belgili raqamli parol brutfors bilan bir necha
		// daqiqada topiladi).
		if len(username) < 3 || len(password) < 8 {
			renderTmpl(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_short")})
			return
		}
		// Username validatsiyasi — faqat harf, raqam, . _ - (XSS/injection himoyasi)
		if !regexp.MustCompile(`^[a-zA-Z0-9._-]{3,64}$`).MatchString(username) {
			renderTmpl(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_invalid_username")})
			return
		}
		_, err := db.CreateUser(username, password, false)
		if err != nil {
			renderTmpl(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_taken")})
			return
		}
		db.AddAudit(username, "register", "", clientIP(r))
		http.Redirect(w, r, "/login", 302)
		return
	}
	if db.GetSetting("registration_enabled") == "0" {
		renderTmpl(w, "register.html", map[string]string{"Error": i18nErr(r, "reg_disabled")})
		return
	}
	renderTmpl(w, "register.html", nil)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	if u := getSessionUser(r); u != nil {
		db.AddAudit(u.Username, "logout", "", clientIP(r))
		if c, err := r.Cookie("session_token"); err == nil {
			db.DeleteSession(u.Username, c.Value)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "session_token", Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	http.Redirect(w, r, "/", 302)
}

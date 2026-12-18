package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ---------- LDAP ----------

func ldapEnabled() bool {
	return db.GetSetting("ldap_enabled") == "1"
}

// ldapTLSConfig — LDAPS uchun TLS konfiguratsiyasi.
// LDAP_LDAP_CA env yoki ldap_ca fayli bo'lsa — sertifikat tekshiriladi;
// aks holda tizim root sertifikatlaridan foydalaniladi (InsecureSkipVerify EMAS).
func ldapTLSConfig() *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	caFile := getEnv("LDAP_CA_FILE", "")
	if caFile == "" {
		if _, err := os.Stat("ldap_ca.pem"); err == nil {
			caFile = "ldap_ca.pem"
		}
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err == nil {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				cfg.RootCAs = pool
			}
		}
	}
	return cfg
}

// berReadLength — BER uzunlik oktetini O'QIYDI (dekodlash).
// Diqqat: bu faylda kodlash uchun berLength(n int) ham bor — nomlar
// farq qiladi. Qaytaradi: (uzunlik, sarlavhadan keyin qolgan indeks, xato)
func berReadLength(b []byte, i int) (int, int, error) {
	if i >= len(b) {
		return 0, 0, fmt.Errorf("BER: uzunlik oktet yo'q")
	}
	l := int(b[i])
	i++
	switch {
	case l < 0x80:
		return l, i, nil
	case l == 0x80:
		return 0, 0, fmt.Errorf("BER: aniqlanmagan uzunlik qo'llab-quvvatlanmaydi")
	case l > 0x80 && l < 0x85:
		n := l - 0x80
		if i+n > len(b) {
			return 0, 0, fmt.Errorf("BER: uzunlik oktetlari yetishmaydi")
		}
		val := 0
		for k := 0; k < n; k++ {
			val = val<<8 | int(b[i+k])
		}
		return val, i + n, nil
	default:
		return 0, 0, fmt.Errorf("BER: noto'g'ri uzunlik belgisi 0x%02X", l)
	}
}

// berParseBindResult — LDAP BindResponse'ni TO'G'RI qayta ishlaydi.
//
// Eski kod buferda 0x0A 0x01 0x00 (resultCode=0) ketma-ketligini ISTALGAN
// joydan qidirardi. Bu fail-open: server xato javobida (resultCode=49) shu
// uch baytni matn yoki matchedDN ichida qaytarsa, noto'g'ri parol
// "muvaffaqiyatli" deb o'qilardi. Soxta LDAP server bilan yozilgan test
// (TestLDAPBindResponses/xabar_icida_nol_pattern) xatolikni isbotladi.
//
// Bu funksiya tuzilmani oktetma-oktet yurib ochadi va resultCode'ni faqat
// BindResponse ichidagi aniq joyidan oladi.
//
// Qaytaradi: (resultCode, matchedDN, xato)
func berParseBindResult(b []byte) (int, string, error) {
	i := 0
	// LDAPMessage ::= SEQUENCE { msgID, protocolOp, controls [0] OPTIONAL }
	if i >= len(b) || b[i] != 0x30 {
		return -1, "", fmt.Errorf("LDAP javob: tashqi SEQUENCE kutilmagan")
	}
	i++
	var err error
	tl, i, err := berReadLength(b, i)
	if err != nil {
		return -1, "", err
	}
	if tl < 0 || i+tl > len(b) {
		return -1, "", fmt.Errorf("LDAP javob: tashqi SEQUENCE uzunligi yetishmaydi (%d > %d)", tl, len(b)-i)
	}
	// msgID
	if i >= len(b) || b[i] != 0x02 {
		return -1, "", fmt.Errorf("LDAP javob: msgID kutilmagan")
	}
	i++
	mlen, i, err := berReadLength(b, i)
	if err != nil {
		return -1, "", err
	}
	// msgID qiymatidan o'tamiz. Chegara tekshiruvi majburiy: kesilgan yoki
	// yolg'on uzunlikdagi javobda i massivdan chiqib ketadi (testda topilgan
	// panic: index out of range).
	if mlen < 0 || i+mlen > len(b) {
		return -1, "", fmt.Errorf("LDAP javob: msgID uzunligi chegaradan tashqarida")
	}
	i += mlen
	// BindResponse [APPLICATION 1] = 0x61
	if i >= len(b) {
		return -1, "", fmt.Errorf("LDAP javob: javob kesilgan (BindResponse yo'q)")
	}
	if b[i] != 0x61 {
		return -1, "", fmt.Errorf("LDAP javob: BindResponse kutilmagan (topildi 0x%02X)", b[i])
	}
	i++
	rlen, i, err := berReadLength(b, i)
	if err != nil {
		return -1, "", err
	}
	if rlen < 0 || i+rlen > len(b) {
		return -1, "", fmt.Errorf("LDAP javob: BindResponse uzunligi chegaradan tashqarida")
	}
	end := i + rlen
	// LDAPResult ::= SEQUENCE { resultCode ENUMERATED, matchedDN OCTET STRING, ... }
	if i >= len(b) || b[i] != 0x30 {
		return -1, "", fmt.Errorf("LDAP javob: LDAPResult kutilmagan")
	}
	i++
	if _, i, err = berReadLength(b, i); err != nil {
		return -1, "", err
	}
	if i+3 > len(b) || b[i] != 0x0A || b[i+1] != 0x01 {
		return -1, "", fmt.Errorf("LDAP javob: resultCode (ENUMERATED) kutilmagan")
	}
	code := int(b[i+2])
	i += 3
	dn := ""
	if i < end && b[i] == 0x04 {
		i++
		var dlen int
		if dlen, i, err = berReadLength(b, i); err != nil {
			return code, "", nil // DN muhim emas, kod yetarli
		}
		if dlen >= 0 && i+dlen <= len(b) {
			dn = string(b[i : i+dlen])
		}
	}
	return code, dn, nil
}

// checkLDAPResult — javobni o'qib, muvaffaqiyat/failure'ni aniq ajratadi
func checkLDAPResult(resp []byte, what string) error {
	code, dn, err := berParseBindResult(resp)
	if err != nil {
		return fmt.Errorf("%s javob o'qilmadi: %v", what, err)
	}
	if code != 0 {
		return fmt.Errorf("%s: LDAP kodi %d (%s)", what, code, ldapResultText(code))
	}
	// Muvaffaqiyatli bind'da server odatda bog'langan DN'ni qaytaradi.
	// Anonim (bo'sh parol) bind'da u bo'sh bo'ladi — shuni ham belgilaymiz.
	_ = dn
	return nil
}

func ldapResultText(code int) string {
	switch code {
	case 1:
		return "operationalError"
	case 7:
		return "authMethodNotSupported"
	case 48:
		return "inappropriateAuthentication"
	case 49:
		return "parol yoki login noto'g'ri"
	case 50:
		return "foydalanuvchi bloklangan"
	case 51:
		return "parol muddati tugagan"
	case 53:
		return "server xavfsiz kanal talab qilmoqda"
	default:
		return fmt.Sprintf("xato kodi %d", code)
	}
}

// escapeLDAPDN — DN komponentini RFC 4514 bo'yicha escape qiladi.
// Eski kod "CN=" + username + "," + base ni escape'siz qurardi — login
// tarkibida ',' yoki '=' bo'lsa DN boshqa obyektga aylanishi mumkin edi.
// (Filter uchun escapeLDAPFilter allaqachon ishlatilgan edi.)
func escapeLDAPDN(s string) string {
	var sb strings.Builder
	for i, r := range s {
		switch r {
		case ',', '+', '"', '\\', '<', '>', ';', '=':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		case '#', ' ':
			if i == 0 {
				sb.WriteByte('\\')
			}
			sb.WriteRune(r)
		case '\x00':
			sb.WriteString("\\00")
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func ldapBind(url, bindDN, bindPassword string) (string, error) {
	// LDAP URL: ldap://host:389 or ldaps://host:636
	// Use LDAP simple bind via HTTP-like approach: we use net/ldap is not in stdlib.
	// Instead, use a lightweight approach: try LDAP bind via raw connection.
	// For simplicity and no external deps, we use a minimal LDAP bind implementation.
	return ldapSimpleBind(url, bindDN, bindPassword)
}

func ldapSimpleBind(url, dn, password string) (string, error) {
	// Bo'sh parol bilan simple bind — RFC 4513ga ko'ra ANONIM bind. Ko'p
	// server (shu jumladan Samba va ba'zi AD konfiguratsiyalari) uni
	// muvaffaqiyatli deb qaytaradi. Eski kod buni cheklamagani uchun
	// "parolsiz" kirish mumkin edi — testda isbotlandi.
	if strings.TrimSpace(dn) == "" {
		return "", fmt.Errorf("LDAP: bind DN bo'sh")
	}
	if password == "" {
		return "", fmt.Errorf("LDAP: parol bo'sh (anonim bind taqiqlangan)")
	}

	// Parse URL
	var host string
	var useTLS bool
	if strings.HasPrefix(url, "ldaps://") {
		useTLS = true
		host = strings.TrimPrefix(url, "ldaps://")
	} else {
		host = strings.TrimPrefix(url, "ldap://")
	}
	if !strings.Contains(host, ":") {
		if useTLS {
			host += ":636"
		} else {
			host += ":389"
		}
	}

	var conn net.Conn
	var err error
	if useTLS {
		conn, err = tls.Dial("tcp", host, ldapTLSConfig())
	} else {
		conn, err = net.Dial("tcp", host)
	}
	if err != nil {
		return "", fmt.Errorf("LDAP ulanish xato: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Build LDAP BindRequest (BER encoding)
	// Simplified: send BindRequest with simple bind
	bindReq := buildLDAPBindRequest(dn, password)
	_, err = conn.Write(bindReq)
	if err != nil {
		return "", fmt.Errorf("LDAP yuborish xato: %v", err)
	}

	// Read response
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return "", fmt.Errorf("LDAP javob xato: %v", err)
	}

	// Javobni TO'G'RI qayta ishlash (eski: buferda 0x0A 0x01 0x00 qidirish
	// edi — xato javobdagi shu baytlar "muvaffaqiyat" deb o'qilardi)
	if err := checkLDAPResult(buf[:n], "bind"); err != nil {
		return "", err
	}
	return dn, nil
}

func buildLDAPBindRequest(dn, password string) []byte {
	// LDAP message: SEQUENCE { messageID INTEGER, BindRequest [APPLICATION 0] }
	// BindRequest ::= [APPLICATION 0] SEQUENCE {
	//   version INTEGER (3),
	//   name LDAPDN,
	//   authentication AuthenticationChoice { simple: OCTET STRING }
	// }

	// BindRequest body
	var bindBody []byte
	// version: 3
	bindBody = append(bindBody, 0x02, 0x01, 0x03)
	// name (DN) — proper BER length encoding
	dnBytes := []byte(dn)
	bindBody = append(bindBody, 0x04)
	bindBody = append(bindBody, berLength(len(dnBytes))...)
	bindBody = append(bindBody, dnBytes...)
	// simple authentication: [0] OCTET STRING
	pwBytes := []byte(password)
	bindBody = append(bindBody, 0x80)
	bindBody = append(bindBody, berLength(len(pwBytes))...)
	bindBody = append(bindBody, pwBytes...)

	// BindRequest: [APPLICATION 0] = 0x60
	var bindReq []byte
	bindReq = append(bindReq, 0x60)
	bindReq = append(bindReq, berLength(len(bindBody))...)
	bindReq = append(bindReq, bindBody...)

	// messageID: INTEGER 1
	var msgID []byte
	msgID = append(msgID, 0x02, 0x01, 0x01)

	// Full LDAPMessage: SEQUENCE { messageID, bindReq }
	fullBody := append(msgID, bindReq...)
	var result []byte
	result = append(result, 0x30)
	result = append(result, berLength(len(fullBody))...)
	result = append(result, fullBody...)
	return result
}

func berLength(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	// Long form: first byte = 0x80 | number_of_length_bytes
	var lenBytes []byte
	tmp := n
	for tmp > 0 {
		lenBytes = append([]byte{byte(tmp & 0xFF)}, lenBytes...)
		tmp >>= 8
	}
	// Remove leading zero if high bit set (to avoid negative interpretation)
	if len(lenBytes) > 0 && lenBytes[0]&0x80 != 0 {
		lenBytes = append([]byte{0x00}, lenBytes...)
	}
	return append([]byte{byte(0x80 | len(lenBytes))}, lenBytes...)
}

// ldapSearch — LDAP SearchRequest yuborish va atributlarni olish
// escapeLDAPFilter — foydalanuvchi kiritgan qiymatni LDAP filtriga
// xavfsiz joylashtirish (RFC 4515). Aks holda login maydoniga `*`, `)(`,
// `\` kiritish filtr mantiqini o'zgartiradi (LDAP injection).
func escapeLDAPFilter(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString("\\5c")
		case '*':
			b.WriteString("\\2a")
		case '(':
			b.WriteString("\\28")
		case ')':
			b.WriteString("\\29")
		case 0:
			b.WriteString("\\00")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// sanitizeLogLine — log'ga yoziladigan qatorni bir qatorga keltiradi
// (yangi qator/CR orqali soxta log yozuvlari qo'shilishining oldini oladi).
func sanitizeLogLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}

func ldapSearch(url, bindDN, bindPassword, searchBase, filter string, attributes []string) (map[string]string, error) {
	// Parse URL
	var host string
	var useTLS bool
	if strings.HasPrefix(url, "ldaps://") {
		useTLS = true
		host = strings.TrimPrefix(url, "ldaps://")
	} else {
		host = strings.TrimPrefix(url, "ldap://")
	}
	if !strings.Contains(host, ":") {
		if useTLS {
			host += ":636"
		} else {
			host += ":389"
		}
	}

	var conn net.Conn
	var err error
	if useTLS {
		conn, err = tls.Dial("tcp", host, ldapTLSConfig())
	} else {
		conn, err = net.Dial("tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("LDAP ulanish xato: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Bind
	bindReq := buildLDAPBindRequest(bindDN, bindPassword)
	_, err = conn.Write(bindReq)
	if err != nil {
		return nil, fmt.Errorf("LDAP bind yuborish xato: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return nil, fmt.Errorf("LDAP bind javob xato: %v", err)
	}
	// Eski: bytes.Contains(resp, {0x0A,0x01,0x00}) — xuddi shu fail-open
	// xatolik. Endi tuzilma bo'yicha to'g'ri o'qiladi.
	if err := checkLDAPResult(buf[:n], "bind"); err != nil {
		return nil, err
	}

	// 2. SearchRequest
	searchReq := buildLDAPSearchRequest(searchBase, filter, attributes)
	_, err = conn.Write(searchReq)
	if err != nil {
		return nil, fmt.Errorf("LDAP search yuborish xato: %v", err)
	}

	// Read all responses until SearchResultDone
	result := make(map[string]string)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		if n == 0 {
			break
		}
		respData := buf[:n]
		// Parse SearchResultEntry (application tag 4 = 0x64)
		attrs := parseLDAPSearchEntry(respData)
		for k, v := range attrs {
			result[k] = v
		}
		// Check for SearchResultDone (application tag 5 = 0x65)
		if bytes.Contains(respData, []byte{0x65}) {
			break
		}
	}

	return result, nil
}

func buildLDAPSearchRequest(baseDN, filter string, attributes []string) []byte {
	var searchBody []byte

	// baseObject
	baseBytes := []byte(baseDN)
	searchBody = append(searchBody, 0x04)
	searchBody = append(searchBody, berLength(len(baseBytes))...)
	searchBody = append(searchBody, baseBytes...)

	// scope: wholeSubtree (2)
	searchBody = append(searchBody, 0x40, 0x01, 0x02)

	// derefAliases: neverDerefAliases (0)
	searchBody = append(searchBody, 0x40, 0x01, 0x00)

	// sizeLimit: 0 (no limit)
	searchBody = append(searchBody, 0x02, 0x01, 0x00)

	// timeLimit: 10 seconds
	searchBody = append(searchBody, 0x02, 0x01, 0x0A)

	// typesOnly: FALSE
	searchBody = append(searchBody, 0x01, 0x01, 0x00)

	// filter: (sAMAccountName=username)
	filterBytes := []byte(filter)
	var filterBody []byte
	attrName := []byte("sAMAccountName")
	filterBody = append(filterBody, 0x04)
	filterBody = append(filterBody, berLength(len(attrName))...)
	filterBody = append(filterBody, attrName...)
	matchingOID := []byte{0x2A, 0x86, 0x48, 0x06, 0x81, 0x01, 0x0C, 0x01, 0x15}
	filterBody = append(filterBody, 0x06)
	filterBody = append(filterBody, berLength(len(matchingOID))...)
	filterBody = append(filterBody, matchingOID...)
	filterBody = append(filterBody, 0x04)
	filterBody = append(filterBody, berLength(len(filterBytes))...)
	filterBody = append(filterBody, filterBytes...)

	var filterReq []byte
	filterReq = append(filterReq, 0xA3)
	filterReq = append(filterReq, berLength(len(filterBody))...)
	filterReq = append(filterReq, filterBody...)
	searchBody = append(searchBody, filterReq...)

	// attributes
	var attrList []byte
	for _, attr := range attributes {
		attrBytes := []byte(attr)
		attrList = append(attrList, 0x04)
		attrList = append(attrList, berLength(len(attrBytes))...)
		attrList = append(attrList, attrBytes...)
	}
	var attrSeq []byte
	attrSeq = append(attrSeq, 0x30)
	attrSeq = append(attrSeq, berLength(len(attrList))...)
	attrSeq = append(attrSeq, attrList...)
	searchBody = append(searchBody, attrSeq...)

	var searchReq []byte
	searchReq = append(searchReq, 0x63)
	searchReq = append(searchReq, berLength(len(searchBody))...)
	searchReq = append(searchReq, searchBody...)

	var msgID []byte
	msgID = append(msgID, 0x02, 0x01, 0x02)

	fullBody := append(msgID, searchReq...)
	var result []byte
	result = append(result, 0x30)
	result = append(result, berLength(len(fullBody))...)
	result = append(result, fullBody...)
	return result
}

func parseLDAPSearchEntry(data []byte) map[string]string {
	result := make(map[string]string)

	// LDAP search result entries contain attribute-value pairs in BER encoding
	// Format: SEQUENCE { objectDN, partialAttributeList }
	// partialAttributeList: SEQUENCE OF partialAttribute
	// partialAttribute: SEQUENCE { attributeDesc, SET OF values }
	// value: OCTET STRING

	// For simplicity, we'll use a more robust approach: convert to string and search for patterns
	// This works because LDAP attribute names are ASCII and values are usually UTF-8

	str := string(data)

	// Helper to extract attribute value after attribute name
	// Pattern: attribute_name followed by length byte(s) and then the value
	extractAttr := func(attrName string) string {
		// Find the attribute name in the data
		idx := strings.Index(str, attrName)
		if idx < 0 {
			return ""
		}

		// After the attribute name, there should be a SEQUENCE (0x30) containing values
		// Skip to after the attribute name

		// Look for the first 0x04 (OCTET STRING) tag after this point
		// But we need to skip the SET OF and other structures
		// Simple approach: find "attrName" then look for readable text after it

		// Actually, let's use a different approach: find all occurrences of known patterns
		// In LDAP response, after attribute name comes: 0x31 (SET) <len> 0x04 <len> <value>

		// Let's search for the pattern: attrName ... 0x31 ... 0x04 ... <value>
		searchStart := idx + len(attrName)
		if searchStart >= len(str) {
			return ""
		}

		// Find 0x31 (SET OF) after attribute name
		setIdx := strings.IndexByte(str[searchStart:], 0x31)
		if setIdx < 0 {
			return ""
		}
		setIdx += searchStart

		// After 0x31, there's a length byte, then 0x04 (OCTET STRING)
		if setIdx+2 >= len(str) {
			return ""
		}

		// Skip SET tag and its length
		pos := setIdx + 1
		// Read length (could be short or long form)
		if str[pos] < 0x80 {
			pos++
		} else {
			numLenBytes := int(str[pos] & 0x7F)
			pos += numLenBytes + 1
		}

		// Now should be at 0x04 (OCTET STRING)
		if pos >= len(str) || str[pos] != 0x04 {
			return ""
		}
		pos++

		// Read value length
		if pos >= len(str) {
			return ""
		}
		var valLen int
		if str[pos] < 0x80 {
			valLen = int(str[pos])
			pos++
		} else {
			numLenBytes := int(str[pos] & 0x7F)
			pos++
			valLen = 0
			for i := 0; i < numLenBytes && pos < len(str); i++ {
				valLen = valLen*256 + int(str[pos])
				pos++
			}
		}

		// Extract value
		if pos+valLen > len(str) {
			return ""
		}
		return str[pos : pos+valLen]
	}

	result["displayName"] = extractAttr("displayName")
	result["telephoneNumber"] = extractAttr("telephoneNumber")
	result["department"] = extractAttr("department")
	result["title"] = extractAttr("title")

	return result
}

// ldapSearchViaCommand — serverda ldapsearch command orqali atributlarni olish
func ldapSearchViaCommand(url, bindDN, bindPassword, searchBase, filter string, attributes []string) (map[string]string, error) {
	result := make(map[string]string)

	// Parolni vaqtinchalik faylga yozish (ps'da ko'rinmasligi uchun)
	pwFile, err := os.CreateTemp("", "ldap_pw_*")
	if err != nil {
		return nil, fmt.Errorf("parol fayli yaratib bo'lmadi: %v", err)
	}
	defer os.Remove(pwFile.Name())
	pwFile.WriteString(bindPassword)
	pwFile.Close()

	// Build ldapsearch command — parol fayl orqali (-y)
	args := []string{
		"-x",
		"-H", url,
		"-D", bindDN,
		"-y", pwFile.Name(),
		"-b", searchBase,
		filter,
	}
	args = append(args, attributes...)

	cmd := exec.Command("ldapsearch", args...)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ldapsearch failed: %v", err)
	}

	// Parse LDIF output
	lines := strings.Split(string(output), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Check if this is an attribute line (attr: value)
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			attrName := strings.TrimSpace(parts[0])
			attrValue := strings.TrimSpace(parts[1])

			// Skip dn and other non-attribute lines
			if attrName == "dn" || attrName == "search" || attrName == "result" ||
				attrName == "numResponses" || attrName == "numEntries" || attrName == "numReferences" {
				continue
			}

			// Store in map (take first value if multiple)
			if _, exists := result[attrName]; !exists {
				result[attrName] = attrValue
			}
		}
	}

	return result, nil
}

// ---------- Antivirus (ClamAV) ----------


package main

// LDAP bind javobini qayta ishlash testi.
//
// Bu testlar soxta (fayl ichidagi) LDAP serveri bilan ishlaydi — tashqi
// tarmoq talab qilinmaydi, shuning uchun CI'da ham ishlaydi.
//
// Ahamiyati: eski ldapSimpleBind BER javobini "heuristic" o'qib, buferda
// istalgan joyda 0x0A 0x01 0x00 (resultCode=0) qidirardi. Test buni
// isbotladi: resultCode=49 (parol noto'g'ri) javobida shu uch bayt matn
// ichida uchrasa, eski kod "muvaffaqiyatli" deb kirishga ruxsat berardi
// (fail-open). Bo'sh parol ham cheklanmagan edi.

import (
	"net"
	"strings"
	"testing"
	"time"
)

// fakeLDAPServer: bind request'ni oladi, reply'ni qaytaradi.
// Agar gotRequest != nil bo'lsa, mijoz yuborgan paketni saqlaydi.
func fakeLDAPServer(t *testing.T, reply []byte, gotRequest *[]byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _ := c.Read(buf)
		if gotRequest != nil && n > 0 {
			*gotRequest = append((*gotRequest)[:0], buf[:n]...)
		}
		c.Write(reply)
		time.Sleep(150 * time.Millisecond)
	}()
	return ln.Addr().String()
}

// berBindResponse — LDAPMessage { msgID, BindResponse { resultCode,
// matchedDN, errorMessage } } tuzilmasini qo'lda yig'adi (BER).
// Tuzilma (haqiqiy LDAP):
//
//	30 len            -- LDAPMessage SEQUENCE
//	  02 01 <msgID>   -- msgID
//	  61 len          -- BindResponse [APPLICATION 1]
//	    30 len        -- LDAPResult SEQUENCE  <-- shu qatlam tushirib qoldirilgan edi
//	      0A 01 <c>   -- resultCode ENUMERATED
//	      04 len <s>  -- matchedDN
//	      04 len <s>  -- errorMessage
func berBindResponse(msgID, code byte, matchedDN, msg string) []byte {
	result := []byte{0x0A, 0x01, code}
	result = append(result, 0x04, byte(len(matchedDN)))
	result = append(result, []byte(matchedDN)...)
	result = append(result, 0x04, byte(len(msg)))
	result = append(result, []byte(msg)...)

	ldapResult := append([]byte{0x30, byte(len(result))}, result...)

	body := append([]byte{0x61, byte(len(ldapResult))}, ldapResult...)

	seq := []byte{0x02, 0x01, msgID}
	seq = append(seq, body...)

	return append([]byte{0x30, byte(len(seq))}, seq...)
}

func TestLDAPBindResponses(t *testing.T) {
	cases := []struct {
		name   string
		reply  []byte
		wantOK bool
	}{
		{"haqiqiy_muvaffaqiyat", berBindResponse(1, 0, "CN=test,DC=x", ""), true},
		{"haqiqiy_xato_49", berBindResponse(1, 49, "", "invalid credentials"), false},
		// Xato javob, lekin xabar matnida resultCode=0 baytlari bor.
		// Eski kod shu uchun "muvaffaqiyat" deb o'qirdi.
		{"xabar_matnida_nol_pattern", berBindResponse(1, 49, "", "x\n\x01\x00 detail"), false},
		// Xato javob, matchedDN ichida nol pattern
		{"matchedDN_icida_nol_pattern", berBindResponse(1, 49, "\n\x01\x00", "denied"), false},
		// Boshqa xato kodlari
		{"bloklangan_50", berBindResponse(1, 50, "", "user disabled"), false},
		{"muddat_tugagan_51", berBindResponse(1, 51, "", "password expired"), false},
		// Butunlay boshqa javob (bind emas) — muvaffaqiyat deb o'qilmasligi kerak
		{"bind_emas_javob", []byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x65, 0x00}, false},
		// Kesilgan javob — panic bo'lmasligi va xato qaytarishi kerak
		{"kesilgan_javob", []byte{0x30, 0x0A, 0x02, 0x01}, false},
		{"busht_javob", []byte{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := fakeLDAPServer(t, tc.reply, nil)
			_, err := ldapSimpleBind("ldap://"+addr, "CN=test,DC=x", "parol")
			if (err == nil) != tc.wantOK {
				t.Fatalf("OK=%v (kutilgan %v), err=%v", err == nil, tc.wantOK, err)
			}
		})
	}
}

// Har qanday kesilgan/ buzilgan javob PANIC qilmastan xato qaytarishi kerak
// (server ishonchsiz muhitda — panic butun xizmatni qulatadi).
func TestLDAPBindResultNoPanicOnMalformed(t *testing.T) {
	full := berBindResponse(1, 0, "CN=test,DC=x", "ok")
	bad := [][]byte{{}, {0x30}, {0x30, 0xFF}, {0x30, 0x00}, {0x05},
		{0x30, 0x0A, 0x02, 0x01}, {0x30, 0x03, 0x02, 0x01, 0x01},
		{0x30, 0x80, 0x02, 0x01, 0x01},          // aniqlanmagan uzunlik
		{0x30, 0x88, 0x02, 0x01, 0x01},          // 8 bayt uzunlik yo'q
		{0x30, 0x05, 0x02, 0x7F, 0x01, 0x61, 0}, // msgID uzunligi katta
	}
	// To'liq javobning barcha prefikslari ham
	for n := 0; n < len(full); n++ {
		bad = append(bad, full[:n])
	}
	for i, b := range bad {
		t.Run(string(rune('a'+i%26))+itoa(i), func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PANIC %d baytlik javobda (%v): %v", len(b), b, r)
				}
			}()
			if code, _, err := berParseBindResult(b); err == nil && code != 0 {
				t.Errorf("xato yo'q, lekin code=%d", code)
			}
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var s []byte
	for n > 0 {
		s = append([]byte{byte('0' + n%10)}, s...)
		n /= 10
	}
	return string(s)
}

// Bo'sh parol — anonim bind (RFC 4513) ko'p serverda "muvaffaqiyat" bilan
// qaytadi. Ilova buni rad etishi shart.
func TestLDAPRejectsEmptyPassword(t *testing.T) {
	// Server hatto resultCode=0 qaytarsa ham — mijoz so'rov yubormasligi kerak
	req := berBindResponse(1, 0, "CN=x", "")
	var got []byte
	addr := fakeLDAPServer(t, req, &got)

	if _, err := ldapSimpleBind("ldap://"+addr, "CN=anyone,DC=x", ""); err == nil {
		t.Fatal("bo'sh parol bilan kirish qabul qilindi — anonim bind taqlanmagan")
	}
	if len(got) != 0 {
		t.Errorf("bo'sh parol uchun ham so'rov yuborildi (%d bayt)", len(got))
	}
}

func TestLDAPRejectsEmptyDN(t *testing.T) {
	addr := fakeLDAPServer(t, berBindResponse(1, 0, "", ""), nil)
	if _, err := ldapSimpleBind("ldap://"+addr, "   ", "parol"); err == nil {
		t.Fatal("bo'sh bind DN qabul qilindi")
	}
}

func TestEscapeLDAPDN(t *testing.T) {
	cases := map[string]string{
		"ms8107":            "ms8107",
		"a,b":               `a\,b`,
		"CN=x,DC=evil":      `CN\=x\,DC\=evil`,
		`back\slash`:        `back\\slash`,
		"#hash":             `\#hash`,
		"semi;colon":        `semi\;colon`,
		"plus+sign":         `plus\+sign`,
		"quote\"d":          `quote\"d`,
		"<angle>":           `\<angle\>`,
		"normal.name-x_1":   "normal.name-x_1",
		"O'Brien":           `O'Brien`,
		"istifode\\r\\n":    `istifode\\r\\n`,
	}
	for in, want := range cases {
		if got := escapeLDAPDN(in); got != want {
			t.Errorf("escapeLDAPDN(%q) = %q, kutilgan %q", in, got, want)
		}
	}
}

// DN injection: foydalanuvchi "CN=admin,DC=x" deb kiritsa, qurilgan DN
// bitta komponent bo'lib qolishi kerak.
func TestLDAPDNInjectionBlocked(t *testing.T) {
	base := "DC=AND,DC=AD"
	user := "x,DC=EVIL"
	dn := "CN=" + escapeLDAPDN(user) + "," + base
	want := `CN=x\,DC\=EVIL,DC=AND,DC=AD`
	if dn != want {
		t.Errorf("DN noto'g'ri qurildi:\n  oldi:   %s\n  kutilgan: %s", dn, want)
	}
}

func TestRedactToken(t *testing.T) {
	tok := "123456:ABC-DEF-SECRET"
	in := "dial tcp: lookup https://api.telegram.org/bot" + tok + "/sendMessage: no such host"
	got := redactToken(in, tok)
	if strings.Contains(got, "ABC-DEF-SECRET") {
		t.Errorf("token xato matnida qoldi: %s", got)
	}
	long := redactToken("x|"+strings.Repeat("y", 500), tok)
	if len(long) > 210 {
		t.Errorf("xato matni qisqartirilmadi: %d belgi", len(long))
	}
}

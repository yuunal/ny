package main

import "time"

// ---- parola politikası ve süre sonu ----
// Ayarlar > Erişim ve yedek'te yönetici tarafından açılır/kapatılır (Settings.Auth).
// Varsayılan: yalnızca "en az 8 karakter" (eski davranış), karmaşıklık ve süre sonu kapalı.

// AuthCfg: Ayarlar > Erişim ve yedek'te yönetilen oturum/parola ayarları (Settings.Auth).
type AuthCfg struct {
	SessionHours       int  `json:"session_hours"`
	MaxFailures        int  `json:"max_failures"`
	PasswordMinLen     int  `json:"password_min_len,omitempty"`     // 0 ise varsayılan 8
	PasswordComplex    bool `json:"password_complex,omitempty"`     // büyük+küçük harf+rakam zorunlu
	PasswordExpiryDays int  `json:"password_expiry_days,omitempty"` // 0 = süresiz
}

func passwordMinLen(a AuthCfg) int {
	if a.PasswordMinLen > 0 {
		return a.PasswordMinLen
	}
	return 8
}

// checkPasswordPolicy: yeni parolanın Ayarlar'daki politikaya uyup uymadığını denetler;
// uymuyorsa kullanıcıya gösterilecek Türkçe hata metnini döner, uyuyorsa "".
// DİKKAT: st.mu kilidi tutulmuyorken çağrılmalı (a.settings() RLock alır) — st.mu zaten
// tutuluyorsa bunun yerine checkPasswordPolicyCfg'yi doğrudan st.D.Settings.Auth ile çağırın.
func (a *App) checkPasswordPolicy(pw string) string {
	return checkPasswordPolicyCfg(pw, a.settings().Auth)
}

func checkPasswordPolicyCfg(pw string, cfg AuthCfg) string {
	min := passwordMinLen(cfg)
	if len(pw) < min {
		return minLenMsg(min)
	}
	if cfg.PasswordComplex {
		var hasUpper, hasLower, hasDigit bool
		for _, c := range pw {
			switch {
			case c >= 'A' && c <= 'Z':
				hasUpper = true
			case c >= 'a' && c <= 'z':
				hasLower = true
			case c >= '0' && c <= '9':
				hasDigit = true
			}
		}
		if !hasUpper || !hasLower || !hasDigit {
			return "Parola büyük harf, küçük harf ve rakam içermeli"
		}
	}
	return ""
}

func minLenMsg(n int) string {
	if n == 8 {
		return "Parola en az 8 karakter olmalı"
	}
	return "Parola en az " + itoa(n) + " karakter olmalı"
}

func itoa(n int) string {
	if n <= 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

// passwordExpired: Settings.Auth.PasswordExpiryDays > 0 ve kullanıcının son parola değişiminin
// (veya hesap boşsa oluşturulma tarihinin) üzerinden bu kadar gün geçtiyse true döner.
// AD kullanıcıları için (parola burada yönetilmediğinden) her zaman false.
func passwordExpired(u *User, expiryDays int) bool {
	if expiryDays <= 0 || u.Source == "ad" {
		return false
	}
	ref := u.PasswordChanged
	if ref == "" {
		ref = u.Created
	}
	if ref == "" {
		return false
	}
	t, err := time.Parse("2006-01-02T15:04:05", ref)
	if err != nil {
		t, err = time.Parse(time.RFC3339, ref)
		if err != nil {
			return false
		}
	}
	return time.Since(t) > time.Duration(expiryDays)*24*time.Hour
}

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Lisanslama: 30 günlük deneme süresi kurulum tarihinden (Meta.InstallDate) başlar.
// Deneme bitiminde geçerli bir lisans anahtarı yoksa uygulama salt-okunur moda geçer:
// GET uçları çalışmaya devam eder, admin gerektiren mutasyon (POST/PUT/DELETE) uçları
// /api/license hariç 402 ile reddedilir. Lisans dosyası yerel olarak ed25519 ile
// imzalanır; imzalama özel anahtarı bu depoya asla girmez (bkz. cmd/licensegen).

// licensePublicKey: lisans dosyalarını doğrulamak için kullanılan genel anahtar (base64, 32 bayt).
// Özel anahtar yalnızca lisans üreten kişide (cmd/licensegen ile) bulunur.
const licensePublicKeyB64 = "MizjNDxS+oCLpB/gFuXYP9nf8WZ+KlT5vmVp5Sx/wv0="

const trialDays = 30

type LicensePayload struct {
	Customer  string `json:"customer"`
	Computers int    `json:"computers"` // 0 = sınırsız
	Expires   string `json:"expires"`   // "YYYY-MM-DD"; boşsa süresiz
	Issued    string `json:"issued"`
}

type LicenseFile struct {
	Payload LicensePayload `json:"payload"`
	Sig     string         `json:"sig"` // base64 ed25519 imzası (payload'ın kanonik JSON'u üzerinde)
}

func licensePubKey() ed25519.PublicKey {
	b, err := base64.StdEncoding.DecodeString(licensePublicKeyB64)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

// canonicalPayload: imzalanan/doğrulanan bayt dizisi — alan sırası sabit olsun diye elle oluşturulur.
func canonicalPayload(p LicensePayload) []byte {
	b, _ := json.Marshal(struct {
		Customer  string `json:"customer"`
		Computers int    `json:"computers"`
		Expires   string `json:"expires"`
		Issued    string `json:"issued"`
	}{p.Customer, p.Computers, p.Expires, p.Issued})
	return b
}

func verifyLicense(raw []byte) (*LicensePayload, error) {
	var lf LicenseFile
	if err := json.Unmarshal(raw, &lf); err != nil {
		return nil, errors.New("lisans dosyası okunamadı")
	}
	sig, err := base64.StdEncoding.DecodeString(lf.Sig)
	if err != nil {
		return nil, errors.New("lisans imzası geçersiz")
	}
	pk := licensePubKey()
	if pk == nil {
		return nil, errors.New("sunucu genel anahtarı yüklenemedi")
	}
	if !ed25519.Verify(pk, canonicalPayload(lf.Payload), sig) {
		return nil, errors.New("lisans imzası doğrulanamadı")
	}
	return &lf.Payload, nil
}

type LicenseStatus struct {
	Trial         bool   `json:"trial"`           // deneme süresi içinde mi
	TrialDaysLeft int    `json:"trial_days_left"` // negatifse bitmiş
	Licensed      bool   `json:"licensed"`        // geçerli (süresi geçmemiş) bir lisans var mı
	Customer      string `json:"customer,omitempty"`
	Computers     int    `json:"computers,omitempty"`
	Expires       string `json:"expires,omitempty"`
	Expired       bool   `json:"expired,omitempty"` // lisans vardı ama süresi geçmiş
	ReadOnly      bool   `json:"read_only"`         // true ise mutasyon uçları engellenir
	Error         string `json:"error,omitempty"`
}

func (a *App) licenseStatus() LicenseStatus {
	st := a.st
	st.mu.RLock()
	install := st.D.Meta.InstallDate
	raw := st.D.Settings.License.File
	st.mu.RUnlock()

	daysLeft := trialDays
	if install != "" {
		if t, err := time.Parse("2006-01-02T15:04:05", install); err == nil {
			daysLeft = trialDays - int(time.Since(t).Hours()/24)
		}
	}
	out := LicenseStatus{Trial: daysLeft > 0, TrialDaysLeft: daysLeft}

	if raw == "" {
		out.ReadOnly = !out.Trial
		return out
	}
	p, err := verifyLicense([]byte(raw))
	if err != nil {
		out.Error = err.Error()
		out.ReadOnly = !out.Trial
		return out
	}
	out.Customer, out.Computers, out.Expires = p.Customer, p.Computers, p.Expires
	if p.Expires == "" {
		out.Licensed = true
		return out
	}
	if exp, err := time.Parse("2006-01-02", p.Expires); err == nil {
		if time.Now().Before(exp.AddDate(0, 0, 1)) {
			out.Licensed = true
			return out
		}
		out.Expired = true
	}
	out.ReadOnly = !out.Trial
	return out
}

func (s *Server) licenseGet(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, s.app.licenseStatus())
}

func (s *Server) licensePut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct{ File string }
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	raw := strings.TrimSpace(in.File)
	if raw == "" {
		st := s.app.st
		st.mu.Lock()
		st.D.Settings.License.File = ""
		st.saveLocked()
		st.mu.Unlock()
		s.audit(u.Name, "lisans kaldırıldı", "")
		jsonOut(w, 200, map[string]any{"ok": true})
		return
	}
	if len(raw) > 8000 {
		errOut(w, 400, "lisans dosyası çok büyük")
		return
	}
	p, err := verifyLicense([]byte(raw))
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.License.File = raw
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "lisans anahtarı yüklendi", p.Customer+" · "+ifEmpty(p.Expires, "süresiz"))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func ifEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

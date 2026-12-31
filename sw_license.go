package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ---- Yazılım lisans/sözleşme takibi ----
// Yöneticinin Ayarlar > Yazılım'da (veya Yazılım Yönetimi ekranında) tanımladığı lisans
// kayıtları: ürün adı, koltuk (seat) sayısı ve bitiş tarihi. Kurulu kopya sayısı, ajanlardan
// toplanan yazılım envanteriyle (softwareAgg ile aynı normalize edilmiş ada göre) eşleştirilip
// anlık hesaplanır — ayrıca kalıcı tutulmaz. Bitiş tarihi yaklaşan/geçen ve koltuk aşımı olan
// lisanslar, sertifika/yedekleme uyarılarıyla aynı mekanizmayla Uyarılar'a düşer.

type SWLicense struct {
	ID     string `json:"id"`
	Name   string `json:"name"` // kurulu yazılım adıyla eşleşir (büyük/küçük harf duyarsız, tam ad)
	Vendor string `json:"vendor,omitempty"`
	Seats  int    `json:"seats"`            // satın alınan lisans/koltuk sayısı; 0 = sınırsız (koltuk aşımı kontrol edilmez)
	Expiry string `json:"expiry,omitempty"` // "YYYY-MM-DD"; boş = süresiz sözleşme
	Note   string `json:"note,omitempty"`
}

func (c SWLicense) warnDays() int { return 30 }

// swLicenseDaysLeft: bitiş tarihine kalan gün sayısı; tarih boşsa veya geçersizse ok=false.
func swLicenseDaysLeft(expiry string) (days int, ok bool) {
	if strings.TrimSpace(expiry) == "" {
		return 0, false
	}
	t, err := time.Parse("2006-01-02", expiry)
	if err != nil {
		return 0, false
	}
	end := t.Add(23*time.Hour + 59*time.Minute + 59*time.Second)
	return int(time.Until(end).Hours() / 24), true
}

// swInstalledCount: tüm ajanlarda bu ada tam eşleşen (büyük/küçük harf duyarsız) kurulu kopya sayısı.
func (a *App) swInstalledCount(name string) int {
	k := strings.ToLower(strings.TrimSpace(name))
	if k == "" {
		return 0
	}
	ag := a.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	n := 0
	for _, rec := range ag.Agents {
		for _, x := range rec.Software {
			if strings.ToLower(x.Name) == k {
				n++
			}
		}
	}
	return n
}

type swLicenseOut struct {
	SWLicense
	Installed int  `json:"installed"`
	DaysLeft  *int `json:"days_left,omitempty"`
	Over      bool `json:"over"` // kurulu kopya sayısı satın alınan koltuk sayısını aşıyor
}

func (s *Server) swLicensesOut() []swLicenseOut {
	lics := append([]SWLicense(nil), s.app.settings().Software.Licenses...)
	out := make([]swLicenseOut, 0, len(lics))
	for _, l := range lics {
		o := swLicenseOut{SWLicense: l, Installed: s.app.swInstalledCount(l.Name)}
		if d, ok := swLicenseDaysLeft(l.Expiry); ok {
			o.DaysLeft = &d
		}
		o.Over = l.Seats > 0 && o.Installed > l.Seats
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func (s *Server) swLicensesList(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, s.swLicensesOut())
}

func (s *Server) swLicensesPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Licenses []SWLicense `json:"licenses"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if len(in.Licenses) > 500 {
		errOut(w, 400, "en çok 500 lisans kaydı eklenebilir")
		return
	}
	var errs []string
	clean := make([]SWLicense, 0, len(in.Licenses))
	for _, l := range in.Licenses {
		l.Name = strings.TrimSpace(l.Name)
		l.Vendor = cleanStr(l.Vendor, 120)
		l.Note = cleanStr(l.Note, 300)
		if l.Name == "" {
			continue
		}
		if len(l.Name) > 200 {
			errs = append(errs, "ürün adı çok uzun: "+truncate(l.Name, 40))
			continue
		}
		if l.Seats < 0 || l.Seats > 100000 {
			errs = append(errs, l.Name+": koltuk sayısı 0-100000 arasında olmalı")
			continue
		}
		if l.Expiry != "" {
			if _, err := time.Parse("2006-01-02", l.Expiry); err != nil {
				errs = append(errs, l.Name+": bitiş tarihi YYYY-AA-GG biçiminde olmalı")
				continue
			}
		}
		if l.ID == "" {
			l.ID = randHex(8)
		}
		clean = append(clean, l)
	}
	if len(errs) > 0 {
		jsonOut(w, 400, map[string]any{"ok": false, "errors": errs})
		return
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Software.Licenses = clean
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "yazılım lisans/sözleşme listesi güncellendi", fmt.Sprintf("%d kayıt", len(clean)))
	jsonOut(w, 200, map[string]any{"ok": true})
}

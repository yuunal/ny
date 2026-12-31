package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
)

// IntegrationCfg: dışa açık, salt-okunur entegrasyon API'si için anahtar durumu.
// Anahtarın kendisi asla saklanmaz; yalnızca özeti (hash) Secrets içinde tutulur,
// burada sadece teşhis amaçlı önek (ör. "nyapi_ab12") ve tarihler bulunur.
type IntegrationCfg struct {
	Enabled    bool     `json:"enabled"`
	KeyPrefix  string   `json:"key_prefix,omitempty"`
	Created    string   `json:"created,omitempty"`
	LastUsed   string   `json:"last_used,omitempty"`
	AllowCIDRs []string `json:"allow_cidrs,omitempty"` // boş = her yerden erişime izin ver (eski davranış)
	RateLimit  int      `json:"rate_limit,omitempty"`  // dakikada en çok istek; 0 ise varsayılan 120 kullanılır
}

func (c IntegrationCfg) rateLimit() int {
	if c.RateLimit > 0 {
		return c.RateLimit
	}
	return 120
}

// integrationIPAllowed: AllowCIDRs boşsa her IP'ye izin verir (geriye dönük uyumlu varsayılan).
// Doluysa istemci IP'si listelenen CIDR bloklarından en az birine düşmelidir.
func integrationIPAllowed(cidrs []string, ip string) bool {
	if len(cidrs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

// integrationAuth: Settings.Integration.Enabled ve Secrets'teki anahtar özetini tek
// kilit altında okur (verifyUserTOTP ile aynı desen).
func (s *Server) integrationAuth() (enabled bool, hash string) {
	st := s.app.st
	st.mu.RLock()
	defer st.mu.RUnlock()
	enabled = st.D.Settings.Integration.Enabled
	enc, ok := st.D.Secrets["integration:key_hash"]
	if !ok {
		return enabled, ""
	}
	v, _ := st.open(enc)
	return enabled, v
}

func (s *Server) integrationGet(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.st
	st.mu.RLock()
	c := st.D.Settings.Integration
	st.mu.RUnlock()
	jsonOut(w, 200, c)
}

func (s *Server) integrationSettingsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		AllowCIDRs []string `json:"allow_cidrs"`
		RateLimit  int      `json:"rate_limit"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if b.RateLimit < 0 || b.RateLimit > 10000 {
		errOut(w, 400, "hız sınırı 0-10000 arasında olmalı (0: varsayılan 120/dk)")
		return
	}
	clean := make([]string, 0, len(b.AllowCIDRs))
	for _, c := range b.AllowCIDRs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			// yalnızca tek IP girildiyse /32 (veya IPv6 /128) olarak tamamla
			if a, err := netip.ParseAddr(c); err == nil {
				if a.Is4() {
					c += "/32"
				} else {
					c += "/128"
				}
			}
		}
		if _, err := netip.ParsePrefix(c); err != nil {
			errOut(w, 400, "geçersiz IP/CIDR: "+c)
			return
		}
		clean = append(clean, c)
	}
	if len(clean) > 50 {
		errOut(w, 400, "en çok 50 CIDR eklenebilir")
		return
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Integration.AllowCIDRs = clean
	st.D.Settings.Integration.RateLimit = b.RateLimit
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "entegrasyon API erişim ayarları güncellendi", fmt.Sprintf("%d CIDR · %d istek/dk", len(clean), b.RateLimit))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) integrationKeyCreate(w http.ResponseWriter, r *http.Request, u *User) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		errOut(w, 500, "rastgele anahtar üretilemedi")
		return
	}
	key := "nyapi_" + hex.EncodeToString(raw)
	st := s.app.st
	st.mu.Lock()
	old := st.D.Settings.Integration
	st.D.Settings.Integration = IntegrationCfg{Enabled: true, KeyPrefix: key[:12], Created: nowISO(), AllowCIDRs: old.AllowCIDRs, RateLimit: old.RateLimit}
	st.D.Secrets["integration:key_hash"] = st.seal(HashPassword(key))
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "entegrasyon API anahtarı oluşturuldu", "önceki anahtar (varsa) geçersiz kılındı")
	jsonOut(w, 200, map[string]any{"ok": true, "key": key})
}

func (s *Server) integrationKeyRevoke(w http.ResponseWriter, r *http.Request, u *User) {
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Integration = IntegrationCfg{}
	delete(st.D.Secrets, "integration:key_hash")
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "entegrasyon API anahtarı iptal edildi", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

// authAPIKey: dışa açık salt-okunur /api/ext/* uç noktaları için; tarayıcı çerezi yerine
// X-API-Key veya "Authorization: Bearer <anahtar>" başlığıyla doğrular. Yalnızca GET/HEAD
// desteklenir (yazma/işlem uç noktalarına asla erişemez).
func (s *Server) authAPIKey(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			errOut(w, 405, "bu API yalnızca okuma (GET) destekler")
			return
		}
		key := strings.TrimSpace(r.Header.Get("X-API-Key"))
		if key == "" {
			if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
				key = strings.TrimSpace(strings.TrimPrefix(a, "Bearer "))
			}
		}
		enabled, hash := s.integrationAuth()
		if !enabled || hash == "" || key == "" || !CheckPassword(hash, key) {
			errOut(w, 401, "geçersiz veya eksik API anahtarı")
			return
		}
		cfg := s.app.settings().Integration
		ip := clientIP(r)
		if !integrationIPAllowed(cfg.AllowCIDRs, ip) {
			errOut(w, 403, "bu IP adresinden erişime izin verilmiyor")
			return
		}
		rlKey := key
		if len(rlKey) > 12 {
			rlKey = rlKey[:12]
		}
		if s.apiRateLimited(rlKey, cfg.rateLimit()) {
			errOut(w, 429, "hız sınırı aşıldı, bir dakika sonra tekrar deneyin")
			return
		}
		st := s.app.st
		st.mu.Lock()
		st.D.Settings.Integration.LastUsed = nowISO()
		st.saveLocked()
		st.mu.Unlock()
		h(w, r)
	}
}

func (s *Server) extStatus(w http.ResponseWriter, r *http.Request) {
	a := s.app
	devs := a.devices()
	on := 0
	for _, d := range devs {
		if d.Online {
			on++
		}
	}
	ls := a.licenseStatus()
	jsonOut(w, 200, map[string]any{
		"devices_total":  len(devs),
		"devices_online": on,
		"alerts":         a.alertSummary(0),
		"license_ok":     !ls.ReadOnly,
	})
}

type extDevice struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	DNSName  string `json:"dns_name"`
	Type     string `json:"dtype"`
	Site     string `json:"site"`
	Location string `json:"location"`
	Owner    string `json:"owner"`
	LastSeen string `json:"last_seen"`
	Online   bool   `json:"online"`
}

func (s *Server) extDevices(w http.ResponseWriter, r *http.Request) {
	devs := s.app.devices()
	out := make([]extDevice, 0, len(devs))
	for _, d := range devs {
		out = append(out, extDevice{d.IP, d.Hostname, d.DNSName, d.Type, d.Site, d.Location, d.Owner, d.LastSeen, d.Online})
	}
	sort.Slice(out, func(i, j int) bool { return ipKey(out[i].IP) < ipKey(out[j].IP) })
	jsonOut(w, 200, map[string]any{"devices": out})
}

func (s *Server) extAlerts(w http.ResponseWriter, r *http.Request) {
	jsonOut(w, 200, s.app.alertSummary(200))
}

func (s *Server) extCompliance(w http.ResponseWriter, r *http.Request) {
	rep := s.app.buildReport(7)
	jsonOut(w, 200, map[string]any{
		"score": rep.Score, "grade": rep.Grade, "risk": rep.Risk,
		"hosts": rep.Hosts, "agents": rep.Agents,
		"severity":    map[string]int{"kritik": rep.Sev[4], "yüksek": rep.Sev[3], "orta": rep.Sev[2], "düşük": rep.Sev[1], "bilgi": rep.Sev[0]},
		"new_7d":      rep.New7,
		"resolved_7d": rep.Res7,
	})
}

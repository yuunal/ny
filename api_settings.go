package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$`)
	keyRe  = regexp.MustCompile(`^[A-Za-z0-9+/=_.\-]{16,400}$`)
	trMap  = strings.NewReplacer("ç", "c", "ğ", "g", "ı", "i", "ö", "o", "ş", "s", "ü", "u", "Ç", "c", "Ğ", "g", "İ", "i", "Ö", "o", "Ş", "s", "Ü", "u")
	slugRe = regexp.MustCompile(`[^a-z0-9]+`)
)

func slug(s string) string {
	return strings.Trim(slugRe.ReplaceAllString(strings.ToLower(trMap.Replace(s)), "-"), "-")
}

func (s *Server) settingsGet(w http.ResponseWriter, r *http.Request, _ *User) {
	a := s.app
	c := a.settings()
	fws := []map[string]any{}
	for _, f := range c.Firewalls {
		state := "none"
		if a.st.SecretHas("fw:" + f.ID) {
			state = "saved"
		}
		sz := f.SkipZones
		if sz == nil {
			sz = []string{}
		}
		fws = append(fws, map[string]any{"id": f.ID, "name": f.Name, "host": f.Host, "verify_ssl": f.VerifySSL,
			"skip_zones": sz, "active_scan": f.ActiveScan, "traffic": f.Traffic, "key_state": state})
	}
	a.st.mu.RLock()
	subs := a.st.D.Meta.Subnets
	a.st.mu.RUnlock()
	if subs == nil {
		subs = []SubnetInfo{}
	}
	jsonOut(w, 200, map[string]any{"firewalls": fws, "dns_server": c.DNSServer, "networks": c.Networks, "exclude": c.Exclude,
		"scan": c.Scan, "schedule": c.Schedule, "traffic": c.Traffic, "auth": c.Auth, "learned_subnets": subs})
}

type numChecker struct{ errs []string }

func (n *numChecker) num(v float64, lo, hi float64, label string) float64 {
	if v < lo || v > hi {
		n.errs = append(n.errs, fmt.Sprintf("%s: %v ile %v arasında olmalı", label, lo, hi))
		if v < lo {
			return lo
		}
		return hi
	}
	return v
}

func (n *numChecker) nets(in []string, label string) []string {
	out := []string{}
	for i, x := range in {
		if i >= 200 {
			break
		}
		x = strings.TrimSpace(x)
		if x == "" {
			continue
		}
		p, err := netip.ParsePrefix(x)
		if err != nil {
			ad, e2 := netip.ParseAddr(x)
			if e2 != nil {
				n.errs = append(n.errs, fmt.Sprintf("%s: geçersiz blok '%s'", label, truncate(x, 40)))
				continue
			}
			p = netip.PrefixFrom(ad, ad.BitLen())
		}
		if !p.Addr().Is4() {
			n.errs = append(n.errs, fmt.Sprintf("%s: yalnızca IPv4 desteklenir ('%s')", label, truncate(x, 40)))
			continue
		}
		out = append(out, p.Masked().String())
	}
	return out
}

func (s *Server) settingsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Firewalls []struct {
			ID         string   `json:"id"`
			Name       string   `json:"name"`
			Host       string   `json:"host"`
			VerifySSL  bool     `json:"verify_ssl"`
			SkipZones  []string `json:"skip_zones"`
			ActiveScan bool     `json:"active_scan"`
			Traffic    bool     `json:"traffic"`
			APIKey     string   `json:"api_key"`
		} `json:"firewalls"`
		DNSServer string   `json:"dns_server"`
		Networks  []string `json:"networks"`
		Exclude   []string `json:"exclude"`
		Scan      struct {
			PortSpec string  `json:"ports_spec"`
			Ports    []int   `json:"ports"` // eski istemciler
			Threads  int     `json:"threads"`
			Timeout  float64 `json:"timeout"`
			MaxHosts int     `json:"max_hosts_per_subnet"`
		} `json:"scan"`
		Schedule struct {
			Enabled     bool `json:"enabled"`
			ScanMinutes int  `json:"scan_minutes"`
		} `json:"schedule"`
		Traffic struct {
			Enabled       bool `json:"enabled"`
			PollSeconds   int  `json:"poll_seconds"`
			RetentionDays int  `json:"retention_days"`
		} `json:"traffic"`
		Auth struct {
			SessionHours       int  `json:"session_hours"`
			MaxFailures        int  `json:"max_failures"`
			PasswordMinLen     int  `json:"password_min_len"`
			PasswordComplex    bool `json:"password_complex"`
			PasswordExpiryDays int  `json:"password_expiry_days"`
		} `json:"auth"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if func() bool {
		cur := s.app.settings().Firewalls
		if len(cur) != len(in.Firewalls) {
			return true
		}
		for i, f := range in.Firewalls {
			o := cur[i]
			if strings.TrimSpace(f.Name) != o.Name || strings.TrimSpace(f.Host) != o.Host || f.VerifySSL != o.VerifySSL ||
				f.ActiveScan != o.ActiveScan || f.Traffic != o.Traffic || strings.TrimSpace(f.APIKey) != "" ||
				!slices.Equal(f.SkipZones, o.SkipZones) {
				return true
			}
		}
		return false
	}() {
		if s.fourEyesGate(w, r, u, "fw_rules", "Güvenlik duvarı tanımları değiştirildi", in) {
			return
		}
	}
	nc := &numChecker{}
	var ns Settings
	ns.Schedule.Enabled = in.Schedule.Enabled
	ns.Schedule.ScanMinutes = int(nc.num(float64(in.Schedule.ScanMinutes), 0, 10080, "Tarama aralığı (dk)"))
	ns.Scan.Threads = int(nc.num(float64(in.Scan.Threads), 1, 256, "Tarama iş parçacığı"))
	ns.Scan.Timeout = nc.num(in.Scan.Timeout, 0.1, 5, "Tarama zaman aşımı (sn)")
	ns.Scan.MaxHosts = int(nc.num(float64(in.Scan.MaxHosts), 16, 65536, "Alt ağ başına en çok adres"))
	if in.Scan.PortSpec == "" && len(in.Scan.Ports) > 0 {
		in.Scan.PortSpec = compactPorts(in.Scan.Ports)
	}
	if ps, err := parsePortSpec(in.Scan.PortSpec); err != nil || len(ps) == 0 {
		if err == nil {
			err = errors.New("en az bir port girin")
		}
		nc.errs = append(nc.errs, "Taranacak portlar: "+err.Error())
	} else {
		ns.Scan.PortSpec = compactPorts(ps)
	}
	ns.Networks = nc.nets(in.Networks, "Ek IP blokları")
	ns.Exclude = nc.nets(in.Exclude, "Hariç tutulan bloklar")
	ns.Traffic.Enabled = in.Traffic.Enabled
	ns.Traffic.PollSeconds = int(nc.num(float64(in.Traffic.PollSeconds), 10, 600, "Trafik sorgu aralığı (sn)"))
	ns.Traffic.RetentionDays = int(nc.num(float64(in.Traffic.RetentionDays), 1, 90, "Trafik saklama (gün)"))
	ns.Auth.SessionHours = int(nc.num(float64(in.Auth.SessionHours), 1, 168, "Oturum süresi (saat)"))
	ns.Auth.MaxFailures = int(nc.num(float64(in.Auth.MaxFailures), 1, 50, "Başarısız giriş sınırı"))
	if in.Auth.PasswordMinLen > 0 {
		ns.Auth.PasswordMinLen = int(nc.num(float64(in.Auth.PasswordMinLen), 8, 64, "Parola min. uzunluk"))
	}
	ns.Auth.PasswordComplex = in.Auth.PasswordComplex
	ns.Auth.PasswordExpiryDays = int(nc.num(float64(in.Auth.PasswordExpiryDays), 0, 3650, "Parola geçerlilik süresi (gün)"))
	dns := strings.TrimSpace(in.DNSServer)
	if dns != "" {
		if _, err := netip.ParseAddr(dns); err != nil {
			nc.errs = append(nc.errs, "DNS sunucusu geçerli bir IP adresi olmalı")
		}
	}
	ns.DNSServer = dns

	newKeys := map[string]string{}
	names, ids := map[string]bool{}, map[string]bool{}
	ns.Firewalls = []FW{}
	for i, f := range in.Firewalls {
		if i >= 10 {
			break
		}
		name, host := truncate(strings.TrimSpace(f.Name), 40), strings.TrimSpace(f.Host)
		if name == "" {
			nc.errs = append(nc.errs, fmt.Sprintf("Güvenlik duvarı %d: ad boş olamaz", i+1))
			continue
		}
		if names[name] {
			nc.errs = append(nc.errs, "Güvenlik duvarı adı tekrar ediyor: "+name)
		}
		names[name] = true
		if !hostRe.MatchString(host) {
			nc.errs = append(nc.errs, name+": geçersiz adres")
		}
		id := slug(firstNonEmpty(f.ID, name))
		if id == "" {
			id = fmt.Sprintf("fw%d", i+1)
		}
		for ids[id] {
			id += "x"
		}
		ids[id] = true
		if k := strings.TrimSpace(f.APIKey); k != "" {
			if !keyRe.MatchString(k) {
				nc.errs = append(nc.errs, name+": API anahtarı geçersiz karakter içeriyor (yalnızca <key> ile </key> arasındaki metni yapıştırın)")
			} else {
				newKeys["fw:"+id] = k
			}
		}
		var zones []string
		for _, z := range f.SkipZones {
			if z = strings.TrimSpace(z); z != "" && len(zones) < 20 {
				zones = append(zones, z)
			}
		}
		ns.Firewalls = append(ns.Firewalls, FW{ID: id, Name: name, Host: host, VerifySSL: f.VerifySSL, SkipZones: zones, ActiveScan: f.ActiveScan, Traffic: f.Traffic})
	}
	if len(nc.errs) > 0 {
		jsonOut(w, 400, map[string]any{"ok": false, "errors": nc.errs})
		return
	}
	st := s.app.st
	st.mu.Lock()
	// bunlar ayrı uç noktalardan yönetilir; bu genel kaydetme onları sıfırlamamalı
	ns.Alerts, ns.Software, ns.AD, ns.Update = st.D.Settings.Alerts, st.D.Settings.Software, st.D.Settings.AD, st.D.Settings.Update
	ns.License, ns.Helpdesk, ns.Certs, ns.Integration, ns.Patch, ns.ShadowIT, ns.FourEyes, ns.Digest = st.D.Settings.License, st.D.Settings.Helpdesk, st.D.Settings.Certs, st.D.Settings.Integration, st.D.Settings.Patch, st.D.Settings.ShadowIT, st.D.Settings.FourEyes, st.D.Settings.Digest
	// güvenlik duvarı yeniden adlandırıldıysa kayıtlı alt ağ ve cihazlardaki "site" adını da güncelle
	ren := map[string]string{}
	for _, o := range st.D.Settings.Firewalls {
		for _, n := range ns.Firewalls {
			if o.ID == n.ID && o.Name != n.Name {
				ren[o.Name] = n.Name
			}
		}
	}
	if len(ren) > 0 {
		for i := range st.D.Meta.Subnets {
			if n, ok := ren[st.D.Meta.Subnets[i].Site]; ok {
				st.D.Meta.Subnets[i].Site = n
			}
		}
		for _, d := range st.D.Devices {
			if n, ok := ren[d.Site]; ok {
				d.Site = n
			}
		}
	}
	st.D.Settings = ns
	for k, v := range newKeys {
		st.SecretSet(k, v)
	}
	for k := range st.D.Secrets {
		if strings.HasPrefix(k, "fw:") && !ids[strings.TrimPrefix(k, "fw:")] {
			delete(st.D.Secrets, k)
		}
	}
	err := st.saveLocked()
	st.mu.Unlock()
	if err != nil {
		errOut(w, 500, "Ayarlar kaydedilemedi: "+err.Error())
		return
	}
	s.app.RestartTraffic()
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) testFirewall(w http.ResponseWriter, r *http.Request, _ *User) {
	var b struct {
		ID        string `json:"id"`
		Host      string `json:"host"`
		VerifySSL bool   `json:"verify_ssl"`
		APIKey    string `json:"api_key"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	host := strings.TrimSpace(b.Host)
	if !hostRe.MatchString(host) {
		jsonOut(w, 200, map[string]any{"ok": false, "message": "Geçersiz adres"})
		return
	}
	key := strings.TrimSpace(b.APIKey)
	if key == "" && b.ID != "" {
		key = s.app.st.SecretGet("fw:" + b.ID)
	}
	if key == "" {
		jsonOut(w, 200, map[string]any{"ok": false, "message": "API anahtarı yok; önce anahtarı girin"})
		return
	}
	pan := NewPAN(FW{Host: host, VerifySSL: b.VerifySSL}, key)
	root, err := pan.Op("<show><system><info></info></system></show>")
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "403") {
			msg += " — anahtar geçersiz olabilir (sonunda '<' gibi fazladan karakter var mı?)"
		}
		jsonOut(w, 200, map[string]any{"ok": false, "message": "Bağlanılamadı: " + msg})
		return
	}
	info := map[string]string{}
	if e := root.find("system"); e != nil {
		info = e.fields()
	}
	msg := fmt.Sprintf("Bağlandı: %s · %s · PAN-OS %s", info["hostname"], info["model"], info["sw-version"])
	if _, err := pan.TrafficLogs("", 1, 1); err != nil {
		msg += " · Uyarı: günlük (Log) okuma izni yok veya sorgu başarısız: " + truncate(err.Error(), 120)
		jsonOut(w, 200, map[string]any{"ok": true, "warn": true, "message": msg})
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true, "message": msg + " · günlük okuma izni var"})
}

// ---- kullanıcılar ----
func (s *Server) usersList(w http.ResponseWriter, r *http.Request, _ *User) {
	s.app.st.mu.RLock()
	defer s.app.st.mu.RUnlock()
	out := []map[string]any{}
	for _, u := range s.app.st.D.Users {
		out = append(out, map[string]any{"name": u.Name, "role": u.Role, "created": u.Created, "totp": u.TOTPOn, "totp_required": u.TOTPRequired, "source": u.Source, "display_name": u.DisplayName, "avatar": u.Avatar})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	jsonOut(w, 200, out)
}

func (s *Server) userAdd(w http.ResponseWriter, r *http.Request, _ *User) {
	var b struct{ Name, Password, Role string }
	if readJSON(r, &b) != nil || !nameRe.MatchString(b.Name) {
		errOut(w, 400, "Kullanıcı adı 2-40 karakter olmalı (harf, rakam, . _ -)")
		return
	}
	if msg := s.app.checkPasswordPolicy(b.Password); msg != "" {
		errOut(w, 400, msg)
		return
	}
	if !validRole(b.Role) {
		b.Role = "viewer"
	}
	st := s.app.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.findUser(b.Name) != nil {
		errOut(w, 409, "Bu kullanıcı zaten var")
		return
	}
	now := nowISO()
	st.D.Users = append(st.D.Users, User{Name: b.Name, Hash: HashPassword(b.Password), Role: b.Role, Created: now, PasswordChanged: now})
	st.saveLocked()
	jsonOut(w, 200, map[string]any{"ok": true})
}

// validRole: geçerli rol değerleri. "teknisyen": BT Destek'te tam yetki (yanıt/durum/atama),
// diğer yönetici işlemlerine (Ayarlar, Envanter Takibi düzenleme, vb.) erişimi yok.
func validRole(r string) bool { return r == "admin" || r == "viewer" || r == "teknisyen" }

// hdRoles: BT Destek talep işlemlerine (oluştur/yanıtla/güncelle) erişebilecek roller.
var hdRoles = []string{"admin", "teknisyen"}

func adminCount(us []User) int {
	n := 0
	for _, u := range us {
		if u.Role == "admin" {
			n++
		}
	}
	return n
}

func (s *Server) userUpdate(w http.ResponseWriter, r *http.Request, u0 *User) {
	var b struct {
		Role, Password string
		TOTPRequired   *bool `json:"totp_required"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.st
	st.mu.Lock()
	defer st.mu.Unlock()
	u := st.findUser(r.URL.Query().Get("name"))
	if u == nil {
		errOut(w, 404, "kullanıcı yok")
		return
	}
	if b.Password != "" {
		if msg := checkPasswordPolicyCfg(b.Password, st.D.Settings.Auth); msg != "" {
			errOut(w, 400, msg)
			return
		}
		u.Hash = HashPassword(b.Password)
		u.PasswordChanged = nowISO()
	}
	if b.Role != "" && b.Role != u.Role {
		if !validRole(b.Role) {
			errOut(w, 400, "geçersiz rol")
			return
		}
		if u.Role == "admin" && adminCount(st.D.Users) <= 1 {
			errOut(w, 400, "Son yönetici izleyiciye çevrilemez")
			return
		}
		u.Role = b.Role
	}
	if b.TOTPRequired != nil && *b.TOTPRequired != u.TOTPRequired {
		u.TOTPRequired = *b.TOTPRequired
		s.audit(u0.Name, "kullanıcı için 2FA zorunluluğu "+map[bool]string{true: "açıldı", false: "kapatıldı"}[*b.TOTPRequired], u.Name)
	}
	st.saveLocked()
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) userDelete(w http.ResponseWriter, r *http.Request, me *User) {
	name := r.URL.Query().Get("name")
	if s.fourEyesGate(w, r, me, "user_delete", "Kullanıcı silme: "+name, map[string]string{"name": name}) {
		return
	}
	st := s.app.st
	st.mu.Lock()
	defer st.mu.Unlock()
	u := st.findUser(name)
	if u == nil {
		errOut(w, 404, "kullanıcı yok")
		return
	}
	if strings.EqualFold(u.Name, me.Name) {
		errOut(w, 400, "Kendi hesabınızı silemezsiniz")
		return
	}
	if u.Role == "admin" && adminCount(st.D.Users) <= 1 {
		errOut(w, 400, "Son yönetici silinemez")
		return
	}
	keep := st.D.Users[:0]
	for _, x := range st.D.Users {
		if !strings.EqualFold(x.Name, name) {
			keep = append(keep, x)
		}
	}
	st.D.Users = keep
	st.saveLocked()
	jsonOut(w, 200, map[string]any{"ok": true})
}

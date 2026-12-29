package main

import (
	"archive/zip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func (s *Server) audit(user, action, detail string) {
	ag := s.app.ag
	ag.mu.Lock()
	ag.audit(user, action, detail)
	ag.mu.Unlock()
}

func (a *App) audit(user, action, detail string) {
	ag := a.ag
	ag.mu.Lock()
	ag.audit(user, action, detail)
	ag.mu.Unlock()
}

// ---------- envanter: toplu düzenleme ----------
func (s *Server) devBulk(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		IDs      []string `json:"ids"`
		Owner    *string  `json:"owner"`
		Location *string  `json:"location"`
		Override *string  `json:"dtype_override"`
		Approved *bool    `json:"approved"`
	}
	if readJSON(r, &b) != nil || len(b.IDs) == 0 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if len(b.IDs) > 2000 {
		errOut(w, 400, "tek seferde en çok 2000 cihaz")
		return
	}
	st := s.app.st
	st.mu.Lock()
	n := 0
	for _, id := range b.IDs {
		d := st.D.Devices[id]
		if d == nil {
			continue
		}
		if b.Owner != nil {
			d.Owner = truncate(*b.Owner, 200)
		}
		if b.Location != nil {
			d.Location = truncate(*b.Location, 200)
		}
		if b.Override != nil {
			d.Override = truncate(*b.Override, 60)
		}
		if b.Approved != nil {
			d.Approved = *b.Approved
		}
		n++
	}
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "toplu cihaz düzenleme", fmt.Sprintf("%d cihaz", n))
	jsonOut(w, 200, map[string]any{"ok": true, "n": n})
}

// ---------- trafik: uygulama ve engellenenler ----------
func (s *Server) trafficApps(w http.ResponseWriter, r *http.Request, _ *User) {
	q := r.URL.Query()
	days := clampInt(q.Get("days"), 1, 1, 90)
	ip, app := q.Get("ip"), q.Get("app")
	cut := time.Now().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	type row struct {
		K    string `json:"k"`
		In   int64  `json:"in"`
		Out  int64  `json:"out"`
		Sess int64  `json:"sess"`
	}
	agg := map[string]*row{}
	t := s.app.tr
	t.mu.Lock()
	for k, v := range t.Apps {
		p := strings.SplitN(k, "|", 3)
		if len(p) != 3 || p[0] < cut || (ip != "" && p[1] != ip) || (app != "" && p[2] != app) {
			continue
		}
		key := p[2]
		if app != "" {
			key = p[1]
		}
		x := agg[key]
		if x == nil {
			x = &row{K: key}
			agg[key] = x
		}
		x.In += v.In
		x.Out += v.Out
		x.Sess += v.Sess
	}
	t.mu.Unlock()
	out := make([]*row, 0, len(agg))
	for _, x := range agg {
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if ti, tj := out[i].In+out[i].Out, out[j].In+out[j].Out; ti != tj {
			return ti > tj
		}
		return out[i].K < out[j].K
	})
	if len(out) > 500 {
		out = out[:500]
	}
	jsonOut(w, 200, out)
}

func (s *Server) trafficBlocked(w http.ResponseWriter, r *http.Request, _ *User) {
	days := clampInt(r.URL.Query().Get("days"), 7, 1, 90)
	t := s.app.tr
	type day struct {
		Day   string `json:"day"`
		Total int64  `json:"total"`
	}
	var daily []day
	cut := time.Now().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	ips := map[string]int64{}
	t.mu.Lock()
	for i := days - 1; i >= 0; i-- {
		d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
		daily = append(daily, day{d, t.Deny[d+"|*"]})
	}
	for k, v := range t.Deny {
		p := strings.SplitN(k, "|", 2)
		if len(p) == 2 && p[1] != "*" && p[0] >= cut {
			ips[p[1]] += v
		}
	}
	t.mu.Unlock()
	type top struct {
		IP    string `json:"ip"`
		Count int64  `json:"count"`
	}
	var tops []top
	for ip, c := range ips {
		tops = append(tops, top{ip, c})
	}
	sort.Slice(tops, func(i, j int) bool { return tops[i].Count > tops[j].Count })
	if len(tops) > 200 {
		tops = tops[:200]
	}
	if tops == nil {
		tops = []top{}
	}
	jsonOut(w, 200, map[string]any{"daily": daily, "top": tops})
}

// ---------- yazılım politikası ----------
func (s *Server) swPolicyGet(w http.ResponseWriter, r *http.Request, _ *User) {
	b := s.app.settings().Software.Banned
	if b == nil {
		b = []string{}
	}
	jsonOut(w, 200, map[string]any{"banned": b})
}

func (s *Server) swPolicyPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Banned []string `json:"banned"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	out := []string{}
	seen := map[string]bool{}
	for _, x := range in.Banned {
		x = strings.TrimSpace(x)
		if x == "" || seen[strings.ToLower(x)] {
			continue
		}
		if len(x) > 80 || len(out) >= 200 {
			errOut(w, 400, "Her kural en çok 80 karakter, en çok 200 kural")
			return
		}
		seen[strings.ToLower(x)] = true
		out = append(out, x)
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Software.Banned = out
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "yasaklı yazılım listesi değişti", fmt.Sprintf("%d kural", len(out)))
	s.app.evalAlerts()
	jsonOut(w, 200, map[string]any{"ok": true})
}

// ---------- iki adımlı doğrulama (TOTP, RFC 6238) ----------
func totpAt(secret []byte, step int64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(b[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	v := (uint32(h[o]&0x7f) << 24) | uint32(h[o+1])<<16 | uint32(h[o+2])<<8 | uint32(h[o+3])
	return fmt.Sprintf("%06d", v%1000000)
}

// totpCheck: kodu ±1 adım penceresinde doğrular; kabul edilen adımı döner (tekrar kullanımı engellemek için).
func totpCheck(secret []byte, code string, lastUsed int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return 0, false
	}
	now := time.Now().Unix() / 30
	for d := int64(-1); d <= 1; d++ {
		st := now + d
		if st > lastUsed && subtle.ConstantTimeCompare([]byte(totpAt(secret, st)), []byte(code)) == 1 {
			return st, true
		}
	}
	return 0, false
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// verifyUserTOTP: kilit DIŞINDA çağrılmalı.
func (s *Server) verifyUserTOTP(name, code string) bool {
	st := s.app.st
	st.mu.Lock()
	defer st.mu.Unlock()
	u := st.findUser(name)
	if u == nil || !u.TOTPOn {
		return false
	}
	plain, err := st.open(u.TOTP)
	if err != nil {
		return false
	}
	sec, err := b32.DecodeString(plain)
	if err != nil {
		return false
	}
	step, ok := totpCheck(sec, code, u.TOTPUsed)
	if ok {
		u.TOTPUsed = step
		st.saveLocked()
	}
	return ok
}

func (s *Server) totpSetup(w http.ResponseWriter, r *http.Request, me *User) {
	raw := make([]byte, 20)
	rand.Read(raw)
	sec := b32.EncodeToString(raw)
	st := s.app.st
	st.mu.Lock()
	u := st.findUser(me.Name)
	if u == nil {
		st.mu.Unlock()
		errOut(w, 404, "kullanıcı yok")
		return
	}
	if u.TOTPOn {
		st.mu.Unlock()
		errOut(w, 409, "İki adımlı doğrulama zaten açık")
		return
	}
	u.TOTPPending = st.seal(sec)
	st.saveLocked()
	st.mu.Unlock()
	host, _ := os.Hostname()
	uri := "otpauth://totp/" + url.PathEscape("Network Yönetimi:"+me.Name) + "?secret=" + sec + "&issuer=" + url.QueryEscape("Network Yönetimi ("+host+")")
	jsonOut(w, 200, map[string]any{"secret": sec, "uri": uri})
}

func (s *Server) totpEnable(w http.ResponseWriter, r *http.Request, me *User) {
	var b struct{ Code string }
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.st
	st.mu.Lock()
	defer st.mu.Unlock()
	u := st.findUser(me.Name)
	if u == nil || u.TOTPPending == "" {
		errOut(w, 400, "Önce kurulumu başlatın")
		return
	}
	plain, err := st.open(u.TOTPPending)
	sec, err2 := b32.DecodeString(plain)
	if err != nil || err2 != nil {
		errOut(w, 500, "Gizli anahtar okunamadı")
		return
	}
	step, ok := totpCheck(sec, b.Code, 0)
	if !ok {
		errOut(w, 400, "Kod yanlış. Telefonunuzdaki saatin doğru olduğundan emin olun.")
		return
	}
	u.TOTP, u.TOTPPending, u.TOTPOn, u.TOTPUsed = u.TOTPPending, "", true, step
	st.saveLocked()
	go s.audit(me.Name, "iki adımlı doğrulama açıldı", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request, me *User) {
	var b struct{ Password, Code string }
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.st
	st.mu.RLock()
	u := st.findUser(me.Name)
	hash := ""
	if u != nil {
		hash = u.Hash
	}
	st.mu.RUnlock()
	if hash == "" || !CheckPassword(hash, b.Password) || !s.verifyUserTOTP(me.Name, b.Code) {
		errOut(w, 400, "Parola veya kod yanlış")
		return
	}
	st.mu.Lock()
	if u := st.findUser(me.Name); u != nil {
		u.TOTP, u.TOTPPending, u.TOTPOn, u.TOTPUsed = "", "", false, 0
		st.saveLocked()
	}
	st.mu.Unlock()
	s.audit(me.Name, "iki adımlı doğrulama kapatıldı", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) totpReset(w http.ResponseWriter, r *http.Request, me *User) {
	name := r.URL.Query().Get("name")
	st := s.app.st
	st.mu.Lock()
	u := st.findUser(name)
	if u == nil {
		st.mu.Unlock()
		errOut(w, 404, "kullanıcı yok")
		return
	}
	u.TOTP, u.TOTPPending, u.TOTPOn, u.TOTPUsed = "", "", false, 0
	st.saveLocked()
	st.mu.Unlock()
	s.audit(me.Name, "iki adımlı doğrulama sıfırlandı", name)
	jsonOut(w, 200, map[string]any{"ok": true})
}

// ---------- yedek ----------
func (s *Server) backup(w http.ResponseWriter, r *http.Request, u *User) {
	dir := s.app.st.dir
	s.app.st.mu.Lock() // kayıt sırasında tutarlı kopya için yazımı beklet
	defer s.app.st.mu.Unlock()
	s.app.tr.persist()
	s.app.ag.persist()
	s.app.al.persist()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="network-yonetimi-yedek-`+time.Now().Format("2006-01-02-1504")+`.zip"`)
	zw := zip.NewWriter(w)
	for _, name := range []string{"store.json", "traffic.json", "agents.json", "alerts.json", "vuln.json", "sessions.json", "assets.json", "secret.key", "config.json"} {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		fw, err := zw.Create(name)
		if err == nil {
			io.Copy(fw, f)
		}
		f.Close()
	}
	zw.Close()
	go s.audit(u.Name, "yedek indirildi", "")
}

// ---------- erişim (HTTPS) ve yeniden başlatma ----------
func (s *Server) accessGet(w http.ResponseWriter, r *http.Request, _ *User) {
	cfg := loadConfig(s.app.st.dir, "")
	jsonOut(w, 200, map[string]any{"https": s.secure, "config_https": cfg.HTTPS, "listen": s.cfg.Listen, "config_listen": cfg.Listen})
}

func (s *Server) accessPut(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		HTTPS bool `json:"https"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	dir := s.app.st.dir
	cfg := loadConfig(dir, "")
	cfg.HTTPS = b.HTTPS
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o644); err != nil {
		errOut(w, 500, "config.json yazılamadı: "+err.Error())
		return
	}
	s.audit(u.Name, "erişim ayarı değişti", fmt.Sprintf("https=%v (yeniden başlatma gerekir)", b.HTTPS))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) restart(w http.ResponseWriter, r *http.Request, u *User) {
	s.audit(u.Name, "sunucu yeniden başlatıldı", "")
	s.app.ag.persist()
	s.app.tr.persist()
	s.app.al.persist()
	jsonOut(w, 200, map[string]any{"ok": true})
	go func() {
		time.Sleep(700 * time.Millisecond)
		os.Exit(1) // hizmet olarak çalışıyorsa kurtarma eylemi otomatik yeniden başlatır
	}()
}

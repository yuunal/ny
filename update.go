package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type updManifest struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Notes   string `json:"notes"`
}

// verNewer: "1.4.0" > "1.3.1" ?
func verNewer(a, b string) bool {
	pa, pb := strings.Split(strings.TrimPrefix(strings.TrimSpace(a), "v"), "."), strings.Split(strings.TrimPrefix(strings.TrimSpace(b), "v"), ".")
	for i := 0; i < 4; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(strings.TrimFunc(pa[i], func(r rune) bool { return r < '0' || r > '9' }))
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(strings.TrimFunc(pb[i], func(r rune) bool { return r < '0' || r > '9' }))
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func fetchManifest(raw string) (*updManifest, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("güncelleme adresi geçerli bir http(s) adresi olmalı")
	}
	c := http.Client{Timeout: 12 * time.Second}
	r, err := c.Get(u.String())
	if err != nil {
		return nil, fmt.Errorf("güncelleme sunucusuna ulaşılamadı: %v", err)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("güncelleme sunucusu %d döndü", r.StatusCode)
	}
	var m updManifest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&m); err != nil || m.Version == "" {
		return nil, fmt.Errorf("güncelleme bilgisi okunamadı (version alanı gerekli)")
	}
	return &m, nil
}

func (s *Server) updateGet(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.st
	st.mu.RLock()
	u := st.D.Settings.Update
	st.mu.RUnlock()
	agV, agOn, agTot := s.app.agentVersionRollout()
	jsonOut(w, 200, map[string]any{
		"url": u.URL, "version": Version, "os": runtime.GOOS,
		"last_check": u.LastCheck, "last_ok": u.LastOK, "last_err": u.LastErr, "latest": u.Latest, "notes": u.Notes,
		"newer":          u.Latest != "" && verNewer(u.Latest, Version),
		"history":        last(u.History, 20),
		"rollback_ready": updateBackupExists(st.dir),
		"agent_version":  agV, "agents_on_latest": agOn, "agents_total": agTot,
	})
}

// agentVersionRollout: online ajanlar arasında en sık görülen sürümü ve kaç tanesinin o
// sürümde olduğunu döndürür (Güncelleme ekranındaki "X / Y bilgisayar Z sürümünde" bilgisi).
func (a *App) agentVersionRollout() (version string, onThat, total int) {
	a.ag.mu.Lock()
	defer a.ag.mu.Unlock()
	counts := map[string]int{}
	for _, x := range a.ag.Agents {
		total++
		if v := x.Inv.AgentVersion; v != "" {
			counts[v]++
		}
	}
	best := ""
	for v, n := range counts {
		if n > counts[best] || (n == counts[best] && verNewer(v, best)) {
			best, onThat = v, n
		}
	}
	return best, onThat, total
}

func updateBackupExists(dir string) bool {
	es, _ := os.ReadDir(filepath.Join(dir, "update"))
	for _, e := range es {
		if e.IsDir() && strings.HasPrefix(e.Name(), "yedek-") {
			return true
		}
	}
	return false
}

func last[T any](s []T, n int) []T {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// finalizeUpdate: bir önceki çalıştırmada "kuruluyor" olarak işaretlenmiş bir güncelleme
// kaydı varsa, şu anki sürüme göre sonucunu (tamamlandı/başarısız) kesinleştirir. Hizmet her
// başlatıldığında (normal açılış dahil) çağrılır; bekleyen kayıt yoksa hiçbir şey yapmaz.
func (a *App) finalizeUpdate() {
	st := a.st
	st.mu.Lock()
	defer st.mu.Unlock()
	h := st.D.Settings.Update.History
	if len(h) == 0 {
		return
	}
	ev := &h[len(h)-1]
	if ev.Result != "kuruluyor" {
		return
	}
	if ev.To == Version {
		ev.Result = "Tamamlandı"
	} else {
		ev.Result = "Başarısız: hizmet " + ev.To + " sürümüyle açılmadı (şu an " + Version + ")"
	}
	st.saveLocked()
}

// updateLoop: açılıştan birkaç dakika sonra ve ardından periyodik olarak güncelleme bilgisini
// denetler; sonucu Settings.Update içinde saklar (arayüz her /api/update isteğinde gösterir).
func (a *App) updateLoop(stop <-chan struct{}) {
	a.finalizeUpdate()
	first := time.NewTimer(3 * time.Minute)
	tk := time.NewTicker(6 * time.Hour)
	defer tk.Stop()
	defer first.Stop()
	for {
		select {
		case <-stop:
			return
		case <-first.C:
			a.runUpdateCheck()
		case <-tk.C:
			a.runUpdateCheck()
		}
	}
}

func (a *App) runUpdateCheck() {
	st := a.st
	st.mu.RLock()
	raw := st.D.Settings.Update.URL
	st.mu.RUnlock()
	if raw == "" {
		return
	}
	m, err := fetchManifest(raw)
	st.mu.Lock()
	u := &st.D.Settings.Update
	u.LastCheck = nowISO()
	if err != nil {
		u.LastOK, u.LastErr = false, err.Error()
	} else {
		u.LastOK, u.LastErr, u.Latest, u.Notes = true, "", m.Version, m.Notes
	}
	st.saveLocked()
	st.mu.Unlock()
}

func (s *Server) updatePut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct{ URL string }
	if readJSON(r, &in) != nil || len(in.URL) > 500 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	in.URL = strings.TrimSpace(in.URL)
	if in.URL != "" {
		if pu, err := url.Parse(in.URL); err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
			errOut(w, 400, "Adres http:// veya https:// ile başlamalı")
			return
		}
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Update.URL = in.URL
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "güncelleme adresi değişti", in.URL)
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) updateCheck(w http.ResponseWriter, r *http.Request, _ *User) {
	raw := s.app.settings().Update.URL
	if raw == "" {
		jsonOut(w, 200, map[string]any{"ok": false, "error": "Önce güncelleme bilgisi adresini girin."})
		return
	}
	m, err := fetchManifest(raw)
	st := s.app.st
	st.mu.Lock()
	up := &st.D.Settings.Update
	up.LastCheck = nowISO()
	if err != nil {
		up.LastOK, up.LastErr = false, err.Error()
	} else {
		up.LastOK, up.LastErr, up.Latest, up.Notes = true, "", m.Version, m.Notes
	}
	st.saveLocked()
	st.mu.Unlock()
	if err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true, "current": Version, "latest": m.Version, "newer": verNewer(m.Version, Version), "notes": m.Notes, "url": m.URL,
		"can_apply": runtime.GOOS == "windows" && strings.HasPrefix(m.URL, "https://") && len(m.SHA256) == 64})
}

// updateApply: kurulum dosyasını indirir, SHA-256'yı doğrular, veriyi yedekler ve sessiz kurulumu başlatır.
func (s *Server) updateApply(w http.ResponseWriter, r *http.Request, u *User) {
	if runtime.GOOS != "windows" {
		errOut(w, 400, "Otomatik kurulum yalnızca Windows hizmetinde çalışır")
		return
	}
	m, err := fetchManifest(s.app.settings().Update.URL)
	if err != nil {
		errOut(w, 502, err.Error())
		return
	}
	if !verNewer(m.Version, Version) {
		errOut(w, 400, "Zaten güncel sürümdesiniz")
		return
	}
	pu, err := url.Parse(m.URL)
	if err != nil || pu.Scheme != "https" || pu.Host == "" {
		errOut(w, 400, "Otomatik kurulum için indirme adresi https olmalı")
		return
	}
	want := strings.ToLower(strings.TrimSpace(m.SHA256))
	if _, err := hex.DecodeString(want); err != nil || len(want) != 64 {
		errOut(w, 400, "Güncelleme bilgisinde geçerli bir sha256 yok; otomatik kurulum yapılmaz")
		return
	}
	dir := filepath.Join(s.app.st.dir, "update")
	os.MkdirAll(dir, 0o700)
	dst := filepath.Join(dir, "NetworkYonetimi-Setup-"+strings.Map(func(r rune) rune {
		if r == '.' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, m.Version)+".exe")
	c := http.Client{Timeout: 10 * time.Minute}
	resp, err := c.Get(m.URL)
	if err != nil || resp.StatusCode != 200 {
		errOut(w, 502, "Kurulum dosyası indirilemedi")
		return
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		errOut(w, 500, err.Error())
		return
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 200<<20))
	f.Close()
	if err != nil || n < 1<<20 {
		os.Remove(dst)
		errOut(w, 502, "İndirme tamamlanamadı")
		return
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		os.Remove(dst)
		s.audit(u.Name, "güncelleme reddedildi", "sha256 uyuşmadı "+m.Version)
		errOut(w, 400, "SHA-256 uyuşmadı; dosya silindi. Güncelleme kurulmadı.")
		return
	}
	// geri dönüş için veri yedeği
	bk := filepath.Join(dir, "yedek-"+Version)
	os.MkdirAll(bk, 0o700)
	s.app.tr.persist()
	s.app.ag.persist()
	s.app.al.persist()
	for _, nme := range []string{"store.json", "traffic.json", "agents.json", "alerts.json", "secret.key", "config.json"} {
		if b, err := os.ReadFile(filepath.Join(s.app.st.dir, nme)); err == nil {
			os.WriteFile(filepath.Join(bk, nme), b, 0o600)
		}
	}
	s.audit(u.Name, "güncelleme başlatıldı", Version+" -> "+m.Version)
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Update.History = append(st.D.Settings.Update.History, UpdateEvent{T: nowISO(), From: Version, To: m.Version, By: u.Name, Result: "kuruluyor"})
	st.saveLocked()
	st.mu.Unlock()
	cmd := exec.Command(dst, "/S")
	detach(cmd)
	if err := cmd.Start(); err != nil {
		st.mu.Lock()
		if h := st.D.Settings.Update.History; len(h) > 0 {
			h[len(h)-1].Result = "Başarısız: " + err.Error()
		}
		st.saveLocked()
		st.mu.Unlock()
		errOut(w, 500, "Kurulum başlatılamadı: "+err.Error())
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true, "msg": "Kurulum başladı. Hizmet birkaç saniye içinde yeniden başlayacak; sayfayı bir dakika sonra yenileyin."})
}

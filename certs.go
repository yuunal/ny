package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---- Sertifika son kullanma takibi ----
// Yöneticinin Ayarlar > Sertifikalar'da tanımladığı TLS uç noktaları (host:port) düzenli
// aralıklarla kontrol edilir; sertifikanın bitiş tarihi, kalan gün sayısı ve sistem kök
// sertifikalarıyla güvenilir olup olmadığı okunur. Sonuçlar yalnızca bellekte tutulur (kalıcı
// değildir); süresi dolmak üzere olan veya dolmuş sertifikalar Uyarılar'a düşer.

// CertTarget: izlemeye eklenen bir TLS uç noktası.
type CertTarget struct {
	ID    string `json:"id"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Label string `json:"label,omitempty"`
}

// CertCfg: Ayarlar > Sertifikalar'da yönetilen yapılandırma (Settings.Certs).
type CertCfg struct {
	Targets  []CertTarget `json:"targets"`
	WarnDays int          `json:"warn_days,omitempty"` // bu gün kala uyarı verilir; 0 ise varsayılan 30 kullanılır
}

func (c CertCfg) warnDays() int {
	if c.WarnDays > 0 {
		return c.WarnDays
	}
	return 30
}

// CertResult: bir hedefin en son kontrol sonucu.
type CertResult struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Label     string `json:"label"`
	CheckedAt string `json:"checked_at"`
	NotAfter  string `json:"not_after,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	Subject   string `json:"subject,omitempty"`
	DaysLeft  int    `json:"days_left"`
	Trusted   bool   `json:"trusted"`
	Err       string `json:"err,omitempty"`
}

type CertStore struct {
	mu      sync.Mutex
	Results map[string]*CertResult
}

func NewCertStore() *CertStore { return &CertStore{Results: map[string]*CertResult{}} }

func (c *CertStore) list() []*CertResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*CertResult, 0, len(c.Results))
	for _, r := range c.Results {
		cp := *r
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Err != "" || out[j].Err != "" {
			return out[i].Err != "" && out[j].Err == ""
		}
		return out[i].DaysLeft < out[j].DaysLeft
	})
	return out
}

func (c *CertStore) set(r *CertResult) {
	c.mu.Lock()
	c.Results[r.ID] = r
	c.mu.Unlock()
}

// checkCertTarget: TLS bağlantısı kurar, sunucu sertifikasının geçerlilik/güven bilgilerini okur.
// Sertifika sistem kök sertifikalarıyla doğrulanamasa bile (ör. kendinden imzalı, dahili CA)
// bilgiler yine okunur — Trusted alanı ayrıca belirtir.
func checkCertTarget(t CertTarget) *CertResult {
	host, port := strings.TrimSpace(t.Host), t.Port
	if port <= 0 {
		port = 443
	}
	label := strings.TrimSpace(t.Label)
	if label == "" {
		label = host
	}
	res := &CertResult{ID: t.ID, Host: host, Port: port, Label: label, CheckedAt: nowISO()}
	if host == "" {
		res.Err = "sunucu adı boş"
		return res
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	d := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		res.Err = "sertifika alınamadı"
		return res
	}
	leaf := certs[0]
	res.NotAfter = leaf.NotAfter.Format("2006-01-02T15:04:05")
	res.NotBefore = leaf.NotBefore.Format("2006-01-02T15:04:05")
	res.Issuer = leaf.Issuer.CommonName
	res.Subject = leaf.Subject.CommonName
	res.DaysLeft = int(time.Until(leaf.NotAfter).Hours() / 24)
	pool := x509.NewCertPool()
	for _, ic := range certs[1:] {
		pool.AddCert(ic)
	}
	if _, verr := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool}); verr == nil {
		res.Trusted = true
	}
	return res
}

// certCheckAll: tüm tanımlı hedefleri (en çok 8'i aynı anda) kontrol eder ve kaldırılmış
// hedeflerin eski sonuçlarını temizler.
func (a *App) certCheckAll() {
	targets := append([]CertTarget{}, a.st.D.Settings.Certs.Targets...)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t CertTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			a.ct.set(checkCertTarget(t))
		}(t)
	}
	wg.Wait()
	keep := map[string]bool{}
	for _, t := range targets {
		keep[t.ID] = true
	}
	a.ct.mu.Lock()
	for id := range a.ct.Results {
		if !keep[id] {
			delete(a.ct.Results, id)
		}
	}
	a.ct.mu.Unlock()
}

func (a *App) certLoop(stop <-chan struct{}) {
	if len(a.st.D.Settings.Certs.Targets) > 0 {
		a.certCheckAll()
	}
	tk := time.NewTicker(6 * time.Hour)
	defer tk.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tk.C:
			a.certCheckAll()
		}
	}
}

// ---- HTTP uçları ----

func (s *Server) certsList(w http.ResponseWriter, r *http.Request, _ *User) {
	cc := s.app.st.D.Settings.Certs
	jsonOut(w, 200, map[string]any{"targets": cc.Targets, "warn_days": cc.warnDays(), "results": s.app.ct.list()})
}

func (s *Server) certsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Targets  []CertTarget `json:"targets"`
		WarnDays int          `json:"warn_days"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	var errs []string
	if len(in.Targets) > 200 {
		errs = append(errs, "en çok 200 hedef eklenebilir")
	}
	if in.WarnDays < 0 || in.WarnDays > 365 {
		errs = append(errs, "uyarı eşiği 0-365 gün arasında olmalı (0: varsayılan 30 gün)")
	}
	seen := map[string]bool{}
	clean := make([]CertTarget, 0, len(in.Targets))
	for _, t := range in.Targets {
		t.Host = strings.TrimSpace(t.Host)
		t.Label = cleanStr(t.Label, 120)
		if t.Host == "" {
			continue
		}
		if !noCRLF(t.Host) || len(t.Host) > 255 {
			errs = append(errs, "geçersiz sunucu adı: "+t.Host)
			continue
		}
		if t.Port <= 0 {
			t.Port = 443
		}
		if t.Port > 65535 {
			errs = append(errs, fmt.Sprintf("%s: geçersiz port", t.Host))
			continue
		}
		if t.ID == "" {
			t.ID = randHex(8)
		}
		key := t.Host + ":" + fmt.Sprint(t.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		clean = append(clean, t)
	}
	if len(errs) > 0 {
		jsonOut(w, 400, map[string]any{"ok": false, "errors": errs})
		return
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Certs = CertCfg{Targets: clean, WarnDays: in.WarnDays}
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "sertifika izleme ayarları güncellendi", fmt.Sprintf("%d hedef", len(clean)))
	go s.app.certCheckAll()
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) certsCheckNow(w http.ResponseWriter, r *http.Request, u *User) {
	s.app.certCheckAll()
	s.audit(u.Name, "sertifikalar şimdi kontrol edildi", "")
	jsonOut(w, 200, map[string]any{"ok": true, "results": s.app.ct.list()})
}

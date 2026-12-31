package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// digestDue: yönetici özet e-postasının gönderilme zamanı geldi mi?
// Aynı gün içinde birden çok kez göndermemek için LastSent kontrol edilir.
func digestDue(c DigestCfg, now time.Time) bool {
	if !c.Enabled || now.Hour() != c.Hour {
		return false
	}
	today := now.Format("2006-01-02")
	if c.LastSent == today {
		return false
	}
	switch c.Freq {
	case "monthly":
		dom := c.DayOfMonth
		if dom < 1 || dom > 28 {
			dom = 1
		}
		return now.Day() == dom
	default: // weekly
		return int(now.Weekday()) == c.Weekday
	}
}

// digestTick: ana zamanlayıcı döngüsünden (main.go) her çağrıldığında zamanı gelmişse özeti gönderir.
func (a *App) digestTick() {
	set := a.settings()
	c := set.Digest
	now := time.Now()
	if !digestDue(c, now) {
		return
	}
	subject, body := a.buildDigest(now)
	to := strings.TrimSpace(c.To)
	cfg := a.alertCfg()
	if to == "" {
		to = cfg.Email.To
	}
	cfg.Email.To = to
	if err := a.sendMail(cfg, subject, body); err != nil {
		a.warn("yönetici özeti gönderilemedi: " + err.Error())
		return
	}
	a.st.mu.Lock()
	a.st.D.Settings.Digest.LastSent = now.Format("2006-01-02")
	a.st.saveLocked()
	a.st.mu.Unlock()
}

// buildDigest: uyarılar, gölge BT, bekleyen ikinci onaylar ve yama durumunun kısa düz-metin özeti.
func (a *App) buildDigest(now time.Time) (subject, body string) {
	var b strings.Builder
	period := "Haftalık"
	if a.settings().Digest.Freq == "monthly" {
		period = "Aylık"
	}
	fmt.Fprintf(&b, "%s BT özeti — %s\n\n", period, now.Format("2 January 2006"))

	// açık uyarılar
	a.al.mu.Lock()
	counts := map[string]int{}
	var shadowIT int
	total := 0
	for _, al := range a.al.Alerts {
		if al.Status == "resolved" {
			continue
		}
		counts[al.Level]++
		total++
		if al.Kind == "shadow_it" {
			shadowIT++
		}
	}
	a.al.mu.Unlock()
	fmt.Fprintf(&b, "UYARILAR (%d açık)\n  Yüksek: %d · Orta: %d · Bilgi: %d\n", total, counts["yüksek"], counts["orta"], counts["bilgi"])
	if shadowIT > 0 {
		fmt.Fprintf(&b, "  Gölge BT: %d onaylanmamış bulut servisi tespiti\n", shadowIT)
	}
	b.WriteString("\n")

	// bekleyen ikinci onaylar (four-eyes)
	a.st.mu.RLock()
	var pend []*PendingOp
	for _, op := range a.st.D.PendingOps {
		if op.Status == "bekliyor" {
			pend = append(pend, op)
		}
	}
	a.st.mu.RUnlock()
	fmt.Fprintf(&b, "İKİNCİ ONAY (%d bekliyor)\n", len(pend))
	if len(pend) > 0 {
		sort.Slice(pend, func(i, j int) bool { return pend[i].Created < pend[j].Created })
		n := len(pend)
		if n > 10 {
			n = 10
		}
		for _, op := range pend[:n] {
			fmt.Fprintf(&b, "  - %s (isteyen: %s, %s)\n", op.Summary, op.By, truncate(op.Created, 10))
		}
	}
	b.WriteString("\n")

	// yama durumu
	a.ag.mu.Lock()
	lastInstall := lastInstallByAgent(a.ag.Cmds)
	totalMissing, totalCritical, scanned, pendingInstalls := 0, 0, 0, 0
	for id, rec := range a.ag.Agents {
		if rec.Patch != nil {
			scanned++
			for _, it := range rec.Patch.Items {
				totalMissing++
				if it.Severity == "Critical" || it.Severity == "Important" {
					totalCritical++
				}
			}
		}
		if c, ok := lastInstall[id]; ok && c.Status == "pending" {
			pendingInstalls++
		}
	}
	totalAgents := len(a.ag.Agents)
	a.ag.mu.Unlock()
	fmt.Fprintf(&b, "YAMA YÖNETİMİ (%d/%d bilgisayar tarandı)\n  Eksik yama: %d (kritik/önemli: %d)\n  Kurulum bekleyen komut: %d\n", scanned, totalAgents, totalMissing, totalCritical, pendingInstalls)

	b.WriteString("\nAyrıntılar için Network Yönetimi paneline bakın.\n")
	subject = fmt.Sprintf("[Network Yönetimi] %s BT özeti — %s", period, now.Format("2006-01-02"))
	return subject, b.String()
}

func (s *Server) digestSettingsGet(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, map[string]any{"cfg": s.app.settings().Digest})
}

func (s *Server) digestSettingsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Cfg DigestCfg `json:"cfg"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	c := in.Cfg
	var errs []string
	if c.Freq != "weekly" && c.Freq != "monthly" {
		errs = append(errs, "sıklık geçersiz")
	}
	if c.Weekday < 0 || c.Weekday > 6 {
		errs = append(errs, "haftanın günü geçersiz")
	}
	if c.DayOfMonth < 1 || c.DayOfMonth > 28 {
		errs = append(errs, "ayın günü 1-28 olmalı")
	}
	if c.Hour < 0 || c.Hour > 23 {
		errs = append(errs, "saat 0-23 olmalı")
	}
	c.To = strings.TrimSpace(c.To)
	if c.To != "" && !noCRLF(c.To) {
		errs = append(errs, "alıcı adresi geçersiz")
	}
	if len(errs) > 0 {
		jsonOut(w, 400, map[string]any{"ok": false, "errors": errs})
		return
	}
	st := s.app.st
	st.mu.Lock()
	c.LastSent = st.D.Settings.Digest.LastSent // elle değiştirilemez
	st.D.Settings.Digest = c
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "ayar: yönetici özet e-postası", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

// digestTest: Ayarlar ekranındaki "Şimdi gönder" düğmesi — mevcut ayarlarla (kaydedilmiş olsun olmasın) bir özeti hemen yollar.
func (s *Server) digestTest(w http.ResponseWriter, r *http.Request, u *User) {
	subject, body := s.app.buildDigest(time.Now())
	cfg := s.app.alertCfg()
	c := s.app.settings().Digest
	to := strings.TrimSpace(c.To)
	if to == "" {
		to = cfg.Email.To
	}
	cfg.Email.To = to
	if err := s.app.sendMail(cfg, subject, body); err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.audit(u.Name, "yönetici özet e-postası: test gönderimi", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

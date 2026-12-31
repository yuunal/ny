package main

import (
	"net/http"
	"sort"
	"time"
)

// Konum bazlı ağ sağlık skoru: her lokasyon (cihazın Site alanı; boşsa "Diğer") için
// açık port + uyumluluk riski (buildReport'tan, host bazlı Risk 0-100), eskimiş/hiç
// yapılmamış yedekleme oranı ve gölge BT uygulama çeşitliliğini tek bir 0-100 skorda
// birleştirir (100 = sağlıklı). Yalnızca bilgi amaçlıdır, ayrı bir tarama yapmaz.
type LocHealth struct {
	Site      string `json:"site"`
	Score     int    `json:"score"`
	Devices   int    `json:"devices"`
	Risk      int    `json:"risk"`       // açık port + uyumluluk ortalama host riski (0-100, yüksek kötü)
	BackupBad int    `json:"backup_bad"` // eskimiş/hiç yapılmamış yedekleme sayısı
	BackupTot int    `json:"backup_tot"` // yedekleme ürünü tespit edilen ajan sayısı
	ShadowIT  int    `json:"shadow_it"`  // farklı gölge BT uygulaması sayısı (son 30 gün)
}

func (a *App) locationHealth() []LocHealth {
	devs := a.devices()
	ipSite := map[string]string{}
	devBySite := map[string]int{}
	for _, d := range devs {
		site := firstNonEmpty(d.Site, "Diğer")
		devBySite[site]++
		if d.IP != "" {
			ipSite[d.IP] = site
		}
	}
	siteOf := func(ip string) string {
		if s, ok := ipSite[ip]; ok && s != "" {
			return s
		}
		return "Diğer"
	}

	// açık port + uyumluluk riski
	rp := a.buildReport(7)
	riskSum, riskN := map[string]int{}, map[string]int{}
	for _, h := range rp.AllHosts {
		s := siteOf(h.IP)
		riskSum[s] += h.Risk
		riskN[s]++
	}

	// yedekleme eskiliği
	cfg := a.alertCfg()
	backupTot, backupBad := map[string]int{}, map[string]int{}
	a.ag.mu.Lock()
	for _, ag := range a.ag.Agents {
		bk := ag.Backup
		if bk == nil || !bk.Found {
			continue
		}
		s := siteOf(firstNonEmpty(ag.Inv.IP, ag.RemoteIP))
		backupTot[s]++
		stale := bk.Last == ""
		if !stale {
			if t, err := time.ParseInLocation("2006-01-02T15:04:05", bk.Last, time.Local); err == nil {
				stale = int(time.Since(t).Hours()/24) > cfg.BackupWarnDays
			}
		}
		if stale {
			backupBad[s]++
		}
	}
	a.ag.mu.Unlock()

	// gölge BT (son 30 gün, farklı uygulama sayısı)
	shadowApps := map[string]map[string]bool{}
	for _, row := range a.shadowITRows(30) {
		s := siteOf(row.IP)
		if shadowApps[s] == nil {
			shadowApps[s] = map[string]bool{}
		}
		shadowApps[s][row.App] = true
	}

	sites := map[string]bool{}
	for s := range devBySite {
		sites[s] = true
	}
	for s := range riskN {
		sites[s] = true
	}
	for s := range backupTot {
		sites[s] = true
	}
	for s := range shadowApps {
		sites[s] = true
	}

	out := make([]LocHealth, 0, len(sites))
	for s := range sites {
		x := LocHealth{Site: s, Devices: devBySite[s], BackupTot: backupTot[s], BackupBad: backupBad[s], ShadowIT: len(shadowApps[s])}
		if riskN[s] > 0 {
			x.Risk = riskSum[s] / riskN[s]
		}
		x.Score = locHealthScore(x)
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score < out[j].Score // en düşük (en sorunlu) önce
		}
		return out[i].Site < out[j].Site
	})
	return out
}

// locHealthScore: 100'den başlar, açık port/uyumluluk riski ağırlıklı düşer (0.6),
// yedekleme sorunlarının oranı en çok 25 puan, gölge BT çeşitliliği en çok 15 puan düşürür.
func locHealthScore(x LocHealth) int {
	score := 100.0 - float64(x.Risk)*0.6
	if x.BackupTot > 0 {
		score -= (float64(x.BackupBad) / float64(x.BackupTot)) * 25
	}
	if x.ShadowIT > 0 {
		pen := float64(x.ShadowIT) * 5
		if pen > 15 {
			pen = 15
		}
		score -= pen
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return int(score + 0.5)
}

func (s *Server) locationHealthList(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, map[string]any{"locations": s.app.locationHealth()})
}

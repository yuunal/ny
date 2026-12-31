package main

import (
	"net/http"
	"sort"
	"strings"
	"time"
)

// ---- gölge BT / onaylanmamış bulut servisi tespiti ----
// Palo Alto trafik günlüğünden toplanan uygulama (App-ID) kullanımını (Traffic.Apps,
// "gün|iç IP|uygulama" anahtarlı), bilinen bulut depolama/dosya paylaşım servisleri
// kataloğuyla karşılaştırır. Onay listesindeki uygulamalar (ör. şirketin resmi kullandığı
// OneDrive) hariç tutulur. Bu, trafik modülünün (Settings.Traffic.Enabled) açık olmasını
// ve ilgili güvenlik duvarının trafik toplamasını gerektirir; bağımsız bir tarama yapmaz.

// shadowITCatalog: bilinen bulut depolama/dosya paylaşım servislerine ait, Palo Alto
// App-ID'sinde sık görülen uygulama adı parçaları (küçük harf, alt dize eşleşmesi).
// Liste kapsamlı değildir; eksik bir servisi Ayarlar'dan admin ekleyemez ama onaylı
// listesiyle gürültüyü azaltabilir (ör. resmi kullanılan bir servisi onaylı sayabilir).
var shadowITCatalog = []string{
	"dropbox", "google-drive", "gdrive", "ms-onedrive", "onedrive", "box.net", "box-net",
	"wetransfer", "mega", "mediafire", "icloud", "telegram", "whatsapp", "pcloud",
	"4shared", "sendspace", "hightail", "sync.com", "degoo", "yandex-disk", "jumpshare",
}

func shadowITMatch(appName string) string { return bannedMatch(shadowITCatalog, appName) }

type ShadowITCfg struct {
	Enabled  bool     `json:"enabled"`
	Approved []string `json:"approved,omitempty"` // onaylı/istisna uygulama adları (alt dize eşleşir)
}

type shadowITRow struct {
	IP   string `json:"ip"`
	App  string `json:"app"`
	Days int    `json:"days"` // kaç farklı günde görüldü
	Last string `json:"last"` // en son görülen gün
	In   int64  `json:"in"`
	Out  int64  `json:"out"`
	Sess int64  `json:"sess"`
}

// shadowITRows: gün bazlı ham trafik kayıtlarından (Traffic.Apps) gölge BT satırlarını
// IP+uygulama bazında toplar. shadowITList (API) ve konum sağlık skoru (health.go) ortak kullanır.
func (a *App) shadowITRows(days int) []*shadowITRow {
	cfg := a.settings().ShadowIT
	cut := time.Now().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	type key struct{ ip, app string }
	agg := map[key]*shadowITRow{}
	t := a.tr
	t.mu.Lock()
	for k, v := range t.Apps {
		p := strings.SplitN(k, "|", 3)
		if len(p) != 3 || p[0] < cut {
			continue
		}
		day, ip, app := p[0], p[1], p[2]
		if shadowITMatch(app) == "" {
			continue
		}
		if cfg.Approved != nil && bannedMatch(cfg.Approved, app) != "" {
			continue
		}
		kk := key{ip, app}
		x := agg[kk]
		if x == nil {
			x = &shadowITRow{IP: ip, App: app}
			agg[kk] = x
		}
		x.In += v.In
		x.Out += v.Out
		x.Sess += v.Sess
		x.Days++
		if day > x.Last {
			x.Last = day
		}
	}
	t.mu.Unlock()
	out := make([]*shadowITRow, 0, len(agg))
	for _, x := range agg {
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Last != out[j].Last {
			return out[i].Last > out[j].Last
		}
		if out[i].App != out[j].App {
			return out[i].App < out[j].App
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func (s *Server) shadowITList(w http.ResponseWriter, r *http.Request, _ *User) {
	cfg := s.app.settings().ShadowIT
	days := clampInt(r.URL.Query().Get("days"), 30, 1, 90)
	out := s.app.shadowITRows(days)
	if len(out) > 1000 {
		out = out[:1000]
	}
	jsonOut(w, 200, map[string]any{"enabled": cfg.Enabled, "rows": out})
}

func (s *Server) shadowITSettingsGet(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, s.app.settings().ShadowIT)
}

func (s *Server) shadowITSettingsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in ShadowITCfg
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	appr := []string{}
	seen := map[string]bool{}
	for _, x := range in.Approved {
		x = strings.ToLower(strings.TrimSpace(x))
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		appr = append(appr, truncate(x, 60))
		if len(appr) >= 100 {
			break
		}
	}
	sort.Strings(appr)
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.ShadowIT = ShadowITCfg{Enabled: in.Enabled, Approved: appr}
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "gölge BT ayarları güncellendi", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

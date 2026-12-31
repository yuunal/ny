package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Alert struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"`
	Level    string `json:"level"` // yüksek | orta | bilgi
	Title    string `json:"title"`
	Msg      string `json:"msg"`
	First    string `json:"first"`
	Last     string `json:"last"`
	Status   string `json:"status"` // open | ack | resolved
	AckBy    string `json:"ack_by,omitempty"`
	AckAt    string `json:"ack_at,omitempty"`
	Resolved string `json:"resolved,omitempty"`
	Manual   bool   `json:"manual,omitempty"` // elle çözüldü işaretlendi; sorun sürse de yeniden açılmaz
	Note     string `json:"note,omitempty"`
	Notified bool   `json:"notified"`
}

type AlertStore struct {
	mu      sync.Mutex
	path    string
	Alerts  map[string]*Alert
	dirty   bool
	evalAt  time.Time
	LastErr string // son bildirim hatası
}

func NewAlertStore(dir string) *AlertStore {
	s := &AlertStore{path: filepath.Join(dir, "alerts.json"), Alerts: map[string]*Alert{}}
	if b, err := os.ReadFile(s.path); err == nil {
		json.Unmarshal(b, &s.Alerts)
	}
	return s
}

func (s *AlertStore) persist() {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return
	}
	b, _ := json.Marshal(s.Alerts)
	s.dirty = false
	s.mu.Unlock()
	tmp := s.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, s.path)
	}
}

func levelRank(l string) int {
	switch l {
	case "yüksek":
		return 3
	case "orta":
		return 2
	}
	return 1
}

func (a *App) alertCfg() AlertCfg {
	c := a.settings().Alerts
	if c.AgentOfflineDays <= 0 {
		c.AgentOfflineDays = 3
	}
	if c.DiskWarnPct <= 0 {
		c.DiskWarnPct = 15
	}
	if c.BackupWarnDays <= 0 {
		c.BackupWarnDays = 2
	}
	if c.MinNotify == "" {
		c.MinNotify = "orta"
	}
	if c.Email.Port == 0 {
		c.Email.Port = 587
	}
	if c.Email.TLS == "" {
		c.Email.TLS = "starttls"
	}
	return c
}

func bannedMatch(list []string, name string) string {
	ln := strings.ToLower(name)
	for _, p := range list {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" && strings.Contains(ln, p) {
			return p
		}
	}
	return ""
}

// evalAlerts: geçerli durumu hesaplar, kayıtlarla uzlaştırır, yeni uyarıları bildirir.
func (a *App) evalAlerts() {
	cfg := a.alertCfg()
	set := a.settings()
	now := nowISO()
	cand := map[string]*Alert{}
	add := func(key, kind, level, title, msg string) {
		cand[key] = &Alert{Key: key, Kind: kind, Level: level, Title: title, Msg: msg}
	}
	// uzun süredir yeniden başlatılmayan bilgisayarlar (çekirdek açıklığı)
	for _, r := range a.ss.uptimeAlerts(time.Now()) {
		add("uptime:"+r.ID, "uptime", "bilgi", fmt.Sprintf("%s: %d gündür yeniden başlatılmadı", r.Host, int(r.KernelDays)),
			fmt.Sprintf("Son gerçek yeniden başlatma %s. Windows Hızlı Başlatma açıksa \"Kapat\" bunu sıfırlamaz; güncellemeler için yeniden başlatma gerekir.", r.Kernel[:16]))
	}
	// açık tarama bulguları
	{
		min := vulnAlertMin(a.vu.alertMin())
		a.vu.mu.Lock()
		list := make([]*VFinding, 0)
		for _, f := range a.vu.Findings {
			if f.Status == "open" && f.Sev >= min {
				list = append(list, f)
			}
		}
		a.vu.mu.Unlock()
		sort.Slice(list, func(i, j int) bool {
			if list[i].Sev != list[j].Sev {
				return list[i].Sev > list[j].Sev
			}
			return list[i].Key < list[j].Key
		})
		if len(list) > 200 {
			list = list[:200]
		}
		for _, f := range list {
			kb := kbMap[f.Check]
			if kb == nil {
				continue
			}
			lvl := "orta"
			if f.Sev >= sevHigh {
				lvl = "yüksek"
			}
			where := f.IP
			if f.Port > 0 {
				where = fmt.Sprintf("%s:%d/%s", f.IP, f.Port, f.Proto)
			}
			add("vuln:"+f.Key, "vuln", lvl, fmt.Sprintf("%s: %s (%s)", where, kb.Title, sevNames[f.Sev]), truncate(f.Evidence, 200))
		}
	}
	// güvenlik duvarları
	tst := a.tr.statuses()
	for _, f := range set.Firewalls {
		if !a.st.SecretHas("fw:" + f.ID) {
			add("fw:nokey:"+f.Name, "fw", "orta", f.Name+": API anahtarı yok", "Güvenlik duvarı için API anahtarı kayıtlı değil; veri toplanamaz.")
		} else if st := tst[f.Name]; st.Error != "" {
			add("fw:error:"+f.Name, "fw", "yüksek", f.Name+": güvenlik duvarına bağlanılamıyor", st.Error)
		}
	}
	for _, w := range a.scanSnapshot().Warnings {
		add("scan:"+sha(w)[:10], "scan", "orta", "Tarama uyarısı", w)
	}
	// cihazlar
	devs := a.devices()
	byIP := map[string]map[string]bool{}
	nNew := 0
	for _, d := range devs {
		name := firstNonEmpty(strings.Split(firstNonEmpty(d.DNSName, d.Hostname), ".")[0], d.IP)
		if d.New && nNew < 100 {
			nNew++
			add("newdev:"+d.ID, "new_device", "bilgi", "Yeni cihaz: "+name, fmt.Sprintf("%s · %s · %s %s", d.IP, d.Type, d.Site, d.Vendor))
		}
		for _, p := range d.Ports {
			if n, note, ok := portRisk(p); ok && portInfo[p].Risk == "yüksek" {
				if note == "" {
					note = "şifresiz veya zayıf korunan bir servis olabilir"
				}
				add(fmt.Sprintf("port:%s:%d", d.ID, p), "risky_port", "yüksek", fmt.Sprintf("%s: %s (port %d) açık", name, n, p), fmt.Sprintf("%s · %s · %s", d.IP, d.Type, note))
			}
		}
		if d.Online && d.MAC != "" {
			if byIP[d.IP] == nil {
				byIP[d.IP] = map[string]bool{}
			}
			byIP[d.IP][d.MAC] = true
		}
	}
	for ip, macs := range byIP {
		if len(macs) > 1 {
			l := make([]string, 0, len(macs))
			for m := range macs {
				l = append(l, m)
			}
			sort.Strings(l)
			add("ipconf:"+ip, "ip_conflict", "yüksek", "IP çakışması: "+ip, "Aynı IP'yi birden çok MAC kullanıyor: "+strings.Join(l, ", "))
		}
	}
	// ajanlar ve yazılım
	a.ag.mu.Lock()
	for _, ag := range a.ag.Agents {
		host := firstNonEmpty(ag.Inv.Hostname, ag.ID)
		if t, err := time.ParseInLocation("2006-01-02T15:04:05", ag.LastSeen, time.Local); err == nil && time.Since(t) > time.Duration(cfg.AgentOfflineDays)*24*time.Hour {
			add("agentoff:"+ag.ID, "agent_offline", "orta", host+": ajan görünmüyor", fmt.Sprintf("Son görülme %s (%d günden uzun)", ag.LastSeen[:16], cfg.AgentOfflineDays))
		}
		// yedekleme: yalnızca bir yedekleme ürünü/kaynağı tespit edilmişse değerlendirilir
		// (hiç tespit edilmemesi, bu bilgisayarda yedekleme beklenmediği anlamına da gelebilir — gürültü yapmamak için alarm üretilmez).
		if bk := ag.Backup; bk != nil && bk.Found {
			if bk.Last == "" {
				add("backup:none:"+ag.ID, "backup", "yüksek", host+": başarılı yedekleme görülmedi", fmt.Sprintf("Yedekleme ürünü/kaynağı (%s) tespit edildi ama başarılı bir yedekleme bulunamadı.", bk.Source))
			} else if t, err := time.ParseInLocation("2006-01-02T15:04:05", bk.Last, time.Local); err == nil {
				days := int(time.Since(t).Hours() / 24)
				if days > cfg.BackupWarnDays {
					lvl := "orta"
					if days > cfg.BackupWarnDays*3 {
						lvl = "yüksek"
					}
					add("backup:stale:"+ag.ID, "backup", lvl, host+": son yedekleme eskimiş", fmt.Sprintf("Son başarılı yedekleme (%s): %s (%d gün önce)", bk.Source, bk.Last[:16], days))
				}
			}
			if bk.LastErr != "" && bk.LastErr > bk.Last {
				add("backup:err:"+ag.ID, "backup", "orta", host+": son yedekleme denemesi başarısız", fmt.Sprintf("%s: %s", bk.Source, bk.LastErr[:16]))
			}
			if cfg.RestoreTestWarnDays > 0 {
				if ag.RestoreTestAt == "" {
					add("backup:rt-none:"+ag.ID, "backup", "orta", host+": geri yükleme testi hiç yapılmamış", fmt.Sprintf("Yedekleme ürünü/kaynağı (%s) tespit edildi ama geri yükleme testi kaydı yok.", bk.Source))
				} else if t, err := time.ParseInLocation("2006-01-02T15:04:05", ag.RestoreTestAt, time.Local); err == nil {
					days := int(time.Since(t).Hours() / 24)
					if days > cfg.RestoreTestWarnDays {
						add("backup:rt-stale:"+ag.ID, "backup", "orta", host+": geri yükleme testi eskimiş", fmt.Sprintf("Son geri yükleme testi %s (%d gün önce)", ag.RestoreTestAt[:16], days))
					}
				}
			}
		}
		for _, x := range ag.Software {
			if p := bannedMatch(set.Software.Banned, x.Name); p != "" {
				add("bansw:"+ag.ID+":"+x.Key, "banned_sw", "orta", host+": yasaklı yazılım", fmt.Sprintf("%s %s kurulu (kural: %q)", x.Name, x.Version, p))
			}
		}
	}
	a.ag.mu.Unlock()
	// gölge BT: bilinen bulut depolama/dosya paylaşım servislerine bugün trafik görülmüşse
	if set.ShadowIT.Enabled {
		today := time.Now().Format("2006-01-02")
		type key struct{ ip, app string }
		seen := map[key]bool{}
		a.tr.mu.Lock()
		for k := range a.tr.Apps {
			p := strings.SplitN(k, "|", 3)
			if len(p) != 3 || p[0] != today {
				continue
			}
			if shadowITMatch(p[2]) == "" || bannedMatch(set.ShadowIT.Approved, p[2]) != "" {
				continue
			}
			seen[key{p[1], p[2]}] = true
		}
		a.tr.mu.Unlock()
		for k := range seen {
			add("shadowit:"+k.ip+":"+k.app, "shadow_it", "orta", k.ip+": onaylanmamış bulut servisi ("+k.app+")", fmt.Sprintf("İç IP %s, bilinen bir bulut depolama/dosya paylaşım servisi (%s) ile bugün trafik üretti. Onaylıysa Ayarlar › Trafik › Gölge BT'den onaylı listeye ekleyin.", k.ip, k.app))
		}
	}
	// disk
	if sy := sysStat(a.st.dir); sy.DiskTotal > 0 {
		free := float64(sy.DiskFree) / float64(sy.DiskTotal) * 100
		if free < float64(cfg.DiskWarnPct) {
			lv := "orta"
			if free < float64(cfg.DiskWarnPct)/2 {
				lv = "yüksek"
			}
			add("disk", "disk", lv, "Sunucu diski doluyor", fmt.Sprintf("Boş alan %%%.0f (%s)", free, fmtBytes(sy.DiskFree)))
		}
	}
	// sertifika son kullanma takibi
	if a.ct != nil {
		cc := set.Certs
		wd := cc.warnDays()
		for _, r := range a.ct.list() {
			if r.Err != "" {
				add("cert:err:"+r.ID, "cert", "orta", r.Label+": sertifika kontrol edilemiyor", r.Err)
				continue
			}
			if r.DaysLeft < 0 {
				add("cert:exp:"+r.ID, "cert", "yüksek", r.Label+": sertifikanın süresi doldu", fmt.Sprintf("Bitiş %s idi (veren: %s)", truncate(r.NotAfter, 10), r.Issuer))
			} else if r.DaysLeft <= wd {
				lvl := "orta"
				if r.DaysLeft <= 7 {
					lvl = "yüksek"
				}
				add("cert:warn:"+r.ID, "cert", lvl, fmt.Sprintf("%s: sertifika %d gün içinde doluyor", r.Label, r.DaysLeft), fmt.Sprintf("Bitiş: %s (veren: %s)", truncate(r.NotAfter, 10), r.Issuer))
			}
			if r.Err == "" && !r.Trusted {
				add("cert:untrust:"+r.ID, "cert", "bilgi", r.Label+": sertifika güvenilir zincirde doğrulanamadı", "Kendinden imzalı veya özel bir CA kullanılıyor olabilir; yalnızca dahili kullanım içinse normaldir.")
			}
		}
	}
	// yazılım lisans/sözleşme takibi: bitiş tarihi yaklaşan/geçen ve koltuk aşımı olan lisanslar
	for _, l := range set.Software.Licenses {
		if d, ok := swLicenseDaysLeft(l.Expiry); ok {
			wd := l.warnDays()
			if d < 0 {
				add("swlic:exp:"+l.ID, "sw_license", "yüksek", l.Name+": lisans/sözleşme süresi doldu", fmt.Sprintf("Bitiş %s idi.", l.Expiry))
			} else if d <= wd {
				lvl := "orta"
				if d <= 7 {
					lvl = "yüksek"
				}
				add("swlic:warn:"+l.ID, "sw_license", lvl, fmt.Sprintf("%s: lisans/sözleşme %d gün içinde doluyor", l.Name, d), "Bitiş: "+l.Expiry)
			}
		}
		if l.Seats > 0 {
			if n := a.swInstalledCount(l.Name); n > l.Seats {
				add("swlic:over:"+l.ID, "sw_license", "orta", fmt.Sprintf("%s: lisans koltuk sayısı aşıldı", l.Name), fmt.Sprintf("%d bilgisayarda kurulu, satın alınan koltuk: %d", n, l.Seats))
			}
		}
	}
	// Envanter: amortisman dolan demirbaşlar ("yenileme zamanı") + sık destek talebi gören + amortismanı dolmuş demirbaşlar ("değiştirmeyi düşünün")
	{
		var ticketCount map[string]int
		if cfg.AssetTicketDays > 0 && cfg.AssetTicketCount > 0 {
			ticketCount = map[string]int{}
			cutoff := time.Now().AddDate(0, 0, -cfg.AssetTicketDays)
			a.hd.mu.Lock()
			for _, t := range a.hd.Tickets {
				if t.AssetTag == "" || t.Passive {
					continue
				}
				if ct, err := time.ParseInLocation("2006-01-02T15:04:05", t.Created, time.Local); err == nil && ct.After(cutoff) {
					ticketCount[t.AssetTag]++
				}
			}
			a.hd.mu.Unlock()
		}
		if a.as != nil {
			a.as.mu.Lock()
			for _, as := range a.as.Assets {
				if as.State != "aktif" {
					continue
				}
				label := firstNonEmpty(as.Model, as.Type, as.Cat, as.Tag)
				fullyDepr := assetFullyDepreciated(as)
				if cfg.AssetDeprWarn && fullyDepr {
					add("asset:depr:"+as.ID, "asset_depr", "bilgi", fmt.Sprintf("%s (%s): amortisman süresi doldu", as.Tag, label),
						fmt.Sprintf("Satın alma %s, amortisman süresi %.0f yıl — defter değeri sıfırlandı. Yenileme planlamasına alınabilir.", as.PurchaseDate, as.DeprYears))
				}
				if ticketCount != nil {
					if n := ticketCount[as.Tag]; n >= cfg.AssetTicketCount {
						_, _, _, months, total := assetBookValue(as, time.Now())
						nearingEnd := total > 0 && total-months <= 2
						if fullyDepr || nearingEnd {
							add("asset:replace:"+as.ID, "asset_depr", "orta", fmt.Sprintf("%s (%s): sık destek talebi + amortisman sonu — değiştirmeyi düşünün", as.Tag, label),
								fmt.Sprintf("Son %d günde %d destek talebi açıldı ve amortisman süresi %s. Donanım yenilemesi değerlendirilebilir.", cfg.AssetTicketDays, n, map[bool]string{true: "doldu", false: "dolmak üzere"}[fullyDepr]))
						}
					}
				}
			}
			a.as.mu.Unlock()
		}
	}
	// BT Destek: SLA aşımı (ilk yanıt ve/veya çözüm hedefi) — öncelik bazlı (bkz. Ayarlar > BT Destek)
	if sla := hdSLAResolved(set.Helpdesk); len(sla) > 0 {
		a.hd.mu.Lock()
		for _, t := range a.hd.Tickets {
			if t.Status == "çözüldü" || t.Status == "kapandı" || t.Passive {
				continue
			}
			_, status, kind := hdTicketSLA(t, sla)
			if status != "gecikti" {
				continue
			}
			lvl := "orta"
			if t.Priority == "yüksek" || t.Priority == "acil" {
				lvl = "yüksek"
			} else if t.Priority == "düşük" {
				lvl = "bilgi"
			}
			what := "çözüm süresi"
			if kind == "ilk_yanit" {
				what = "ilk yanıt süresi"
			}
			add("hd_sla:"+t.ID, "hd_sla", lvl, fmt.Sprintf("%s: %s aşıldı", fmtTicketNo(t.No), what),
				fmt.Sprintf("%s — öncelik: %s.", t.Subject, t.Priority))
			if kind == "ilk_yanit" && (t.Priority == "düşük" || t.Priority == "normal") {
				t.Priority = "yüksek"
				t.Updated = nowISO()
				a.hd.dirty = true
			}
		}
		a.hd.mu.Unlock()
		a.hd.persist()
	}
	// uzlaştır
	as := a.al
	as.mu.Lock()
	for k, c := range cand {
		if ex := as.Alerts[k]; ex != nil {
			ex.Msg, ex.Title, ex.Level, ex.Last = c.Msg, c.Title, c.Level, now
			if ex.Status == "resolved" && !ex.Manual {
				ex.Status, ex.Resolved, ex.First, ex.Notified, ex.AckBy, ex.AckAt = "open", "", now, false, "", ""
			}
		} else {
			c.First, c.Last, c.Status = now, now, "open"
			as.Alerts[k] = c
		}
	}
	for k, ex := range as.Alerts {
		if cand[k] == nil && ex.Status != "resolved" {
			ex.Status, ex.Resolved = "resolved", now
		}
		if cand[k] == nil {
			ex.Manual = false // sorun gerçekten ortadan kalktı; tekrar çıkarsa yeni uyarı olur
		}
		if ex.Status == "resolved" && !ex.Manual && ex.Resolved < time.Now().AddDate(0, 0, -30).Format("2006-01-02T15:04:05") {
			delete(as.Alerts, k)
		}
	}
	var fresh []*Alert
	for _, ex := range as.Alerts {
		if ex.Status == "open" && !ex.Notified && levelRank(ex.Level) >= levelRank(cfg.MinNotify) {
			fresh = append(fresh, &Alert{Level: ex.Level, Title: ex.Title, Msg: ex.Msg})
			ex.Notified = true
		}
	}
	as.dirty = true
	as.evalAt = time.Now()
	as.mu.Unlock()
	if len(fresh) > 0 {
		sort.Slice(fresh, func(i, j int) bool { return levelRank(fresh[i].Level) > levelRank(fresh[j].Level) })
		go a.notify(fresh)
	}
}

func fmtBytes(n uint64) string {
	f, u := float64(n), []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for f >= 1024 && i < 4 {
		f /= 1024
		i++
	}
	return strconv.FormatFloat(f, 'f', 1, 64) + " " + u[i]
}

func (a *App) notify(list []*Alert) {
	if c := a.alertCfg(); !c.Email.Enabled && c.Webhook == "" {
		return
	}
	var b strings.Builder
	host, _ := os.Hostname()
	fmt.Fprintf(&b, "Network Yönetimi (%s): %d yeni uyarı\n\n", host, len(list))
	for i, x := range list {
		if i >= 25 {
			fmt.Fprintf(&b, "… ve %d uyarı daha. Ayrıntı için uygulamadaki Uyarılar ekranına bakın.\n", len(list)-i)
			break
		}
		fmt.Fprintf(&b, "[%s] %s\n    %s\n", x.Level, x.Title, x.Msg)
	}
	subj := fmt.Sprintf("[Network Yönetimi] %d yeni uyarı", len(list))
	if err := a.sendNotify(subj, b.String()); err != nil {
		a.al.mu.Lock()
		a.al.LastErr = nowISO() + ": " + err.Error()
		a.al.mu.Unlock()
	}
}

// sendNotify: ayarlı kanalların hepsine gönderir; ilk hatayı döner.
func (a *App) sendNotify(subject, body string) error {
	cfg := a.alertCfg()
	var errs []string
	if cfg.Email.Enabled {
		if err := a.sendMail(cfg, subject, body); err != nil {
			errs = append(errs, "e-posta: "+err.Error())
		}
	}
	if cfg.Webhook != "" {
		if err := sendWebhook(cfg.Webhook, subject+"\n\n"+body); err != nil {
			errs = append(errs, "webhook: "+err.Error())
		}
	}
	if !cfg.Email.Enabled && cfg.Webhook == "" {
		return errors.New("hiçbir bildirim kanalı açık değil")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func sendWebhook(u, text string) error {
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
		return errors.New("geçersiz adres")
	}
	b, _ := json.Marshal(map[string]string{"text": text})
	c := http.Client{Timeout: 12 * time.Second}
	r, err := c.Post(u, "application/json", bytes.NewReader(b))
	if err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), u, "(adres)"))
	}
	defer r.Body.Close()
	if r.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", r.StatusCode)
	}
	return nil
}

func noCRLF(s string) bool { return !strings.ContainsAny(s, "\r\n") }

func (a *App) sendMail(cfg AlertCfg, subject, body string) error {
	e := cfg.Email
	if e.Host == "" || e.From == "" || e.To == "" {
		return errors.New("sunucu, gönderen ve alıcı gerekli")
	}
	if !noCRLF(e.From) || !noCRLF(e.To) || !noCRLF(e.Host) || !noCRLF(subject) {
		return errors.New("geçersiz karakter")
	}
	fromAddr, err := mail.ParseAddress(e.From)
	if err != nil {
		return errors.New("gönderen adresi geçersiz")
	}
	var rcpt []string
	for _, t := range strings.FieldsFunc(e.To, func(r rune) bool { return r == ',' || r == ';' }) {
		ad, err := mail.ParseAddress(strings.TrimSpace(t))
		if err != nil {
			return errors.New("alıcı adresi geçersiz: " + t)
		}
		rcpt = append(rcpt, ad.Address)
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	tc := &tls.Config{ServerName: e.Host, InsecureSkipVerify: e.InsecureTLS}
	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	if e.TLS == "ssl" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, tc)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(40 * time.Second))
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if e.TLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tc); err != nil {
				return err
			}
		} else if e.User != "" {
			return errors.New("sunucu STARTTLS sunmuyor; kimlik bilgisi şifresiz gönderilmez")
		}
	}
	if e.User != "" {
		pass := a.st.SecretGet("smtp:pass")
		if err := c.Auth(smtp.PlainAuth("", e.User, pass, e.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(fromAddr.Address); err != nil {
		return err
	}
	for _, r := range rcpt {
		if err := c.Rcpt(r); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	msg := "From: " + fromAddr.String() + "\r\nTo: " + strings.Join(rcpt, ", ") + "\r\nSubject: " + mime.QEncoding.Encode("utf-8", subject) +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
		strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// ---- HTTP ----
func (s *Server) alertsList(w http.ResponseWriter, r *http.Request, _ *User) {
	as := s.app.al
	as.mu.Lock()
	stale := time.Since(as.evalAt) > 20*time.Second
	as.mu.Unlock()
	if stale {
		s.app.evalAlerts()
	}
	want := r.URL.Query().Get("status") // "" = aktif (open+ack), "all"
	as.mu.Lock()
	defer as.mu.Unlock()
	out := []*Alert{}
	for _, x := range as.Alerts {
		if want == "all" || (want == "" && x.Status != "resolved") || want == x.Status {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Status == "open") != (out[j].Status == "open") {
			return out[i].Status == "open"
		}
		if ri, rj := levelRank(out[i].Level), levelRank(out[j].Level); ri != rj {
			return ri > rj
		}
		if out[i].First != out[j].First {
			return out[i].First > out[j].First
		}
		return out[i].Key < out[j].Key
	})
	jsonOut(w, 200, map[string]any{"alerts": out, "last_error": as.LastErr})
}

func (a *App) alertSummary(limit int) map[string]any {
	as := a.al
	as.mu.Lock()
	defer as.mu.Unlock()
	var open []*Alert
	counts := map[string]int{}
	for _, x := range as.Alerts {
		if x.Status == "open" {
			open = append(open, x)
			counts[x.Level]++
		}
	}
	sort.Slice(open, func(i, j int) bool {
		if ri, rj := levelRank(open[i].Level), levelRank(open[j].Level); ri != rj {
			return ri > rj
		}
		if open[i].First != open[j].First {
			return open[i].First > open[j].First
		}
		return open[i].Key < open[j].Key
	})
	if len(open) > limit {
		open = open[:limit]
	}
	if open == nil {
		open = []*Alert{}
	}
	return map[string]any{"open": counts["yüksek"] + counts["orta"] + counts["bilgi"], "high": counts["yüksek"], "mid": counts["orta"], "info": counts["bilgi"], "items": open}
}

func (s *Server) alertsAck(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Keys []string `json:"keys"`
		All  bool     `json:"all"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	as := s.app.al
	as.mu.Lock()
	n := 0
	set := map[string]bool{}
	for _, k := range b.Keys {
		set[k] = true
	}
	for k, x := range as.Alerts {
		if x.Status == "open" && (b.All || set[k]) {
			x.Status, x.AckBy, x.AckAt = "ack", u.Name, nowISO()
			n++
		}
	}
	as.dirty = true
	as.mu.Unlock()
	s.audit(u.Name, "uyarı okundu", fmt.Sprintf("%d uyarı", n))
	jsonOut(w, 200, map[string]any{"ok": true, "n": n})
}

// alertsResolve: uyarıları elle "çözüldü" işaretler. Sorun sürerse bile yeniden açılmaz; sorun bir kez ortadan
// kalkıp tekrar çıkarsa yeni uyarı olarak açılır.
func (s *Server) alertsResolve(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Keys []string `json:"keys"`
		Note string   `json:"note"`
	}
	if readJSON(r, &b) != nil || len(b.Keys) == 0 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	b.Note = truncate(strings.TrimSpace(b.Note), 300)
	as := s.app.al
	as.mu.Lock()
	n := 0
	for _, k := range b.Keys {
		if x := as.Alerts[k]; x != nil && x.Status != "resolved" {
			x.Status, x.Resolved, x.Manual, x.AckBy, x.AckAt = "resolved", nowISO(), true, u.Name, nowISO()
			if b.Note != "" {
				x.Note = b.Note
			}
			n++
		}
	}
	as.dirty = true
	as.mu.Unlock()
	s.audit(u.Name, "uyarı çözüldü", fmt.Sprintf("%d uyarı %s", n, b.Note))
	jsonOut(w, 200, map[string]any{"ok": true, "n": n})
}

// alertTarget: port uyarısının cihazını ve (varsa) o cihazdaki ajanı bulur.
func (s *Server) alertTarget(key string) (dev *devOut, port int, ag *AgentRec) {
	// anahtar: port:<cihaz kimliği>:<port>; cihaz kimliği MAC olabileceği için iki nokta içerir
	if !strings.HasPrefix(key, "port:") {
		return
	}
	i := strings.LastIndex(key, ":")
	devID := key[len("port:"):i]
	port, _ = strconv.Atoi(key[i+1:])
	for _, d := range s.app.devices() {
		if d.ID == devID {
			d := d
			dev = &d
			break
		}
	}
	if dev == nil {
		return
	}
	as := s.app.ag
	as.mu.Lock()
	defer as.mu.Unlock()
	for _, x := range as.Agents {
		if x.Inv.IP == dev.IP || x.RemoteIP == dev.IP || (dev.MAC != "" && normMAC(x.Inv.MAC) == dev.MAC) {
			if ag == nil || s.app.agentOnline(x) {
				ag = x
			}
		}
	}
	return
}

// alertInfo: uyarı panelindeki "portu kapat" düğmesi için cihaz/ajan durumu.
func (s *Server) alertInfo(w http.ResponseWriter, r *http.Request, _ *User) {
	dev, port, ag := s.alertTarget(r.URL.Query().Get("key"))
	out := map[string]any{"device": nil, "agent": nil, "port": port}
	if dev != nil {
		out["device"] = map[string]any{"id": dev.ID, "ip": dev.IP, "name": firstNonEmpty(dev.DNSName, dev.Hostname), "type": dev.Type, "online": dev.Online, "mac": dev.MAC, "vendor": dev.Vendor, "site": dev.Site}
	}
	if ag != nil {
		out["agent"] = map[string]any{"id": ag.ID, "host": ag.Inv.Hostname, "version": ag.Inv.AgentVersion, "online": s.app.agentOnline(ag), "can_block": ag.Inv.AgentVersion != "" && !verNewer("1.1.0", ag.Inv.AgentVersion)}
	}
	if i, ok := portInfo[port]; ok {
		out["port_name"], out["port_note"] = i.Name, i.Note
	}
	jsonOut(w, 200, out)
}

// alertClosePort: porttaki servisi kapatmak için cihazdaki ajana Windows Güvenlik Duvarı engeli gönderir.
func (s *Server) alertClosePort(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Key  string `json:"key"`
		Undo bool   `json:"undo"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	dev, port, ag := s.alertTarget(b.Key)
	if dev == nil || port == 0 {
		errOut(w, 404, "bu uyarı bir cihaz portuna ait değil")
		return
	}
	if ag == nil {
		errOut(w, 409, "Bu cihazda Network Yönetimi ajanı yok. Portu cihazın kendi yönetim arayüzünden veya güvenlik duvarından kapatın, sonra “Çözüldü” işaretleyin.")
		return
	}
	if ag.Inv.AgentVersion == "" || verNewer("1.1.0", ag.Inv.AgentVersion) {
		errOut(w, 409, "Cihazdaki ajan eski sürüm ("+ag.Inv.AgentVersion+") ve port kapatmayı bilmiyor. Ajanı güncelleyin (Ajanlar sayfasındaki kurulum komutunu yeniden çalıştırın).")
		return
	}
	typ := "blockport"
	if b.Undo {
		typ = "unblockport"
	}
	params := map[string]string{"port": strconv.Itoa(port)}
	g := s.app.ag
	g.mu.Lock()
	g.Cmds = append(g.Cmds, &CmdRec{ID: randHex(8), AgentID: ag.ID, Host: ag.Inv.Hostname, Type: typ, Params: params, Status: "pending", By: u.Name, Created: nowISO(), Updated: nowISO()})
	g.dirty = true
	g.mu.Unlock()
	s.audit(u.Name, "komut: "+typ, fmt.Sprintf("%s (%s) TCP %d", ag.Inv.Hostname, dev.IP, port))
	jsonOut(w, 200, map[string]any{"ok": true, "host": ag.Inv.Hostname, "online": s.app.agentOnline(ag)})
}

func (s *Server) alertSettingsGet(w http.ResponseWriter, r *http.Request, _ *User) {
	c := s.app.alertCfg()
	jsonOut(w, 200, map[string]any{"cfg": c, "smtp_pass_set": s.app.st.SecretHas("smtp:pass")})
}

func (s *Server) alertSettingsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Cfg  AlertCfg `json:"cfg"`
		Pass string   `json:"smtp_pass"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	c := in.Cfg
	var errs []string
	if c.AgentOfflineDays < 1 || c.AgentOfflineDays > 365 {
		errs = append(errs, "Ajan görünmeme süresi 1-365 gün olmalı")
	}
	if c.DiskWarnPct < 1 || c.DiskWarnPct > 90 {
		errs = append(errs, "Disk eşiği %1-90 olmalı")
	}
	if c.BackupWarnDays < 1 || c.BackupWarnDays > 90 {
		errs = append(errs, "Yedekleme uyarı süresi 1-90 gün olmalı")
	}
	if c.RestoreTestWarnDays < 0 || c.RestoreTestWarnDays > 365 {
		errs = append(errs, "Geri yükleme testi uyarı süresi 0-365 gün olmalı")
	}
	if c.AssetTicketDays < 0 || c.AssetTicketDays > 365 {
		errs = append(errs, "Demirbaş destek talebi penceresi 0-365 gün olmalı")
	}
	if c.AssetTicketCount < 0 || c.AssetTicketCount > 1000 {
		errs = append(errs, "Demirbaş destek talebi eşiği 0-1000 olmalı")
	}
	if c.MinNotify != "yüksek" && c.MinNotify != "orta" && c.MinNotify != "bilgi" {
		errs = append(errs, "Bildirim düzeyi geçersiz")
	}
	e := &c.Email
	e.Host, e.From, e.To, e.User = strings.TrimSpace(e.Host), strings.TrimSpace(e.From), strings.TrimSpace(e.To), strings.TrimSpace(e.User)
	if e.TLS != "starttls" && e.TLS != "ssl" && e.TLS != "none" {
		e.TLS = "starttls"
	}
	if e.Port < 1 || e.Port > 65535 {
		errs = append(errs, "SMTP portu geçersiz")
	}
	if e.Enabled {
		if e.Host == "" || !noCRLF(e.Host) || strings.ContainsAny(e.Host, " /") {
			errs = append(errs, "SMTP sunucusu geçersiz")
		}
		if _, err := mail.ParseAddress(e.From); err != nil {
			errs = append(errs, "Gönderen adresi geçersiz")
		}
		if strings.TrimSpace(e.To) == "" {
			errs = append(errs, "Alıcı adresi gerekli")
		}
	}
	c.Webhook = strings.TrimSpace(c.Webhook)
	if c.Webhook != "" {
		if pu, err := url.Parse(c.Webhook); err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" || len(c.Webhook) > 800 {
			errs = append(errs, "Webhook adresi http(s):// ile başlamalı")
		}
	}
	if len(in.Pass) > 200 {
		errs = append(errs, "SMTP parolası çok uzun")
	}
	if len(errs) > 0 {
		jsonOut(w, 400, map[string]any{"ok": false, "errors": errs})
		return
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Alerts = c
	if in.Pass != "" {
		st.SecretSet("smtp:pass", in.Pass)
	}
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "uyarı ayarları değişti", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) alertTest(w http.ResponseWriter, r *http.Request, u *User) {
	err := s.app.sendNotify("[Network Yönetimi] Deneme bildirimi", "Bu bir deneme iletisidir. Bildirim ayarlarınız çalışıyor.")
	s.audit(u.Name, "bildirim denemesi", "")
	if err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "message": err.Error()})
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true, "message": "Deneme bildirimi gönderildi"})
}

func (a *App) evalAlertsIfStale() {
	a.al.mu.Lock()
	stale := time.Since(a.al.evalAt) > 20*time.Second
	a.al.mu.Unlock()
	if stale {
		a.evalAlerts()
	}
}

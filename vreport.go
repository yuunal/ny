package main

// Açık tarama raporu: risk puanı, geçmiş (gün bazlı kayıt), uyumluluk, hizmet riskleri, saldırı yolları, zamanlayıcı.

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

type VSnap struct {
	D       string `json:"d"` // yyyy-mm-dd (yerel)
	T       string `json:"t"`
	Scan    string `json:"scan,omitempty"`
	Open    [5]int `json:"open"`
	SvcRisk [5]int `json:"svc"`
	CtlFail [5]int `json:"ctl"`
	Hosts   int    `json:"hosts"`
	Agents  int    `json:"agents"`
	CtlOK   int    `json:"ctl_ok"`
	CtlBad  int    `json:"ctl_bad"`
	Risk    int    `json:"risk"`
}

type VSched struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	On      bool     `json:"on"`
	Days    []int    `json:"days"` // 0=Pazar … 6=Cumartesi
	At      string   `json:"at"`   // SS:DD (yerel)
	Mode    string   `json:"mode"` // all | subnets | custom
	Subnets []string `json:"subnets,omitempty"`
	Custom  string   `json:"custom,omitempty"`
	Profile string   `json:"profile"`
	Last    string   `json:"last,omitempty"` // son çalıştığı gün
	LastRun string   `json:"last_run,omitempty"`
}

type RHost struct {
	IP    string `json:"ip"`
	Name  string `json:"name"`
	Agent bool   `json:"agent"`
	Sev   [5]int `json:"sev"`
	Svc   int    `json:"svc"`
	Ctl   int    `json:"ctl"`
	Risk  int    `json:"risk"`
	Top   string `json:"top"`
}

type RKV struct {
	K string `json:"k"`
	N int    `json:"n"`
}

type RCheck struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Sev   int    `json:"sev"`
	Cat   string `json:"cat"`
	Hosts int    `json:"hosts"`
	Kind  string `json:"kind"`
}

type RStd struct {
	Name string `json:"name"`
	OK   int    `json:"ok"`
	Fail int    `json:"fail"`
	Pct  int    `json:"pct"`
}

type RCtlHost struct {
	ID   string `json:"id"`
	Host string `json:"host"`
}

type RCtl struct {
	*Ctl
	OK     int        `json:"ok"`
	Fail   int        `json:"fail"`
	Unk    int        `json:"unk"`
	Exempt string     `json:"exempt,omitempty"`
	Hosts  []RCtlHost `json:"hosts,omitempty"`
}

type RSvcRisk struct {
	Rule   string   `json:"rule"`
	Title  string   `json:"title"`
	Sev    int      `json:"sev"`
	Hosts  int      `json:"hosts"`
	Std    []string `json:"std,omitempty"`
	Tac    string   `json:"tac,omitempty"`
	Fix    string   `json:"fix"`
	Exempt string   `json:"exempt,omitempty"`
	Svcs   []string `json:"svcs,omitempty"`
}

type RWin struct {
	Title  string `json:"title"`
	Fix    string `json:"fix"`
	Hosts  int    `json:"hosts"`
	Points int    `json:"points"`
	Kind   string `json:"kind"`
	Sev    int    `json:"sev"`
}

type RPath struct {
	Host  string   `json:"host"`
	IP    string   `json:"ip"`
	Title string   `json:"title"`
	Sev   int      `json:"sev"`
	Steps []string `json:"steps"`
}

type RWifiHost struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
	SSID string `json:"ssid"`
	Auth string `json:"auth"`
	Sig  int    `json:"sig"`
}

type RWifiSSID struct {
	SSID   string   `json:"ssid"`
	Auths  []string `json:"auths"`
	Agents int      `json:"agents"`
	Rogue  bool     `json:"rogue"`
}

type Report struct {
	At       string            `json:"at"`
	Wifi     []RWifiHost       `json:"wifi"`
	WifiNets []RWifiSSID       `json:"wifi_nets"`
	WifiAdp  int               `json:"wifi_adp"`
	Score    int               `json:"score"`
	Grade    string            `json:"grade"`
	Risk     int               `json:"risk"`
	Hosts    int               `json:"hosts"`
	Agents   int               `json:"agents"`
	HardAg   int               `json:"hard_agents"`
	Sev      [5]int            `json:"sev"`
	SvcSev   [5]int            `json:"svc_sev"`
	CtlSev   [5]int            `json:"ctl_sev"`
	Cats     []RKV             `json:"cats"`
	Tactics  []RKV             `json:"tactics"`
	Trend    []VSnap           `json:"trend"`
	TopHosts []RHost           `json:"top_hosts"`
	Checks   []RCheck          `json:"checks"`
	Std      []RStd            `json:"std"`
	Controls []RCtl            `json:"controls"`
	SvcRisks []RSvcRisk        `json:"svc_risks"`
	Wins     []RWin            `json:"wins"`
	Paths    []RPath           `json:"paths"`
	Scans    []VScanRec        `json:"scans"`
	New7     int               `json:"new7"`
	Res7     int               `json:"res7"`
	New30    int               `json:"new30"`
	Res30    int               `json:"res30"`
	Accepted int               `json:"accepted"`
	Exempt   map[string]string `json:"exempt"`
	AllHosts []RHost           `json:"-"`
	SvcN     int               `json:"svc_n"`
}

var sevW = [5]int{0, 1, 4, 10, 25}

var catTactic = map[string]string{
	"Şifresiz protokol": "Kimlik bilgisi erişimi", "Kimlik doğrulama": "İlk erişim", "Varsayılan kimlik bilgisi": "İlk erişim",
	"Uzaktan erişim": "Yanal hareket", "Uzaktan yönetim": "Yanal hareket", "Eski protokol": "Yanal hareket", "Web": "İlk erişim",
	"Açık servis": "Keşif", "Veritabanı": "Toplama", "TLS": "Kimlik bilgisi erişimi", "Sertifika": "Kimlik bilgisi erişimi",
	"Eski yazılım": "İlk erişim", "Bilinen zafiyet": "İlk erişim", "Yapılandırma": "Savunmadan kaçış",
}

func scoreOf(sev [5]int) int {
	n := 0
	for i, c := range sev {
		n += c * sevW[i]
	}
	return n
}

func gradeOf(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 50:
		return "D"
	}
	return "F"
}

func (a *App) agentSnapshot() []*AgentRec {
	ag := a.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	l := make([]*AgentRec, 0, len(ag.Agents))
	for _, r := range ag.Agents {
		c := *r
		l = append(l, &c)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Inv.Hostname < l[j].Inv.Hostname })
	return l
}

// buildReport: güncel verilerden raporu üretir. days: eğilim penceresi.
func (a *App) buildReport(days int) *Report {
	rp := &Report{At: nowISO(), Exempt: map[string]string{}}
	agents := a.agentSnapshot()
	names := map[string]string{}
	for _, d := range a.devices() {
		names[d.IP] = strings.Split(firstNonEmpty(d.DNSName, d.Hostname), ".")[0]
	}
	agByIP := map[string]*AgentRec{}
	for _, r := range agents {
		for _, ip := range []string{r.Inv.IP, r.RemoteIP} {
			if ip != "" && agByIP[ip] == nil {
				agByIP[ip] = r
			}
		}
	}
	v := a.vu
	v.mu.Lock()
	finds := make([]VFinding, 0, len(v.Findings))
	for _, f := range v.Findings {
		finds = append(finds, *f)
	}
	for k, n := range v.Exempt {
		rp.Exempt[k] = n
	}
	trend := append([]VSnap{}, v.Snaps...)
	scans := append([]VScanRec{}, v.Scans...)
	v.mu.Unlock()
	hosts := map[string]*RHost{}
	hostOf := func(ip string) *RHost {
		h := hosts[ip]
		if h == nil {
			h = &RHost{IP: ip, Name: names[ip]}
			if r := agByIP[ip]; r != nil {
				h.Name, h.Agent = r.Inv.Hostname, true
			}
			hosts[ip] = h
		}
		return h
	}
	now := time.Now()
	parse := func(s string) time.Time {
		t, _ := time.ParseInLocation("2006-01-02T15:04:05", s, time.Local)
		return t
	}
	checkHosts := map[string]map[string]bool{}
	hostChecks := map[string]map[string]bool{} // ip → kontrol kimlikleri (saldırı yolları için)
	cats, tacs := map[string]int{}, map[string]int{}
	topSev := map[string]int{}
	for _, f := range finds {
		kb := kbMap[f.Check]
		if kb == nil {
			continue
		}
		t := parse(f.First)
		if !t.IsZero() && now.Sub(t) < 7*24*time.Hour && f.Sev >= sevMed {
			rp.New7++
		}
		if !t.IsZero() && now.Sub(t) < 30*24*time.Hour && f.Sev >= sevMed {
			rp.New30++
		}
		if f.Status == "resolved" {
			if t2 := parse(f.Last); !t2.IsZero() && now.Sub(t2) < 7*24*time.Hour {
				rp.Res7++
			}
			if t2 := parse(f.Last); !t2.IsZero() && now.Sub(t2) < 30*24*time.Hour {
				rp.Res30++
			}
		}
		if f.Status == "accepted" {
			rp.Accepted++
		}
		if f.Status != "open" {
			continue
		}
		h := hostOf(f.IP)
		h.Sev[f.Sev]++
		rp.Sev[f.Sev]++
		cats[kb.Cat]++
		if tc := catTactic[kb.Cat]; tc != "" {
			tacs[tc]++
		}
		if checkHosts[f.Check] == nil {
			checkHosts[f.Check] = map[string]bool{}
		}
		checkHosts[f.Check][f.IP] = true
		if hostChecks[f.IP] == nil {
			hostChecks[f.IP] = map[string]bool{}
		}
		hostChecks[f.IP][f.Check] = true
		if f.Sev > topSev[f.IP] || h.Top == "" {
			topSev[f.IP], h.Top = f.Sev, kb.Title
		}
	}
	// ajan tabanlı: uyumluluk + hizmet riskleri
	ctlAgg := map[string]*RCtl{}
	for _, c := range ctlList {
		ctlAgg[c.ID] = &RCtl{Ctl: c, Exempt: rp.Exempt["ctl:"+c.ID]}
	}
	stdOK, stdFail := map[string]int{}, map[string]int{}
	svcAgg := map[string]*RSvcRisk{}
	svcHosts := map[string]map[string]bool{}
	svcSvcs := map[string]map[string]bool{}
	hostCtl := map[string]map[string]string{}
	wifiAgg := map[string]*RWifiSSID{}
	hostSvcRules := map[string]map[string]bool{}
	for _, r := range agents {
		ip := r.Inv.IP
		if ip == "" {
			ip = r.RemoteIP
		}
		h := hostOf(ip)
		h.Agent, h.Name = true, r.Inv.Hostname
		rp.Agents++
		if r.Hard != nil {
			rp.HardAg++
		}
		rp.SvcN += len(r.Svc)
		if r.Wifi != nil && r.Wifi.HasAdp {
			rp.WifiAdp++
			for _, n := range r.Wifi.Nets {
				if n.Conn {
					rp.Wifi = append(rp.Wifi, RWifiHost{Host: r.Inv.Hostname, IP: ip, SSID: n.SSID, Auth: n.Auth, Sig: n.Signal})
				}
				ag := wifiAgg[n.SSID]
				if ag == nil {
					ag = &RWifiSSID{SSID: n.SSID}
					wifiAgg[n.SSID] = ag
				}
				ag.Agents++
				has := false
				for _, a := range ag.Auths {
					if a == n.Auth {
						has = true
					}
				}
				if !has {
					ag.Auths = append(ag.Auths, n.Auth)
				}
			}
		}
		st := ctlStatus(r)
		hostCtl[ip] = st
		for id, s := range st {
			if a.vu.PT.WifiOff[id] {
				continue
			}
			c := ctlAgg[id]
			switch s {
			case cOK:
				c.OK++
			case cFail:
				c.Fail++
				if len(c.Hosts) < 300 {
					c.Hosts = append(c.Hosts, RCtlHost{r.ID, r.Inv.Hostname})
				}
			}
			if c.Exempt != "" {
				continue
			}
			for _, sd := range c.Std {
				fam := stdFamily(sd)
				if s == cOK {
					stdOK[fam]++
				} else if s == cFail {
					stdFail[fam]++
				}
			}
			if s == cFail {
				h.Ctl++
				rp.CtlSev[c.Sev]++
				h.Sev[c.Sev]++
				if c.Sev > topSev[ip] || h.Top == "" {
					topSev[ip], h.Top = c.Sev, c.Title
				}
				if tc := c.Tac; tc != "" {
					tacs[strings.TrimSpace(tacTactic(tc))]++
				}
				cats[c.Cat]++
			}
		}
		for _, sr := range svcRisks(r) {
			key := sr.Rule
			if rp.Exempt["svc:"+sr.Rule+"|"+strings.ToLower(sr.Svc)] != "" || rp.Exempt["svc:"+sr.Rule+"|*"] != "" {
				continue
			}
			ag := svcAgg[key]
			if ag == nil {
				ag = &RSvcRisk{Rule: sr.Rule, Title: sr.Title, Std: sr.Std, Tac: sr.Tac, Fix: sr.Fix}
				svcAgg[key] = ag
				svcHosts[key] = map[string]bool{}
				svcSvcs[key] = map[string]bool{}
			}
			if sr.Sev > ag.Sev {
				ag.Sev = sr.Sev
			}
			svcHosts[key][ip] = true
			if len(svcSvcs[key]) < 12 {
				svcSvcs[key][sr.Svc] = true
			}
			h.Svc++
			h.Sev[sr.Sev]++
			rp.SvcSev[sr.Sev]++
			if sr.Sev > topSev[ip] || h.Top == "" {
				topSev[ip], h.Top = sr.Sev, sr.Title+" · "+sr.Svc
			}
			if tc := sr.Tac; tc != "" {
				tacs[strings.TrimSpace(tacTactic(tc))]++
			}
			cats["Hizmet"]++
			if hostSvcRules[ip] == nil {
				hostSvcRules[ip] = map[string]bool{}
			}
			hostSvcRules[ip][sr.Rule] = true
		}
	}
	rp.Hosts = len(hosts)
	for _, h := range hosts {
		h.Risk = scoreOf(h.Sev)
		if h.Risk > 100 {
			h.Risk = 100
		}
		rp.AllHosts = append(rp.AllHosts, *h)
	}
	sort.Slice(rp.AllHosts, func(i, j int) bool {
		if rp.AllHosts[i].Risk != rp.AllHosts[j].Risk {
			return rp.AllHosts[i].Risk > rp.AllHosts[j].Risk
		}
		return ipKey(rp.AllHosts[i].IP) < ipKey(rp.AllHosts[j].IP)
	})
	// kurum riski: ortalama ile en kötü %10'un ortalamasının karışımı
	if n := len(rp.AllHosts); n > 0 {
		sum, k := 0, (n+9)/10
		worst := 0
		for i, h := range rp.AllHosts {
			sum += h.Risk
			if i < k {
				worst += h.Risk
			}
		}
		rp.Risk = int(0.6*float64(sum)/float64(n) + 0.4*float64(worst)/float64(k) + 0.5)
	}
	rp.Score = 100 - rp.Risk
	rp.Grade = gradeOf(rp.Score)
	for i := 0; i < len(rp.AllHosts) && i < 15; i++ {
		rp.TopHosts = append(rp.TopHosts, rp.AllHosts[i])
	}
	// kontrol listeleri
	for _, c := range ctlList {
		x := ctlAgg[c.ID]
		x.Unk = rp.Agents - x.OK - x.Fail
		rp.Controls = append(rp.Controls, *x)
	}
	sort.SliceStable(rp.Controls, func(i, j int) bool {
		if (rp.Controls[i].Fail > 0) != (rp.Controls[j].Fail > 0) {
			return rp.Controls[i].Fail > 0
		}
		if rp.Controls[i].Sev != rp.Controls[j].Sev {
			return rp.Controls[i].Sev > rp.Controls[j].Sev
		}
		return rp.Controls[i].Fail > rp.Controls[j].Fail
	})
	for _, n := range []string{"CIS v8", "NIST 800-53", "ISO 27001", "KVKK"} {
		ok, fl := stdOK[n], stdFail[n]
		p := 0
		if ok+fl > 0 {
			p = ok * 100 / (ok + fl)
		}
		rp.Std = append(rp.Std, RStd{n, ok, fl, p})
	}
	for k, x := range svcAgg {
		x.Hosts = len(svcHosts[k])
		x.Exempt = ""
		for s := range svcSvcs[k] {
			x.Svcs = append(x.Svcs, s)
		}
		sort.Strings(x.Svcs)
		rp.SvcRisks = append(rp.SvcRisks, *x)
	}
	sort.Slice(rp.SvcRisks, func(i, j int) bool {
		if rp.SvcRisks[i].Sev != rp.SvcRisks[j].Sev {
			return rp.SvcRisks[i].Sev > rp.SvcRisks[j].Sev
		}
		return rp.SvcRisks[i].Hosts > rp.SvcRisks[j].Hosts
	})
	// en sık bulgular + hızlı kazanımlar
	win := map[string]*RWin{}
	for id, hs := range checkHosts {
		kb := kbMap[id]
		rp.Checks = append(rp.Checks, RCheck{ID: id, Title: kb.Title, Sev: kb.Sev, Cat: kb.Cat, Hosts: len(hs), Kind: "ağ"})
		fix := ""
		if len(kb.Fix) > 0 {
			fix = kb.Fix[0]
		}
		win["n:"+id] = &RWin{Title: kb.Title, Fix: fix, Hosts: len(hs), Points: len(hs) * sevW[kb.Sev], Kind: "ağ", Sev: kb.Sev}
	}
	for _, c := range rp.Controls {
		if c.Fail > 0 && c.Exempt == "" {
			rp.Checks = append(rp.Checks, RCheck{ID: c.ID, Title: c.Title, Sev: c.Sev, Cat: c.Cat, Hosts: c.Fail, Kind: "uyumluluk"})
			win["c:"+c.ID] = &RWin{Title: c.Title, Fix: c.Fix, Hosts: c.Fail, Points: c.Fail * sevW[c.Sev], Kind: "uyumluluk", Sev: c.Sev}
		}
	}
	for _, s := range rp.SvcRisks {
		rp.Checks = append(rp.Checks, RCheck{ID: s.Rule, Title: s.Title, Sev: s.Sev, Cat: "Hizmet", Hosts: s.Hosts, Kind: "hizmet"})
		win["s:"+s.Rule] = &RWin{Title: s.Title, Fix: s.Fix, Hosts: s.Hosts, Points: s.Hosts * sevW[s.Sev], Kind: "hizmet", Sev: s.Sev}
	}
	sort.Slice(rp.Checks, func(i, j int) bool {
		if rp.Checks[i].Sev != rp.Checks[j].Sev {
			return rp.Checks[i].Sev > rp.Checks[j].Sev
		}
		return rp.Checks[i].Hosts > rp.Checks[j].Hosts
	})
	if len(rp.Checks) > 40 {
		rp.Checks = rp.Checks[:40]
	}
	for _, w := range win {
		if w.Points > 0 {
			rp.Wins = append(rp.Wins, *w)
		}
	}
	sort.Slice(rp.Wins, func(i, j int) bool { return rp.Wins[i].Points > rp.Wins[j].Points })
	if len(rp.Wins) > 10 {
		rp.Wins = rp.Wins[:10]
	}
	for k, n := range cats {
		rp.Cats = append(rp.Cats, RKV{k, n})
	}
	for k, n := range tacs {
		rp.Tactics = append(rp.Tactics, RKV{k, n})
	}
	sort.Slice(rp.Cats, func(i, j int) bool { return rp.Cats[i].N > rp.Cats[j].N })
	sort.Slice(rp.Tactics, func(i, j int) bool { return rp.Tactics[i].N > rp.Tactics[j].N })
	for _, ag := range wifiAgg {
		weak, strong := false, false
		for _, a := range ag.Auths {
			if a == "open" || a == "wep" {
				weak = true
			} else if a == "wpa2" || a == "wpa3" || a == "8021x" || a == "wpa" {
				strong = true
			}
		}
		ag.Rogue = weak && strong
		rp.WifiNets = append(rp.WifiNets, *ag)
	}
	sort.Slice(rp.WifiNets, func(i, j int) bool {
		if rp.WifiNets[i].Rogue != rp.WifiNets[j].Rogue {
			return rp.WifiNets[i].Rogue
		}
		return rp.WifiNets[i].Agents > rp.WifiNets[j].Agents
	})
	rp.Paths = attackPaths(rp.AllHosts, hostChecks, hostCtl, hostSvcRules)
	if len(scans) > 15 {
		scans = scans[len(scans)-15:]
	}
	rp.Scans = scans
	if days > 0 {
		cut := now.AddDate(0, 0, -days).Format("2006-01-02")
		out := trend[:0]
		for _, s := range trend {
			if s.D >= cut {
				out = append(out, s)
			}
		}
		trend = out
	}
	rp.Trend = trend
	return rp
}

func stdFamily(s string) string {
	for _, p := range []string{"CIS v8", "NIST 800-53", "ISO 27001", "KVKK"} {
		if strings.HasPrefix(s, p) {
			return p
		}
	}
	return s
}

func tacTactic(t string) string {
	switch {
	case strings.HasPrefix(t, "T1190"), strings.HasPrefix(t, "T1091"):
		return "İlk erişim"
	case strings.HasPrefix(t, "T1210"), strings.HasPrefix(t, "T1021"), strings.HasPrefix(t, "T1569"):
		return "Yanal hareket"
	case strings.HasPrefix(t, "T1557"), strings.HasPrefix(t, "T1003"), strings.HasPrefix(t, "T1110"), strings.HasPrefix(t, "T1187"), strings.HasPrefix(t, "T1040"):
		return "Kimlik bilgisi erişimi"
	case strings.HasPrefix(t, "T1548"), strings.HasPrefix(t, "T1068"), strings.HasPrefix(t, "T1078"):
		return "Yetki yükseltme"
	case strings.HasPrefix(t, "T1562"), strings.HasPrefix(t, "T1112"):
		return "Savunmadan kaçış"
	case strings.HasPrefix(t, "T1574"), strings.HasPrefix(t, "T1543"), strings.HasPrefix(t, "T1542"):
		return "Kalıcılık"
	case strings.HasPrefix(t, "T1059"):
		return "Yürütme"
	case strings.HasPrefix(t, "T1046"):
		return "Keşif"
	case strings.HasPrefix(t, "T1219"):
		return "Komuta ve kontrol"
	}
	return "Diğer"
}

// attackPaths: aynı bilgisayarda birleşince saldırı zinciri oluşturan zayıflıkları öne çıkarır (yalnızca bilinen bulgulardan çıkarım; sömürü yapılmaz).
func attackPaths(hs []RHost, nc map[string]map[string]bool, cf map[string]map[string]string, sr map[string]map[string]bool) []RPath {
	var out []RPath
	for _, h := range hs {
		n, c, s := nc[h.IP], cf[h.IP], sr[h.IP]
		net := func(id string) bool { return n[id] }
		bad := func(id string) bool { return c[id] == cFail }
		add := func(sev int, title string, steps ...string) {
			out = append(out, RPath{Host: h.Name, IP: h.IP, Title: title, Sev: sev, Steps: steps})
		}
		if (bad("H-LLMNR") || bad("H-NBT")) && (bad("H-SMBSIGN") || net("NY-SMB-SIGN")) {
			add(sevHigh, "NTLM aktarma (relay) zinciri",
				"Ağdaki LLMNR/NBT-NS isteklerinin zehirlenmesiyle kullanıcı NTLM özeti yakalanır",
				"SMB imzası zorunlu olmadığı için özet başka bir sunucuya aktarılır",
				"Hedefte yönetici yetkisi varsa uzaktan kod çalıştırılır ve ağda yanal ilerlenir")
		}
		if (bad("H-SMB1") || net("NY-SMB1")) && (bad("H-AV") || bad("H-PATCH") || bad("H-OS")) {
			add(sevCrit, "Fidye yazılımı yayılma yolu",
				"SMBv1 açık: EternalBlue sınıfı açıklarla ağdan uzaktan kod çalıştırma mümkün",
				"Yama/AV eksikliği nedeniyle sömürü ve zararlı yürütme tespit edilmez",
				"Yanal yayılım ile paylaşımlar ve yedekler şifrelenebilir")
		}
		if (net("NY-RDP-NONLA") || net("NY-RDP-LEGACY") || bad("H-RDPNLA")) && (bad("H-LOCKOUT") || bad("H-PWLEN")) {
			add(sevHigh, "RDP kaba kuvvet ile ele geçirme",
				"RDP oturum açma ekranı kimlik doğrulamadan önce erişilebilir",
				"Hesap kilitleme/parola uzunluğu zayıf olduğu için parola denemeleri engellenmez",
				"Ele geçirilen hesapla masaüstü oturumu açılır")
		}
		if bad("H-WDIGEST") || (bad("H-LSAPPL") && bad("H-AV")) {
			add(sevMed, "Bellekten kimlik bilgisi çalma",
				"Yerel yönetici hakkı elde eden saldırgan LSASS belleğini okur",
				"Parola/özetler çıkarılır ve diğer sistemlerde yeniden kullanılır")
		}
		if s["S-UNQUOTED"] || s["S-WRITABLE"] {
			add(sevHigh, "Hizmet yoluyla yetki yükseltme",
				"Tırnaksız veya yazılabilir konumdaki hizmet dosyasına zararlı dosya bırakılır",
				"Hizmet yeniden başladığında SYSTEM yetkisiyle çalışır; kalıcılık sağlanır")
		}
		for _, id := range []string{"NY-REDIS-NOAUTH", "NY-ES-NOAUTH", "NY-DOCKER-API", "NY-VNC-NOAUTH", "NY-FTP-ANON", "NY-ETCD", "NY-KUBELET", "NY-MEMCACHED", "NY-ZK"} {
			if net(id) {
				add(sevCrit, "Kimlik doğrulamasız yönetim/veri servisi",
					kbMap[id].Title+": ağdaki herhangi bir bilgisayardan doğrudan erişilebilir",
					"Veri okunur/değiştirilir ya da servis üzerinden sunucuda komut çalıştırılır")
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Sev > out[j].Sev })
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

// ---------------------------------------------------------------- geçmiş (gün bazlı kayıt)

func (a *App) takeSnap(scanID string) {
	rp := a.buildReport(0)
	s := VSnap{D: time.Now().Format("2006-01-02"), T: nowISO(), Scan: scanID, Open: rp.Sev, SvcRisk: rp.SvcSev, CtlFail: rp.CtlSev, Hosts: rp.Hosts, Agents: rp.Agents, Risk: rp.Risk}
	for _, st := range rp.Std {
		_ = st
	}
	for _, c := range rp.Controls {
		s.CtlOK += c.OK
		s.CtlBad += c.Fail
	}
	v := a.vu
	v.mu.Lock()
	if n := len(v.Snaps); n > 0 && v.Snaps[n-1].D == s.D {
		if scanID == "" {
			s.Scan = v.Snaps[n-1].Scan
		}
		v.Snaps[n-1] = s
	} else {
		v.Snaps = append(v.Snaps, s)
	}
	if len(v.Snaps) > 800 {
		v.Snaps = v.Snaps[len(v.Snaps)-800:]
	}
	v.dirty = true
	v.mu.Unlock()
	v.persist()
}

// schedLoop: zamanlanmış taramaları başlatır ve günlük anlık görüntüyü saatte bir günceller.
func (a *App) schedLoop(stop <-chan struct{}) {
	tk := time.NewTicker(time.Minute)
	defer tk.Stop()
	lastSnap := time.Time{}
	for {
		select {
		case <-stop:
			return
		case now := <-tk.C:
			v := a.vu
			v.mu.Lock()
			plans := append([]VSched{}, v.Sched...)
			running := v.state.Running
			v.mu.Unlock()
			today := now.Format("2006-01-02")
			for _, p := range plans {
				if !p.On || p.Last == today || running {
					continue
				}
				okDay := false
				for _, d := range p.Days {
					if d == int(now.Weekday()) {
						okDay = true
					}
				}
				at, err := time.ParseInLocation("2006-01-02 15:04", today+" "+p.At, time.Local)
				if !okDay || err != nil || now.Before(at) || now.Sub(at) > 3*time.Hour {
					continue
				}
				r := VReq{Mode: p.Mode, Subnets: p.Subnets, Custom: p.Custom, Profile: p.Profile}
				if err := a.StartVuln(r, "zamanlı: "+p.Name); err == nil {
					v.mu.Lock()
					for i := range v.Sched {
						if v.Sched[i].ID == p.ID {
							v.Sched[i].Last, v.Sched[i].LastRun = today, nowISO()
						}
					}
					v.dirty = true
					v.mu.Unlock()
					running = true
				}
			}
			if time.Since(lastSnap) > time.Hour {
				lastSnap = time.Now()
				a.takeSnap("")
			}
		}
	}
}

// ---------------------------------------------------------------- HTTP

func (s *Server) vulnReport(w http.ResponseWriter, r *http.Request, _ *User) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 800 {
		days = 90
	}
	rp := s.app.buildReport(days)
	if r.URL.Query().Get("dl") == "1" {
		w.Header().Set("Content-Disposition", "attachment; filename=acik-tarama-raporu-"+time.Now().Format("2006-01-02")+".json")
	}
	jsonOut(w, 200, rp)
}

func (s *Server) vulnReportCSV(w http.ResponseWriter, r *http.Request, _ *User) {
	rp := s.app.buildReport(800)
	kind := r.URL.Query().Get("kind")
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=acik-tarama-"+kind+"-"+time.Now().Format("2006-01-02")+".csv")
	w.Write([]byte("\xef\xbb\xbf"))
	cw := csv.NewWriter(w)
	defer cw.Flush()
	switch kind {
	case "hosts":
		cw.Write([]string{"IP", "Bilgisayar", "Ajan", "Risk (0-100)", "Kritik", "Yüksek", "Orta", "Düşük", "Hizmet riski", "Uyumsuz kontrol", "En önemli sorun"})
		for _, h := range rp.AllHosts {
			cw.Write([]string{h.IP, h.Name, map[bool]string{true: "var", false: "yok"}[h.Agent], strconv.Itoa(h.Risk), strconv.Itoa(h.Sev[4]), strconv.Itoa(h.Sev[3]), strconv.Itoa(h.Sev[2]), strconv.Itoa(h.Sev[1]), strconv.Itoa(h.Svc), strconv.Itoa(h.Ctl), h.Top})
		}
	case "controls":
		cw.Write([]string{"Kontrol", "Başlık", "Önem", "Standartlar", "MITRE ATT&CK", "Uyumlu", "Uyumsuz", "Bilinmiyor", "İstisna", "Uyumsuz bilgisayarlar", "Düzeltme"})
		for _, c := range rp.Controls {
			var hs []string
			for _, h := range c.Hosts {
				hs = append(hs, h.Host)
			}
			cw.Write([]string{c.ID, c.Title, sevNames[c.Sev], strings.Join(c.Std, "; "), c.Tac, strconv.Itoa(c.OK), strconv.Itoa(c.Fail), strconv.Itoa(c.Unk), c.Exempt, strings.Join(hs, ", "), c.Fix})
		}
	case "services":
		cw.Write([]string{"Bilgisayar", "IP", "Kural", "Başlık", "Önem", "Hizmet", "Görünen ad", "Not", "Standartlar", "Düzeltme"})
		for _, ar := range s.app.agentSnapshot() {
			for _, x := range svcRisks(ar) {
				if rp.Exempt["svc:"+x.Rule+"|"+strings.ToLower(x.Svc)] != "" || rp.Exempt["svc:"+x.Rule+"|*"] != "" {
					continue
				}
				cw.Write([]string{ar.Inv.Hostname, ar.Inv.IP, x.Rule, x.Title, sevNames[x.Sev], x.Svc, x.Disp, x.Note, strings.Join(x.Std, "; "), x.Fix})
			}
		}
	case "wifi":
		cw.Write([]string{"Bilgisayar", "IP", "Bağlı SSID", "Güvenlik", "Sinyal"})
		for _, w := range rp.Wifi {
			cw.Write([]string{w.Host, w.IP, w.SSID, w.Auth, strconv.Itoa(w.Sig)})
		}
	case "history":
		cw.Write([]string{"Tarih", "Kritik", "Yüksek", "Orta", "Düşük", "Hizmet riski", "Uyumsuz kontrol", "Uyumlu kontrol", "Cihaz", "Ajanlı bilgisayar", "Risk (0-100)"})
		for _, t := range rp.Trend {
			cw.Write([]string{t.D, strconv.Itoa(t.Open[4]), strconv.Itoa(t.Open[3]), strconv.Itoa(t.Open[2]), strconv.Itoa(t.Open[1]), strconv.Itoa(t.SvcRisk[2] + t.SvcRisk[3] + t.SvcRisk[4]), strconv.Itoa(t.CtlBad), strconv.Itoa(t.CtlOK), strconv.Itoa(t.Hosts), strconv.Itoa(t.Agents), strconv.Itoa(t.Risk)})
		}
	default:
		errOutCSV(w)
	}
}

func errOutCSV(w http.ResponseWriter) { fmt.Fprint(w, "geçersiz tür") }

func (s *Server) vulnSchedGet(w http.ResponseWriter, r *http.Request, _ *User) {
	v := s.app.vu
	v.mu.Lock()
	l := append([]VSched{}, v.Sched...)
	v.mu.Unlock()
	jsonOut(w, 200, map[string]any{"list": l})
}

func (s *Server) vulnSchedPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		List []VSched `json:"list"`
	}
	if readJSON(r, &in) != nil || len(in.List) > 20 {
		errOut(w, 400, "geçersiz istek (en çok 20 plan)")
		return
	}
	hm := func(s string) bool {
		t, err := time.Parse("15:04", s)
		return err == nil && t.Format("15:04") == s
	}
	v := s.app.vu
	v.mu.Lock()
	old := map[string]VSched{}
	for _, p := range v.Sched {
		old[p.ID] = p
	}
	v.mu.Unlock()
	for i := range in.List {
		p := &in.List[i]
		p.Name = cleanStr(p.Name, 60)
		if p.Name == "" {
			p.Name = "Plan " + strconv.Itoa(i+1)
		}
		if !hm(p.At) {
			errOut(w, 400, "saat SS:DD biçiminde olmalı (örn. 02:30)")
			return
		}
		days := []int{}
		seen := map[int]bool{}
		for _, d := range p.Days {
			if d >= 0 && d <= 6 && !seen[d] {
				seen[d] = true
				days = append(days, d)
			}
		}
		if len(days) == 0 {
			errOut(w, 400, "en az bir gün seçin")
			return
		}
		p.Days = days
		switch p.Profile {
		case "hizli", "kapsamli", "tum":
		default:
			p.Profile = "kapsamli"
		}
		switch p.Mode {
		case "all":
		case "subnets":
			if len(p.Subnets) == 0 || len(p.Subnets) > 64 {
				errOut(w, 400, "en az bir alt ağ seçin")
				return
			}
		case "custom":
			p.Custom = truncate(p.Custom, 400)
			if strings.TrimSpace(p.Custom) == "" {
				errOut(w, 400, "özel hedef boş olamaz")
				return
			}
		default:
			p.Mode = "all"
		}
		if p.ID == "" {
			p.ID = randHex(4)
		}
		if o, ok := old[p.ID]; ok {
			p.Last, p.LastRun = o.Last, o.LastRun
		} else {
			p.Last, p.LastRun = "", ""
		}
	}
	v.mu.Lock()
	v.Sched = in.List
	v.dirty = true
	v.mu.Unlock()
	v.persist()
	s.audit(u.Name, "açık tarama zamanlaması", fmt.Sprintf("%d plan", len(in.List)))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) vulnExempt(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Key    string `json:"key"`
		Note   string `json:"note"`
		Remove bool   `json:"remove"`
	}
	if readJSON(r, &in) != nil || !(strings.HasPrefix(in.Key, "ctl:") || strings.HasPrefix(in.Key, "svc:")) || len(in.Key) > 120 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	v := s.app.vu
	v.mu.Lock()
	if v.Exempt == nil {
		v.Exempt = map[string]string{}
	}
	if in.Remove {
		delete(v.Exempt, in.Key)
	} else {
		n := cleanStr(in.Note, 200)
		if n == "" {
			n = "istisna"
		}
		v.Exempt[in.Key] = n + " (" + u.Name + ", " + time.Now().Format("2006-01-02") + ")"
	}
	v.dirty = true
	v.mu.Unlock()
	v.persist()
	s.audit(u.Name, map[bool]string{true: "istisna kaldırdı", false: "istisna tanımladı"}[in.Remove], in.Key)
	jsonOut(w, 200, map[string]any{"ok": true})
}

// ---- hizmetler

type svcAggOut struct {
	Name  string   `json:"name"`
	Disp  string   `json:"disp"`
	Run   int      `json:"run"`
	Stop  int      `json:"stop"`
	Dis   int      `json:"dis"`
	Auto  int      `json:"auto"`
	Sev   int      `json:"sev"`
	Risks []string `json:"risks"`
}

func (s *Server) svcAll(w http.ResponseWriter, r *http.Request, _ *User) {
	agents := s.app.agentSnapshot()
	m := map[string]*svcAggOut{}
	rs := map[string]map[string]bool{}
	nag := 0
	for _, ag := range agents {
		if len(ag.Svc) > 0 {
			nag++
		}
		for _, sv := range ag.Svc {
			k := strings.ToLower(sv.N)
			x := m[k]
			if x == nil {
				x = &svcAggOut{Name: sv.N, Disp: sv.D, Sev: -1, Risks: []string{}}
				m[k] = x
			}
			switch sv.S {
			case "running":
				x.Run++
			case "stopped":
				x.Stop++
			}
			if sv.M == "disabled" {
				x.Dis++
			}
			if sv.M == "auto" {
				x.Auto++
			}
		}
		for _, sr := range svcRisks(ag) {
			k := strings.ToLower(sr.Svc)
			if x := m[k]; x != nil {
				if sr.Sev > x.Sev {
					x.Sev = sr.Sev
				}
				if rs[k] == nil {
					rs[k] = map[string]bool{}
				}
				rs[k][sr.Title] = true
			}
		}
	}
	out := make([]*svcAggOut, 0, len(m))
	for k, x := range m {
		for t := range rs[k] {
			x.Risks = append(x.Risks, t)
		}
		sort.Strings(x.Risks)
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sev != out[j].Sev {
			return out[i].Sev > out[j].Sev
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	jsonOut(w, 200, map[string]any{"list": out, "agents": nag, "total_agents": len(agents)})
}

func (s *Server) svcHosts(w http.ResponseWriter, r *http.Request, _ *User) {
	name := strings.ToLower(r.URL.Query().Get("name"))
	type row struct {
		ID, Host, IP, State, Mode, Acct, Path string
		Online                                bool
		Risks                                 []string
	}
	var out []map[string]any
	for _, ag := range s.app.agentSnapshot() {
		for _, sv := range ag.Svc {
			if strings.ToLower(sv.N) != name {
				continue
			}
			rk := []map[string]any{}
			for _, sr := range svcRisks(ag) {
				if strings.EqualFold(sr.Svc, sv.N) {
					rk = append(rk, map[string]any{"rule": sr.Rule, "title": sr.Title, "sev": sr.Sev, "note": sr.Note})
				}
			}
			out = append(out, map[string]any{"id": ag.ID, "host": ag.Inv.Hostname, "ip": ag.Inv.IP, "state": sv.S, "mode": sv.M, "acct": sv.A, "path": sv.P, "online": s.app.agentOnline(ag), "risks": rk})
		}
	}
	jsonOut(w, 200, out)
}

func (s *Server) svcAgent(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.URL.Query().Get("id")
	var rec *AgentRec
	for _, a := range s.app.agentSnapshot() {
		if a.ID == id {
			rec = a
		}
	}
	if rec == nil {
		errOut(w, 404, "ajan yok")
		return
	}
	jsonOut(w, 200, map[string]any{"svc": rec.Svc, "at": rec.SvcAt, "risks": svcRisks(rec), "online": s.app.agentOnline(rec), "host": rec.Inv.Hostname})
}

func (s *Server) complianceAgent(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.URL.Query().Get("id")
	var rec *AgentRec
	for _, a := range s.app.agentSnapshot() {
		if a.ID == id {
			rec = a
		}
	}
	if rec == nil {
		errOut(w, 404, "ajan yok")
		return
	}
	st := ctlStatus(rec)
	v := s.app.vu
	v.mu.Lock()
	ex := map[string]string{}
	for k, n := range v.Exempt {
		ex[k] = n
	}
	v.mu.Unlock()
	type row struct {
		*Ctl
		Status string `json:"status"`
		Exempt string `json:"exempt,omitempty"`
	}
	out := []row{}
	for _, c := range ctlList {
		out = append(out, row{c, firstNonEmpty(st[c.ID], "unk"), ex["ctl:"+c.ID]})
	}
	var facts map[string]string
	at := ""
	if rec.Hard != nil {
		facts, at = rec.Hard.F, rec.Hard.At
	}
	_, osNote := osSupport(rec.Inv.OS)
	jsonOut(w, 200, map[string]any{"controls": out, "facts": facts, "at": at, "os_note": osNote})
}

type svcCtl struct {
	IDs  []string `json:"ids"`
	Name string   `json:"name"`
	Act  string   `json:"act"`
}

func (s *Server) svcControl(w http.ResponseWriter, r *http.Request, u *User) {
	var in svcCtl
	if readJSON(r, &in) != nil || len(in.IDs) == 0 || len(in.IDs) > 200 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	p := map[string]string{"name": in.Name, "act": in.Act}
	if msg, ok := validateCommand("svc", p); !ok {
		errOut(w, 400, msg)
		return
	}
	ag := s.app.ag
	ag.mu.Lock()
	n := 0
	var hosts []string
	for _, id := range in.IDs {
		rec := ag.Agents[id]
		if rec == nil {
			continue
		}
		ag.Cmds = append(ag.Cmds, &CmdRec{ID: randHex(8), AgentID: id, Host: rec.Inv.Hostname, Type: "svc", Params: p, Status: "pending", By: u.Name, Created: nowISO(), Updated: nowISO()})
		hosts = append(hosts, rec.Inv.Hostname)
		n++
	}
	if n > 0 {
		ag.audit(u.Name, "hizmet: "+in.Act+" "+in.Name, truncate(strings.Join(hosts, ", "), 200))
		ag.dirty = true
	}
	ag.mu.Unlock()
	if n == 0 {
		errOut(w, 404, "ajan bulunamadı")
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true, "queued": n})
}

func (s *Server) svcCollect(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		IDs []string `json:"ids"`
	}
	if readJSON(r, &in) != nil || len(in.IDs) == 0 || len(in.IDs) > 500 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	ag := s.app.ag
	ag.mu.Lock()
	n := 0
	for _, id := range in.IDs {
		if rec := ag.Agents[id]; rec != nil {
			ag.Cmds = append(ag.Cmds, &CmdRec{ID: randHex(8), AgentID: id, Host: rec.Inv.Hostname, Type: "collect", Params: map[string]string{}, Status: "pending", By: u.Name, Created: nowISO(), Updated: nowISO()})
			n++
		}
	}
	if n > 0 {
		ag.audit(u.Name, "hizmet ve güvenlik yapılandırması yenile", fmt.Sprintf("%d bilgisayar", n))
		ag.dirty = true
	}
	ag.mu.Unlock()
	jsonOut(w, 200, map[string]any{"ok": true, "queued": n})
}

var _ = json.Marshal

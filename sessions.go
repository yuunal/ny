package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"agenv/internal/proto"
)

// ---- Oturumlar: bilgisayar açılış/kapanış ve kullanıcı logon/logoff geçmişi ----
//
// Veri iki kaynaktan gelir:
//  1. Her check-in'de "görülme" (gün bazında ilk/son zaman). Ajan ekstra iş yapmaz; eski ajanlarda da çalışır.
//  2. Yeni ajan, Windows olay günlüğünden (6005/6006/6008/41/1074, 4624/4634/4647) artımlı okuyup gönderir.

type SEv struct {
	T  int64  `json:"t"`
	K  string `json:"k"`
	U  string `json:"u,omitempty"`
	ID string `json:"i,omitempty"`
	LT int    `json:"l,omitempty"`
	IP string `json:"p,omitempty"`
	X  string `json:"x,omitempty"`
}

type SHost struct {
	Name   string              `json:"name"`
	Events []SEv               `json:"ev"`
	Pres   map[string][2]int64 `json:"pres"`
	Last   int64               `json:"last"`
	Kernel int64               `json:"kernel"`
	User   string              `json:"user"`
	Agent  string              `json:"agent"`
}

type SessCfg struct {
	Enabled         bool `json:"enabled"`
	BackfillDays    int  `json:"backfill_days"`
	KeepDays        int  `json:"keep_days"`
	WorkStart       int  `json:"work_start"`
	WorkEnd         int  `json:"work_end"`
	WeekendOff      bool `json:"weekend_off"`
	UptimeAlertDays int  `json:"uptime_alert_days"`
}

func defSessCfg() SessCfg {
	return SessCfg{Enabled: true, BackfillDays: 35, KeepDays: 180, WorkStart: 7, WorkEnd: 19, WeekendOff: true}
}

type SessStore struct {
	mu      sync.Mutex
	path    string
	dirty   bool
	savedAt time.Time
	Cfg     SessCfg
	Hosts   map[string]*SHost
}

func NewSessStore(dir string) *SessStore {
	ss := &SessStore{path: filepath.Join(dir, "sessions.json"), Hosts: map[string]*SHost{}, Cfg: defSessCfg()}
	if b, err := os.ReadFile(ss.path); err == nil {
		var f struct {
			Cfg   SessCfg           `json:"cfg"`
			Hosts map[string]*SHost `json:"hosts"`
		}
		if json.Unmarshal(b, &f) == nil {
			if f.Cfg.KeepDays > 0 {
				ss.Cfg = f.Cfg
			}
			if f.Hosts != nil {
				ss.Hosts = f.Hosts
			}
		}
	}
	return ss
}

func (ss *SessStore) persist(force bool) {
	ss.mu.Lock()
	if !ss.dirty || (!force && time.Since(ss.savedAt) < 5*time.Minute) {
		ss.mu.Unlock()
		return
	}
	cut := time.Now().AddDate(0, 0, -ss.Cfg.KeepDays)
	cutU, cutD := cut.Unix(), cut.Format("2006-01-02")
	for _, h := range ss.Hosts {
		i := sort.Search(len(h.Events), func(i int) bool { return h.Events[i].T >= cutU })
		h.Events = h.Events[i:]
		for d := range h.Pres {
			if d < cutD {
				delete(h.Pres, d)
			}
		}
	}
	b, _ := json.Marshal(struct {
		Cfg   SessCfg           `json:"cfg"`
		Hosts map[string]*SHost `json:"hosts"`
	}{ss.Cfg, ss.Hosts})
	ss.dirty, ss.savedAt = false, time.Now()
	ss.mu.Unlock()
	tmp := ss.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, ss.path)
	}
}

func (a *App) sessLoop(done <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-done:
			a.ss.persist(true)
			return
		case <-t.C:
			a.ss.persist(false)
		}
	}
}

func parseLocalTS(s string) int64 {
	if s == "" {
		return 0
	}
	for _, l := range []string{"2006-01-02T15:04:05", time.RFC3339} {
		if t, err := time.ParseInLocation(l, s, time.Local); err == nil {
			return t.Unix()
		}
	}
	return 0
}

func dayKey(u int64) string { return time.Unix(u, 0).In(time.Local).Format("2006-01-02") }
func tsStr(u int64) string {
	if u <= 0 {
		return ""
	}
	return time.Unix(u, 0).In(time.Local).Format("2006-01-02 15:04:05")
}

var sessKinds = map[string]bool{"boot": true, "shutdown": true, "crash": true, "reason": true, "logon": true, "logoff": true}

// add: sıralı yerleştirir; aynı olay varsa false.
func (h *SHost) add(e SEv) bool {
	i := sort.Search(len(h.Events), func(i int) bool { return h.Events[i].T >= e.T })
	for j := i; j < len(h.Events) && h.Events[j].T == e.T; j++ {
		x := h.Events[j]
		if x.K == e.K && x.ID == e.ID && x.U == e.U && x.X == e.X {
			return false
		}
	}
	h.Events = append(h.Events, SEv{})
	copy(h.Events[i+1:], h.Events[i:])
	h.Events[i] = e
	return true
}

// Ingest: check-in'de çağrılır (ajan kilidi tutulurken; kilit sırası ag.mu → ss.mu).
func (ss *SessStore) Ingest(id string, inv proto.Inventory, evs []proto.SessEvent, now time.Time) {
	if ss == nil {
		return
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if !ss.Cfg.Enabled {
		return
	}
	h := ss.Hosts[id]
	if h == nil {
		h = &SHost{Pres: map[string][2]int64{}}
		ss.Hosts[id] = h
	}
	if h.Pres == nil {
		h.Pres = map[string][2]int64{}
	}
	h.Name, h.Last, h.User, h.Agent = inv.Hostname, now.Unix(), truncate(inv.User, 80), truncate(inv.AgentVersion, 20)
	if bt := parseLocalTS(inv.BootTime); bt > 0 {
		h.Kernel = bt
	}
	d := dayKey(now.Unix())
	p, ok := h.Pres[d]
	if !ok {
		p[0] = now.Unix()
	}
	p[1] = now.Unix()
	h.Pres[d] = p
	if len(evs) > 3000 {
		evs = evs[:3000]
	}
	lo, hi := now.AddDate(0, 0, -ss.Cfg.KeepDays).Unix(), now.Add(24*time.Hour).Unix()
	for _, e := range evs {
		t, err := time.Parse(time.RFC3339, e.T)
		if err != nil || !sessKinds[e.K] || t.Unix() < lo || t.Unix() > hi {
			continue
		}
		h.add(SEv{T: t.Unix(), K: e.K, U: truncate(e.U, 80), ID: truncate(e.ID, 20), LT: e.LT, IP: truncate(e.IP, 45), X: truncate(e.X, 120)})
	}
	ss.dirty = true
}

// ---- türetme ----

type PSess struct {
	Start, End int64
	Kind       string // temiz | beklenmeyen | kapanış kaydı yok | tahmini | açık
	Reason     string
}

type USess struct {
	User, ID, IP, EndKind string // EndKind: logoff | kapanışla | açık
	Start, End            int64
	LT                    int
}

func (h *SHost) estEnd(start, before, lastAct int64) int64 {
	best := lastAct
	for _, p := range h.Pres {
		if p[1] >= start && p[1] < before && p[1] > best {
			best = p[1]
		}
	}
	if best < start {
		best = start
	}
	return best
}

func (h *SHost) derive(now int64) ([]PSess, []USess) {
	online := now-h.Last < 180
	var ps []PSess
	var us []USess
	open := map[string]int{}
	closed := map[string]int64{}
	cur := -1
	var lastAct, reasonT int64
	var reasonX string
	var crashes []int64
	closeOpen := func(end int64, kind string) {
		for id, i := range open {
			us[i].End, us[i].EndKind = end, kind
			delete(open, id)
		}
	}
	for _, e := range h.Events {
		switch e.K {
		case "boot":
			if cur >= 0 {
				end := h.estEnd(ps[cur].Start, e.T, lastAct)
				ps[cur].End, ps[cur].Kind = end, "kapanış kaydı yok"
				closeOpen(end, "kapanışla")
			}
			ps = append(ps, PSess{Start: e.T, Kind: "açık"})
			cur = len(ps) - 1
		case "shutdown":
			if cur >= 0 {
				ps[cur].End, ps[cur].Kind = e.T, "temiz"
				if reasonT > 0 && e.T-reasonT >= 0 && e.T-reasonT <= 600 && reasonT >= ps[cur].Start {
					ps[cur].Reason = reasonX
				}
				closeOpen(e.T, "kapanışla")
				cur = -1
			}
		case "crash":
			crashes = append(crashes, e.T)
		case "reason":
			reasonT, reasonX = e.T, e.X
		case "logon":
			if i, ok := open[e.ID]; ok && e.ID != "" {
				us[i].End, us[i].EndKind = e.T, "kapanışla"
			}
			us = append(us, USess{User: e.U, ID: e.ID, IP: e.IP, LT: e.LT, Start: e.T, EndKind: "açık"})
			if e.ID != "" {
				open[e.ID] = len(us) - 1
			}
		case "logoff":
			if i, ok := open[e.ID]; ok && e.ID != "" {
				us[i].End, us[i].EndKind = e.T, "logoff"
				closed[e.ID] = e.T
				delete(open, e.ID)
			} else if t, ok := closed[e.ID]; ok && e.ID != "" && e.T-t < 600 {
				// 4647 + 4634 çifti: ikinci kayıt yoksayılır
			} else {
				us = append(us, USess{User: e.U, ID: e.ID, End: e.T, EndKind: "logoff"})
			}
		}
		if e.K != "crash" && e.K != "reason" && e.T > lastAct {
			lastAct = e.T
		}
	}
	if cur >= 0 {
		s := &ps[cur]
		if online {
			s.End, s.Kind = now, "açık"
		} else {
			end := h.estEnd(s.Start, now+1, lastAct)
			s.End, s.Kind = end, "tahmini"
			closeOpen(end, "kapanışla")
		}
	}
	for i := 1; i < len(ps); i++ {
		for _, c := range crashes {
			if c >= ps[i].Start-120 && c <= ps[i].Start+900 && ps[i-1].Kind != "temiz" {
				ps[i-1].Kind = "beklenmeyen"
				break
			}
		}
	}
	return ps, us
}

// ---- günlük satırlar ----

type DayRow struct {
	Day          string `json:"day"`
	ID           string `json:"id"`
	Host         string `json:"host"`
	Users        string `json:"users"`
	FirstBoot    string `json:"first_boot"`
	FirstLogon   string `json:"first_logon"`
	LastLogoff   string `json:"last_logoff"`
	LogoffEst    bool   `json:"logoff_est"`
	LastShutdown string `json:"last_shutdown"`
	FirstSeen    string `json:"first_seen"`
	LastSeen     string `json:"last_seen"`
	UpSec        int64  `json:"up_sec"`
	Sessions     int    `json:"sessions"`
	Note         string `json:"note"`
	Src          string `json:"src"`
}

type dayAcc struct {
	users                                                         map[string]bool
	firstBoot, lastShut, firstLogon, lastOff, lastImp, fs, ls, up int64
	sessions                                                      int
	after, crash, restart                                         bool
	rdp                                                           map[string]bool
	ev                                                            bool
}

func minNZ(a, b int64) int64 {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

func (ss *SessStore) afterHours(t int64) bool {
	lt := time.Unix(t, 0).In(time.Local)
	if ss.Cfg.WeekendOff && (lt.Weekday() == time.Saturday || lt.Weekday() == time.Sunday) {
		return true
	}
	return lt.Hour() < ss.Cfg.WorkStart || lt.Hour() >= ss.Cfg.WorkEnd
}

func (ss *SessStore) dayRows(from, to string, now time.Time) []DayRow {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	var out []DayRow
	nowU := now.Unix()
	for id, h := range ss.Hosts {
		ps, us := h.derive(nowU)
		acc := map[string]*dayAcc{}
		get := func(d string) *dayAcc {
			if d < from || d > to {
				return nil
			}
			a := acc[d]
			if a == nil {
				a = &dayAcc{users: map[string]bool{}, rdp: map[string]bool{}}
				acc[d] = a
			}
			return a
		}
		for _, p := range ps {
			if a := get(dayKey(p.Start)); a != nil {
				a.firstBoot, a.ev = minNZ(a.firstBoot, p.Start), true
			}
			if p.Kind != "açık" {
				if a := get(dayKey(p.End)); a != nil {
					if p.End > a.lastShut {
						a.lastShut = p.End
					}
					a.ev = true
					if p.Kind == "beklenmeyen" {
						a.crash = true
					}
					if strings.HasPrefix(p.Reason, "restart") {
						a.restart = true
					}
				}
			}
			// gün gün açık kalma süresi
			s := time.Unix(p.Start, 0).In(time.Local)
			ds := time.Date(s.Year(), s.Month(), s.Day(), 0, 0, 0, 0, time.Local)
			for n := 0; n < 400 && ds.Unix() < p.End; n++ {
				next := ds.AddDate(0, 0, 1)
				lo, hi := max(p.Start, ds.Unix()), min(p.End, next.Unix())
				if a := get(ds.Format("2006-01-02")); a != nil && hi > lo {
					a.up += hi - lo
					a.ev = true
				}
				ds = next
			}
		}
		for _, u := range us {
			if u.Start > 0 {
				if a := get(dayKey(u.Start)); a != nil {
					a.ev = true
					a.users[u.User] = true
					a.sessions++
					a.firstLogon = minNZ(a.firstLogon, u.Start)
					if ss.afterHours(u.Start) {
						a.after = true
					}
					if u.LT == 10 {
						a.rdp[u.IP] = true
					}
				}
			}
			if u.End > 0 {
				if a := get(dayKey(u.End)); a != nil {
					a.ev = true
					if u.EndKind == "logoff" && u.End > a.lastOff {
						a.lastOff = u.End
					} else if u.EndKind == "kapanışla" && u.End > a.lastImp {
						a.lastImp = u.End
					}
				}
			}
		}
		for d, p := range h.Pres {
			if a := get(d); a != nil {
				a.fs, a.ls = p[0], p[1]
			}
		}
		for d, a := range acc {
			r := DayRow{Day: d, ID: id, Host: h.Name, FirstBoot: tsStr(a.firstBoot), FirstLogon: tsStr(a.firstLogon), LastShutdown: tsStr(a.lastShut),
				FirstSeen: tsStr(a.fs), LastSeen: tsStr(a.ls), Sessions: a.sessions, UpSec: a.up, Src: "check-in"}
			if a.ev {
				r.Src = "olay"
			}
			if a.lastOff > 0 {
				r.LastLogoff = tsStr(a.lastOff)
			} else if a.lastImp > 0 {
				r.LastLogoff, r.LogoffEst = tsStr(a.lastImp), true
			}
			if a.up == 0 && a.ls > a.fs {
				r.UpSec = a.ls - a.fs // olay yoksa check-in aralığı (yaklaşık)
			}
			us := make([]string, 0, len(a.users))
			for u := range a.users {
				us = append(us, u)
			}
			sort.Strings(us)
			r.Users = strings.Join(us, ", ")
			var notes []string
			if a.after {
				notes = append(notes, "mesai dışı logon")
			}
			if len(a.rdp) > 0 {
				ips := make([]string, 0, len(a.rdp))
				for ip := range a.rdp {
					if ip != "" {
						ips = append(ips, ip)
					}
				}
				sort.Strings(ips)
				notes = append(notes, "RDP "+strings.Join(ips, ","))
			}
			if a.crash {
				notes = append(notes, "beklenmeyen kapanış")
			}
			if a.restart {
				notes = append(notes, "yeniden başlatıldı")
			}
			r.Note = strings.Join(notes, " · ")
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day > out[j].Day
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ---- bilgisayar durumu ----

type HostRow struct {
	ID         string  `json:"id"`
	Host       string  `json:"host"`
	User       string  `json:"user"`
	Online     bool    `json:"online"`
	Boot       string  `json:"boot"`
	UpDays     float64 `json:"up_days"`
	OffDays    float64 `json:"off_days"`
	Kernel     string  `json:"kernel"`
	KernelDays float64 `json:"kernel_days"`
	LastSeen   string  `json:"last_seen"`
	LastLogon  string  `json:"last_logon"`
	LastLogoff string  `json:"last_logoff"`
	Crash30    int     `json:"crash30"`
	Events     int     `json:"events"`
	Src        string  `json:"src"`
	Agent      string  `json:"agent"`
}

func (ss *SessStore) hostRows(now time.Time) []HostRow {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	nowU := now.Unix()
	out := []HostRow{}
	for id, h := range ss.Hosts {
		ps, us := h.derive(nowU)
		r := HostRow{ID: id, Host: h.Name, User: h.User, Online: nowU-h.Last < 180, UpDays: -1, OffDays: -1, KernelDays: -1,
			LastSeen: tsStr(h.Last), Events: len(h.Events), Src: "check-in", Agent: h.Agent}
		if len(h.Events) > 0 {
			r.Src = "olay"
		}
		if n := len(ps); n > 0 {
			last := ps[n-1]
			if last.Kind == "açık" {
				r.Boot, r.UpDays = tsStr(last.Start), float64(nowU-last.Start)/86400
			} else {
				r.OffDays = float64(nowU-last.End) / 86400
			}
			for _, p := range ps {
				if p.Kind == "beklenmeyen" && p.End >= nowU-30*86400 {
					r.Crash30++
				}
			}
		}
		if h.Kernel > 0 {
			ref := h.Last
			if r.Online {
				ref = nowU
			}
			r.Kernel, r.KernelDays = tsStr(h.Kernel), float64(ref-h.Kernel)/86400
		}
		for _, u := range us {
			if u.Start > 0 && tsStr(u.Start) > r.LastLogon {
				r.LastLogon = tsStr(u.Start)
			}
			if u.EndKind == "logoff" && tsStr(u.End) > r.LastLogoff {
				r.LastLogoff = tsStr(u.End)
			}
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// uptimeAlerts: çekirdek açıklığı eşiği aşan çevrimiçi bilgisayarlar (Hızlı Başlatma "Kapat"ı yeniden başlatma saymaz).
func (ss *SessStore) uptimeAlerts(now time.Time) []HostRow {
	if ss == nil {
		return nil
	}
	ss.mu.Lock()
	thr := ss.Cfg.UptimeAlertDays
	ss.mu.Unlock()
	if thr <= 0 {
		return nil
	}
	var out []HostRow
	for _, r := range ss.hostRows(now) {
		if r.Online && r.KernelDays >= float64(thr) {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].KernelDays != out[j].KernelDays {
			return out[i].KernelDays > out[j].KernelDays
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > 100 {
		out = out[:100]
	}
	return out
}

// ---- API ----

func sessRange(r *http.Request) (string, string) {
	from, to := r.URL.Query().Get("from"), r.URL.Query().Get("to")
	today := time.Now().Format("2006-01-02")
	if _, err := time.Parse("2006-01-02", to); err != nil {
		to = today
	}
	if _, err := time.Parse("2006-01-02", from); err != nil {
		from = time.Now().AddDate(0, 0, -6).Format("2006-01-02")
	}
	f, _ := time.Parse("2006-01-02", from)
	t, _ := time.Parse("2006-01-02", to)
	if t.Before(f) {
		from, to = to, from
		f, t = t, f
	}
	if t.Sub(f) > 400*24*time.Hour {
		from = t.AddDate(0, 0, -400).Format("2006-01-02")
	}
	return from, to
}

func (s *Server) sessDays(w http.ResponseWriter, r *http.Request, _ *User) {
	from, to := sessRange(r)
	rows := s.app.ss.dayRows(from, to, time.Now())
	jsonOut(w, 200, map[string]any{"from": from, "to": to, "rows": rows})
}

func (s *Server) sessHosts(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, map[string]any{"rows": s.app.ss.hostRows(time.Now())})
}

type EvRow struct {
	T    string `json:"t"`
	ID   string `json:"id"`
	Host string `json:"host"`
	K    string `json:"k"`
	User string `json:"user"`
	LT   int    `json:"lt"`
	IP   string `json:"ip"`
	X    string `json:"x"`
}

func (s *Server) sessEvents(w http.ResponseWriter, r *http.Request, _ *User) {
	from, to := sessRange(r)
	ss := s.app.ss
	ss.mu.Lock()
	out := []EvRow{}
	for id, h := range ss.Hosts {
		for _, e := range h.Events {
			if d := dayKey(e.T); d >= from && d <= to {
				out = append(out, EvRow{T: tsStr(e.T), ID: id, Host: h.Name, K: e.K, User: e.U, LT: e.LT, IP: e.IP, X: e.X})
			}
		}
	}
	ss.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].T != out[j].T {
			return out[i].T > out[j].T
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].K < out[j].K
	})
	trunc := false
	if len(out) > 20000 {
		out, trunc = out[:20000], true
	}
	jsonOut(w, 200, map[string]any{"from": from, "to": to, "rows": out, "truncated": trunc})
}

func (s *Server) sessCfgGet(w http.ResponseWriter, r *http.Request, _ *User) {
	ss := s.app.ss
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ev, withEv := 0, 0
	for _, h := range ss.Hosts {
		ev += len(h.Events)
		if len(h.Events) > 0 {
			withEv++
		}
	}
	jsonOut(w, 200, map[string]any{"cfg": ss.Cfg, "hosts": len(ss.Hosts), "hosts_events": withEv, "events": ev})
}

func (s *Server) sessCfgPut(w http.ResponseWriter, r *http.Request, u *User) {
	var c SessCfg
	if readJSON(r, &c) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if c.BackfillDays < 1 || c.BackfillDays > 90 {
		errOut(w, 400, "geriye dönük okuma 1-90 gün olmalı")
		return
	}
	if c.KeepDays < 30 || c.KeepDays > 730 {
		errOut(w, 400, "saklama süresi 30-730 gün olmalı")
		return
	}
	if c.WorkStart < 0 || c.WorkStart > 23 || c.WorkEnd < 1 || c.WorkEnd > 24 || c.WorkEnd <= c.WorkStart {
		errOut(w, 400, "mesai saatleri geçersiz")
		return
	}
	if c.UptimeAlertDays != 0 && (c.UptimeAlertDays < 3 || c.UptimeAlertDays > 365) {
		errOut(w, 400, "yeniden başlatma uyarısı 0 (kapalı) veya 3-365 gün olmalı")
		return
	}
	ss := s.app.ss
	ss.mu.Lock()
	ss.Cfg, ss.dirty = c, true
	ss.mu.Unlock()
	s.audit(u.Name, "oturum ayarı", fmt.Sprintf("etkin=%v geri=%dg sakla=%dg mesai=%d-%d uyarı=%dg", c.Enabled, c.BackfillDays, c.KeepDays, c.WorkStart, c.WorkEnd, c.UptimeAlertDays))
	ss.persist(true)
	s.app.evalAlerts()
	jsonOut(w, 200, map[string]any{"ok": true})
}

// sessDaysFor: ajana ilk toplamada kaç gün okuması gerektiğini bildirir (-1 kapalı).
func (ss *SessStore) sessDaysFor() int {
	if ss == nil {
		return -1
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if !ss.Cfg.Enabled {
		return -1
	}
	return ss.Cfg.BackfillDays
}

// seedDemoSess: yalnızca -demo; son 21 gün için gerçekçi açılış/kapanış/logon verisi üretir.
func seedDemoSess(a *App) {
	ss := a.ss
	ss.mu.Lock()
	defer ss.mu.Unlock()
	now := time.Now()
	users := []string{`LEVENTKIMYA\aykinaktas`, `LEVENTKIMYA\bilalkaya`, `LEVENTKIMYA\ozankoceri`}
	hosts := []string{"PC-MUHASEBE1", "PC-URETIM2", "PC-SATIN3"}
	kernel := []int{3, 47, 12}
	for i, name := range hosts {
		id := fmt.Sprintf("demo-agent-%d", i)
		h := &SHost{Name: name, Pres: map[string][2]int64{}, Last: now.Unix(), User: users[i], Agent: "1.9.0", Kernel: now.AddDate(0, 0, -kernel[i]).Unix()}
		ss.Hosts[id] = h
		for d := 21; d >= 0; d-- {
			day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local).AddDate(0, 0, -d)
			wd := day.Weekday()
			weekend := wd == time.Saturday || wd == time.Sunday
			if weekend && (d+i)%5 != 0 {
				continue
			}
			boot := day.Add(time.Duration(7*60+20+((d*7+i*11)%70)) * time.Minute)
			logon := boot.Add(time.Duration(2+(d+i)%4) * time.Minute)
			off := day.Add(time.Duration(17*60+10+((d*13+i*5)%110)) * time.Minute)
			if weekend {
				boot, logon, off = day.Add(22*time.Hour), day.Add(22*time.Hour+3*time.Minute), day.Add(23*time.Hour+10*time.Minute)
			}
			lid := fmt.Sprintf("0x%x", 0x1a000+d*16+i)
			end := off
			if d == 0 {
				if boot.After(now) {
					continue
				}
				end = time.Time{}
			}
			h.add(SEv{T: boot.Unix(), K: "boot"})
			h.add(SEv{T: logon.Unix(), K: "logon", U: users[i], ID: lid, LT: 2})
			if weekend && i == 1 {
				h.add(SEv{T: logon.Unix(), K: "logon", U: `LEVENTKIMYA\yunal`, ID: lid + "r", LT: 10, IP: "10.10.10.14"})
			}
			if !end.IsZero() {
				if (d*3+i)%9 == 4 { // beklenmeyen kapanış: kapanış kaydı yok, ertesi sabah 41/6008
					next := boot.AddDate(0, 0, 1)
					h.add(SEv{T: next.Unix() + 20, K: "crash", X: "41"})
				} else {
					h.add(SEv{T: end.Add(-40 * time.Second).Unix(), K: "logoff", U: users[i], ID: lid})
					h.add(SEv{T: end.Add(-45 * time.Second).Unix(), K: "reason", X: "power off · shutdown.exe · " + users[i]})
					h.add(SEv{T: end.Unix(), K: "shutdown"})
				}
			}
			first, last := boot.Add(time.Minute).Unix(), now.Unix()
			if !end.IsZero() {
				last = end.Add(-time.Minute).Unix()
			}
			h.Pres[day.Format("2006-01-02")] = [2]int64{first, last}
		}
	}
}

package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TB struct {
	In   int64 `json:"i"`
	Out  int64 `json:"o"`
	Sess int64 `json:"s"`
}

type TStatus struct {
	Enabled    bool   `json:"enabled"`
	LastPoll   string `json:"last_poll"`
	Error      string `json:"error"`
	LastLog    string `json:"last_log"`
	NewEntries int    `json:"new_entries"`
}

type fwState struct {
	offset float64
	cursor string
	seen   map[string]bool
	order  []string
	status TStatus
}

type Traffic struct {
	mu    sync.Mutex
	B     map[string]*TB
	Apps  map[string]*TB   // "gün|ip|uygulama"
	Deny  map[string]int64 // "gün|*" toplam, "gün|ip" iç IP başına
	fw    map[string]*fwState
	stops []chan struct{}
	dirty bool
	path  string
}

func NewTraffic(dir string) *Traffic {
	t := &Traffic{B: map[string]*TB{}, Apps: map[string]*TB{}, Deny: map[string]int64{}, fw: map[string]*fwState{}, path: filepath.Join(dir, "traffic.json")}
	if b, err := os.ReadFile(t.path); err == nil {
		var f struct {
			V    int              `json:"v"`
			B    map[string]*TB   `json:"b"`
			Apps map[string]*TB   `json:"apps"`
			Deny map[string]int64 `json:"deny"`
		}
		if json.Unmarshal(b, &f) == nil && f.V == 2 {
			if f.B != nil {
				t.B = f.B
			}
			if f.Apps != nil {
				t.Apps = f.Apps
			}
			if f.Deny != nil {
				t.Deny = f.Deny
			}
		} else {
			json.Unmarshal(b, &t.B) // eski biçim
		}
	}
	return t
}

func (t *Traffic) persist() {
	t.mu.Lock()
	if !t.dirty {
		t.mu.Unlock()
		return
	}
	b, _ := json.Marshal(map[string]any{"v": 2, "b": t.B, "apps": t.Apps, "deny": t.Deny})
	t.dirty = false
	t.mu.Unlock()
	tmp := t.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, t.path)
	}
}

func bucketStr(tm time.Time) string { return tm.Format("2006-01-02 15:04") }

func (t *Traffic) state(name string) *fwState {
	s := t.fw[name]
	if s == nil {
		s = &fwState{seen: map[string]bool{}}
		t.fw[name] = s
	}
	return s
}

func isPrivate(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Is4() && a.IsPrivate() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}

func (a *App) fwNets(site string) []netip.Prefix {
	a.st.mu.RLock()
	defer a.st.mu.RUnlock()
	var out []netip.Prefix
	for _, s := range a.st.D.Meta.Subnets {
		if s.Site == site {
			if p, err := netip.ParsePrefix(s.Subnet); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

func atoi64(s string) int64 { n, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return n }

// ingest: güvenlik duvarı günlüklerini kovalara işler. Her firewall yalnızca KENDİ alt ağlarındaki
// cihazlara yazar; IPsec üzerinden geçen trafik iki duvarda görünse de çift sayılmaz.
func (a *App) ingest(name string, entries []map[string]string) int {
	t := a.tr
	nets := a.fwNets(name)
	mine := func(ip string) bool {
		if ip == "" {
			return false
		}
		if len(nets) > 0 {
			ad, err := netip.ParseAddr(ip)
			if err != nil {
				return false
			}
			for _, n := range nets {
				if n.Contains(ad) {
					return true
				}
			}
			return false
		}
		return isPrivate(ip)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.state(name)
	newN := 0
	cursor := st.cursor
	for _, e := range entries {
		raw := firstNonEmpty(e["receive_time"], e["time_generated"])
		if len(raw) < 19 {
			continue
		}
		key := strings.Join([]string{e["seqno"], raw, e["src"], e["dst"], e["sport"], e["dport"], e["bytes"]}, "|")
		if st.seen[key] {
			continue
		}
		st.seen[key] = true
		st.order = append(st.order, key)
		if len(st.order) > 60000 {
			delete(st.seen, st.order[0])
			st.order = st.order[1:]
		}
		sent, recv := atoi64(e["bytes_sent"]), atoi64(e["bytes_received"])
		if sent == 0 && recv == 0 {
			sent = atoi64(e["bytes"])
		}
		tm, err := time.ParseInLocation("2006/01/02 15:04:05", raw[:19], time.Local)
		if err != nil {
			continue
		}
		end := tm.Add(-time.Duration(st.offset) * time.Second)
		day := end.Format("2006-01-02")
		act := strings.ToLower(e["action"])
		if strings.HasPrefix(act, "deny") || strings.HasPrefix(act, "drop") || strings.HasPrefix(act, "reset") || act == "block" {
			t.Deny[day+"|*"]++
			for _, ip := range []string{e["src"], e["dst"]} {
				if mine(ip) {
					t.Deny[day+"|"+ip]++
				}
			}
			t.dirty = true
			newN++
			if raw > cursor {
				cursor = raw
			}
			continue // engellenen oturumlar bayt/oturum sayısına katılmaz
		}
		appName := truncate(strings.TrimSpace(firstNonEmpty(e["app"], "bilinmiyor")), 40)
		for _, side := range []struct {
			ip       string
			down, up int64
		}{{e["src"], recv, sent}, {e["dst"], sent, recv}} {
			if mine(side.ip) {
				k := day + "|" + side.ip + "|" + appName
				x := t.Apps[k]
				if x == nil {
					x = &TB{}
					t.Apps[k] = x
				}
				x.In += side.down
				x.Out += side.up
				x.Sess++
			}
		}
		// Oturum günlüğü bitişte yazılır ve tüm baytları taşır. Uzun oturumların tepe
		// oluşturmaması için baytlar oturum süresine (en çok 24 saat) eşit yayılır.
		span := int(atoi64(e["elapsed"])/60) + 1
		if span > 1440 {
			span = 1440
		}
		for _, side := range []struct {
			ip       string
			down, up int64
		}{{e["src"], recv, sent}, {e["dst"], sent, recv}} {
			if !mine(side.ip) {
				continue
			}
			var remD, remU = side.down, side.up
			for i := span - 1; i >= 0; i-- {
				var d, u int64
				if i == 0 { // kalan (yuvarlama) son dakikaya
					d, u = remD, remU
				} else {
					d, u = side.down/int64(span), side.up/int64(span)
					remD -= d
					remU -= u
				}
				k := bucketStr(end.Add(-time.Duration(i)*time.Minute)) + "|" + side.ip
				bk := t.B[k]
				if bk == nil {
					bk = &TB{}
					t.B[k] = bk
				}
				bk.In += d
				bk.Out += u
				if i == 0 {
					bk.Sess++
				}
			}
			t.dirty = true
		}
		newN++
		if raw > cursor {
			cursor = raw
		}
	}
	st.cursor = cursor
	return newN
}

func (a *App) pollOnce(fw FW) (int, error) {
	pan := NewPAN(fw, a.st.SecretGet("fw:"+fw.ID))
	t := a.tr
	if off, err := pan.ClockOffset(); err == nil {
		t.mu.Lock()
		t.state(fw.Name).offset = off
		t.mu.Unlock()
	}
	t.mu.Lock()
	cursor := t.state(fw.Name).cursor
	t.mu.Unlock()
	query, pages := "", 1 // ilk çalışma: son 1000 kayıtla geriye dönük doldur
	if cursor != "" {
		if c, err := time.ParseInLocation("2006/01/02 15:04:05", cursor[:19], time.Local); err == nil {
			query, pages = fmt.Sprintf("(receive_time geq '%s')", c.Add(-60*time.Second).Format("2006/01/02 15:04:05")), 6
		}
	}
	logs, err := pan.TrafficLogs(query, 1000, pages)
	if err != nil {
		return 0, err
	}
	n := a.ingest(fw.Name, logs)
	days := a.settings().Traffic.RetentionDays
	cut := bucketStr(time.Now().AddDate(0, 0, -days))
	t.mu.Lock()
	for k := range t.B {
		if k[:16] < cut {
			delete(t.B, k)
			t.dirty = true
		}
	}
	for k := range t.Apps {
		if k[:10] < cut[:10] {
			delete(t.Apps, k)
			t.dirty = true
		}
	}
	for k := range t.Deny {
		if k[:10] < cut[:10] {
			delete(t.Deny, k)
			t.dirty = true
		}
	}
	t.mu.Unlock()
	return n, nil
}

func (a *App) trafficLoop(fw FW, stop chan struct{}, poll time.Duration) {
	t := a.tr
	t.mu.Lock()
	t.state(fw.Name).status.Enabled = true
	t.mu.Unlock()
	for {
		n, err := a.pollOnce(fw)
		t.mu.Lock()
		st := t.state(fw.Name)
		st.status.LastPoll = nowISO()
		if err != nil {
			st.status.Error = truncate(err.Error(), 300)
		} else {
			st.status.Error, st.status.NewEntries, st.status.LastLog = "", n, st.cursor
		}
		t.mu.Unlock()
		select {
		case <-stop:
			return
		case <-time.After(poll):
		}
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// RestartTraffic: ayarlar değişince toplayıcıları yeniden başlatır.
func (a *App) RestartTraffic() {
	t := a.tr
	t.mu.Lock()
	for _, c := range t.stops {
		close(c)
	}
	t.stops = nil
	names := map[string]bool{}
	cfg := a.settings()
	for _, f := range cfg.Firewalls {
		names[f.Name] = true
	}
	for n := range t.fw {
		if !names[n] {
			delete(t.fw, n)
		}
	}
	t.mu.Unlock()
	if !cfg.Traffic.Enabled {
		return
	}
	poll := time.Duration(max(10, cfg.Traffic.PollSeconds)) * time.Second
	for _, f := range cfg.Firewalls {
		if f.Traffic && f.Host != "" {
			c := make(chan struct{})
			t.mu.Lock()
			t.stops = append(t.stops, c)
			t.mu.Unlock()
			go a.trafficLoop(f, c, poll)
		}
	}
}

func (t *Traffic) statuses() map[string]TStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]TStatus{}
	for n, s := range t.fw {
		out[n] = s.status
	}
	return out
}

type IPT struct {
	In   int64 `json:"in"`
	Out  int64 `json:"out"`
	Sess int64 `json:"sess"`
}

func (t *Traffic) perIP(minutes int) map[string]IPT {
	since := bucketStr(time.Now().Add(-time.Duration(minutes-1) * time.Minute))
	t.mu.Lock()
	defer t.mu.Unlock()
	out := map[string]IPT{}
	for k, b := range t.B {
		if k[:16] >= since {
			ip := k[17:]
			v := out[ip]
			v.In += b.In
			v.Out += b.Out
			v.Sess += b.Sess
			out[ip] = v
		}
	}
	return out
}

func (t *Traffic) series(ip string, minutes int) []map[string]any {
	start := time.Now().Truncate(time.Minute).Add(-time.Duration(minutes-1) * time.Minute)
	t.mu.Lock()
	defer t.mu.Unlock()
	pts := make([]map[string]any, 0, minutes)
	for i := 0; i < minutes; i++ {
		b := bucketStr(start.Add(time.Duration(i) * time.Minute))
		v := t.B[b+"|"+ip]
		p := map[string]any{"t": b, "in": int64(0), "out": int64(0)}
		if v != nil {
			p["in"], p["out"] = v.In, v.Out
		}
		pts = append(pts, p)
	}
	return pts
}

// toplam trafik serisi (dashboard)
func (t *Traffic) totalSeries(minutes, step int) []map[string]any {
	start := time.Now().Truncate(time.Minute).Add(-time.Duration(minutes-1) * time.Minute)
	t.mu.Lock()
	defer t.mu.Unlock()
	agg := map[string]int64{}
	for k, b := range t.B {
		agg[k[:16]] += b.In + b.Out
	}
	var pts []map[string]any
	for i := 0; i < minutes; i += step {
		var sum int64
		for j := 0; j < step && i+j < minutes; j++ {
			sum += agg[bucketStr(start.Add(time.Duration(i+j)*time.Minute))]
		}
		pts = append(pts, map[string]any{"t": bucketStr(start.Add(time.Duration(i) * time.Minute)), "v": sum})
	}
	return pts
}

// inOutSeries: toplam giren/çıkan baytı ayrı ayrı, dakika bazında (son `minutes` dakika).
// Sunucu detay panelindeki "Ağ trafiği" grafiği için kullanılır.
func (t *Traffic) inOutSeries(minutes int) (in, out []int64) {
	start := time.Now().Truncate(time.Minute).Add(-time.Duration(minutes-1) * time.Minute)
	idx := map[string]int{}
	for i := 0; i < minutes; i++ {
		idx[bucketStr(start.Add(time.Duration(i)*time.Minute))] = i
	}
	in, out = make([]int64, minutes), make([]int64, minutes)
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, b := range t.B {
		if i, ok := idx[k[:16]]; ok {
			in[i] += b.In
			out[i] += b.Out
		}
	}
	return in, out
}

// match(ip) doğruysa o IP'lerin dakikalık toplam baytı (giren+çıkan).
func (t *Traffic) rateSeries(match func(ip string) bool, minutes int) []int64 {
	start := time.Now().Truncate(time.Minute).Add(-time.Duration(minutes-1) * time.Minute)
	idx := map[string]int{}
	for i := 0; i < minutes; i++ {
		idx[bucketStr(start.Add(time.Duration(i)*time.Minute))] = i
	}
	out := make([]int64, minutes)
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, b := range t.B {
		i, ok := idx[k[:16]]
		if ok && (match == nil || match(k[17:])) {
			out[i] += b.In + b.Out
		}
	}
	return out
}

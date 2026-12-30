package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func fakePAN(t *testing.T) *httptest.Server {
	logTime := time.Now().Format("2006/01/02 15:04:05")
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-PAN-KEY") != "GOODKEY1234567890ABCD" {
			http.Error(w, "Not Authenticated", 403)
			return
		}
		q := r.URL.Query()
		cmd := q.Get("cmd")
		w.Header().Set("Content-Type", "application/xml")
		ok := func(body string) { fmt.Fprintf(w, `<response status="success"><result>%s</result></response>`, body) }
		switch {
		case q.Get("type") == "log" && q.Get("action") == "get":
			ok(fmt.Sprintf(`<job><status>FIN</status></job><log><logs count="3">
<entry><receive_time>%s</receive_time><seqno>1</seqno><src>192.168.30.10</src><dst>8.8.8.8</dst><sport>5000</sport><dport>443</dport><bytes>3000</bytes><bytes_sent>1000</bytes_sent><bytes_received>2000</bytes_received><app>ssl</app></entry>
<entry><receive_time>%s</receive_time><seqno>2</seqno><src>8.8.4.4</src><dst>192.168.30.11</dst><sport>1</sport><dport>2</dport><bytes>500</bytes><bytes_sent>300</bytes_sent><bytes_received>200</bytes_received></entry>
<entry><receive_time>%s</receive_time><seqno>1</seqno><src>192.168.30.10</src><dst>8.8.8.8</dst><sport>5000</sport><dport>443</dport><bytes>3000</bytes><bytes_sent>1000</bytes_sent><bytes_received>2000</bytes_received></entry>
</logs></log>`, logTime, logTime, logTime))
		case q.Get("type") == "log":
			ok(`<job>77</job>`)
		case strings.Contains(cmd, "<clock>"):
			ok(time.Now().UTC().Format("Mon Jan 2 15:04:05 MST 2006"))
		case strings.Contains(cmd, "<system>"):
			ok(`<system><hostname>PA-TEST</hostname><model>PA-540</model><sw-version>11.1.2</sw-version></system>`)
		case strings.Contains(cmd, "<dhcp>"):
			ok(`<entry name="ethernet1/2"><entry><ip>192.168.30.10</ip><mac>00:11:22:33:44:55</mac><hostname>pc-muhasebe</hostname></entry>
<entry><ip>192.168.30.11</ip><mac>00:50:56:aa:bb:cc</mac><hostname>srv-erp</hostname></entry></entry>`)
		case strings.Contains(cmd, "<interface>"):
			ok(`<ifnet><entry><name>ethernet1/1</name><zone>untrust</zone><ip>203.0.113.5/24</ip></entry>
<entry><name>ethernet1/2</name><zone>LAN</zone><ip>192.168.30.1/24</ip></entry><entry><name>tunnel.1</name><zone>vpn</zone><ip>N/A</ip></entry></ifnet>`)
		case strings.Contains(cmd, "<arp>"):
			ok(`<entries><entry><ip>192.168.30.10</ip><mac>00:11:22:33:44:55</mac><status>c</status><interface>ethernet1/2</interface></entry>
<entry><ip>192.168.30.50</ip><mac>de:ad:be:ef:00:01</mac><status>c</status><interface>ethernet1/2</interface></entry>
<entry><ip>192.168.30.51</ip><mac>aa:aa:aa:aa:aa:aa</mac><status>i</status><interface>ethernet1/2</interface></entry></entries>`)
		default:
			http.Error(w, "bilinmeyen", 400)
		}
	}))
}

func newTestServer(t *testing.T) (*Server, *App, *httptest.Server) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	app := &App{st: st, tr: NewTraffic(t.TempDir()), ag: NewAgentStore(t.TempDir()), al: NewAlertStore(t.TempDir()), ad: NewADStore(t.TempDir()), vpn: &vpnCache{}, vu: NewVulnStore(t.TempDir()), ss: NewSessStore(t.TempDir()), ph: NewPhishStore(t.TempDir()), hd: NewHDStore(t.TempDir()), ct: NewCertStore(), start: time.Now()}
	srv := &Server{app: app, fails: map[string][]time.Time{}}
	return srv, app, httptest.NewServer(srv.Routes())
}

type cl struct {
	t   *testing.T
	url string
	c   *http.Client
}

func (c *cl) do(method, path string, body any, hdr bool) (int, map[string]any) {
	var rd *bytes.Reader
	b, _ := json.Marshal(body)
	rd = bytes.NewReader(b)
	req, _ := http.NewRequest(method, c.url+path, rd)
	if hdr {
		req.Header.Set("X-Requested-With", "ag")
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func newClient(t *testing.T, url string) *cl {
	jar := &simpleJar{}
	return &cl{t: t, url: url, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type simpleJar struct{ cs []*http.Cookie }

func (j *simpleJar) SetCookies(_ *url.URL, c []*http.Cookie) {
	for _, n := range c {
		out := j.cs[:0]
		for _, o := range j.cs {
			if o.Name != n.Name {
				out = append(out, o)
			}
		}
		j.cs = out
		if n.MaxAge >= 0 && n.Value != "" {
			j.cs = append(j.cs, n)
		}
	}
}
func (j *simpleJar) Cookies(*url.URL) []*http.Cookie { return j.cs }

func TestEndToEnd(t *testing.T) {
	pan := fakePAN(t)
	defer pan.Close()
	srv, app, ts := newTestServer(t)
	defer ts.Close()
	_ = srv
	c := newClient(t, ts.URL)

	// giriş olmadan erişilemez
	if code, _ := c.do("GET", "/api/state", nil, false); code != 401 {
		t.Fatalf("giriş olmadan /api/state: %d", code)
	}
	// ilk kurulum (httptest istemcisi 127.0.0.1)
	if code, r := c.do("GET", "/api/setup-status", nil, false); code != 200 || r["needs_setup"] != true {
		t.Fatalf("setup-status: %v", r)
	}
	if code, _ := c.do("POST", "/api/setup", map[string]string{"username": "admin", "password": "kisa"}, true); code != 400 {
		t.Fatalf("kısa parola kabul edildi: %d", code)
	}
	if code, _ := c.do("POST", "/api/setup", map[string]string{"username": "admin", "password": "Sifre12345"}, true); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	if code, _ := c.do("POST", "/api/setup", map[string]string{"username": "x2", "password": "Sifre12345"}, true); code != 409 {
		t.Fatalf("ikinci setup engellenmedi: %d", code)
	}
	if code, r := c.do("GET", "/api/me", nil, false); code != 200 || r["user"] != "admin" {
		t.Fatalf("me: %d %v", code, r)
	}
	// CSRF
	if code, _ := c.do("PUT", "/api/settings", map[string]any{}, false); code != 403 {
		t.Fatalf("CSRF başlıksız PUT geçti: %d", code)
	}
	// ayar doğrulama
	bad := map[string]any{"dns_server": "x", "networks": []string{"10.0.0.0/99"},
		"firewalls": []map[string]any{{"name": "A", "host": "bad host!", "api_key": "<hatalı>"}},
		"scan":      map[string]any{"ports": []int{70000}, "threads": 0, "timeout": 0.6, "max_hosts_per_subnet": 1024}, "schedule": map[string]any{}, "traffic": map[string]any{"poll_seconds": 30, "retention_days": 7}, "auth": map[string]any{"session_hours": 12, "max_failures": 5}}
	code, r := c.do("PUT", "/api/settings", bad, true)
	if code != 400 || len(r["errors"].([]any)) < 5 {
		t.Fatalf("geçersiz ayarlar kabul edildi: %d %v", code, r)
	}
	// geçerli ayar + anahtar şifreli saklanır
	good := map[string]any{"dns_server": "", "networks": []string{}, "exclude": []string{},
		"firewalls": []map[string]any{{"name": "Test FW", "host": strings.TrimPrefix(pan.URL, "https://"), "api_key": "GOODKEY1234567890ABCD", "skip_zones": []string{"untrust"}, "active_scan": false, "traffic": true}},
		"scan":      map[string]any{"ports": []int{22, 445}, "threads": 8, "timeout": 0.3, "max_hosts_per_subnet": 1024},
		"schedule":  map[string]any{"enabled": false, "scan_minutes": 30}, "traffic": map[string]any{"enabled": false, "poll_seconds": 30, "retention_days": 7}, "auth": map[string]any{"session_hours": 12, "max_failures": 3}}
	if code, r := c.do("PUT", "/api/settings", good, true); code != 200 {
		t.Fatalf("ayar kaydı: %d %v", code, r)
	}
	raw := app.st.D.Secrets["fw:test-fw"]
	if raw == "" || strings.Contains(raw, "GOODKEY") {
		t.Fatalf("anahtar şifrelenmemiş: %q", raw)
	}
	_, sg := c.do("GET", "/api/settings", nil, false)
	if strings.Contains(fmt.Sprint(sg), "GOODKEY") || fmt.Sprint(sg["firewalls"]) == "" {
		t.Fatalf("ayar çıktısında anahtar sızdı")
	}
	if !strings.Contains(fmt.Sprint(sg["firewalls"]), "key_state:saved") {
		t.Fatalf("key_state yok: %v", sg["firewalls"])
	}
	// bağlantı testi
	_, tf := c.do("POST", "/api/settings/test-firewall", map[string]any{"id": "test-fw", "host": strings.TrimPrefix(pan.URL, "https://")}, true)
	if tf["ok"] != true || !strings.Contains(fmt.Sprint(tf["message"]), "PA-540") {
		t.Fatalf("firewall testi: %v", tf)
	}
	_, tf = c.do("POST", "/api/settings/test-firewall", map[string]any{"host": strings.TrimPrefix(pan.URL, "https://"), "api_key": "WRONGKEY12345678901"}, true)
	if tf["ok"] != false || !strings.Contains(fmt.Sprint(tf["message"]), "403") {
		t.Fatalf("yanlış anahtar: %v", tf)
	}

	// tarama
	app.StartScan()
	for i := 0; i < 100 && app.scanSnapshot().Running; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	ss := app.scanSnapshot()
	if ss.Error != "" || len(ss.Warnings) > 0 {
		t.Fatalf("tarama: hata=%q uyarı=%v", ss.Error, ss.Warnings)
	}
	_, st := c.do("GET", "/api/state", nil, false)
	devs := st["devices"].([]any)
	if len(devs) != 3 {
		t.Fatalf("3 cihaz beklenirdi (2 DHCP + 1 ARP; tamamlanmamış ARP yok), geldi %d: %v", len(devs), devs)
	}
	byIP := map[string]map[string]any{}
	for _, d := range devs {
		m := d.(map[string]any)
		byIP[m["ip"].(string)] = m
	}
	if byIP["192.168.30.11"]["dtype"] != "Sanal makine" || byIP["192.168.30.10"]["hostname"] != "pc-muhasebe" || byIP["192.168.30.50"]["online"] != true {
		t.Fatalf("cihaz alanları hatalı: %v", byIP)
	}
	if byIP["192.168.30.10"]["site"] != "Test FW" || byIP["192.168.30.10"]["subnet"] != "192.168.30.0/24" {
		t.Fatalf("site/alt ağ hatalı: %v", byIP["192.168.30.10"])
	}
	if _, ok := byIP["192.168.30.1"]; ok {
		t.Fatalf("güvenlik duvarının kendi IP'si envantere girdi")
	}
	// ikinci tarama: kimlik korunur, kayıt çoğalmaz
	app.StartScan()
	for i := 0; i < 100 && app.scanSnapshot().Running; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if len(app.st.D.Devices) != 3 {
		t.Fatalf("ikinci taramada cihaz sayısı değişti: %d", len(app.st.D.Devices))
	}
	// cihaz düzenleme + silme
	id := "00:11:22:33:44:55"
	if code, _ := c.do("PUT", "/api/devices?id="+id, map[string]string{"owner": "Ayşe", "dtype_override": "Sunucu"}, true); code != 200 {
		t.Fatal("cihaz güncellenemedi")
	}
	_, st = c.do("GET", "/api/state", nil, false)
	for _, d := range st["devices"].([]any) {
		if m := d.(map[string]any); m["id"] == id && (m["owner"] != "Ayşe" || m["dtype"] != "Sunucu" || m["auto_type"] == "Sunucu") {
			t.Fatalf("düzenleme yansımadı: %v", m)
		}
	}

	// trafik: tekrarlanan kayıt bir kez sayılır, iç ağ dışı IP yazılmaz
	f := app.settings().Firewalls[0]
	n, err := app.pollOnce(f)
	if err != nil || n != 2 {
		t.Fatalf("trafik: n=%d err=%v (2 benzersiz kayıt beklenirdi)", n, err)
	}
	per := app.tr.perIP(15)
	if p := per["192.168.30.10"]; p.In != 2000 || p.Out != 1000 || p.Sess != 1 {
		t.Fatalf("30.10 trafiği: %+v", p)
	}
	if p := per["192.168.30.11"]; p.In != 300 || p.Out != 200 {
		t.Fatalf("30.11 trafiği (dst tarafı): %+v", p)
	}
	if _, ok := per["8.8.8.8"]; ok {
		t.Fatal("dış IP trafiğe yazıldı")
	}
	if n2, _ := app.pollOnce(f); n2 != 0 {
		t.Fatalf("ikinci sorguda yinelenen kayıtlar tekrar sayıldı: %d", n2)
	}
	if code, d := c.do("GET", "/api/dashboard", nil, false); code != 200 || d["counts"].(map[string]any)["total"] != float64(3) {
		t.Fatalf("dashboard: %d %v", code, d["counts"])
	}

	// kullanıcılar
	if code, _ := c.do("POST", "/api/users", map[string]string{"name": "izle", "password": "Parola12345", "role": "viewer"}, true); code != 200 {
		t.Fatal("kullanıcı eklenemedi")
	}
	if code, _ := c.do("DELETE", "/api/users?name=admin", nil, true); code != 400 {
		t.Fatalf("kendi hesabı silinebildi: %d", code)
	}
	if code, _ := c.do("PUT", "/api/users?name=admin", map[string]string{"role": "viewer"}, true); code != 400 {
		t.Fatalf("son yönetici düşürüldü: %d", code)
	}
	v := newClient(t, ts.URL)
	if code, _ := v.do("POST", "/login", map[string]string{"username": "izle", "password": "Parola12345"}, true); code != 200 {
		t.Fatal("izleyici girişi başarısız")
	}
	for _, p := range [][2]string{{"PUT", "/api/settings"}, {"POST", "/api/scan"}, {"DELETE", "/api/devices?id=x"}, {"GET", "/api/users"}, {"GET", "/api/settings"}} {
		if code, _ := v.do(p[0], p[1], map[string]any{}, true); code != 403 {
			t.Fatalf("izleyici %s %s: %d (403 beklenirdi)", p[0], p[1], code)
		}
	}
	if code, _ := v.do("GET", "/api/state", nil, false); code != 200 {
		t.Fatal("izleyici okuyamadı")
	}
	// kilitlenme: 3 hatalı deneme sonrası doğru parola da reddedilir
	l := newClient(t, ts.URL)
	for i := 0; i < 3; i++ {
		if code, _ := l.do("POST", "/login", map[string]string{"username": "admin", "password": "yanlis"}, true); code != 401 {
			t.Fatalf("yanlış parola: %d", code)
		}
	}
	if code, _ := l.do("POST", "/login", map[string]string{"username": "admin", "password": "Sifre12345"}, true); code != 429 {
		t.Fatalf("kilitlenme çalışmadı: %d", code)
	}
	// kalıcılık
	if err := app.st.Save(); err != nil {
		t.Fatal(err)
	}
	st2, err := OpenStore(app.st.dir)
	if err != nil || len(st2.D.Devices) != 3 || len(st2.D.Users) != 2 || st2.SecretGet("fw:test-fw") != "GOODKEY1234567890ABCD" {
		t.Fatalf("yeniden açılışta veri/şifre çözme hatalı: %v", err)
	}
}

func TestActiveScanLocal(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:80") // ping yoksa TCP yoklama listesindeki (80) port keşfi sağlar
	if err != nil {
		t.Skip("80 portu açılamadı:", err)
	}
	defer l.Close()
	go http.Serve(l, http.NotFoundHandler())
	port := 80
	st, _ := OpenStore(t.TempDir())
	app := &App{st: st, tr: NewTraffic(t.TempDir()), ag: NewAgentStore(t.TempDir()), al: NewAlertStore(t.TempDir()), ad: NewADStore(t.TempDir()), vpn: &vpnCache{}, vu: NewVulnStore(t.TempDir()), ss: NewSessStore(t.TempDir()), ph: NewPhishStore(t.TempDir()), hd: NewHDStore(t.TempDir()), ct: NewCertStore(), start: time.Now()}
	st.D.Settings.Networks = []string{"127.0.0.0/29"}
	st.D.Settings.Exclude = []string{"127.0.0.5"}
	st.D.Settings.Scan.Ports = []int{80, 1}
	st.D.Settings.Scan.Threads, st.D.Settings.Scan.Timeout, st.D.Settings.Scan.MaxHosts = 8, 0.5, 1024
	app.StartScan()
	for i := 0; i < 100 && app.scanSnapshot().Running; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if s := app.scanSnapshot(); s.Error != "" {
		t.Fatal(s.Error)
	}
	d := st.D.Devices["ip:127.0.0.1"]
	if d == nil || !d.Online || len(d.Ports) != 1 || d.Ports[0] != port || d.DType != "Web arayüzlü cihaz" && d.DType != "Bilinmiyor" {
		t.Fatalf("127.0.0.1 hatalı: %+v", d)
	}
	if st.D.Devices["ip:127.0.0.5"] != nil {
		t.Fatal("hariç tutulan adres taranmış")
	}
	if hs := hostsOf(netip.MustParsePrefix("10.0.0.0/30")); len(hs) != 2 || hs[0].String() != "10.0.0.1" {
		t.Fatalf("hostsOf: %v", hs)
	}
}

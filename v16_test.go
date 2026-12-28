package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"agenv/internal/proto"
)

func TestPortSpec(t *testing.T) {
	p, err := parsePortSpec("22, 80,8000-8003, 80")
	if err != nil || fmt.Sprint(p) != "[22 80 8000 8001 8002 8003]" {
		t.Fatalf("parsePortSpec: %v %v", p, err)
	}
	if got := compactPorts(p); got != "22,80,8000-8003" {
		t.Errorf("compactPorts: %s", got)
	}
	for _, bad := range []string{"0", "70000", "80-22", "abc", "22-"} {
		if _, err := parsePortSpec(bad); err == nil {
			t.Errorf("%q kabul edildi", bad)
		}
	}
	full, _ := parsePortSpec(portSpecFull)
	if len(full) < 1200 || len(full) > 1600 {
		t.Errorf("kapsamlı liste boyutu beklenmedik: %d", len(full))
	}
	all, err := parsePortSpec("1-65535")
	if err != nil || len(all) != 65535 {
		t.Errorf("tüm portlar: %d %v", len(all), err)
	}
}

func TestPortSettingsAndMigration(t *testing.T) {
	_, app, c, done := setupAdmin(t)
	defer done()
	_, r := c.do("GET", "/api/settings", nil, false)
	sc := r["scan"].(map[string]any)
	if sc["ports_spec"] == "" || sc["ports_spec"] == nil {
		t.Fatalf("varsayılan port ifadesi yok: %v", sc)
	}
	body := r
	sc["ports_spec"] = "22, 80, 8000-8010"
	delete(sc, "ports")
	if code, o := c.do("PUT", "/api/settings", body, true); code != 200 {
		t.Fatalf("kaydedilemedi: %d %v", code, o)
	}
	if got := app.settings().Scan.PortSpec; got != "22,80,8000-8010" {
		t.Errorf("kaydedilen ifade: %q", got)
	}
	sc["ports_spec"] = "99999"
	if code, _ := c.do("PUT", "/api/settings", body, true); code != 400 {
		t.Errorf("geçersiz port kabul edildi: %d", code)
	}
}

func TestTcpOpenConcurrent(t *testing.T) {
	ts := httptest.NewServer(http.NewServeMux())
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	var port int
	fmt.Sscan(u.Port(), &port)
	got := tcpOpen("127.0.0.1", []int{port, 1, 2, 3, port + 0}, 300*time.Millisecond, 4)
	if len(got) != 2 || got[0] != port {
		t.Errorf("açık port bulunamadı: %v (port %d)", got, port)
	}
}

func TestAlertResolveManual(t *testing.T) {
	_, app, c, done := setupAdmin(t)
	defer done()
	now := nowISO()
	app.st.mu.Lock()
	app.st.D.Devices["aa:aa:aa:aa:aa:01"] = &Device{ID: "aa:aa:aa:aa:aa:01", IP: "10.0.0.5", MAC: "aa:aa:aa:aa:aa:01", Online: true, Ports: []int{21, 6379}, FirstSeen: now, LastSeen: now}
	app.st.mu.Unlock()
	app.evalAlerts()
	key := "port:aa:aa:aa:aa:aa:01:21"
	if code, _ := c.do("POST", "/api/alerts/resolve", map[string]any{"keys": []string{key}, "note": "cihaz arayüzünden kapatıldı"}, true); code != 200 {
		t.Fatal("resolve başarısız")
	}
	app.evalAlerts() // port hâlâ açık: yeniden açılmamalı
	app.al.mu.Lock()
	a := app.al.Alerts[key]
	st, man, note := a.Status, a.Manual, a.Note
	app.al.mu.Unlock()
	if st != "resolved" || !man || note == "" {
		t.Fatalf("elle çözülen uyarı yeniden açıldı: %s %v %q", st, man, note)
	}
	if k := "port:aa:aa:aa:aa:aa:01:6379"; func() bool { app.al.mu.Lock(); defer app.al.mu.Unlock(); return app.al.Alerts[k] == nil }() {
		t.Error("Redis 6379 için riskli port uyarısı üretilmedi")
	}
	// port kapanınca bayrak temizlenir, tekrar açılırsa yeni uyarı olur
	app.st.mu.Lock()
	app.st.D.Devices["aa:aa:aa:aa:aa:01"].Ports = []int{6379}
	app.st.mu.Unlock()
	app.evalAlerts()
	app.st.mu.Lock()
	app.st.D.Devices["aa:aa:aa:aa:aa:01"].Ports = []int{21, 6379}
	app.st.mu.Unlock()
	app.evalAlerts()
	app.al.mu.Lock()
	st = app.al.Alerts[key].Status
	app.al.mu.Unlock()
	if st != "open" {
		t.Errorf("port kapanıp yeniden açılınca uyarı açılmadı: %s", st)
	}
}

func TestClosePortFlow(t *testing.T) {
	_, app, c, done := setupAdmin(t)
	defer done()
	now := nowISO()
	app.st.mu.Lock()
	app.st.D.Devices["aa:aa:aa:aa:aa:01"] = &Device{ID: "aa:aa:aa:aa:aa:01", IP: "10.0.0.5", MAC: "aa:aa:aa:aa:aa:01", Online: true, Ports: []int{21}, FirstSeen: now, LastSeen: now}
	app.st.D.Devices["aa:aa:aa:aa:aa:02"] = &Device{ID: "aa:aa:aa:aa:aa:02", IP: "10.0.0.6", MAC: "aa:aa:aa:aa:aa:02", Online: true, Ports: []int{23}, FirstSeen: now, LastSeen: now}
	app.st.mu.Unlock()
	app.ag.mu.Lock()
	app.ag.Agents["a1"] = &AgentRec{ID: "a1", Inv: proto.Inventory{Hostname: "PC1", IP: "10.0.0.5", AgentVersion: "1.1.0"}, LastSeen: now}
	app.ag.mu.Unlock()
	app.evalAlerts()
	// ajanı olmayan cihaz
	if code, o := c.do("POST", "/api/alerts/closeport", map[string]any{"key": "port:aa:aa:aa:aa:aa:02:23"}, true); code != 409 {
		t.Errorf("ajansız cihaz: %d %v", code, o)
	}
	// ajanı olan cihaz
	if code, o := c.do("POST", "/api/alerts/closeport", map[string]any{"key": "port:aa:aa:aa:aa:aa:01:21"}, true); code != 200 {
		t.Fatalf("closeport: %d %v", code, o)
	}
	app.ag.mu.Lock()
	var got *CmdRec
	for _, x := range app.ag.Cmds {
		got = x
	}
	app.ag.mu.Unlock()
	if got == nil || got.Type != "blockport" || got.Params["port"] != "21" || got.AgentID != "a1" {
		t.Fatalf("komut kuyruğa girmedi: %+v", got)
	}
	// eski ajan
	app.ag.mu.Lock()
	app.ag.Agents["a1"].Inv.AgentVersion = "1.0.0"
	app.ag.mu.Unlock()
	if code, _ := c.do("POST", "/api/alerts/closeport", map[string]any{"key": "port:aa:aa:aa:aa:aa:01:21"}, true); code != 409 {
		t.Errorf("eski ajan kabul edildi: %d", code)
	}
	if msg, ok := validateCommand("blockport", map[string]string{"port": "0"}); ok {
		t.Errorf("geçersiz port kabul edildi: %s", msg)
	}
	if _, ok := validateCommand("blockport", map[string]string{"port": "445"}); !ok {
		t.Error("geçerli blockport reddedildi")
	}
}

const fakeCfgIKE = `<response status="success"><result><gateway><entry name="GW_Siaflex"><peer-address><ip>88.230.44.9</ip></peer-address><local-address><interface>ethernet1/1</interface></local-address></entry></gateway></result></response>`
const fakeCfgIPsec = `<response status="success"><result><ipsec><entry name="Siaflex_Ant"><auto-key><ike-gateway><entry name="GW_Siaflex"/></ike-gateway><proxy-id><entry name="p1"><local>192.168.30.0/24</local><remote>192.168.50.0/24</remote></entry></proxy-id></auto-key><tunnel-interface>tunnel.2</tunnel-interface></entry><entry name="Eski_Tunel"><auto-key><ike-gateway><entry name="GW_Siaflex"/></ike-gateway></auto-key><tunnel-interface>tunnel.9</tunnel-interface></entry></ipsec></result></response>`
const fakeFlow = `<response status="success"><result><IPSec><entry><id>1</id><name>Siaflex_Ant:p1</name><state>active</state><inner-if>tunnel.2</inner-if></entry></IPSec></result></response>`
const fakeRoutes = `<response status="success"><result><entry><destination>192.168.77.0/24</destination><interface>tunnel.2</interface><flags>A S</flags></entry><entry><destination>192.168.30.0/24</destination><interface>ethernet1/2</interface><flags>A C</flags></entry><entry><destination>0.0.0.0/0</destination><interface>ethernet1/1</interface><flags>A S</flags></entry></result></response>`
const fakeGW = `<response status="success"><result><global-protect-gateway><entry name="GP-Gateway"><local-address><interface>ethernet1/1</interface></local-address><tunnel-interface>tunnel.5</tunnel-interface><remote-user-tunnel-configs><entry name="cfg"><ip-pool><member>10.10.10.0/24</member></ip-pool></entry></remote-user-tunnel-configs></entry></global-protect-gateway></result></response>`
const fakeGPUsers = `<response status="success"><result><entry><username>leventkimya\ayse</username><computer>NB-AYSE</computer><client>Windows 6.1</client><public-ip>1.2.3.4</public-ip><virtual-ip>10.10.10.11</virtual-ip><login-time>Dec.26 09:12:40</login-time><gateway>GP-Gateway</gateway></entry></result></response>`

func TestVPNParsing(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		xp, cmd := q.Get("xpath"), q.Get("cmd")
		out := `<response status="success"><result/></response>`
		switch {
		case strings.HasSuffix(xp, "/ike/gateway"):
			out = fakeCfgIKE
		case strings.HasSuffix(xp, "/tunnel/ipsec"):
			out = fakeCfgIPsec
		case strings.Contains(xp, "global-protect-gateway"):
			out = fakeGW
		case strings.Contains(cmd, "<vpn><flow>"):
			out = fakeFlow
		case strings.Contains(cmd, "<routing>"):
			out = fakeRoutes
		case strings.Contains(cmd, "current-user"):
			out = fakeGPUsers
		}
		w.Write([]byte(out))
	}))
	defer ts.Close()
	p := NewPAN(FW{Host: strings.TrimPrefix(ts.URL, "https://")}, "KEY")
	p.hc = ts.Client()
	tun, gws, us, errs := p.VPNData("Antalya")
	if len(errs) != 0 {
		t.Fatalf("hata: %v", errs)
	}
	if len(tun) != 2 {
		t.Fatalf("tünel sayısı: %d", len(tun))
	}
	var s, e *VPNTunnel
	for i := range tun {
		if tun[i].Name == "Siaflex_Ant" {
			s = &tun[i]
		} else {
			e = &tun[i]
		}
	}
	if s.State != "up" || s.Peer != "88.230.44.9" || s.TunnelIf != "tunnel.2" || s.LocalIf != "ethernet1/1" {
		t.Errorf("tünel alanları: %+v", s)
	}
	if fmt.Sprint(s.Remote) != "[192.168.50.0/24 192.168.77.0/24]" || s.RemoteBy != "proxy-id + rota" {
		t.Errorf("uzak ağlar: %v %s", s.Remote, s.RemoteBy)
	}
	if e.State != "down" {
		t.Errorf("akışı olmayan tünel kapalı olmalı: %s", e.State)
	}
	if len(gws) != 1 || gws[0].Name != "GP-Gateway" || fmt.Sprint(gws[0].Pool) != "[10.10.10.0/24]" || gws[0].TunnelIf != "tunnel.5" {
		t.Errorf("GP ağ geçidi: %+v", gws)
	}
	if len(us) != 1 || us[0].Virtual != "10.10.10.11" || us[0].Computer != "NB-AYSE" {
		t.Errorf("GP kullanıcıları: %+v", us)
	}
}

func TestVPNFallbackWithoutConfigPermission(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		cmd := q.Get("cmd")
		switch {
		case q.Get("type") == "config":
			w.Write([]byte(`<response status="error" code="16"><msg>Unauthorized</msg></response>`))
		case strings.Contains(cmd, "<vpn><gateway>"):
			w.Write([]byte(`<response status="success"><result><entry><name>GW_Siaflex</name><peerip>88.230.44.9</peerip></entry></result></response>`))
		case strings.Contains(cmd, "<vpn><tunnel>"):
			w.Write([]byte(`<response status="success"><result><entry><name>Siaflex_Ant:p1</name><gw>GW_Siaflex</gw><inner-if>tunnel.2</inner-if></entry></result></response>`))
		case strings.Contains(cmd, "<vpn><flow>"):
			w.Write([]byte(fakeFlow))
		case strings.Contains(cmd, "<routing>"):
			w.Write([]byte(`<response status="success"><result><entry><destination>192.168.50.0/24</destination><interface>tunnel.2</interface><flags>A S</flags></entry></result></response>`))
		default:
			w.Write([]byte(`<response status="success"><result/></response>`))
		}
	}))
	defer ts.Close()
	p := NewPAN(FW{Host: strings.TrimPrefix(ts.URL, "https://")}, "KEY")
	p.hc = ts.Client()
	tun, _, _, _ := p.VPNData("PA-540")
	if len(tun) != 1 || tun[0].Name != "Siaflex_Ant" || tun[0].State != "up" || tun[0].Peer != "88.230.44.9" || fmt.Sprint(tun[0].Remote) != "[192.168.50.0/24]" {
		t.Fatalf("yedek yol: %+v", tun)
	}
}

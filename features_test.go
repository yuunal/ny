package main

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agenv/internal/proto"
)

func setupAdmin(t *testing.T) (*Server, *App, *cl, func()) {
	srv, app, ts := newTestServer(t)
	c := newClient(t, ts.URL)
	if code, _ := c.do("POST", "/api/setup", map[string]string{"username": "admin", "password": "Sifre12345"}, true); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	return srv, app, c, ts.Close
}

func TestAlertsAndBulk(t *testing.T) {
	_, app, c, done := setupAdmin(t)
	defer done()
	now := nowISO()
	app.st.mu.Lock()
	app.st.D.Settings.Software.Banned = []string{"AnyDesk"}
	app.st.D.Devices["d1"] = &Device{ID: "d1", IP: "10.0.0.5", MAC: "aa:aa:aa:aa:aa:01", Online: true, Ports: []int{23, 445}, FirstSeen: now, LastSeen: now}
	app.st.D.Devices["d2"] = &Device{ID: "d2", IP: "10.0.0.5", MAC: "aa:aa:aa:aa:aa:02", Online: true, FirstSeen: now, LastSeen: now}
	app.st.mu.Unlock()
	app.ag.mu.Lock()
	app.ag.Agents["a1"] = &AgentRec{ID: "a1", Inv: proto.Inventory{Hostname: "PC1"}, LastSeen: time.Now().AddDate(0, 0, -10).Format("2006-01-02T15:04:05"),
		Software: []proto.SW{{Key: "64:x", Name: "AnyDesk 7.0", Version: "7.0"}}}
	app.ag.mu.Unlock()
	app.evalAlerts()
	_, r := c.do("GET", "/api/alerts", nil, false)
	kinds := map[string]bool{}
	for _, x := range r["alerts"].([]any) {
		kinds[x.(map[string]any)["kind"].(string)] = true
	}
	for _, k := range []string{"risky_port", "ip_conflict", "agent_offline", "banned_sw"} {
		if !kinds[k] {
			t.Errorf("%s uyarısı yok: %v", k, kinds)
		}
	}
	// okundu → açık sayısı düşer; koşul sürerken yeniden açılmaz
	c.do("POST", "/api/alerts/ack", map[string]any{"all": true}, true)
	app.evalAlerts()
	if s := app.alertSummary(5); s["open"].(int) != 0 {
		t.Errorf("okundu işaretlenen uyarılar yeniden açıldı: %v", s["open"])
	}
	// koşul kalkınca çözüldü
	app.st.mu.Lock()
	app.st.D.Devices["d2"].Online = false
	app.st.mu.Unlock()
	app.evalAlerts()
	if a := app.al.Alerts["ipconf:10.0.0.5"]; a == nil || a.Status != "resolved" {
		t.Errorf("çakışma çözülmedi: %+v", a)
	}
	// toplu düzenleme ve onay
	if code, _ := c.do("PUT", "/api/devices/bulk", map[string]any{"ids": []string{"d1", "d2"}, "owner": "BT", "approved": true}, true); code != 200 {
		t.Fatalf("bulk: %d", code)
	}
	if app.st.D.Devices["d1"].Owner != "BT" || !app.st.D.Devices["d2"].Approved {
		t.Error("toplu düzenleme uygulanmadı")
	}
	// viewer yazamaz
	if code, _ := c.do("POST", "/api/users", map[string]string{"name": "izle", "password": "Parola12345", "role": "viewer"}, true); code != 200 {
		t.Fatal("kullanıcı eklenemedi")
	}
	v := newClient(t, c.url)
	v.do("POST", "/login", map[string]string{"username": "izle", "password": "Parola12345"}, true)
	if code, _ := v.do("PUT", "/api/devices/bulk", map[string]any{"ids": []string{"d1"}, "owner": "x"}, true); code != 403 {
		t.Errorf("viewer toplu düzenleyebildi: %d", code)
	}
	if code, _ := v.do("GET", "/api/backup", nil, false); code != 403 {
		t.Errorf("viewer yedek alabildi: %d", code)
	}
}

func TestTrafficAppsAndDeny(t *testing.T) {
	_, app, c, done := setupAdmin(t)
	defer done()
	end := time.Now().Add(-time.Minute).Format("2006/01/02 15:04:05")
	app.ingest("fw", []map[string]string{
		{"receive_time": end, "seqno": "1", "src": "192.168.1.10", "dst": "8.8.8.8", "bytes_sent": "100", "bytes_received": "900", "app": "ssl", "action": "allow"},
		{"receive_time": end, "seqno": "2", "src": "192.168.1.10", "dst": "8.8.4.4", "bytes_sent": "50", "bytes_received": "50", "app": "dns", "action": "allow"},
		{"receive_time": end, "seqno": "3", "src": "1.2.3.4", "dst": "192.168.1.10", "bytes": "0", "app": "incomplete", "action": "deny"},
	})
	_, _ = c.do("GET", "/api/traffic/apps?days=1", nil, false)
	req, _ := http.NewRequest("GET", c.url+"/api/traffic/apps?days=1&ip=192.168.1.10", nil)
	resp, err := c.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), `"k":"ssl"`) || !strings.Contains(string(b), `"k":"dns"`) || strings.Contains(string(b), "incomplete") {
		t.Errorf("uygulama kırılımı yanlış: %s", b)
	}
	day := time.Now().Format("2006-01-02")
	if app.tr.Deny[day+"|*"] != 1 || app.tr.Deny[day+"|192.168.1.10"] != 1 {
		t.Errorf("engellenen sayımı yanlış: %v", app.tr.Deny)
	}
	if n := app.tr.perIP(5)["192.168.1.10"].Sess; n != 2 {
		t.Errorf("engellenen oturum oturum sayısına karıştı: %d", n)
	}
}

func TestTOTPLoginAndBackup(t *testing.T) {
	_, _, c, done := setupAdmin(t)
	defer done()
	_, r := c.do("POST", "/api/2fa/setup", nil, true)
	sec, _ := b32.DecodeString(r["secret"].(string))
	step := time.Now().Unix() / 30
	if code, _ := c.do("POST", "/api/2fa/enable", map[string]string{"code": "000000"}, true); code != 400 {
		t.Fatalf("yanlış kodla açıldı: %d", code)
	}
	if code, _ := c.do("POST", "/api/2fa/enable", map[string]string{"code": totpAt(sec, step)}, true); code != 200 {
		t.Fatalf("2FA açılamadı: %d", code)
	}
	n := newClient(t, c.url)
	// parola doğru, kod yok → oturum açılmaz
	if _, r := n.do("POST", "/login", map[string]string{"username": "admin", "password": "Sifre12345"}, true); r["need_code"] != true {
		t.Fatalf("kod istenmedi: %v", r)
	}
	if code, _ := n.do("GET", "/api/state", nil, false); code != 401 {
		t.Fatalf("kodsuz oturum açıldı: %d", code)
	}
	if code, _ := n.do("POST", "/login", map[string]string{"username": "admin", "password": "Sifre12345", "code": "123456"}, true); code != 401 {
		t.Fatalf("yanlış kod kabul edildi: %d", code)
	}
	good := totpAt(sec, step+1) // sonraki adım: pencere içinde ve kullanılmış adımdan büyük
	if code, _ := n.do("POST", "/login", map[string]string{"username": "admin", "password": "Sifre12345", "code": good}, true); code != 200 {
		t.Fatalf("doğru kod reddedildi: %d", code)
	}
	// aynı kod tekrar kullanılamaz
	m := newClient(t, c.url)
	if code, _ := m.do("POST", "/login", map[string]string{"username": "admin", "password": "Sifre12345", "code": good}, true); code != 401 {
		t.Fatalf("kod tekrar kullanıldı: %d", code)
	}
	// yedek zip
	req, _ := http.NewRequest("GET", c.url+"/api/backup", nil)
	resp, err := n.c.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("yedek: %v %v", err, resp)
	}
	zb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	zr, err := zip.NewReader(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	if !names["store.json"] || !names["secret.key"] {
		t.Errorf("yedekte dosyalar eksik: %v", names)
	}
}

func TestTOTPVector(t *testing.T) {
	// RFC 6238 SHA1 test vektörü: gizli "12345678901234567890", T=59 → 94287082 (8 hane); 6 hane son altı: 287082
	if got := totpAt([]byte("12345678901234567890"), 59/30); got != "287082" {
		t.Errorf("TOTP vektörü yanlış: %s", got)
	}
}

func TestWebhookNotify(t *testing.T) {
	var got string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	}))
	defer hs.Close()
	_, app, _, done := setupAdmin(t)
	defer done()
	app.st.mu.Lock()
	app.st.D.Settings.Alerts.Webhook = hs.URL
	app.st.mu.Unlock()
	if err := app.sendNotify("konu", "gövde"); err != nil || !strings.Contains(got, "gövde") {
		t.Fatalf("webhook gitmedi: %v %q", err, got)
	}
	if err := sendWebhook("ftp://x", "a"); err == nil {
		t.Error("ftp webhook kabul edildi")
	}
}

func TestTrafficOldFormatLoads(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(`{"2026-12-25 10:00|10.0.0.1":{"i":5,"o":6,"s":1}}`), 0o600)
	tr := NewTraffic(dir)
	if tr.B["2026-12-25 10:00|10.0.0.1"] == nil || tr.B["2026-12-25 10:00|10.0.0.1"].In != 5 {
		t.Fatalf("eski traffic.json okunamadı: %v", tr.B)
	}
	tr.dirty = true
	tr.Apps["2026-12-25|10.0.0.1|ssl"] = &TB{In: 1}
	tr.persist()
	tr2 := NewTraffic(dir)
	if tr2.B["2026-12-25 10:00|10.0.0.1"] == nil || tr2.Apps["2026-12-25|10.0.0.1|ssl"] == nil {
		t.Fatal("yeni biçim geri okunamadı")
	}
}

func TestVersionAndADHelpers(t *testing.T) {
	for _, c := range []struct {
		a, b string
		w    bool
	}{{"1.4.0", "1.3.1", true}, {"1.3.1", "1.3.1", false}, {"1.3.0", "1.3.1", false}, {"v2.0", "1.9.9", true}, {"1.10.0", "1.9.0", true}} {
		if verNewer(c.a, c.b) != c.w {
			t.Errorf("verNewer(%s,%s)", c.a, c.b)
		}
	}
	if samOf(`FIRMA\ali.veli`) != "ali.veli" || samOf("ali.veli@firma.local") != "ali.veli" || samOf("  ali ") != "ali" {
		t.Error("samOf")
	}
	if got := winTime("133500000000000000"); got == "" || got[:2] != "20" {
		t.Errorf("winTime: %q", got)
	}
	if winTime("0") != "" {
		t.Error("winTime 0")
	}
	if ouOf("CN=PC1,OU=Muhasebe,OU=Bilgisayarlar,DC=firma,DC=local") != "Bilgisayarlar/Muhasebe" {
		t.Errorf("ouOf: %q", ouOf("CN=PC1,OU=Muhasebe,OU=Bilgisayarlar,DC=firma,DC=local"))
	}
}

func TestUpdateCheck(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"version":"9.9.9","url":"https://x/y.exe","sha256":"`+strings.Repeat("a", 64)+`","notes":"yeni"}`)
	}))
	defer hs.Close()
	_, _, c, done := setupAdmin(t)
	defer done()
	if code, _ := c.do("PUT", "/api/update", map[string]string{"url": "ftp://x"}, true); code != 400 {
		t.Errorf("ftp adresi kabul edildi: %d", code)
	}
	c.do("PUT", "/api/update", map[string]string{"url": hs.URL}, true)
	_, r := c.do("POST", "/api/update/check", nil, true)
	if r["ok"] != true || r["newer"] != true || r["latest"] != "9.9.9" {
		t.Errorf("güncelleme denetimi: %v", r)
	}
	if code, _ := c.do("POST", "/api/update/apply", nil, true); code != 400 {
		t.Errorf("Linux'ta otomatik kurulum reddedilmeli: %d", code)
	}
}

func TestADLoginDisabledByDefault(t *testing.T) {
	_, app, c, done := setupAdmin(t)
	defer done()
	n := newClient(t, c.url)
	if code, _ := n.do("POST", "/login", map[string]string{"username": "ali", "password": "x"}, true); code != 401 {
		t.Errorf("AD kapalıyken bilinmeyen kullanıcı: %d", code)
	}
	if app.st.findUser("ali") != nil {
		t.Error("kullanıcı oluşturuldu")
	}
	// yerel admin hesabı AD ile ele geçirilemez
	if app.st.mu.Lock(); true {
		app.st.mu.Unlock()
	}
	if (&Server{app: app}).upsertADUser("admin", "admin") != "" {
		t.Error("yerel hesap AD tarafından ele geçirilebiliyor")
	}
}

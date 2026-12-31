package main

import (
	"strings"
	"testing"
	"time"

	"agenv/internal/proto"
)

func lt(day string, hm string) int64 {
	t, err := time.ParseInLocation("2006-01-02 15:04", day+" "+hm, time.Local)
	if err != nil {
		panic(err)
	}
	return t.Unix()
}

func rfc(u int64) string { return time.Unix(u, 0).UTC().Format(time.RFC3339) }

func TestSessDeriveAndDays(t *testing.T) {
	ss := NewSessStore(t.TempDir())
	// Sabit bir "şimdi" kullanılır (gerçek saate bağlı değil): test, günün hangi saatinde
	// çalıştırılırsa çalıştırılsın (ör. gece yarısından hemen sonra) aynı sonucu vermeli —
	// d3'ün sabah 08:10 açılışından "şimdi"ye kadar her zaman 1-2 gün arası süre geçmiş olsun.
	now := time.Date(2026, 6, 15, 18, 0, 0, 0, time.Local)
	// 3 gün önce... sabit tarihler: dün ve evvelsi gün
	d1 := now.AddDate(0, 0, -3).Format("2006-01-02")
	d2 := now.AddDate(0, 0, -2).Format("2006-01-02")
	d3 := now.AddDate(0, 0, -1).Format("2006-01-02")
	ev := []proto.SessEvent{
		{T: rfc(lt(d1, "08:00")), K: "boot"},
		{T: rfc(lt(d1, "08:03")), K: "logon", U: `L\ayse`, ID: "0x10", LT: 2},
		{T: rfc(lt(d1, "17:30")), K: "logoff", U: `L\ayse`, ID: "0x10"},
		{T: rfc(lt(d1, "17:30") + 1), K: "logoff", U: `L\ayse`, ID: "0x10"}, // 4647+4634 çifti
		{T: rfc(lt(d1, "17:30") + 30), K: "reason", X: "restart · explorer.exe · L\\ayse"},
		{T: rfc(lt(d1, "17:31")), K: "shutdown"},
		// d2: kapanış kaydı yok, ertesi sabah kritik olay
		{T: rfc(lt(d2, "07:50")), K: "boot"},
		{T: rfc(lt(d2, "07:55")), K: "logon", U: `L\ayse`, ID: "0x10", LT: 2}, // aynı LogonId yeniden kullanıldı
		{T: rfc(lt(d2, "21:10")), K: "logon", U: `L\uzak`, ID: "0x20", LT: 10, IP: "10.1.1.9"},
		{T: rfc(lt(d3, "08:10")), K: "boot"},
		{T: rfc(lt(d3, "08:10") + 15), K: "crash", X: "41"},
		{T: rfc(lt(d3, "08:20")), K: "logon", U: `L\ayse`, ID: "0x11", LT: 2},
	}
	// check-in görülmeleri: d2 için son görülme 22:00
	ss.Ingest("a1", proto.Inventory{Hostname: "PC1", BootTime: "2026-01-01T00:00:00"}, ev, now)
	ss.Ingest("a1", proto.Inventory{Hostname: "PC1"}, ev, now) // yinelenen olaylar eklenmemeli
	ss.mu.Lock()
	delete(ss.Hosts["a1"].Pres, now.Format("2006-01-02"))
	ss.Hosts["a1"].Last = now.Add(-100 * time.Hour).Unix()
	ss.Hosts["a1"].Pres[d2] = [2]int64{lt(d2, "07:51"), lt(d2, "22:00")}
	n := len(ss.Hosts["a1"].Events)
	ss.mu.Unlock()
	if n != len(ev) {
		t.Fatalf("olay sayısı %d, beklenen %d (yineleme?)", n, len(ev))
	}
	// şu an: çevrimdışı (Last 100 saat önce)
	rows := ss.dayRows(d1, d3, now)
	by := map[string]DayRow{}
	for _, r := range rows {
		by[r.Day] = r
	}
	r1 := by[d1]
	if !strings.HasSuffix(r1.FirstBoot, "08:00:00") || !strings.HasSuffix(r1.FirstLogon, "08:03:00") || !strings.HasSuffix(r1.LastLogoff, "17:30:00") || !strings.HasSuffix(r1.LastShutdown, "17:31:00") {
		t.Fatalf("d1 %+v", r1)
	}
	if r1.UpSec != 9*3600+31*60 || r1.Sessions != 1 || r1.Src != "olay" || !strings.Contains(r1.Note, "yeniden başlatıldı") {
		t.Fatalf("d1 süre/oturum/not %+v", r1)
	}
	r2 := by[d2]
	if !strings.Contains(r2.Note, "RDP 10.1.1.9") || !strings.Contains(r2.Note, "mesai dışı") || !strings.Contains(r2.Note, "beklenmeyen kapanış") {
		t.Fatalf("d2 notlar %q", r2.Note)
	}
	if r2.Users != `L\ayse, L\uzak` || r2.Sessions != 2 {
		t.Fatalf("d2 kullanıcı %+v", r2)
	}
	// d2 kapanışı: son görülme (22:00) ile tahmin edilir
	if !strings.HasSuffix(r2.LastShutdown, "22:00:00") {
		t.Fatalf("d2 tahmini kapanış %q", r2.LastShutdown)
	}
	if !r2.LogoffEst || !strings.HasSuffix(r2.LastLogoff, "22:00:00") {
		t.Fatalf("d2 tahmini logoff %+v", r2)
	}
	// d3 (çevrimdışı, tahmini): boot 08:10, son olay 08:20
	r3 := by[d3]
	if !strings.HasSuffix(r3.FirstBoot, "08:10:00") {
		t.Fatalf("d3 %+v", r3)
	}

	// bilgisayar durumu
	hr := ss.hostRows(now)
	if len(hr) != 1 || hr[0].Online || hr[0].Crash30 != 1 || hr[0].OffDays < 0 {
		t.Fatalf("host %+v", hr)
	}
	// çevrimiçi iken açık gün sayısı
	ss.mu.Lock()
	ss.Hosts["a1"].Last = now.Unix()
	ss.Hosts["a1"].Kernel = now.AddDate(0, 0, -40).Unix()
	ss.mu.Unlock()
	hr = ss.hostRows(now)
	if !hr[0].Online || hr[0].UpDays < 1.0 || hr[0].UpDays > 2.0 || hr[0].KernelDays < 39.9 || hr[0].KernelDays > 40.1 {
		t.Fatalf("online host %+v", hr[0])
	}
	// uyarı: kapalıyken yok, eşikte var
	if len(ss.uptimeAlerts(now)) != 0 {
		t.Fatal("eşik 0 iken uyarı olmamalı")
	}
	ss.mu.Lock()
	ss.Cfg.UptimeAlertDays = 30
	ss.mu.Unlock()
	if al := ss.uptimeAlerts(now); len(al) != 1 || al[0].Host != "PC1" {
		t.Fatalf("uyarı %+v", al)
	}
}

func TestSessPresenceOnlyAndPersist(t *testing.T) {
	dir := t.TempDir()
	ss := NewSessStore(dir)
	now := time.Now()
	ss.Ingest("old", proto.Inventory{Hostname: "ESKI"}, nil, now.Add(-2*time.Hour))
	ss.Ingest("old", proto.Inventory{Hostname: "ESKI"}, nil, now.Add(-30*time.Minute))
	rows := ss.dayRows(now.AddDate(0, 0, -1).Format("2006-01-02"), now.Format("2006-01-02"), now)
	if len(rows) == 0 || rows[0].Src != "check-in" || rows[0].FirstSeen == "" {
		t.Fatalf("yalnızca check-in %+v", rows)
	}
	// ajanda olay yoksa açılış ve logon boş, açık süre check-in aralığından
	if rows[0].FirstBoot != "" || rows[0].UpSec <= 0 {
		t.Fatalf("%+v", rows[0])
	}
	ss.persist(true)
	ss2 := NewSessStore(dir)
	if len(ss2.Hosts) != 1 || ss2.Hosts["old"].Name != "ESKI" {
		t.Fatalf("kalıcılık %+v", ss2.Hosts)
	}
	// kapalıyken ajana -1 döner
	ss.mu.Lock()
	ss.Cfg.Enabled = false
	ss.mu.Unlock()
	if ss.sessDaysFor() != -1 {
		t.Fatal("kapalıyken -1 beklenir")
	}
	ss.Ingest("x", proto.Inventory{Hostname: "X"}, nil, now)
	if _, ok := ss.Hosts["x"]; ok {
		t.Fatal("kapalıyken kayıt tutulmamalı")
	}
}

func TestCleanUSB(t *testing.T) {
	u := cleanUSB(&proto.USBInfo{State: "x", Hist: -4, Dev: make([]proto.USBDev, 20)})
	if u.State != "acik" || u.Hist != 0 || len(u.Dev) != 8 {
		t.Fatalf("%+v", u)
	}
	if cleanUSB(&proto.USBInfo{State: "kapali"}).State != "kapali" {
		t.Fatal("kapali korunmalı")
	}
}

func TestCleanSec(t *testing.T) {
	s := cleanSec(&proto.SecInfo{Prods: []proto.SecProd{{Name: "X", Kind: "garip", Upd: 9}}})
	if len(s.Prods) != 1 || s.Prods[0].Kind != "service" || s.Prods[0].Upd != -1 {
		t.Fatalf("%+v", s)
	}
	if len(cleanSec(&proto.SecInfo{Prods: make([]proto.SecProd, 40)}).Prods) != 16 {
		t.Fatal("ürün sayısı sınırlanmalı")
	}
}

package main

import (
	"agenv/internal/proto"
	"strings"
	"testing"
	"time"
)

func TestValidateCommand(t *testing.T) {
	h := strings.Repeat("a", 64)
	ok := []struct {
		typ string
		p   map[string]string
	}{
		{"refresh", nil},
		{"uninstall", map[string]string{"key": "64:{11111111-2222-3333-4444-555555555555}"}},
		{"install", map[string]string{"url": "https://x.example/a.msi", "sha256": h, "kind": "msi"}},
		{"install", map[string]string{"url": `\\srv\share\a.exe`, "sha256": h, "kind": "exe", "args": "/S"}},
		{"scan", map[string]string{"cidr": "192.168.30.0/24", "ports": "445,3389"}},
	}
	for _, c := range ok {
		if msg, good := validateCommand(c.typ, c.p); !good {
			t.Errorf("%s kabul edilmeliydi: %s", c.typ, msg)
		}
	}
	bad := []struct {
		typ string
		p   map[string]string
	}{
		{"shell", map[string]string{"cmd": "calc"}},
		{"uninstall", map[string]string{"key": "64:x; calc"}},
		{"uninstall", map[string]string{"key": "64:x", "args": "& calc"}},
		{"uninstall", map[string]string{"key": "64:x", "args": "/S | del"}},
		{"install", map[string]string{"url": "http://x/a.msi", "kind": "msi"}},
		{"install", map[string]string{"url": "ftp://x/a.msi", "sha256": h, "kind": "msi"}},
		{"install", map[string]string{"url": "http://x/a.msi", "sha256": h, "kind": "bat"}},
		{"scan", map[string]string{"cidr": "10.0.0.0/16", "ports": "445"}},
		{"scan", map[string]string{"cidr": "10.0.0.0/24", "ports": "0"}},
	}
	for _, c := range bad {
		if _, good := validateCommand(c.typ, c.p); good {
			t.Errorf("%s %v reddedilmeliydi", c.typ, c.p)
		}
	}
}

func TestIngestSpreadsLongSessions(t *testing.T) {
	_, app, hs := newTestServer(t)
	defer hs.Close()
	end := time.Now().Add(-time.Minute)
	e := map[string]string{"receive_time": end.Format("2006/01/02 15:04:05"), "seqno": "9", "src": "192.168.30.10", "dst": "8.8.8.8",
		"bytes_sent": "1000000", "bytes_received": "2000000", "elapsed": "3600"}
	app.ingest("fw", []map[string]string{e})
	app.ingest("fw", []map[string]string{e}) // aynı kayıt iki kez sayılmamalı
	var in, out, peak int64
	for k, b := range app.tr.B {
		if !strings.HasSuffix(k, "|192.168.30.10") {
			continue
		}
		in += b.In
		out += b.Out
		if b.In+b.Out > peak {
			peak = b.In + b.Out
		}
	}
	if in != 2000000 || out != 1000000 {
		t.Fatalf("bayt toplamı korunmadı: in=%d out=%d", in, out)
	}
	if peak > 100000 {
		t.Fatalf("saatlik oturum tek dakikada toplandı: tepe=%d", peak)
	}
}

func TestAgentUpdateOffer(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "1.9.1"
	a := &AgentStore{}
	if agentSHA() == "" { // gömülü ajan dosyası yoksa (test ortamı) özeti taklit et
		agentSumOnce.Do(func() {})
		agentSum = strings.Repeat("a", 64)
	}
	if a.updateOffer("1.9.1", true) != nil {
		t.Fatal("aynı sürüme teklif olmamalı")
	}
	if o := a.updateOffer("1.9.0", true); o == nil || o.AllowHTTP {
		t.Fatalf("https'de teklif beklenir: %+v", o)
	}
	if a.updateOffer("1.9.0", false) != nil {
		t.Fatal("http'de varsayılan mod teklif vermemeli")
	}
	a.UpdateMode = "always"
	if o := a.updateOffer("1.8.0", false); o == nil || !o.AllowHTTP {
		t.Fatalf("always modunda http teklifi beklenir: %+v", o)
	}
	a.UpdateMode = "off"
	if a.updateOffer("1.0.0", true) != nil {
		t.Fatal("kapalıyken teklif olmamalı")
	}
	if a.updateOffer("1.10.0", true) != nil { // ajan sunucudan yeni: düşürme yok
		t.Fatal("daha yeni ajana teklif olmamalı")
	}
}

func TestNoteRemoved(t *testing.T) {
	ag := NewAgentStore(t.TempDir())
	mk := func(names ...string) []proto.SW {
		var o []proto.SW
		for _, n := range names {
			o = append(o, proto.SW{Name: n, Version: "1.0"})
		}
		return o
	}
	rec := &AgentRec{ID: "a1"}
	rec.Inv.Hostname = "PC1"
	rec.Software = mk("Chrome 120.0.1", "7-Zip 23.01", "AnyDesk", "TeamViewer 15", "Office", "VLC")
	ag.noteRemoved(rec, mk("Chrome 121.0.2", "7-Zip 24.02", "AnyDesk", "TeamViewer 15", "Office")) // VLC kalktı, sürüm yükseltmeleri sayılmaz
	if len(ag.SWLog) != 1 || ag.SWLog[0].Name != "VLC" || ag.SWLog[0].Host != "PC1" {
		t.Fatalf("%+v", ag.SWLog)
	}
	ag.noteRemoved(rec, mk("X")) // liste neredeyse boşaldı: okuma hatası sayılır
	ag.noteRemoved(rec, nil)
	if len(ag.SWLog) != 1 {
		t.Fatalf("şüpheli liste günlüğe yazılmamalı: %+v", ag.SWLog)
	}
	rec.Software = nil
	ag.noteRemoved(rec, mk("A", "B", "C", "D", "E"))
	if len(ag.SWLog) != 1 {
		t.Fatal("ilk taramada günlük olmamalı")
	}
}

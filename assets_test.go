package main

import (
	"os"
	"strings"
	"testing"
)

const userXLSX = "/mnt/user-data/uploads/f095bb1d-Kullan_mda_Envanter.xlsx"

func TestAssetImportRealFile(t *testing.T) {
	b, err := os.ReadFile(userXLSX)
	if err != nil {
		t.Skip("örnek dosya yok")
	}
	sh, err := readXLSX(b)
	if err != nil {
		t.Fatal(err)
	}
	st := NewAssetStore(t.TempDir())
	res := st.importBook(sh, "t", false)
	t.Logf("önizleme: %+v", res)
	if len(st.Assets) != 0 {
		t.Fatal("önizleme kayıt yazmamalı")
	}
	res = st.importBook(sh, "t", true)
	t.Logf("uygula: %+v", res)
	if res.Assets != 236 || res.Scrap < 20 || res.Salvage < 30 {
		t.Fatalf("beklenen 236 aktif, >=20 hurda, >=30 kurtarma: %+v", res)
	}
	again := st.importBook(sh, "t", true)
	if again.Assets != 0 || again.Scrap != 0 || again.Salvage != 0 || again.Skipped == 0 {
		t.Fatalf("ikinci içe aktarma yinelenmemeli: %+v", again)
	}
	var cost float64
	act, hur := 0, 0
	for _, a := range st.Assets {
		if a.State == "aktif" {
			act++
			cost += float64(a.Qty) * a.Unit
		} else if a.State == "hurda" {
			hur++
			if a.Scrap.Reason == "" {
				t.Fatal("hurda nedeni boş")
			}
		}
	}
	t.Logf("aktif %d hurda %d maliyet %.0f", act, hur, cost)
	if act != 236 || cost < 100000 {
		t.Fatalf("aktif %d maliyet %.0f", act, cost)
	}
}

func TestAssetLifecycle(t *testing.T) {
	st := NewAssetStore(t.TempDir())
	a := st.newAsset("ben", "elle")
	if _, err := st.update(a, map[string]string{"cat": "Bilgisayar", "type": "Laptop", "model": "HP ProBook", "mac_eth": "AA-BB-CC-DD-EE-FF", "unit": "800,5"}, "ben", ""); err != nil {
		t.Fatal(err)
	}
	if a.MacEth != "aa:bb:cc:dd:ee:ff" || a.Unit != 800.5 || a.Rev != 2 {
		t.Fatalf("%+v", a)
	}
	st.Assets[a.ID] = a
	if _, err := st.update(a, map[string]string{"mac_eth": "xyz"}, "ben", ""); err == nil {
		t.Fatal("geçersiz MAC kabul edildi")
	}
	if _, err := st.update(a, map[string]string{"qty": "-1"}, "ben", ""); err == nil {
		t.Fatal("negatif adet kabul edildi")
	}
	if ok, _ := st.update(a, map[string]string{"model": "HP ProBook"}, "ben", ""); ok {
		t.Fatal("değişmeyen alan revizyon üretmemeli")
	}
	// zimmet: kullanıcı atanır, geçmiş tutulur
	st.update(a, map[string]string{"user": "Ayşe Yılmaz"}, "ben", "Tutanak ZT-1")
	st.update(a, map[string]string{"user": "Mehmet Kaya"}, "ben", "")
	if len(a.Assigns) != 2 || a.Assigns[0].To == "" || a.Assigns[1].To != "" || a.Assigns[1].User != "Mehmet Kaya" {
		t.Fatalf("zimmet geçmişi %+v", a.Assigns)
	}
	last := a.Hist[len(a.Hist)-2]
	if len(last.Changes) != 1 || last.Changes[0].Old != "Ayşe Yılmaz" && last.Changes[0].New != "Ayşe Yılmaz" {
		t.Fatalf("revizyon %+v", a.Hist)
	}
	if d := st.nextDocNo("zimmet"); !strings.HasPrefix(d, "ZT-") || !strings.HasSuffix(d, "-0001") {
		t.Fatal(d)
	}
	st.Docs = append(st.Docs, &ZDoc{No: st.nextDocNo("zimmet"), Type: "zimmet", User: "Mehmet Kaya", Date: today(), Created: nowISO(), By: "ben", Items: st.docItems([]string{a.ID})})
	if d := st.nextDocNo("zimmet"); !strings.HasSuffix(d, "-0002") {
		t.Fatal(d)
	}
	html := renderDoc(st.Docs[0], st.Cfg, "")
	for _, w := range []string{"ZİMMET FORMU", "Mehmet Kaya", "HP ProBook", "TESLİM ALAN", "aa:bb:cc:dd:ee:ff"} {
		if !strings.Contains(html, w) {
			t.Fatalf("tutanakta %q yok", w)
		}
	}
	// HTML kaçışı
	a.Model = "<script>alert(1)</script>"
	st.Docs[0].Items = st.docItems([]string{a.ID})
	if strings.Contains(renderDoc(st.Docs[0], st.Cfg, ""), "<script>alert") {
		t.Fatal("tutanakta HTML kaçışı yok")
	}
	// kalıcılık
	st.save()
	if s2 := NewAssetStore(strings.TrimSuffix(st.path, "/assets.json")); len(s2.Assets) != 1 || len(s2.Docs) != 1 || s2.Seq != 1 {
		t.Fatalf("kalıcılık %d %d %d", len(s2.Assets), len(s2.Docs), s2.Seq)
	}
}

func TestAssetMatchAndFill(t *testing.T) {
	as := &Asset{Host: "pc-muh1", Model: "", CPU: "i5"}
	ds := []Disc{{Key: "a:1", Kind: "ajan", Host: "PC-MUH1", IP: "10.0.0.5", MAC: "aa:bb:cc:00:00:01", Serial: "S123", Model: "Dell OptiPlex 7090", CPU: "i7-11700", RAM: "16 GB", Disk: "512 GB", OS: "Windows 11 Pro"}}
	d := matchDisc(as, ds)
	if d == nil {
		t.Fatal("ana bilgisayar adıyla eşleşmedi")
	}
	ch := fillFromDisc(as, d)
	if ch["model"] != "Dell OptiPlex 7090" || ch["ram"] != "16 GB" || ch["serial"] != "S123" {
		t.Fatalf("%v", ch)
	}
	if _, ok := ch["cpu"]; ok {
		t.Fatal("dolu alan ezilmemeli")
	}
}

func TestAssetTemplateAndForms(t *testing.T) {
	sh, err := readXLSX(assetTemplate)
	if err != nil {
		t.Fatal(err)
	}
	st := NewAssetStore(t.TempDir())
	res := st.importBook(sh, "t", true)
	if res.Assets != 0 || res.Scrap != 0 || res.Salvage != 0 || len(res.Warn) != 0 {
		t.Fatalf("boş şablon kayıt üretmemeli: %+v", res)
	}
	if len(res.Sheets) != 3 {
		t.Fatalf("şablon sayfaları tanınmadı: %v", res.Sheets)
	}
	d := &ZDoc{No: "ZT-2026-0001", Type: "zimmet", User: "Meral", Dept: "Yönetim", Date: "2026-06-02", By: "x", Created: nowISO(), Items: []ZItem{{Tag: "ENV-1", Type: "Telefon", Model: "iPhone 6S", Serial: "C39RM2UDGRWM", Qty: 1}}}
	h := renderDoc(d, st.Cfg, "")
	for _, w := range range2("ZİMMET FORMU", "04-05-F-01", "KULLANICI ADI SOYADI", "SERİ NUMARASI, PLAKASI", "C39RM2UDGRWM", "zimmete alınmıştır", "TESLİM EDEN", "data:image/png;base64,") {
		if !strings.Contains(h, w) {
			t.Fatalf("formda %q yok", w)
		}
	}
	d.Type = "hurda"
	if h := renderDoc(d, st.Cfg, ""); !strings.Contains(h, "HURDAYA AYIRMA FORMU") || !strings.Contains(h, "04-05-F-03") {
		t.Fatal("hurda formu")
	}
}

func range2(s ...string) []string { return s }

package main

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"
)

const printCSS = `*{box-sizing:border-box}body{font:13px/1.5 "Segoe UI",Arial,sans-serif;color:#111;margin:0;background:#eee}
.page{width:210mm;min-height:297mm;margin:12px auto;background:#fff;padding:16mm 15mm;box-shadow:0 1px 8px #0003}
h1{font-size:19px;text-align:center;margin:4px 0 2px;letter-spacing:.5px}.co{text-align:center;font-weight:700;font-size:15px}
.sub{text-align:center;color:#555;margin-bottom:14px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #444;padding:4px 6px;vertical-align:top;text-align:left}
th{background:#eee;font-weight:600}.meta td{border:none;padding:2px 6px}.meta td:first-child{width:34mm;font-weight:600}
ol{margin:6px 0 6px 18px;padding:0}li{margin:2px 0}.sig{margin-top:26px}.sig td{border:none;width:50%;padding:4px 10px;text-align:center}
.sig .line{border-top:1px solid #000;margin-top:48px;padding-top:3px}.foot{margin-top:14px;color:#555;font-size:11px;border-top:1px solid #ccc;padding-top:6px}
.bar{position:sticky;top:0;background:#222;color:#fff;padding:8px 14px;display:flex;gap:10px;align-items:center}.bar button{padding:6px 14px;font:inherit;cursor:pointer}
.chk{width:7mm;text-align:center;font-size:15px}.p1{background:#fde2e2}.p2{background:#fff1d6}.p3{background:#e6f0ff}
@media print{body{background:#fff}.page{margin:0;box-shadow:none;width:auto;min-height:0;padding:0}.bar{display:none}@page{size:A4;margin:14mm}}`

func e(s string) string { return html.EscapeString(s) }

func trDate(iso string) string {
	if t, err := time.Parse("2006-01-02", iso); err == nil {
		return t.Format("02.01.2006")
	}
	return iso
}

func pageHTML(title, body string) string {
	return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>` + e(title) + `</title><style>` + printCSS + `</style></head><body>
<div class="bar"><button onclick="window.print()">Yazdır / PDF olarak kaydet</button><span>Tarayıcının yazdırma penceresinde "PDF olarak kaydet" seçerek dosya alabilirsiniz.</span></div>
<div class="page">` + body + `</div></body></html>`
}

//go:embed docs_logo.png
var defLogo []byte

const formCSS = `.hd{width:100%;border-collapse:collapse}.hd td{border:1px solid #000;padding:3px 6px;vertical-align:middle}.hd td[style*="padding:0"]{border:0;padding:0}
.logo{width:34%;text-align:center}.logo img{max-width:100%;max-height:22mm}.ttl{text-align:center;font-weight:700;font-size:15px}
.mt{margin:-1px}.mt td{border:1px solid #000;padding:2px 6px;font-size:12px}.mt td:first-child{font-weight:700;width:46%}.mt td:last-child{text-align:center}
.fm{width:100%;border-collapse:collapse;margin-top:10px}.fm td,.fm th{border:1px solid #000;padding:5px 7px;font-size:12.5px;vertical-align:middle}
.fm .l{font-weight:700;font-size:11px;background:#fff;width:20%}.fm th{background:#e9e9e9;text-align:left;font-size:11px}
.fm .n{text-align:center;width:9%}.sp{height:7px;background:#e9e9e9;border:1px solid #000}.tx{padding:7px}
.sg td{height:auto;line-height:2.2}.sg .h{font-weight:700;background:#fff}`

func renderDoc(d *ZDoc, c AssetCfg, code string) string {
	c.fillForms()
	fm := c.Forms[d.Type]
	logo := c.Logo
	if logo == "" {
		logo = "data:image/png;base64," + base64.StdEncoding.EncodeToString(defLogo)
	}
	title := map[string]string{"zimmet": "ZİMMET FORMU", "iade": "İADE FORMU", "hurda": "HURDAYA AYIRMA FORMU"}[d.Type]
	var b strings.Builder
	fmt.Fprintf(&b, `<style>%s</style><table class="hd"><tr><td class="logo" rowspan="1"><img src="%s" alt="%s"></td><td class="ttl">%s</td><td style="padding:0;width:34%%"><table class="mt" style="width:100%%;border-collapse:collapse">
<tr><td>Doküman No</td><td>%s</td></tr><tr><td>Yayın Tarihi</td><td>%s</td></tr><tr><td>Revizyon No</td><td>%s</td></tr><tr><td>Revizyon Tarihi</td><td>%s</td></tr><tr><td>Sayfa No</td><td>1 / 1</td></tr></table></td></tr></table>`,
		formCSS, logo, e(c.Company), title, e(fm.No), e(fm.Pub), e(fm.RevNo), e(fm.RevDate))
	who, whoLbl := d.User, "KULLANICI ADI SOYADI"
	switch d.Type {
	case "iade":
		whoLbl = "İADE EDEN ADI SOYADI"
	case "hurda":
		who, whoLbl = d.Reason, "HURDA NEDENİ"
	}
	dept := d.Dept
	if d.Type == "hurda" {
		dept = c.Dept
	}
	noLbl := map[string]string{"zimmet": "ZİMMET NO", "iade": "İADE NO", "hurda": "HURDA NO"}[d.Type]
	fmt.Fprintf(&b, `<table class="fm"><tr><td class="l">%s</td><td>%s</td><td class="l">%s</td><td>%s</td></tr><tr><td class="l">DEPARTMANI / BİRİMİ</td><td>%s</td><td class="l">TARİH</td><td>%s</td></tr><tr><td colspan="4" class="sp"></td></tr></table>`,
		whoLbl, e(who), noLbl, e(d.No), e(dept), e(trDate(d.Date)))
	b.WriteString(`<table class="fm" style="margin-top:0"><tr><th class="n">S.NO</th><th>CİNSİ, MODELİ, MARKASI</th><th style="width:34%">SERİ NUMARASI, PLAKASI</th></tr>`)
	rows := len(d.Items)
	for i := 0; i < rows || i < 5; i++ {
		if i < rows {
			it := d.Items[i]
			desc := strings.TrimSpace(firstNonEmpty(it.Type, it.Cat) + " " + it.Model)
			if it.Qty > 1 {
				desc += fmt.Sprintf(" (%d adet)", it.Qty)
			}
			if it.Tag != "" {
				desc += " · " + it.Tag
			}
			fmt.Fprintf(&b, `<tr><td class="n">%d</td><td>%s</td><td>%s</td></tr>`, i+1, e(desc), e(firstNonEmpty(it.Serial, it.MAC)))
		} else {
			b.WriteString(`<tr><td class="n">&nbsp;</td><td></td><td></td></tr>`)
		}
	}
	text := map[string]string{
		"zimmet": "Yukarıda cinsi, özellikleri belirtilen Demirbaş malzeme sağlam olarak teslim edilerek zimmete alınmıştır. Kullanıcı kendi kusuru sonucunda doğacak zararları tazmin etmeyi kabul eder.",
		"iade":   "Yukarıda cinsi, özellikleri belirtilen Demirbaş malzeme zimmetten düşülmek üzere teslim alınmıştır.",
		"hurda":  "Yukarıda cinsi, özellikleri belirtilen Demirbaş malzeme kullanım dışı kalması nedeniyle hurdaya ayrılmıştır.",
	}[d.Type]
	if d.Note != "" {
		text += " Not: " + d.Note
	}
	fmt.Fprintf(&b, `<tr><td colspan="3" class="tx">%s</td></tr></table>`, e(text))
	l1, l2 := "TESLİM EDEN", "TESLİM ALAN"
	n1, t1, n2, t2 := c.Resp, c.Title, d.User, ""
	switch d.Type {
	case "iade":
		n1, t1, n2, t2 = d.User, "", c.Resp, c.Title
	case "hurda":
		l1, l2 = "HAZIRLAYAN", "ONAYLAYAN"
		n1, t1, n2, t2 = c.Resp, c.Title, "", ""
	}
	fmt.Fprintf(&b, `<table class="fm sg" style="margin-top:0"><tr><td class="h" style="width:50%%">%s</td><td class="h">%s</td></tr>
<tr><td>Adı Soyadı : %s<br>Ünvanı : %s<br>İmzası :</td><td>Adı Soyadı : %s<br>Ünvanı : %s<br>İmzası :</td></tr></table>`, l1, l2, e(n1), e(t1), e(n2), e(t2))
	if code != "" {
		fmt.Fprintf(&b, `<table class="fm" style="margin-top:8px"><tr><td style="width:22mm;text-align:center;vertical-align:middle"><img src="/api/assets/doc/%s/qr.png" style="width:20mm;height:20mm"></td><td style="font-size:10px;line-height:1.5">Bu belgenin oluşturulduğundan beri değiştirilmediğini doğrulamak için QR kodu okutun, veya sunucudaki "/d/%s" doğrulama sayfasına gidip aşağıdaki kodu girin.<br><b style="font-size:13px;letter-spacing:1px">%s</b></td></tr></table>`, e(d.No), e(d.No), e(code))
	}
	if c.Footer != "" {
		fmt.Fprintf(&b, `<div class="foot">%s</div>`, e(c.Footer))
	}
	return pageHTML(d.No+" "+title, b.String())
}

func (s *Server) assetDocPrint(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.as
	st.mu.Lock()
	var doc *ZDoc
	for _, d := range st.Docs {
		if d.No == r.PathValue("no") {
			doc = d
		}
	}
	cfg := st.Cfg
	st.mu.Unlock()
	if doc == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(renderDoc(doc, cfg, docSig(s.app.st.key, doc))))
}

func (s *Server) salvPrint(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.as
	st.mu.Lock()
	items := append([]*SItem{}, st.Salv...)
	cfg := st.Cfg
	st.mu.Unlock()
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Pri != items[j].Pri {
			return items[i].Pri < items[j].Pri
		}
		if items[i].Loc != items[j].Loc {
			return items[i].Loc < items[j].Loc
		}
		return items[i].Model < items[j].Model
	})
	var b strings.Builder
	fmt.Fprintf(&b, `<div class="co">%s</div><h1>ACİL DURUM KURTARMA LİSTESİ</h1><div class="sub">Yangın / tahliye · %s</div>
<p style="border:2px solid #b00;padding:6px 10px"><b>Önce can güvenliği.</b> Hiçbir cihaz için kendinizi tehlikeye atmayın; yangın söndürme ve tahliye ekiplerinin talimatı önceliklidir. Bu liste yalnızca güvenli olduğunda kullanılır.</p>`, e(cfg.Company), e(trDate(today())))
	lab := map[int]string{1: "1 · İLK KURTARILACAKLAR", 2: "2 · İKİNCİ ÖNCELİK", 3: "3 · MÜMKÜNSE"}
	for p := 1; p <= 3; p++ {
		var rows strings.Builder
		n := 0
		for _, it := range items {
			if it.Pri == p {
				n++
				fmt.Fprintf(&rows, `<tr><td class="chk">&#9744;</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>`, e(it.Loc), e(firstNonEmpty(it.Type, it.Cat)), e(it.Model), it.Qty, e(it.Note))
			}
		}
		if n > 0 {
			fmt.Fprintf(&b, `<h3 class="p%d" style="padding:4px 8px;margin:14px 0 0">%s</h3><table><tr><th></th><th>Lokasyon</th><th>Cinsi</th><th>Marka / Model</th><th>Adet</th><th>Not</th></tr>%s</table>`, p, lab[p], rows.String())
		}
	}
	if len(items) == 0 {
		b.WriteString(`<p>Liste boş.</p>`)
	}
	fmt.Fprintf(&b, `<div class="foot">%s Panelden %s tarihinde alınmıştır; güncel hâli için Envanter Takibi › Kurtarma listesi sayfasına bakın.</div>`, e(cfg.Footer), e(trDate(today())))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(pageHTML("Acil durum kurtarma listesi", b.String())))
}

func (s *Server) assetLogo(w http.ResponseWriter, r *http.Request, _ *User) {
	w.Header().Set("Content-Type", "image/png")
	w.Write(defLogo)
}

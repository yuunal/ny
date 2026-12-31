package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// assetScanURL: bir demirbaşın "okut, kaydı aç" bağlantısı. /a/{id} içine QR ile
// gömülür; telefonla okutulduğunda zaten oturumu açıksa doğrudan kaydı açar,
// değilse giriş sayfasına yönlendirilip girişten sonra kayda döner.
func (s *Server) assetScanURL(r *http.Request, id string) string {
	scheme := "http"
	if s.secure {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/a/" + id
}

func (s *Server) assetQRPng(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.PathValue("id")
	st := s.app.as
	st.mu.Lock()
	a := st.Assets[id]
	st.mu.Unlock()
	if a == nil {
		errOut(w, 404, "kayıt yok")
		return
	}
	png, err := qrcode.Encode(s.assetScanURL(r, id), qrcode.Medium, 300)
	if err != nil {
		errOut(w, 500, "QR üretilemedi")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(png)
}

const labelCSS = `.lsheet{display:grid;grid-template-columns:repeat(3,1fr);gap:4mm}
.lbl{border:1px dashed #999;border-radius:2mm;padding:3mm;display:flex;gap:3mm;align-items:center;break-inside:avoid;min-height:28mm}
.lbl img{width:22mm;height:22mm;flex:none}
.lbl .tx{font-size:10px;line-height:1.35;overflow:hidden}
.lbl .tx b{display:block;font-size:12px;margin-bottom:2px}
.lbl .tx small{color:#555}`

func labelBox(host, scheme, companyName, id, tag, desc string) string {
	img := scheme + "://" + host + "/api/assets/item/" + id + "/qr.png"
	t := e(tag)
	if t == "" {
		t = "—"
	}
	descHTML := ""
	if desc != "" {
		descHTML = "<br>" + e(truncate(desc, 40))
	}
	return fmt.Sprintf(`<div class="lbl"><img src="%s" alt="QR"><div class="tx"><b>%s</b>%s<br><small>%s</small></div></div>`, img, t, descHTML, e(companyName))
}

// assetLabelPrint: tek bir demirbaş için yazdırılabilir QR etiket sayfası
// (Envanter Takibi panelindeki "Etiket yazdır" düğmesi).
func (s *Server) assetLabelPrint(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.PathValue("id")
	st := s.app.as
	st.mu.Lock()
	a := st.Assets[id]
	cfg := st.Cfg
	st.mu.Unlock()
	if a == nil {
		http.NotFound(w, r)
		return
	}
	scheme := "http"
	if s.secure {
		scheme = "https"
	}
	desc := strings.TrimSpace(firstNonEmpty(a.Type, a.Cat) + " " + a.Model)
	body := `<style>` + labelCSS + `</style><div class="lsheet" style="grid-template-columns:1fr;max-width:90mm">` +
		labelBox(r.Host, scheme, cfg.Company, id, a.Tag, desc) + `</div>`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(pageHTML(a.Tag+" QR etiketi", body)))
}

type assetLabelRow struct{ ID, Tag, Desc string }

// assetLabelsBulk: seçilen (ids verilirse) ya da tüm aktif demirbaşlar için A4 etiket sayfası.
func (s *Server) assetLabelsBulk(w http.ResponseWriter, r *http.Request, _ *User) {
	idsParam := strings.TrimSpace(r.URL.Query().Get("ids"))
	st := s.app.as
	st.mu.Lock()
	cfg := st.Cfg
	var rows []assetLabelRow
	if idsParam == "" {
		for id, a := range st.Assets {
			if a.State == "aktif" {
				rows = append(rows, assetLabelRow{id, a.Tag, strings.TrimSpace(firstNonEmpty(a.Type, a.Cat) + " " + a.Model)})
			}
		}
	} else {
		for _, id := range strings.Split(idsParam, ",") {
			id = strings.TrimSpace(id)
			if a := st.Assets[id]; a != nil {
				rows = append(rows, assetLabelRow{id, a.Tag, strings.TrimSpace(firstNonEmpty(a.Type, a.Cat) + " " + a.Model)})
			}
		}
	}
	st.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Tag < rows[j].Tag })
	if len(rows) > 300 {
		rows = rows[:300]
	}
	scheme := "http"
	if s.secure {
		scheme = "https"
	}
	var b strings.Builder
	b.WriteString(`<style>` + labelCSS + `</style><div class="lsheet">`)
	for _, x := range rows {
		b.WriteString(labelBox(r.Host, scheme, cfg.Company, x.ID, x.Tag, x.Desc))
	}
	b.WriteString(`</div>`)
	if len(rows) == 0 {
		b.WriteString(`<p>Etiketlenecek kayıt yok.</p>`)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(pageHTML("Envanter QR etiketleri", b.String())))
}

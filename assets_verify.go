package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"net/http"
	"sort"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// docSig: tutanağın (ZDoc) değişmezliğini doğrulamak için HMAC-SHA256 tabanlı kısa bir
// kod üretir. Sunucunun kurulum anahtarını (secret.key, çerez imzalamada da kullanılan
// anahtar) kullanır; anahtar olmadan aynı kod yeniden üretilemez. Belgenin görünen tüm
// alanları (no, tür, tarih, kişi, birim, not/neden, kalemler) imzaya dahildir — herhangi
// biri (örn. veri dosyası elle değiştirilerek) sonradan değişirse kod uyuşmaz.
func docSig(key []byte, d *ZDoc) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%s|%s|%s|%s|%s|%s", d.No, d.Type, d.Date, d.User, d.Dept, d.Note, d.Reason)
	items := append([]ZItem{}, d.Items...)
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	for _, it := range items {
		fmt.Fprintf(&b, "|%s,%s,%s,%s,%s,%s,%d", it.ID, it.Tag, it.Type, it.Model, it.Serial, it.MAC, it.Qty)
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(b.String()))
	sum := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m.Sum(nil))
	sum = strings.ToUpper(sum)[:20]
	var g strings.Builder
	for i, c := range sum {
		if i > 0 && i%4 == 0 {
			g.WriteByte('-')
		}
		g.WriteRune(c)
	}
	return g.String()
}

func (s *Server) findDoc(no string) *ZDoc {
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, d := range st.Docs {
		if d.No == no {
			return d
		}
	}
	return nil
}

// assetDocQR: tutanağın yazdırma sayfasına gömülen doğrulama QR'ının PNG'si. Kod
// istemciden alınmaz, her seferinde sunucuda yeniden hesaplanır.
func (s *Server) assetDocQR(w http.ResponseWriter, r *http.Request, _ *User) {
	no := r.PathValue("no")
	doc := s.findDoc(no)
	if doc == nil {
		errOut(w, 404, "kayıt yok")
		return
	}
	code := docSig(s.app.st.key, doc)
	scheme := "http"
	if s.secure {
		scheme = "https"
	}
	url := scheme + "://" + r.Host + "/d/" + no + "?c=" + strings.ReplaceAll(code, "-", "")
	png, err := qrcode.Encode(url, qrcode.Medium, 220)
	if err != nil {
		errOut(w, 500, "QR üretilemedi")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(png)
}

// assetDocVerify: "/d/{no}" doğrulama sayfası (oturum gerekir — zimmet/iade kişisel veri
// içerdiğinden /a/{id} ile aynı korumaya tabi). Kodu tekrar hesaplayıp karşılaştırır;
// hiçbir şeyi değiştirmez, salt doğrulama amaçlıdır.
func (s *Server) assetDocVerify(w http.ResponseWriter, r *http.Request, _ *User) {
	no := r.PathValue("no")
	doc := s.findDoc(no)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if doc == nil {
		w.Write([]byte(pageHTML("Belge bulunamadı", `<h1>Belge bulunamadı</h1><p>"`+e(no)+`" numaralı bir tutanak kaydı yok.</p>`)))
		return
	}
	code := docSig(s.app.st.key, doc)
	given := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("c")))
	given = strings.ReplaceAll(given, "-", "")
	want := strings.ReplaceAll(code, "-", "")
	ok := given != "" && hmac.Equal([]byte(given), []byte(want))
	title := map[string]string{"zimmet": "ZİMMET FORMU", "iade": "İADE FORMU", "hurda": "HURDAYA AYIRMA FORMU"}[doc.Type]
	var b strings.Builder
	if ok {
		b.WriteString(`<div style="background:#e6f7ec;border:2px solid #1f7a45;color:#1f7a45;padding:10px 14px;border-radius:6px;font-weight:700;text-align:center">✓ Belge doğrulandı — oluşturulduğundan beri değiştirilmemiş</div>`)
	} else {
		b.WriteString(`<div style="background:#fbe1de;border:2px solid #b3261e;color:#b3261e;padding:10px 14px;border-radius:6px;font-weight:700;text-align:center">✗ Doğrulama kodu uyuşmuyor — belge değiştirilmiş veya kod hatalı olabilir</div>`)
	}
	created := doc.Created
	if len(created) > 16 {
		created = created[:16]
	}
	fmt.Fprintf(&b, `<table class="meta" style="margin-top:14px"><tr><td>Belge no</td><td>%s</td></tr><tr><td>Tür</td><td>%s</td></tr><tr><td>Tarih</td><td>%s</td></tr><tr><td>Kişi</td><td>%s</td></tr><tr><td>Kalem sayısı</td><td>%d</td></tr><tr><td>Oluşturan</td><td>%s</td></tr><tr><td>Oluşturma zamanı</td><td>%s</td></tr></table>
<p style="margin-top:14px"><a href="/api/assets/doc/%s/print">Belgeyi görüntüle / yazdır</a></p>`,
		e(doc.No), e(title), e(trDate(doc.Date)), e(doc.User), len(doc.Items), e(doc.By), e(created), e(no))
	w.Write([]byte(pageHTML(no+" — doğrulama", b.String())))
}

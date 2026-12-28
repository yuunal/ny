package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

// ---- küçük, bağımlılıksız .xlsx okuyucu (değerleri okur; formüller için kaydedilmiş sonucu kullanır) ----

type xSheet struct {
	Name string
	Rows [][]string
}

func zipRead(zr *zip.Reader, name string) ([]byte, error) {
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return io.ReadAll(io.LimitReader(rc, 40<<20))
		}
	}
	return nil, fmt.Errorf("%s yok", name)
}

func colIdx(ref string) int {
	n := 0
	for _, c := range ref {
		if c >= 'A' && c <= 'Z' {
			n = n*26 + int(c-'A') + 1
		} else {
			break
		}
	}
	return n - 1
}

func readXLSX(b []byte) ([]xSheet, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("geçerli bir .xlsx dosyası değil")
	}
	var shared []string
	if sb, err := zipRead(zr, "xl/sharedStrings.xml"); err == nil {
		var ss struct {
			SI []struct {
				T string `xml:"t"`
				R []struct {
					T string `xml:"t"`
				} `xml:"r"`
			} `xml:"si"`
		}
		if xml.Unmarshal(sb, &ss) == nil {
			for _, si := range ss.SI {
				t := si.T
				for _, r := range si.R {
					t += r.T
				}
				shared = append(shared, t)
			}
		}
	}
	wbb, err := zipRead(zr, "xl/workbook.xml")
	if err != nil {
		return nil, fmt.Errorf("çalışma kitabı okunamadı")
	}
	var wb struct {
		Sheets []struct {
			Name string `xml:"name,attr"`
			RID  string `xml:"id,attr"`
		} `xml:"sheets>sheet"`
	}
	if xml.Unmarshal(wbb, &wb) != nil {
		return nil, fmt.Errorf("çalışma kitabı çözümlenemedi")
	}
	rb, _ := zipRead(zr, "xl/_rels/workbook.xml.rels")
	var rels struct {
		R []struct {
			ID     string `xml:"Id,attr"`
			Target string `xml:"Target,attr"`
		} `xml:"Relationship"`
	}
	xml.Unmarshal(rb, &rels)
	target := map[string]string{}
	for _, r := range rels.R {
		t := r.Target
		if strings.HasPrefix(t, "/") {
			t = strings.TrimPrefix(t, "/")
		} else {
			t = path.Join("xl", t)
		}
		target[r.ID] = t
	}
	var out []xSheet
	for _, sh := range wb.Sheets {
		sb, err := zipRead(zr, target[sh.RID])
		if err != nil {
			continue
		}
		var x struct {
			Rows []struct {
				R     int `xml:"r,attr"`
				Cells []struct {
					R  string `xml:"r,attr"`
					T  string `xml:"t,attr"`
					V  string `xml:"v"`
					IS struct {
						T []string `xml:"t"`
						R []struct {
							T string `xml:"t"`
						} `xml:"r"`
					} `xml:"is"`
				} `xml:"c"`
			} `xml:"sheetData>row"`
		}
		if xml.Unmarshal(sb, &x) != nil {
			continue
		}
		rows := [][]string{}
		for _, r := range x.Rows {
			if r.R <= 0 || r.R > 20000 {
				continue
			}
			for len(rows) < r.R {
				rows = append(rows, nil)
			}
			row := []string{}
			for _, c := range r.Cells {
				ci := colIdx(c.R)
				if ci < 0 || ci > 60 {
					continue
				}
				for len(row) <= ci {
					row = append(row, "")
				}
				v := c.V
				switch c.T {
				case "s":
					if i, err := strconv.Atoi(c.V); err == nil && i >= 0 && i < len(shared) {
						v = shared[i]
					}
				case "inlineStr":
					v = strings.Join(c.IS.T, "")
					for _, rr := range c.IS.R {
						v += rr.T
					}
				case "b":
					if v == "1" {
						v = "Evet"
					} else {
						v = "Hayır"
					}
				case "", "n":
					if f, err := strconv.ParseFloat(v, 64); err == nil {
						v = strconv.FormatFloat(f, 'f', -1, 64)
					}
				}
				row[ci] = strings.TrimSpace(v)
			}
			rows[r.R-1] = row
		}
		out = append(out, xSheet{sh.Name, rows})
	}
	return out, nil
}

// ---- içe aktarma ----

var trRep = strings.NewReplacer("İ", "i", "I", "i", "ı", "i", "Ş", "s", "ş", "s", "Ğ", "g", "ğ", "g", "Ü", "u", "ü", "u", "Ö", "o", "ö", "o", "Ç", "c", "ç", "c")

func normH(s string) string {
	s = strings.ToLower(trRep.Replace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func atoiLoose(s string) int {
	f, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(s), ",", "."), 64)
	if err != nil || f < 0 {
		return 0
	}
	return int(f + 0.5)
}

func scrapReason(note string) string {
	n := strings.ToLower(trRep.Replace(note))
	switch {
	case strings.Contains(n, "calin") || strings.Contains(n, "kayip"):
		return "Çalındı / kayıp"
	case strings.Contains(n, "yandi"):
		return "Yandı / hasar"
	case strings.Contains(n, "parca"):
		return "Parçaları alındı"
	case strings.Contains(n, "ariza") || strings.Contains(n, "anakart") || strings.Contains(n, "oksit") || strings.Contains(n, "dagil"):
		return "Arızalı / tamir edilemez"
	}
	return "Diğer"
}

func salvPri(typ string) int {
	t := strings.ToLower(trRep.Replace(typ))
	switch {
	case strings.Contains(t, "server") || strings.Contains(t, "storage") || strings.Contains(t, "nas"):
		return 1
	case strings.Contains(t, "firewall") || strings.Contains(t, "switch") || strings.Contains(t, "santral") || strings.Contains(t, "pdks") || strings.Contains(t, "laptop"):
		return 2
	}
	return 3
}

type impResult struct {
	Assets  int      `json:"assets"`
	Scrap   int      `json:"scrap"`
	Salvage int      `json:"salvage"`
	Skipped int      `json:"skipped"`
	Sheets  []string `json:"sheets"`
	Warn    []string `json:"warn"`
}

func (s *AssetStore) importBook(sheets []xSheet, by string, apply bool) impResult {
	var res impResult
	have := map[string]bool{}
	for _, a := range s.Assets {
		if a.ImpKey != "" {
			have[a.ImpKey] = true
		}
	}
	haveS := map[string]bool{}
	for _, x := range s.Salv {
		if x.ImpKey != "" {
			haveS[x.ImpKey] = true
		}
	}
	for _, sh := range sheets {
		ln := normH(sh.Name)
		kind := ""
		switch {
		case strings.Contains(ln, "hurda"):
			kind = "hurda"
		case strings.Contains(ln, "yangin") || strings.Contains(ln, "kurtar"):
			kind = "yangin"
		case ln == "liste" || strings.Contains(ln, "envanter") || ln == "kullanimda":
			kind = "liste"
		}
		if kind == "" {
			continue
		}
		res.Sheets = append(res.Sheets, sh.Name)
		if kind == "yangin" {
			for ri, row := range sh.Rows {
				g := func(i int) string {
					if i < len(row) {
						return cleanStr(row[i], 200)
					}
					return ""
				}
				if g(0) == "" || (g(1) == "" && g(2) == "") || normH(g(0)) == "lokasyon" {
					continue
				}
				key := fmt.Sprintf("y:%d:%s:%s:%s", ri+1, g(0), g(1), g(2))
				if haveS[key] {
					res.Skipped++
					continue
				}
				res.Salvage++
				if apply {
					q := atoiLoose(g(3))
					if q == 0 {
						q = 1
					}
					s.Salv = append(s.Salv, &SItem{ID: randHex(5), Pri: salvPri(g(1)), Loc: g(0), Cat: g(1), Type: g(1), Model: g(2), Qty: q, Updated: nowISO(), ImpKey: key})
				}
			}
			continue
		}
		hi := -1
		var col map[string]int
		for ri, row := range sh.Rows {
			m := map[string]int{}
			for ci, h := range row {
				if k := normH(h); k != "" {
					if _, dup := m[k]; !dup {
						m[k] = ci
					}
				}
			}
			if _, a := m["markamodel"]; a {
				hi, col = ri, m
				break
			}
		}
		if hi < 0 {
			res.Warn = append(res.Warn, sh.Name+": başlık satırı (MARKA-MODEL) bulunamadı, atlandı")
			continue
		}
		for ri := hi + 1; ri < len(sh.Rows); ri++ {
			row := sh.Rows[ri]
			g := func(k string) string {
				if i, ok := col[k]; ok && i < len(row) {
					return cleanStr(row[i], 200)
				}
				return ""
			}
			cat, typ, model := g("kategori"), g("cinsi"), g("markamodel")
			if cat == "" && typ == "" && model == "" {
				continue
			}
			key := fmt.Sprintf("%s:%d:%s:%s:%s", kind, ri+1, g("lokasyon"), model, g("serino"))
			if have[key] {
				res.Skipped++
				continue
			}
			if kind == "hurda" {
				res.Scrap++
			} else {
				res.Assets++
			}
			if !apply {
				continue
			}
			a := s.newAsset(by, "excel")
			a.ImpKey = key
			ch := map[string]string{"loc": g("lokasyon"), "cat": cat, "type": typ, "model": model, "cpu": g("islemci"), "ram": g("ram"), "disk": g("disk"), "os": g("isletimsistemi"),
				"office": g("officeprogrami"), "serial": g("serino"), "supplier": g("tedarikci")}
			if v := g("macwifi"); normMAC(v) != "" {
				ch["mac_wifi"] = v
			}
			if v := g("macethernet"); normMAC(v) != "" {
				ch["mac_eth"] = v
			}
			q := atoiLoose(g("adet"))
			if q == 0 {
				q = 1
			}
			ch["qty"] = strconv.Itoa(q)
			if p := g("birimfiyatusd"); p != "" {
				ch["unit"] = p
			}
			if kind == "liste" {
				ch["user"] = g("kullanici")
				st := g("kullanimdurumu")
				ok := false
				for _, x := range assetStatuses {
					if x == st {
						ok = true
					}
				}
				if !ok {
					st = "Kullanımda"
				}
				ch["status"] = st
			} else {
				ch["status"] = "Arızalı"
			}
			if _, err := s.update(a, ch, by, ""); err != nil {
				res.Warn = append(res.Warn, fmt.Sprintf("%s satır %d: %v", sh.Name, ri+1, err))
				if kind == "hurda" {
					res.Scrap--
				} else {
					res.Assets--
				}
				s.Seq--
				continue
			}
			a.Rev, a.Hist, a.Assigns = 1, nil, nil
			s.addRev(a, by, "Excel'den içe aktarıldı ("+sh.Name+")")
			if kind == "hurda" {
				note := g("not")
				a.State = "hurda"
				a.Scrap = &Scrap{Date: today(), Reason: scrapReason(note), Note: note, By: by}
			} else if a.User != "" {
				a.Assigns = []Assign{{User: a.User, From: today(), By: by}}
			}
			s.Assets[a.ID] = a
			have[key] = true
		}
	}
	return res
}

func (s *Server) assetImportXLSX(w http.ResponseWriter, r *http.Request, u *User) {
	r.Body = http.MaxBytesReader(w, r.Body, 20<<20)
	if err := r.ParseMultipartForm(20 << 20); err != nil {
		errOut(w, 400, "dosya okunamadı (en çok 20 MB)")
		return
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		errOut(w, 400, "dosya yok")
		return
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	sheets, err := readXLSX(b)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	apply := r.FormValue("apply") == "1"
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	res := st.importBook(sheets, u.Name, apply)
	if len(res.Sheets) == 0 {
		errOut(w, 400, "tanınan sayfa yok (Liste, hurdaya ayrılan, yangında kurtarılacak)")
		return
	}
	if apply {
		st.save()
		s.audit(u.Name, "envanter takibi", fmt.Sprintf("Excel içe aktarma: %d kayıt, %d hurda, %d kurtarma", res.Assets, res.Scrap, res.Salvage))
	}
	jsonOut(w, 200, map[string]any{"ok": true, "applied": apply, "result": res, "at": time.Now().Format("15:04:05")})
}

//go:embed envanter_sablon.xlsx
var assetTemplate []byte

func (s *Server) assetTemplateGet(w http.ResponseWriter, r *http.Request, _ *User) {
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", `attachment; filename="envanter-sablon.xlsx"`)
	w.Write(assetTemplate)
}

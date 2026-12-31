package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---- Envanter Takibi: demirbaş kayıtları, zimmet, hurda, arşiv, kurtarma listesi ----

type AssetChange struct {
	F   string `json:"f"`
	Old string `json:"o"`
	New string `json:"n"`
}

type AssetRev struct {
	Rev     int           `json:"rev"`
	At      string        `json:"at"`
	By      string        `json:"by"`
	Note    string        `json:"note,omitempty"`
	Changes []AssetChange `json:"ch,omitempty"`
}

type Assign struct {
	User  string `json:"user"`
	From  string `json:"from"`
	To    string `json:"to,omitempty"`
	DocNo string `json:"doc,omitempty"`
	By    string `json:"by,omitempty"`
}

type Scrap struct {
	Date   string `json:"date"`
	Reason string `json:"reason"`
	Note   string `json:"note,omitempty"`
	DocNo  string `json:"doc,omitempty"`
	By     string `json:"by,omitempty"`
}

type Asset struct {
	ID        string     `json:"id"`
	Tag       string     `json:"tag"`
	Loc       string     `json:"loc"`
	User      string     `json:"user"`
	Cat       string     `json:"cat"`
	Type      string     `json:"type"`
	Model     string     `json:"model"`
	CPU       string     `json:"cpu"`
	RAM       string     `json:"ram"`
	Disk      string     `json:"disk"`
	OS        string     `json:"os"`
	Office    string     `json:"office"`
	MacWifi   string     `json:"mac_wifi"`
	MacEth    string     `json:"mac_eth"`
	Serial    string     `json:"serial"`
	Host      string     `json:"host"`
	IP        string     `json:"ip"`
	Qty       int        `json:"qty"`
	Status    string     `json:"status"`
	Supplier  string     `json:"supplier"`
	Unit      float64    `json:"unit"`
	Notes     string     `json:"notes"`
	Created   string     `json:"created"`
	Updated   string     `json:"updated"`
	Verified  string     `json:"verified"`
	CreatedBy string     `json:"created_by"`
	UpdatedBy string     `json:"updated_by"`
	Rev       int        `json:"rev"`
	State     string     `json:"state"` // aktif | hurda | arsiv
	ArchAt    string     `json:"arch_at,omitempty"`
	ArchWhy   string     `json:"arch_why,omitempty"`
	Scrap     *Scrap     `json:"scrap,omitempty"`
	Link      string     `json:"link,omitempty"` // a:<ajan> | d:<cihaz>
	Src       string     `json:"src,omitempty"`
	ImpKey    string     `json:"imp,omitempty"`
	Assigns   []Assign   `json:"assigns,omitempty"`
	Hist      []AssetRev `json:"hist,omitempty"`
	// amortisman/değer takibi
	PurchaseDate string  `json:"purchase_date,omitempty"` // satın alma tarihi (YYYY-MM-DD)
	DeprYears    float64 `json:"depr_years,omitempty"`    // amortisman süresi (yıl); 0 = hesaplanmaz
}

type ZItem struct {
	ID     string `json:"id"`
	Tag    string `json:"tag"`
	Cat    string `json:"cat"`
	Type   string `json:"type"`
	Model  string `json:"model"`
	Serial string `json:"serial"`
	MAC    string `json:"mac"`
	Qty    int    `json:"qty"`
}

type ZDoc struct {
	No      string  `json:"no"`
	Type    string  `json:"type"` // zimmet | iade | hurda
	Date    string  `json:"date"`
	User    string  `json:"user"`
	Dept    string  `json:"dept"`
	Note    string  `json:"note"`
	Reason  string  `json:"reason,omitempty"`
	By      string  `json:"by"`
	Created string  `json:"created"`
	Items   []ZItem `json:"items"`
}

type SItem struct {
	ID      string `json:"id"`
	Pri     int    `json:"pri"`
	Loc     string `json:"loc"`
	Cat     string `json:"cat"`
	Type    string `json:"type"`
	Model   string `json:"model"`
	Qty     int    `json:"qty"`
	Note    string `json:"note"`
	AssetID string `json:"asset_id,omitempty"`
	Updated string `json:"updated"`
	ImpKey  string `json:"imp,omitempty"`
}

type AssetCfg struct {
	Company string              `json:"company"`
	Dept    string              `json:"dept"`
	Resp    string              `json:"resp"`  // teslim eden adı
	Title   string              `json:"title"` // unvanı
	Footer  string              `json:"footer"`
	Logo    string              `json:"logo,omitempty"` // data:image/png|jpeg;base64,… (boşsa varsayılan logo)
	Forms   map[string]FormMeta `json:"forms,omitempty"`
}

// FormMeta: tutanak başlığındaki kalite dokümanı bilgileri.
type FormMeta struct {
	No      string `json:"no"`
	Pub     string `json:"pub"`
	RevNo   string `json:"rev_no"`
	RevDate string `json:"rev_date"`
}

func defaultForms() map[string]FormMeta {
	return map[string]FormMeta{
		"zimmet": {"04-05-F-01", "20.07.2013", "1", "19.02.2014"},
		"iade":   {"04-05-F-02", "", "0", ""},
		"hurda":  {"04-05-F-03", "", "0", ""},
	}
}

func (c *AssetCfg) fillForms() {
	d := defaultForms()
	if c.Forms == nil {
		c.Forms = map[string]FormMeta{}
	}
	for k, v := range d {
		if _, ok := c.Forms[k]; !ok {
			c.Forms[k] = v
		}
	}
}

type AssetStore struct {
	mu     sync.Mutex
	path   string
	Seq    int               `json:"seq"`
	Assets map[string]*Asset `json:"assets"`
	Docs   []*ZDoc           `json:"docs"`
	Salv   []*SItem          `json:"salvage"`
	Cfg    AssetCfg          `json:"cfg"`
}

func NewAssetStore(dir string) *AssetStore {
	s := &AssetStore{path: filepath.Join(dir, "assets.json"), Assets: map[string]*Asset{},
		Cfg: AssetCfg{Company: "Levent Kimya", Dept: "Bilgi İşlem"}}
	if b, err := os.ReadFile(s.path); err == nil {
		var f AssetStore
		if json.Unmarshal(b, &f) == nil {
			s.Seq, s.Docs, s.Salv = f.Seq, f.Docs, f.Salv
			if f.Assets != nil {
				s.Assets = f.Assets
			}
			if f.Cfg.Company != "" {
				s.Cfg = f.Cfg
			}
		}
	}
	s.Cfg.fillForms()
	return s
}

// save: kilitli çağrılır.
func (s *AssetStore) save() {
	b, _ := json.Marshal(struct {
		Seq    int               `json:"seq"`
		Assets map[string]*Asset `json:"assets"`
		Docs   []*ZDoc           `json:"docs"`
		Salv   []*SItem          `json:"salvage"`
		Cfg    AssetCfg          `json:"cfg"`
	}{s.Seq, s.Assets, s.Docs, s.Salv, s.Cfg})
	tmp := s.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, s.path)
	}
}

var assetStatuses = []string{"Kullanımda", "Stokta", "Arızalı", "Tamirde", "Kayıp / çalındı"}

var assetLabels = map[string]string{"loc": "Lokasyon", "user": "Kullanıcı", "cat": "Kategori", "type": "Cinsi", "model": "Marka-Model", "cpu": "İşlemci", "ram": "RAM",
	"disk": "Disk", "os": "İşletim sistemi", "office": "Office", "mac_wifi": "MAC Wifi", "mac_eth": "MAC Ethernet", "serial": "Seri no", "host": "Bilgisayar adı", "ip": "IP",
	"qty": "Adet", "status": "Kullanım durumu", "supplier": "Tedarikçi", "unit": "Birim fiyat (USD)", "notes": "Notlar",
	"purchase_date": "Satın alma tarihi", "depr_years": "Amortisman süresi (yıl)"}

var assetFieldOrder = []string{"loc", "user", "cat", "type", "model", "cpu", "ram", "disk", "os", "office", "mac_wifi", "mac_eth", "serial", "host", "ip", "qty", "status", "supplier", "unit", "notes", "purchase_date", "depr_years"}

func (a *Asset) get(k string) string {
	switch k {
	case "loc":
		return a.Loc
	case "user":
		return a.User
	case "cat":
		return a.Cat
	case "type":
		return a.Type
	case "model":
		return a.Model
	case "cpu":
		return a.CPU
	case "ram":
		return a.RAM
	case "disk":
		return a.Disk
	case "os":
		return a.OS
	case "office":
		return a.Office
	case "mac_wifi":
		return a.MacWifi
	case "mac_eth":
		return a.MacEth
	case "serial":
		return a.Serial
	case "host":
		return a.Host
	case "ip":
		return a.IP
	case "qty":
		return strconv.Itoa(a.Qty)
	case "status":
		return a.Status
	case "supplier":
		return a.Supplier
	case "unit":
		if a.Unit == 0 {
			return ""
		}
		return strconv.FormatFloat(a.Unit, 'f', -1, 64)
	case "notes":
		return a.Notes
	case "purchase_date":
		return a.PurchaseDate
	case "depr_years":
		if a.DeprYears == 0 {
			return ""
		}
		return strconv.FormatFloat(a.DeprYears, 'f', -1, 64)
	}
	return ""
}

func cleanStr(v string, max int) string {
	v = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 && r != '\n' {
			return ' '
		}
		return r
	}, v))
	if r := []rune(v); len(r) > max {
		v = string(r[:max])
	}
	return v
}

// set: değeri doğrulayıp yazar; hata dönerse alan değişmez.
func (a *Asset) set(k, v string) error {
	max := 200
	if k == "notes" {
		max = 1500
	}
	v = cleanStr(v, max)
	switch k {
	case "loc":
		a.Loc = v
	case "user":
		a.User = v
	case "cat":
		a.Cat = v
	case "type":
		a.Type = v
	case "model":
		a.Model = v
	case "cpu":
		a.CPU = v
	case "ram":
		a.RAM = v
	case "disk":
		a.Disk = v
	case "os":
		a.OS = v
	case "office":
		a.Office = v
	case "mac_wifi", "mac_eth":
		if m := normMAC(v); m != "" {
			v = m
		} else if v != "" {
			return fmt.Errorf("%s geçerli bir MAC adresi değil", assetLabels[k])
		}
		if k == "mac_wifi" {
			a.MacWifi = v
		} else {
			a.MacEth = v
		}
	case "serial":
		a.Serial = v
	case "host":
		a.Host = v
	case "ip":
		a.IP = v
	case "qty":
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 100000 {
			return fmt.Errorf("adet geçersiz")
		}
		a.Qty = n
	case "status":
		ok := false
		for _, s := range assetStatuses {
			if s == v {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("kullanım durumu geçersiz")
		}
		a.Status = v
	case "supplier":
		a.Supplier = v
	case "unit":
		if v == "" {
			a.Unit = 0
			break
		}
		f, err := strconv.ParseFloat(strings.ReplaceAll(v, ",", "."), 64)
		if err != nil || f < 0 || f > 1e9 {
			return fmt.Errorf("birim fiyat geçersiz")
		}
		a.Unit = f
	case "notes":
		a.Notes = v
	case "purchase_date":
		if v != "" {
			if _, err := time.Parse("2006-01-02", v); err != nil {
				return fmt.Errorf("satın alma tarihi geçersiz (YYYY-AA-GG)")
			}
		}
		a.PurchaseDate = v
	case "depr_years":
		if v == "" {
			a.DeprYears = 0
			break
		}
		f, err := strconv.ParseFloat(strings.ReplaceAll(v, ",", "."), 64)
		if err != nil || f < 0 || f > 50 {
			return fmt.Errorf("amortisman süresi geçersiz (0-50 yıl)")
		}
		a.DeprYears = f
	default:
		return fmt.Errorf("bilinmeyen alan: %s", k)
	}
	return nil
}

func today() string { return time.Now().Format("2006-01-02") }

// assetBookValue: doğrusal (straight-line) amortisman ile defter değeri (web/index.html'deki bookValue() ile aynı mantık).
// asof sıfırsa bugün kabul edilir. totalMonths<=0 ise (PurchaseDate veya DeprYears girilmemiş) amortisman hesaplanmaz: book=cost.
func assetBookValue(a *Asset, asof time.Time) (cost, accum, book float64, months, totalMonths int) {
	cost = float64(a.Qty) * a.Unit
	if a.PurchaseDate == "" || a.DeprYears <= 0 {
		return cost, 0, cost, 0, 0
	}
	pd, err := time.Parse("2006-01-02", a.PurchaseDate)
	if err != nil {
		return cost, 0, cost, 0, 0
	}
	if asof.IsZero() {
		asof = time.Now()
	}
	m := (asof.Year()-pd.Year())*12 + int(asof.Month()) - int(pd.Month())
	if asof.Day() < pd.Day() {
		m--
	}
	totalMonths = int(a.DeprYears*12 + 0.5)
	if m < 0 {
		m = 0
	}
	if m > totalMonths {
		m = totalMonths
	}
	months = m
	if totalMonths > 0 {
		accum = cost * float64(months) / float64(totalMonths)
	}
	book = cost - accum
	if book < 0 {
		book = 0
	}
	return
}

// assetFullyDepreciated: amortisman süresi tamamen dolmuş mu (yenileme zamanı uyarısı için).
func assetFullyDepreciated(a *Asset) bool {
	_, _, _, months, total := assetBookValue(a, time.Now())
	return total > 0 && months >= total
}

// update: değişiklikleri uygular, revizyon yazar. Değişen alan yoksa false.
func (s *AssetStore) update(a *Asset, ch map[string]string, by, note string) (bool, error) {
	var diffs []AssetChange
	cp := *a
	for _, k := range assetFieldOrder {
		nv, ok := ch[k]
		if !ok {
			continue
		}
		old := cp.get(k)
		if err := cp.set(k, nv); err != nil {
			return false, err
		}
		if now := cp.get(k); now != old {
			diffs = append(diffs, AssetChange{assetLabels[k], old, now})
		}
	}
	if len(diffs) == 0 {
		return false, nil
	}
	hist, assigns, oldUser := a.Hist, a.Assigns, a.User
	*a = cp
	a.Hist, a.Assigns = hist, assigns
	if a.User != oldUser { // kullanıcı değişti: zimmet geçmişini güncelle
		s.reassign(a, by, "")
	}
	a.Rev++
	a.Updated, a.UpdatedBy = nowISO(), by
	a.Hist = append(a.Hist, AssetRev{Rev: a.Rev, At: a.Updated, By: by, Note: note, Changes: diffs})
	if len(a.Hist) > 200 {
		a.Hist = a.Hist[len(a.Hist)-200:]
	}
	return true, nil
}

// reassign: açık zimmeti kapatır, a.User doluysa yenisini açar.
func (s *AssetStore) reassign(a *Asset, by, doc string) {
	d := today()
	if n := len(a.Assigns); n > 0 && a.Assigns[n-1].To == "" {
		if a.Assigns[n-1].User == a.User {
			if doc != "" {
				a.Assigns[n-1].DocNo = doc
			}
			return
		}
		a.Assigns[n-1].To = d
	}
	if a.User != "" {
		a.Assigns = append(a.Assigns, Assign{User: a.User, From: d, DocNo: doc, By: by})
	}
}

func (s *AssetStore) newAsset(by, src string) *Asset {
	s.Seq++
	id := randHex(6)
	now := nowISO()
	return &Asset{ID: id, Tag: fmt.Sprintf("ENV-%04d", s.Seq), Qty: 1, Status: "Kullanımda", State: "aktif", Created: now, Updated: now, CreatedBy: by, UpdatedBy: by, Rev: 1, Src: src}
}

func (s *AssetStore) addRev(a *Asset, by, note string) {
	a.Hist = append(a.Hist, AssetRev{Rev: a.Rev, At: a.Updated, By: by, Note: note})
}

var macNorm = normMAC

func (s *AssetStore) nextDocNo(typ string) string {
	pre := map[string]string{"zimmet": "ZT", "iade": "IT", "hurda": "HT"}[typ]
	y := time.Now().Format("2006")
	mx := 0
	for _, d := range s.Docs {
		if strings.HasPrefix(d.No, pre+"-"+y+"-") {
			if n, _ := strconv.Atoi(d.No[len(pre)+len(y)+2:]); n > mx {
				mx = n
			}
		}
	}
	return fmt.Sprintf("%s-%s-%04d", pre, y, mx+1)
}

func (s *AssetStore) docItems(ids []string) []ZItem {
	var out []ZItem
	for _, id := range ids {
		if a := s.Assets[id]; a != nil {
			mac := a.MacEth
			if mac == "" {
				mac = a.MacWifi
			}
			out = append(out, ZItem{ID: a.ID, Tag: a.Tag, Cat: a.Cat, Type: a.Type, Model: a.Model, Serial: a.Serial, MAC: mac, Qty: a.Qty})
		}
	}
	return out
}

// ---- keşfedilen cihazlar ----

type Disc struct {
	Key     string `json:"key"`
	Kind    string `json:"kind"` // ajan | cihaz
	Host    string `json:"host"`
	IP      string `json:"ip"`
	MAC     string `json:"mac"`
	Serial  string `json:"serial"`
	Model   string `json:"model"`
	CPU     string `json:"cpu"`
	RAM     string `json:"ram"`
	Disk    string `json:"disk"`
	OS      string `json:"os"`
	User    string `json:"user"`
	Cat     string `json:"cat"`
	Type    string `json:"type"`
	Loc     string `json:"loc"`
	Vendor  string `json:"vendor"`
	Online  bool   `json:"online"`
	Matched string `json:"matched,omitempty"` // eşleşen kayıt (asset id)
	Tag     string `json:"tag,omitempty"`
	Missing int    `json:"missing,omitempty"` // kayıtta boş olup envanterde dolu alan sayısı
}

var reLaptop = regexp.MustCompile(`(?i)book|latitude|thinkpad|laptop|notebook|xps|aspire|travelmate|ideapad|zenbook|vivobook|swift|spectre|envy|pavilion|elitebook|probook|vostro|inspiron|g500|z50`)
var reAIO = regexp.MustCompile(`(?i)aio|all-in-one|proone|\bs40\b|a540|v2\d\d|36m`)

func gbStr(g float64) string {
	if g <= 0 {
		return ""
	}
	if g < 1 {
		return fmt.Sprintf("%.0f MB", g*1024)
	}
	return fmt.Sprintf("%d GB", int(g+0.5))
}

func (a *App) discovered() []Disc {
	var out []Disc
	var amacs = map[string]bool{}
	var aips = map[string]bool{}
	a.ag.mu.Lock()
	for _, x := range a.ag.Agents {
		i := x.Inv
		d := Disc{Key: "a:" + x.ID, Kind: "ajan", Host: i.Hostname, IP: firstNonEmpty(i.IP, x.RemoteIP), MAC: normMAC(i.MAC), Serial: cleanStr(i.Serial, 60), Model: cleanStr(i.Model, 120),
			CPU: cleanStr(i.CPU, 120), RAM: gbStr(i.RAMGB), Disk: gbStr(i.DiskTotalGB), OS: strings.TrimSpace(strings.TrimPrefix(i.OS, "Microsoft ")), User: i.User, Cat: "Bilgisayar", Online: a.agentOnline(x)}
		if reLaptop.MatchString(i.Model) {
			d.Type = "Laptop"
		} else if reAIO.MatchString(i.Model) {
			d.Type = "AIO"
		} else {
			d.Type = "Desktop"
		}
		if d.MAC != "" {
			amacs[d.MAC] = true
		}
		if d.IP != "" {
			aips[d.IP] = true
		}
		out = append(out, d)
	}
	a.ag.mu.Unlock()
	a.st.mu.RLock()
	for _, dv := range a.st.D.Devices {
		t := firstNonEmpty(dv.Override, dv.DType)
		mac := normMAC(dv.MAC)
		if (mac != "" && amacs[mac]) || aips[dv.IP] || t == "Mobil / rastgele MAC" || t == "Sanal makine" || t == "Bilinmiyor" || t == "Web arayüzlü cihaz" {
			continue
		}
		d := Disc{Key: "d:" + dv.ID, Kind: "cihaz", Host: firstNonEmpty(dv.DNSName, dv.Hostname), IP: dv.IP, MAC: mac, Vendor: dv.Vendor, Loc: dv.Location, Online: dv.Online, Cat: "Diğer", Type: t}
		switch t {
		case "Yazıcı":
			d.Cat, d.Type = "Printer", "Printer"
		case "Kamera":
			d.Cat, d.Type = "Diğer", "Kamera"
		case "Ağ cihazı":
			d.Cat, d.Type = "Network", "Switch"
		case "DNS sunucusu", "Sunucu", "Linux/Unix":
			d.Cat, d.Type = "Bilgisayar", "Server"
		case "Windows bilgisayar":
			d.Cat, d.Type = "Bilgisayar", "Desktop"
		}
		d.Model = dv.Vendor
		out = append(out, d)
	}
	a.st.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return strings.ToLower(out[i].Host+out[i].IP) < strings.ToLower(out[j].Host+out[j].IP)
	})
	return out
}

// match: bu kayda karşılık gelen keşfedilen cihaz (ilk eşleşme).
func matchDisc(as *Asset, ds []Disc) *Disc {
	for i := range ds {
		d := &ds[i]
		if as.Link != "" && as.Link == d.Key {
			return d
		}
	}
	for i := range ds {
		d := &ds[i]
		switch {
		case d.MAC != "" && (d.MAC == as.MacEth || d.MAC == as.MacWifi):
			return d
		case d.Serial != "" && as.Serial != "" && strings.EqualFold(d.Serial, as.Serial):
			return d
		case d.Host != "" && as.Host != "" && strings.EqualFold(d.Host, as.Host):
			return d
		}
	}
	return nil
}

// fill: kayıtta boş olan alanları keşfedilen cihazdan doldurur; doldurulanları döner.
func fillFromDisc(as *Asset, d *Disc) map[string]string {
	ch := map[string]string{}
	put := func(k, v string) {
		if v != "" && as.get(k) == "" {
			ch[k] = v
		}
	}
	put("host", d.Host)
	put("ip", d.IP)
	put("serial", d.Serial)
	if as.MacEth == "" && as.MacWifi != d.MAC {
		put("mac_eth", d.MAC)
	}
	if d.Kind == "ajan" {
		put("model", d.Model)
		put("cpu", d.CPU)
		put("ram", d.RAM)
		put("disk", d.Disk)
		put("os", d.OS)
	}
	return ch
}

// ---- API ----

type assetOut struct {
	Asset
	Cost  float64 `json:"cost"`
	Dated int     `json:"hist_n"`
}

func (s *Server) assetsList(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.as
	st.mu.Lock()
	out := make([]assetOut, 0, len(st.Assets))
	locs, cats, types, sups, users := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range st.Assets {
		c := *a
		n := len(c.Hist)
		c.Hist, c.Assigns = nil, nil
		out = append(out, assetOut{c, float64(a.Qty) * a.Unit, n})
		for m, v := range map[*map[string]bool]string{&locs: a.Loc, &cats: a.Cat, &types: a.Type, &sups: a.Supplier, &users: a.User} {
			if v != "" {
				(*m)[v] = true
			}
		}
	}
	cfg := st.Cfg
	st.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	keys := func(m map[string]bool, extra ...string) []string {
		for _, e := range extra {
			m[e] = true
		}
		l := make([]string, 0, len(m))
		for k := range m {
			l = append(l, k)
		}
		sort.Slice(l, func(i, j int) bool { return strings.ToLower(l[i]) < strings.ToLower(l[j]) })
		return l
	}
	jsonOut(w, 200, map[string]any{"assets": out, "cfg": cfg, "statuses": assetStatuses, "opts": map[string]any{
		"loc": keys(locs), "cat": keys(cats, "Bilgisayar", "Telefon", "Printer", "Network", "Monitör", "Ups", "Santral", "Diğer"),
		"type":     keys(types, "AIO", "Laptop", "Desktop", "Printer", "Firewall", "Switch", "Server", "UPS", "Access Point", "IP Santral", "Storage", "Projeksiyon", "Konferans", "Monitör", "IP Phone Sabit", "IP Phone Telsiz", "PDKS", "El Terminali", "Kamera", "Baz İstasyonu", "Ses Sistemi", "IP Phone Baz", "Cep Telefonu"),
		"supplier": keys(sups), "user": keys(users),
		"cpu": []string{"i3", "i5", "i7", "Ultra 5", "Ultra 7", "P4", "Athlon II", "Celeron"}, "os": []string{"Win11 Pro", "Win10 Pro", "Win 8.1 Pro", "Win 7 Pro", "WinXP Pro"}, "office": []string{"Office 365", "Office 2007", "Office 2003"}}})
}

func (s *Server) assetGet(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	a := st.Assets[r.PathValue("id")]
	if a == nil {
		errOut(w, 404, "kayıt yok")
		return
	}
	jsonOut(w, 200, a)
}

func (s *Server) assetCreate(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Fields map[string]string `json:"fields"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	a := st.newAsset(u.Name, "elle")
	if _, err := st.update(a, b.Fields, u.Name, ""); err != nil {
		errOut(w, 400, err.Error())
		return
	}
	if a.Model == "" && a.Type == "" && a.Cat == "" {
		errOut(w, 400, "en az kategori, cins veya marka-model girin")
		return
	}
	a.Rev, a.Hist = 1, nil
	st.addRev(a, u.Name, "Kayıt oluşturuldu")
	if a.User != "" {
		a.Assigns = nil
		st.reassign(a, u.Name, "")
	}
	st.Assets[a.ID] = a
	st.save()
	s.audit(u.Name, "envanter takibi", "yeni kayıt "+a.Tag)
	jsonOut(w, 200, map[string]any{"ok": true, "id": a.ID, "tag": a.Tag})
}

func (s *Server) assetUpdate(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Fields map[string]string `json:"fields"`
		Note   string            `json:"note"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	a := st.Assets[r.PathValue("id")]
	if a == nil {
		errOut(w, 404, "kayıt yok")
		return
	}
	ok, err := st.update(a, b.Fields, u.Name, cleanStr(b.Note, 200))
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	if ok {
		st.save()
		s.audit(u.Name, "envanter takibi", "güncellendi "+a.Tag)
	}
	jsonOut(w, 200, map[string]any{"ok": true, "changed": ok, "rev": a.Rev})
}

type actReq struct {
	Action string            `json:"action"`
	IDs    []string          `json:"ids"`
	P      map[string]string `json:"params"`
}

func (s *Server) assetAction(w http.ResponseWriter, r *http.Request, u *User) {
	var b actReq
	if readJSON(r, &b) != nil || len(b.IDs) == 0 || len(b.IDs) > 1000 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	var sel []*Asset
	for _, id := range b.IDs {
		if a := st.Assets[id]; a != nil {
			sel = append(sel, a)
		}
	}
	if len(sel) == 0 {
		errOut(w, 404, "kayıt bulunamadı")
		return
	}
	n, doc := 0, ""
	now := nowISO()
	reason := cleanStr(b.P["reason"], 200)
	switch b.Action {
	case "set":
		ch := map[string]string{}
		for _, k := range assetFieldOrder {
			if v, ok := b.P[k]; ok && k != "serial" && k != "mac_eth" && k != "mac_wifi" && k != "host" {
				ch[k] = v
			}
		}
		if len(ch) == 0 {
			errOut(w, 400, "değiştirilecek alan yok")
			return
		}
		for _, a := range sel {
			if ok, err := st.update(a, ch, u.Name, "Toplu düzenleme"); err != nil {
				errOut(w, 400, err.Error())
				return
			} else if ok {
				n++
			}
		}
	case "verify":
		for _, a := range sel {
			a.Verified = today()
			n++
		}
	case "archive":
		for _, a := range sel {
			if a.State != "aktif" {
				continue
			}
			a.State, a.ArchAt, a.ArchWhy = "arsiv", now, reason
			a.Rev++
			a.Updated, a.UpdatedBy = now, u.Name
			st.addRev(a, u.Name, "Arşivlendi: "+reason)
			n++
		}
	case "restore":
		for _, a := range sel {
			if a.State == "aktif" {
				continue
			}
			a.State, a.ArchAt, a.ArchWhy, a.Scrap = "aktif", "", "", nil
			a.Rev++
			a.Updated, a.UpdatedBy = now, u.Name
			st.addRev(a, u.Name, "Aktif listeye geri alındı")
			n++
		}
	case "scrap":
		if reason == "" {
			errOut(w, 400, "hurda nedeni gerekli")
			return
		}
		date := b.P["date"]
		if _, err := time.Parse("2006-01-02", date); err != nil {
			date = today()
		}
		var ids []string
		for _, a := range sel {
			if a.State == "hurda" {
				continue
			}
			a.State, a.Scrap = "hurda", &Scrap{Date: date, Reason: reason, Note: cleanStr(b.P["note"], 300), By: u.Name}
			if a.User != "" {
				a.Assigns = append([]Assign(nil), a.Assigns...)
				if k := len(a.Assigns); k > 0 && a.Assigns[k-1].To == "" {
					a.Assigns[k-1].To = date
				}
			}
			a.Rev++
			a.Updated, a.UpdatedBy = now, u.Name
			st.addRev(a, u.Name, "Hurdaya ayrıldı: "+reason)
			ids = append(ids, a.ID)
			n++
		}
		if b.P["doc"] == "1" && len(ids) > 0 {
			d := &ZDoc{No: st.nextDocNo("hurda"), Type: "hurda", Date: date, Reason: reason, Note: cleanStr(b.P["note"], 300), By: u.Name, Created: now, Items: st.docItems(ids)}
			st.Docs = append(st.Docs, d)
			doc = d.No
			for _, id := range ids {
				st.Assets[id].Scrap.DocNo = d.No
			}
		}
	case "scrapdoc":
		var ids []string
		why := ""
		for _, a := range sel {
			if a.State == "hurda" && a.Scrap != nil {
				ids = append(ids, a.ID)
				if why == "" {
					why = a.Scrap.Reason
				} else if why != a.Scrap.Reason {
					why = "Çeşitli nedenler"
				}
			}
		}
		if len(ids) == 0 {
			errOut(w, 400, "hurdaya ayrılmış kayıt seçilmedi")
			return
		}
		d := &ZDoc{No: st.nextDocNo("hurda"), Type: "hurda", Date: today(), Reason: why, By: u.Name, Created: now, Items: st.docItems(ids)}
		st.Docs = append(st.Docs, d)
		doc, n = d.No, len(ids)
		for _, id := range ids {
			st.Assets[id].Scrap.DocNo = d.No
		}
	default:
		errOut(w, 400, "bilinmeyen işlem")
		return
	}
	st.save()
	s.audit(u.Name, "envanter takibi", fmt.Sprintf("%s: %d kayıt", b.Action, n))
	jsonOut(w, 200, map[string]any{"ok": true, "n": n, "doc": doc})
}

func (s *Server) assetDelete(w http.ResponseWriter, r *http.Request, u *User) {
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	a := st.Assets[r.PathValue("id")]
	if a == nil || a.State != "arsiv" {
		errOut(w, 400, "yalnızca arşivdeki kayıtlar kalıcı silinebilir")
		return
	}
	delete(st.Assets, a.ID)
	st.save()
	s.audit(u.Name, "envanter takibi", "kalıcı silindi "+a.Tag)
	jsonOut(w, 200, map[string]any{"ok": true})
}

// ---- tutanaklar ----

func (s *Server) assetDocCreate(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Type  string   `json:"type"`
		IDs   []string `json:"ids"`
		User  string   `json:"user"`
		Dept  string   `json:"dept"`
		Date  string   `json:"date"`
		Note  string   `json:"note"`
		Apply bool     `json:"apply"`
	}
	if readJSON(r, &b) != nil || len(b.IDs) == 0 || len(b.IDs) > 200 || (b.Type != "zimmet" && b.Type != "iade") {
		errOut(w, 400, "geçersiz istek")
		return
	}
	user := cleanStr(b.User, 100)
	if _, err := time.Parse("2006-01-02", b.Date); err != nil {
		b.Date = today()
	}
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	var ids []string
	for _, id := range b.IDs {
		if a := st.Assets[id]; a != nil && a.State == "aktif" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		errOut(w, 400, "aktif kayıt seçilmedi")
		return
	}
	if b.Type == "zimmet" && user == "" {
		errOut(w, 400, "zimmet alacak kişi gerekli")
		return
	}
	if b.Type == "iade" && user == "" {
		user = st.Assets[ids[0]].User
	}
	d := &ZDoc{No: st.nextDocNo(b.Type), Type: b.Type, Date: b.Date, User: user, Dept: cleanStr(b.Dept, 100), Note: cleanStr(b.Note, 300), By: u.Name, Created: nowISO(), Items: st.docItems(ids)}
	if b.Apply {
		for _, id := range ids {
			a := st.Assets[id]
			ch := map[string]string{"user": user}
			if b.Type == "zimmet" {
				if a.Status == "Stokta" {
					ch["status"] = "Kullanımda"
				}
			} else {
				ch = map[string]string{"user": "", "status": "Stokta"}
			}
			if d.Dept != "" && b.Type == "zimmet" {
				ch["loc"] = d.Dept
			}
			if _, err := st.update(a, ch, u.Name, "Tutanak "+d.No); err != nil {
				errOut(w, 400, err.Error())
				return
			}
			if n := len(a.Assigns); b.Type == "zimmet" && n > 0 {
				a.Assigns[n-1].DocNo = d.No
			} else if n > 0 && a.Assigns[n-1].DocNo == "" {
				a.Assigns[n-1].DocNo = d.No
			}
		}
	}
	st.Docs = append(st.Docs, d)
	st.save()
	s.audit(u.Name, "envanter takibi", "tutanak "+d.No)
	jsonOut(w, 200, map[string]any{"ok": true, "no": d.No})
}

func (s *Server) assetDocs(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]*ZDoc, len(st.Docs))
	for i, d := range st.Docs {
		out[len(st.Docs)-1-i] = d
	}
	jsonOut(w, 200, out)
}

// ---- keşfedilen cihazlar ----

func (s *Server) assetDiscovered(w http.ResponseWriter, r *http.Request, _ *User) {
	ds := s.app.discovered()
	st := s.app.as
	st.mu.Lock()
	for i := range ds {
		for _, a := range st.Assets {
			if a.State == "aktif" {
				if m := matchDisc(a, []Disc{ds[i]}); m != nil {
					ds[i].Matched, ds[i].Tag = a.ID, a.Tag
					ds[i].Missing = len(fillFromDisc(a, &ds[i]))
					break
				}
			}
		}
	}
	st.mu.Unlock()
	jsonOut(w, 200, ds)
}

func (s *Server) assetImportDisc(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Keys []string `json:"keys"`
	}
	if readJSON(r, &b) != nil || len(b.Keys) == 0 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	want := map[string]bool{}
	for _, k := range b.Keys {
		want[k] = true
	}
	ds := s.app.discovered()
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for i := range ds {
		d := &ds[i]
		if !want[d.Key] {
			continue
		}
		dup := false
		for _, a := range st.Assets {
			if a.Link == d.Key {
				dup = true
			}
		}
		if dup {
			continue
		}
		a := st.newAsset(u.Name, "envanter")
		a.Link = d.Key
		ch := map[string]string{"cat": d.Cat, "type": d.Type, "model": d.Model, "cpu": d.CPU, "ram": d.RAM, "disk": d.Disk, "os": d.OS, "host": d.Host, "ip": d.IP, "mac_eth": d.MAC, "serial": d.Serial, "loc": d.Loc}
		if _, err := st.update(a, ch, u.Name, ""); err != nil {
			continue
		}
		a.Rev, a.Hist = 1, nil
		st.addRev(a, u.Name, "Envanterden aktarıldı ("+d.Key+")")
		st.Assets[a.ID] = a
		n++
	}
	st.save()
	s.audit(u.Name, "envanter takibi", fmt.Sprintf("envanterden aktarıldı: %d", n))
	jsonOut(w, 200, map[string]any{"ok": true, "n": n})
}

func (s *Server) assetEnrich(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		IDs []string `json:"ids"`
	}
	readJSON(r, &b)
	only := map[string]bool{}
	for _, id := range b.IDs {
		only[id] = true
	}
	ds := s.app.discovered()
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	n, fields := 0, 0
	for _, a := range st.Assets {
		if a.State != "aktif" || (len(only) > 0 && !only[a.ID]) {
			continue
		}
		d := matchDisc(a, ds)
		if d == nil {
			continue
		}
		if a.Link == "" {
			a.Link = d.Key
		}
		ch := fillFromDisc(a, d)
		if ok, _ := st.update(a, ch, u.Name, "Eksik bilgiler envanterden tamamlandı"); ok {
			n++
			fields += len(ch)
		}
	}
	st.save()
	s.audit(u.Name, "envanter takibi", fmt.Sprintf("eksik bilgi tamamlama: %d kayıt", n))
	jsonOut(w, 200, map[string]any{"ok": true, "n": n, "fields": fields})
}

func (s *Server) assetLink(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	a := st.Assets[b.ID]
	if a == nil {
		errOut(w, 404, "kayıt yok")
		return
	}
	a.Link = cleanStr(b.Key, 40)
	st.save()
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) assetCfgPut(w http.ResponseWriter, r *http.Request, u *User) {
	var c AssetCfg
	if readJSON(r, &c) != nil || strings.TrimSpace(c.Company) == "" {
		errOut(w, 400, "şirket adı gerekli")
		return
	}
	c.Company, c.Dept, c.Resp, c.Title, c.Footer = cleanStr(c.Company, 100), cleanStr(c.Dept, 100), cleanStr(c.Resp, 100), cleanStr(c.Title, 100), cleanStr(c.Footer, 400)
	if c.Logo != "" && ((!strings.HasPrefix(c.Logo, "data:image/png;base64,") && !strings.HasPrefix(c.Logo, "data:image/jpeg;base64,")) || len(c.Logo) > 400_000) {
		errOut(w, 400, "logo PNG veya JPEG olmalı ve 300 KB'ı geçmemeli")
		return
	}
	nf := map[string]FormMeta{}
	for k := range defaultForms() {
		f := c.Forms[k]
		nf[k] = FormMeta{cleanStr(f.No, 30), cleanStr(f.Pub, 20), cleanStr(f.RevNo, 10), cleanStr(f.RevDate, 20)}
	}
	c.Forms = nf
	st := s.app.as
	st.mu.Lock()
	st.Cfg = c
	st.save()
	st.mu.Unlock()
	s.audit(u.Name, "envanter takibi", "belge ayarları")
	jsonOut(w, 200, map[string]any{"ok": true})
}

// ---- kurtarma listesi ----

func (s *Server) salvList(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	out := append([]*SItem{}, st.Salv...)
	jsonOut(w, 200, out)
}

func (s *Server) salvPut(w http.ResponseWriter, r *http.Request, u *User) {
	var b SItem
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if b.Pri < 1 || b.Pri > 3 || b.Qty < 0 || b.Qty > 100000 || cleanStr(b.Model+b.Type, 300) == "" {
		errOut(w, 400, "öncelik 1-3, adet ve cins/model geçerli olmalı")
		return
	}
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	var it *SItem
	for _, x := range st.Salv {
		if x.ID == b.ID && b.ID != "" {
			it = x
		}
	}
	if it == nil {
		it = &SItem{ID: randHex(5)}
		st.Salv = append(st.Salv, it)
	}
	it.Pri, it.Loc, it.Cat, it.Type, it.Model, it.Qty, it.Note, it.Updated = b.Pri, cleanStr(b.Loc, 100), cleanStr(b.Cat, 100), cleanStr(b.Type, 100), cleanStr(b.Model, 200), b.Qty, cleanStr(b.Note, 300), nowISO()
	st.save()
	jsonOut(w, 200, map[string]any{"ok": true, "id": it.ID})
}

func (s *Server) salvDelete(w http.ResponseWriter, r *http.Request, u *User) {
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	id := r.URL.Query().Get("id")
	for i, x := range st.Salv {
		if x.ID == id {
			st.Salv = append(st.Salv[:i], st.Salv[i+1:]...)
			break
		}
	}
	st.save()
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) salvFromAssets(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		IDs []string `json:"ids"`
		Pri int      `json:"pri"`
	}
	if readJSON(r, &b) != nil || b.Pri < 1 || b.Pri > 3 || len(b.IDs) == 0 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.as
	st.mu.Lock()
	defer st.mu.Unlock()
	n := 0
	for _, id := range b.IDs {
		a := st.Assets[id]
		if a == nil {
			continue
		}
		dup := false
		for _, x := range st.Salv {
			if x.AssetID == id {
				dup = true
			}
		}
		if dup {
			continue
		}
		st.Salv = append(st.Salv, &SItem{ID: randHex(5), Pri: b.Pri, Loc: a.Loc, Cat: a.Cat, Type: a.Type, Model: a.Model, Qty: a.Qty, AssetID: id, Updated: nowISO()})
		n++
	}
	st.save()
	jsonOut(w, 200, map[string]any{"ok": true, "n": n})
}

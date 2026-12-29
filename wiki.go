package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// WikiPage: admin'in serbestçe oluşturup düzenleyebildiği bir iç wiki sayfası (markdown gövde).
type WikiPage struct {
	Slug      string `json:"slug"`
	Title     string `json:"title"`
	Body      string `json:"body"` // markdown
	UpdatedAt string `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

type WikiStore struct {
	mu    sync.RWMutex
	path  string
	Pages map[string]*WikiPage `json:"pages"`
}

func NewWikiStore(dir string) *WikiStore {
	w := &WikiStore{path: filepath.Join(dir, "wiki.json"), Pages: map[string]*WikiPage{}}
	if b, err := os.ReadFile(w.path); err == nil {
		json.Unmarshal(b, w)
	}
	if w.Pages == nil {
		w.Pages = map[string]*WikiPage{}
	}
	if len(w.Pages) == 0 {
		seedWikiDefaults(w)
		w.persist()
	}
	return w
}

// seedWikiDefaults: ilk kurulumda (wiki.json henüz yoksa) her ana ekran için kısa bir
// başlangıç yardım sayfası ekler. Admin bunları istediği gibi düzenleyebilir veya silebilir.
func seedWikiDefaults(w *WikiStore) {
	now := nowISO()
	add := func(slug, title, body string) {
		w.Pages[slug] = &WikiPage{Slug: slug, Title: title, Body: body, UpdatedAt: now, UpdatedBy: "sistem"}
	}
	add("agents", "Ajanlar", `Bu ekran, Network Yönetimi ajanı kurulu bilgisayarları listeler.

## Ne görürsünüz
- Bilgisayar adı, IP, işletim sistemi, son görülme zamanı, ajan sürümü.
- Çevrimiçi/çevrimdışı durumu (3 dakikadan uzun süredir check-in yapmayan ajan çevrimdışı sayılır).

## Yapabilecekleriniz
- Bir veya birden çok bilgisayar seçip yazılım kurma/kaldırma, hizmet kontrolü, port engelleme gibi komutlar gönderebilirsiniz.
- Bilgisayar satırına tıklayarak donanım, yazılım, hizmetler, kablosuz ağ ve yama durumu gibi ayrıntıları görebilirsiniz.

## Sık sorulan
**Bir bilgisayar hiç görünmüyor:** Ajan kurulumu Acronis ile yapılır; kurulumdan sonra ilk check-in'in gelmesi birkaç dakika sürebilir.`)

	add("sw", "Yazılım", `Ağdaki tüm bilgisayarlarda kurulu yazılımların envanterini gösterir.

## Ne görürsünüz
- Yazılım adı, sürüm, yayıncı, kurulu olduğu bilgisayar sayısı.
- Yasaklı yazılım listesi ile eşleşen kurulumlar vurgulanır.

## Yapabilecekleriniz
- Belirli bir yazılımı seçili bilgisayarlardan uzaktan kaldırabilirsiniz (ajan üzerinden, sessiz kaldırma destekleniyorsa).
- Yasaklı yazılım listesini Ayarlar'dan düzenleyebilirsiniz.`)

	add("ports", "Açık Tarama", `Ağdaki bilgisayar ve cihazlarda açık portları, bilinen güvenlik açıklarını, hizmet risklerini ve uyumluluk durumunu tarar.

## Alt sekmeler
- **Bulgular:** tespit edilen açık port/servis bulguları, önem derecesine göre.
- **Cihazlar:** taranan her cihazın özet durumu.
- **Servisler:** Windows hizmetlerinin risk değerlendirmesi (gereksiz/riskli çalışan hizmetler).
- **Uyumluluk:** bilinen güvenlik standartlarına (CIS benzeri) göre kontrol sonuçları.
- **Web/Güvenlik duvarı/Wifi/SQL DB pentest:** daha kapsamlı, özel taramalar.

## Dikkat
Tarama yalnızca özel (private) IP aralıklarında ve sömürü/kaba kuvvet denemesi yapmadan çalışır; tek seferde en çok 4096 adres taranır.`)

	add("phish", "Oltalama Simülasyonu", `Çalışanların oltalama (phishing) farkındalığını ölçmek için kontrollü, sahte e-posta kampanyaları oluşturmanızı sağlar.

## Nasıl çalışır
1. Bir şablon seçin veya kendi şablonunuzu yazın.
2. Hedef kullanıcıları AD'den veya elle seçin.
3. Kampanyayı başlatın; kimlerin sahte bağlantıya tıkladığı ve bilgi girişi yaptığı (yalnızca kullanıcı adı/e-posta alanı) izlenir.

## Önemli güvenlik notu
Sahte açılış sayfasına girilen **parola hiçbir zaman okunmaz, kaydedilmez veya sunucuya gönderilmez** — yalnızca kullanıcı adı/e-posta alanı ve tıklama zamanı tutulur. Bu davranış değiştirilemez.

## Hedefli farkındalık e-postası
Belirli kişilere, kampanyadan bağımsız olarak doğrudan farkındalık eğitimi e-postası gönderebilirsiniz; bu işlem de denetim kaydına yazılır.`)

	add("sess", "Oturumlar", `Bilgisayarlardaki açılış/kapanış ve kullanıcı oturum açma/kapama (logon/logoff) olaylarını toplar.

## Ne görürsünüz
- Günlük özet: hangi bilgisayar ne zaman açıldı/kapandı, kim oturum açtı.
- Bilgisayar bazlı geçmiş ve açık kalma süresi.
- RDP ile uzaktan bağlantılar, kaynak IP ile birlikte.

## KVKK notu
Oturum verisi kişisel veridir. Bu veriye dayalı tutanak/rapor metinleri paylaşılmadan önce İK/hukuk onayından geçirilmelidir.`)

	add("assets", "Envanter Takibi", `Donanım envanterinin zimmet/iade/hurda süreçlerini ve kurtarma listesini yönetir.

## Yapabilecekleriniz
- Yeni cihaz ekleyebilir, Excel'den toplu içe aktarabilirsiniz.
- Bir cihazı bir çalışana zimmetleyebilir, iade alabilir veya hurdaya ayırabilirsiniz.
- Zimmet/iade tutanak metinleri burada oluşturulur — kişisel veri içerdiğinden İK/hukuk onayı gerekir.
- Kurtarma listesi: arızalı/kayıp cihazların takibi için ayrı bir liste.`)

	add("patches", "Yama Yönetimi", `Windows bilgisayarlardaki eksik güvenlik güncellemelerini (Windows Update) tarar ve seçtiğiniz güncellemeleri uzaktan, sizin onayınızla kurar.

## Bilgisayarlar sekmesi
- Her bilgisayar için eksik güvenlik yamalarının listesi, önem derecesi (Critical/Important/Moderate/Low), boyutu ve yeniden başlatma gerektirip gerektirmediği gösterilir.
- **Şimdi tara:** seçili bilgisayar(lar)da anlık tarama başlatır (sonuç birkaç dakika içinde gelir).
- **Seçilenleri yükle:** işaretlediğiniz güncellemeleri kurar. Kurulum ajan üzerinden, sessiz olarak yapılır.
- Sistem ayrıca her gün otomatik olarak çevrimiçi bilgisayarları tarar; kurulum her zaman sizin onayınızla, elle tetiklenir.

## Yeniden başlatma
Bir güncelleme yeniden başlatma gerektiriyorsa, **otomatik yeniden başlatma yapılmaz** — yalnızca bildirim gösterilir. Yeniden başlatmayı uygun bir zamanda siz (veya kullanıcı) yaparsınız.

## Ağ cihazları sekmesi
Palo Alto gibi ajan çalışmayan ağ cihazlarının mevcut yazılım/firmware sürümü burada **yalnızca bilgi amaçlı** gösterilir; bu cihazlara uzaktan güncelleme kurulumu yapılmaz.

## Kapsam
Yalnızca Windows güvenlik güncellemeleri (MsrcSeverity bilgisi olan Microsoft güncellemeleri) taranır; sürücü ve isteğe bağlı özellik güncellemeleri dahil edilmez.`)

	add("settings", "Ayarlar", `Sunucunun yapılandırıldığı yer: kullanıcılar ve roller, Palo Alto güvenlik duvarları, ağ/DNS ayarları, tarama zamanlaması, güncelleme ve lisans bilgisi.

## Alt sekmeler (örnek)
- **Kullanıcılar:** hesap oluşturma, rol atama (admin/izleyici), profil resimleri.
- **Güvenlik duvarları:** Palo Alto API bağlantı bilgileri (yalnızca okuma; Commit kapalı).
- **Güncelleme:** sunucu/ajan sürüm durumu, geçmiş güncellemeler.
- **Lisans:** deneme süresi durumu, lisans anahtarı yükleme.

## Güvenlik notu
Palo Alto API erişimi her zaman salt okunur tutulur — bu sunucu üzerinden güvenlik duvarı yapılandırması değiştirilemez (Commit işlemi kapalıdır).`)
}

func (w *WikiStore) persist() {
	w.mu.RLock()
	b, _ := json.Marshal(w)
	w.mu.RUnlock()
	tmp := w.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, w.path)
	}
}

var wikiSlugRe = regexp.MustCompile(`[^a-z0-9\-]+`)

// wikiSlugify: başlıktan URL/anahtar dostu bir slug üretir (Türkçe karakterleri sadeleştirir).
func wikiSlugify(title string) string {
	s := strings.ToLower(strings.TrimSpace(title))
	repl := strings.NewReplacer("ı", "i", "ğ", "g", "ü", "u", "ş", "s", "ö", "o", "ç", "c", " ", "-")
	s = repl.Replace(s)
	s = wikiSlugRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		s = "sayfa"
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

type wikiListItem struct {
	Slug      string `json:"slug"`
	Title     string `json:"title"`
	UpdatedAt string `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

// wikiList: GET /api/wiki — tüm sayfaların listesi (gövde olmadan), başlığa göre sıralı.
// q verilirse başlık/gövde içinde basit bir alt dize araması yapılır.
func (s *Server) wikiList(w http.ResponseWriter, r *http.Request, _ *User) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	wk := s.app.wk
	wk.mu.RLock()
	defer wk.mu.RUnlock()
	out := []wikiListItem{}
	for _, p := range wk.Pages {
		if q != "" && !strings.Contains(strings.ToLower(p.Title), q) && !strings.Contains(strings.ToLower(p.Body), q) {
			continue
		}
		out = append(out, wikiListItem{Slug: p.Slug, Title: p.Title, UpdatedAt: p.UpdatedAt, UpdatedBy: p.UpdatedBy})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title) })
	jsonOut(w, 200, map[string]any{"pages": out})
}

// wikiGet: GET /api/wiki/{slug} — tek bir sayfanın tam içeriği.
func (s *Server) wikiGet(w http.ResponseWriter, r *http.Request, _ *User) {
	slug := r.PathValue("slug")
	wk := s.app.wk
	wk.mu.RLock()
	p := wk.Pages[slug]
	wk.mu.RUnlock()
	if p == nil {
		errOut(w, 404, "sayfa bulunamadı")
		return
	}
	jsonOut(w, 200, p)
}

// wikiPut: PUT /api/wiki/{slug} — admin, sayfayı oluşturur veya günceller.
// slug "yeni" ise ve body.Slug boşsa, başlıktan yeni bir slug üretilir (çakışmaya karşı sayı eklenir).
func (s *Server) wikiPut(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct{ Title, Body, Slug string }
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	title := strings.TrimSpace(b.Title)
	if title == "" || len(title) > 150 {
		errOut(w, 400, "başlık 1-150 karakter olmalı")
		return
	}
	if len(b.Body) > 200000 {
		errOut(w, 400, "sayfa içeriği çok uzun (200.000 karakter sınırı)")
		return
	}
	slug := r.PathValue("slug")
	wk := s.app.wk
	wk.mu.Lock()
	if slug == "yeni" {
		base := b.Slug
		if base == "" {
			base = wikiSlugify(title)
		} else {
			base = wikiSlugify(base)
		}
		slug = base
		for i := 2; wk.Pages[slug] != nil; i++ {
			slug = base + "-" + strconv.Itoa(i)
		}
	}
	p := wk.Pages[slug]
	if p == nil {
		p = &WikiPage{Slug: slug}
		wk.Pages[slug] = p
	}
	p.Title, p.Body, p.UpdatedAt, p.UpdatedBy = title, b.Body, nowISO(), u.Name
	wk.mu.Unlock()
	wk.persist()
	s.app.ag.mu.Lock()
	s.app.ag.audit(u.Name, "wiki: kaydet", slug+" — "+title)
	s.app.ag.dirty = true
	s.app.ag.mu.Unlock()
	jsonOut(w, 200, map[string]any{"ok": true, "slug": slug})
}

// wikiDelete: DELETE /api/wiki/{slug} — admin.
func (s *Server) wikiDelete(w http.ResponseWriter, r *http.Request, u *User) {
	slug := r.PathValue("slug")
	wk := s.app.wk
	wk.mu.Lock()
	_, ok := wk.Pages[slug]
	delete(wk.Pages, slug)
	wk.mu.Unlock()
	if !ok {
		errOut(w, 404, "sayfa bulunamadı")
		return
	}
	wk.persist()
	s.app.ag.mu.Lock()
	s.app.ag.audit(u.Name, "wiki: sil", slug)
	s.app.ag.dirty = true
	s.app.ag.mu.Unlock()
	jsonOut(w, 200, map[string]any{"ok": true})
}

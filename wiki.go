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
	Body      string `json:"body"`     // markdown
	Category  string `json:"category"` // kenar çubuğunda gruplama başlığı; boşsa kategorisiz (üstte) listelenir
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
	add := func(slug, title, category, body string) {
		w.Pages[slug] = &WikiPage{Slug: slug, Title: title, Category: category, Body: body, UpdatedAt: now, UpdatedBy: "sistem"}
	}
	add("baslarken", "Başlarken", "", `Network Yönetimi'ne hoş geldiniz. İlk kurulumdan sonra sırayla yapılacaklar:

1. **Güvenlik duvarınızı ekleyin.** Ad, adres ve API anahtarını girip bağlantıyı test edin. [[settings|Ayarlar sayfasına git]]
2. **Ajan kurun.** En az birkaç bilgisayara ajan kurarak yazılım, oturum ve yama bilgisi toplamaya başlayın. [[agents|Ajanlar sayfasına git]]
3. **İlk taramayı başlatın.** Üst çubuktaki "Taramayı başlat" ile ağ envanterini çıkarın. [[dash|Genel bakış sayfasına git]]
4. **Açık tarama ve yama durumuna bakın.** Bilinen güvenlik açıkları ve eksik Windows güncellemeleri burada listelenir. [[ports|Açık Tarama sayfasına git]] · [[patches|Yama Yönetimi sayfasına git]]
5. **Uyarıları gözden geçirin.** Yeni/riskli cihaz, yasaklı yazılım ve ajan uyarıları burada toplanır. [[alerts|Uyarılar sayfasına git]]

Her ekranın sağ üstündeki **"?"** simgesi, o ekranla ilgili wiki sayfasını burada açar.`)
	add("agents", "Ajanlar", "Yönetim", `Bu ekran, Network Yönetimi ajanı kurulu bilgisayarları listeler.

## Ne görürsünüz
- Bilgisayar adı, IP, işletim sistemi, son görülme zamanı, ajan sürümü.
- Çevrimiçi/çevrimdışı durumu (3 dakikadan uzun süredir check-in yapmayan ajan çevrimdışı sayılır).

## Yapabilecekleriniz
- Bir veya birden çok bilgisayar seçip yazılım kurma/kaldırma, hizmet kontrolü, port engelleme gibi komutlar gönderebilirsiniz.
- Bilgisayar satırına tıklayarak donanım, yazılım, hizmetler, kablosuz ağ ve yama durumu gibi ayrıntıları görebilirsiniz.

## Sık sorulan
**Bir bilgisayar hiç görünmüyor:** Ajan kurulumu Acronis ile yapılır; kurulumdan sonra ilk check-in'in gelmesi birkaç dakika sürebilir.`)

	add("sw", "Yazılım Yönetimi", "Taramalar", `Ağdaki tüm bilgisayarlarda kurulu yazılımların envanterini gösterir.

## Ne görürsünüz
- Yazılım adı, sürüm, yayıncı, kurulu olduğu bilgisayar sayısı.
- Yasaklı yazılım listesi ile eşleşen kurulumlar vurgulanır.

## Yapabilecekleriniz
- Belirli bir yazılımı seçili bilgisayarlardan uzaktan kaldırabilirsiniz (ajan üzerinden, sessiz kaldırma destekleniyorsa).
- Yasaklı yazılım listesini Ayarlar'dan düzenleyebilirsiniz.`)

	add("ports", "Açık Tarama", "Taramalar", `Ağdaki bilgisayar ve cihazlarda açık portları, bilinen güvenlik açıklarını, hizmet risklerini ve uyumluluk durumunu tarar.

## Alt sekmeler
- **Bulgular:** tespit edilen açık port/servis bulguları, önem derecesine göre.
- **Cihazlar:** taranan her cihazın özet durumu.
- **Servisler:** Windows hizmetlerinin risk değerlendirmesi (gereksiz/riskli çalışan hizmetler).
- **Uyumluluk:** bilinen güvenlik standartlarına (CIS benzeri) göre kontrol sonuçları.
- **Web/Güvenlik duvarı/Wifi/SQL DB pentest:** daha kapsamlı, özel taramalar.

## Dikkat
Tarama yalnızca özel (private) IP aralıklarında ve sömürü/kaba kuvvet denemesi yapmadan çalışır; tek seferde en çok 4096 adres taranır.`)

	add("phish", "Oltalama Simülasyonu", "Taramalar", `Çalışanların oltalama (phishing) farkındalığını ölçmek için kontrollü, sahte e-posta kampanyaları oluşturmanızı sağlar.

## Nasıl çalışır
1. Bir şablon seçin veya kendi şablonunuzu yazın.
2. Hedef kullanıcıları AD'den veya elle seçin.
3. Kampanyayı başlatın; kimlerin sahte bağlantıya tıkladığı ve bilgi girişi yaptığı (yalnızca kullanıcı adı/e-posta alanı) izlenir.

## Önemli güvenlik notu
Sahte açılış sayfasına girilen **parola hiçbir zaman okunmaz, kaydedilmez veya sunucuya gönderilmez** — yalnızca kullanıcı adı/e-posta alanı ve tıklama zamanı tutulur. Bu davranış değiştirilemez.

## Hedefli farkındalık e-postası
Belirli kişilere, kampanyadan bağımsız olarak doğrudan farkındalık eğitimi e-postası gönderebilirsiniz; bu işlem de denetim kaydına yazılır.`)

	add("sess", "Oturumlar", "İzleme", `Bilgisayarlardaki açılış/kapanış ve kullanıcı oturum açma/kapama (logon/logoff) olaylarını toplar.

## Ne görürsünüz
- Günlük özet: hangi bilgisayar ne zaman açıldı/kapandı, kim oturum açtı.
- Bilgisayar bazlı geçmiş ve açık kalma süresi.
- RDP ile uzaktan bağlantılar, kaynak IP ile birlikte.

## KVKK notu
Oturum verisi kişisel veridir. Bu veriye dayalı tutanak/rapor metinleri paylaşılmadan önce İK/hukuk onayından geçirilmelidir.`)

	add("assets", "Envanter Takibi", "İzleme", `Donanım envanterinin zimmet/iade/hurda süreçlerini ve kurtarma listesini yönetir.

## Yapabilecekleriniz
- Yeni cihaz ekleyebilir, Excel'den toplu içe aktarabilirsiniz.
- Bir cihazı bir çalışana zimmetleyebilir, iade alabilir veya hurdaya ayırabilirsiniz.
- Zimmet/iade tutanak metinleri burada oluşturulur — kişisel veri içerdiğinden İK/hukuk onayı gerekir.
- Kurtarma listesi: arızalı/kayıp cihazların takibi için ayrı bir liste.`)

	add("patches", "Yama Yönetimi", "Taramalar", `Windows bilgisayarlardaki eksik güvenlik güncellemelerini (Windows Update) tarar ve seçtiğiniz güncellemeleri uzaktan, sizin onayınızla kurar.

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

	add("settings", "Ayarlar", "Yönetim", `Sunucunun yapılandırıldığı yer: kullanıcılar ve roller, Palo Alto güvenlik duvarları, ağ/DNS ayarları, tarama zamanlaması, güncelleme ve lisans bilgisi.

## Alt sekmeler (örnek)
- **Kullanıcılar:** hesap oluşturma, rol atama (admin/izleyici), profil resimleri.
- **Güvenlik duvarları:** Palo Alto API bağlantı bilgileri (yalnızca okuma; Commit kapalı).
- **Güncelleme:** sunucu/ajan sürüm durumu, geçmiş güncellemeler.
- **Lisans:** deneme süresi durumu, lisans anahtarı yükleme.

## Güvenlik notu
Palo Alto API erişimi her zaman salt okunur tutulur — bu sunucu üzerinden güvenlik duvarı yapılandırması değiştirilemez (Commit işlemi kapalıdır).`)

	add("dash", "Genel Bakış", "İzleme", `Giriş yapınca açılan ana sayfa; sunucunun, ağın ve cihazların özetini tek bakışta gösterir.

## Ne görürsünüz
- Sunucu kaynak kullanımı (işlemci/bellek/disk), çalışma süresi, veritabanı boyutu.
- Güvenlik duvarlarının bağlantı durumu, son tarama zamanı, alt ağ/DNS özeti.
- Son 60 dakikalık anlık trafik akışı (güvenlik duvarı günlüklerinden).
- Çevrimiçi/yeni cihaz sayısı, 24 saatlik trafik, engellenen bağlantı sayısı, ajanlı bilgisayar sayısı.
- En güncel açık uyarılar listesi.

## Yapabilecekleriniz
- **Taramayı başlat:** tüm yapılandırılmış güvenlik duvarlarından anlık bir envanter taraması tetikler.
- **Yenile:** sayfadaki özet verileri yeniden çeker.`)

	add("list", "Envanter Tarama", "Taramalar", `Ağda tespit edilen tüm cihazların tam listesini ve süzülebilir envanter tablosunu gösterir.

## Ne görürsünüz
- Her cihazın IP/MAC adresi, adı, türü, alt ağı/lokasyonu, çevrimiçi durumu, ilk/son görülme zamanı.
- Yeni görülen cihazlar ayrıca işaretlenir (kenar çubuğundaki rozet de bunu gösterir).

## Yapabilecekleriniz
- Sütun başlıklarına tıklayarak sıralayabilir, her sütunun altındaki kutulardan süzebilirsiniz.
- Birden çok cihazı seçip toplu onaylama/etiketleme gibi işlemler yapabilirsiniz.
- Süzülmüş tabloyu CSV olarak indirebilirsiniz.
- Bir cihaza tıklayınca sağda ayrıntı paneli (trafik, açık portlar, sahiplik vb.) açılır.`)

	add("nets", "Alt Ağlar", "Yönetim", `Güvenlik duvarı arayüzlerinden öğrenilen ve elle eklenen alt ağların listesidir.

## Ne görürsünüz
- Her alt ağın adresi, ilişkili arayüz/zone, lokasyon adı, toplam ve çevrimiçi cihaz sayısı.

## Yapabilecekleriniz
- Bir alt ağa tıklayınca Envanter Tarama ekranında o ağın cihazları süzülmüş olarak açılır.
- Lokasyon adlarını buradan düzenleyebilir, yeni alt ağ ekleyebilirsiniz.`)

	add("schema", "Ağ Şeması", "İzleme", `Güvenlik duvarlarını, alt ağları ve VPN bağlantılarını görsel bir şema üzerinde gösterir.

## Ne görürsünüz
- Altıgen: güvenlik duvarı. Kutular: alt ağlar (çevrimiçi cihaz oranı dolgu çubuğuyla gösterilir).
- Kesikli yeşil çizgi: etkin IPsec/VPN tüneli; kırmızı: kapalı tünel.

## Yapabilecekleriniz
- Yakınlaştır/uzaklaştır, ekrana sığdır veya gerçek boyutta görüntüleyin.
- "Tüm cihazları göster" ile alt ağ kutuları yerine tek tek cihazları görebilirsiniz; bir cihaza tıklayınca ayrıntı paneli açılır.
- Bir alt ağa tıklayınca Envanter Tarama'da o ağ süzülür.`)

	add("vpn", "VPN", "İzleme", `Güvenlik duvarlarındaki IPsec site-to-site tünelleri ve GlobalProtect (SSL VPN) kullanıcı bağlantılarını listeler.

## Ne görürsünüz
- IPsec tünellerinin adı, karşı uç, durumu (etkin/kapalı) ve trafiği.
- SSL VPN'e bağlı kullanıcılar, bağlandıkları IP ve süre.

## Dikkat
Bu bilgiler güvenlik duvarının API'sinden yalnızca okunur; buradan tünel/kullanıcı yapılandırması değiştirilemez.`)

	add("alerts", "Uyarılar", "İzleme", `Yeni/riskli cihaz, yasaklı yazılım, kapanan ajan, açık güvenlik açığı gibi otomatik tespit edilen durumların bildirildiği yerdir.

## Ne görürsünüz
- Her uyarının türü, önem derecesi, ilgili cihaz/bilgisayar ve zamanı.
- Üstteki açılır menüden "Çözülenler dahil" seçilerek geçmiş/çözülmüş uyarılar da görülebilir.

## Yapabilecekleriniz
- Bir uyarıya tıklayınca ayrıntıları (ve varsa "portu kapat" gibi hızlı işlemler) görünür.
- Bir uyarıyı çözüldü olarak işaretleyebilir veya tümünü okundu yapabilirsiniz.
- Uyarı kurallarını ve e-posta/webhook bildirimini Ayarlar › Uyarılar'dan yapılandırabilirsiniz.`)

	add("traffic", "Trafik", "İzleme", `Güvenlik duvarı günlüklerinden toplanan ağ trafiğini cihaz, uygulama, alt ağ/lokasyon ve engellenen bağlantılar kırılımında gösterir.

## Alt sekmeler
- **Cihazlar:** hangi cihaz ne kadar veri gönderip aldı.
- **Uygulamalar:** trafiğin uygulama/protokol bazında dağılımı.
- **Alt ağ / Lokasyon:** toplam trafiğin alt ağ veya lokasyon bazında kırılımı.
- **Engellenenler:** güvenlik duvarının reddettiği bağlantı denemeleri.`)

	add("ad", "AD Bilgisayarları", "Yönetim", `Active Directory'den senkronize edilen bilgisayar hesaplarının listesidir.

## Ne görürsünüz
- Bilgisayar adı, OU (organizasyon birimi), son oturum açan kullanıcı, AD'deki son değişiklik zamanı.
- Ajanı kurulu olup olmadığı (eşleştirme varsa) burada da görülebilir.

## Kullanım
Oltalama Simülasyonu'nda hedef kullanıcı seçerken ve raporlarda bilgisayar/kullanıcı eşleştirmesi için kullanılır.`)

	add("map", "Harita", "İzleme", `Ağ cihazlarını coğrafi/konumsal değil, topolojik bir haritada gösterir: güvenlik duvarları, sunucular, yazıcılar, kameralar ve diğer cihazlar.

## Simgeler
Şekil ve renk açıklaması sol altta "Güvenlik duvarı / Sunucu / Yazıcı / Ağ cihazı / Kamera / Diğer" olarak gösterilir. Kesikli çerçeve çevrimdışı, boyut ise trafik miktarını belirtir.

## Yapabilecekleriniz
- Haritada gezinebilir, bir cihaza tıklayınca sağda ayrıntı paneli açılır.
- "Taramayı başlat" ile haritayı güncel envanterle yeniler.`)

	add("wiki", "Wiki", "Yönetim", `Bu, tam da şu an okumakta olduğunuz sayfa — sistemin iç bilgi bankası.

## Ne işe yarar
Her ekranın sağ üstündeki **"?"** simgesine basıldığında, o ekranla ilgili wiki sayfası burada, yan panelde açılır. Böylece kullanıcılar ekranları tek tek sormak yerine kendi başlarına yardıma ulaşabilir.

## Yöneticiler için
- Sol taraftaki **"+ Yeni sayfa"** ile yeni bir sayfa oluşturabilir, mevcut bir sayfayı **"Düzenle"** ile güncelleyebilirsiniz.
- Sayfaya bir **kategori** vererek kenar çubuğunda ilgili başlık altında gruplanmasını sağlayabilirsiniz; kategori boş bırakılırsa sayfa en üstte, kategorisiz görünür.
- İçerik basit Markdown ile yazılır: `+"`#`"+`, `+"`##`"+` başlık, `+"`**kalın**`"+`, `+"`- madde`"+`, `+"`[bağlantı](https://…)`"+` dış bağlantı. Başka bir wiki sayfasına buton gibi görünen bir bağlantı eklemek için `+"`[[sayfa-slug|Buton metni]]`"+` yazımını kullanabilirsiniz.`)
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
	Category  string `json:"category"`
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
	cats := map[string]bool{}
	for _, p := range wk.Pages {
		if p.Category != "" {
			cats[p.Category] = true
		}
		if q != "" && !strings.Contains(strings.ToLower(p.Title), q) && !strings.Contains(strings.ToLower(p.Body), q) {
			continue
		}
		out = append(out, wikiListItem{Slug: p.Slug, Title: p.Title, Category: p.Category, UpdatedAt: p.UpdatedAt, UpdatedBy: p.UpdatedBy})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title) })
	catList := make([]string, 0, len(cats))
	for c := range cats {
		catList = append(catList, c)
	}
	sort.Strings(catList)
	jsonOut(w, 200, map[string]any{"pages": out, "categories": catList})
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
	var b struct{ Title, Body, Slug, Category string }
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
	category := strings.TrimSpace(b.Category)
	if len(category) > 60 {
		errOut(w, 400, "kategori en fazla 60 karakter olmalı")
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
	p.Title, p.Body, p.Category, p.UpdatedAt, p.UpdatedBy = title, b.Body, category, nowISO(), u.Name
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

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
	} else if fillMissingWikiDefaults(w) {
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
	add("baslarken", "Başlarken", "", `Network Yönetimi'ne hoş geldiniz. İlk kurulumdan ilk uyarıya kadar sırayla yapılacaklar:

1. **Güvenlik duvarınızı ekleyin.** Ad, adres ve API anahtarını girip "Bağlantıyı dene" ile doğrulayın. [[settings|Ayarlar sayfasına git]]
2. **Ajan kurun.** En az birkaç bilgisayara ajan kurarak yazılım, oturum ve yama bilgisi toplamaya başlayın; "Kurulum bilgisi" kurulum komutunu verir. [[agents|Ajanlar sayfasına git]]
3. **İlk taramayı başlatın.** Üst çubuktaki "Taramayı başlat" ile ağ envanterini çıkarın. [[dash|Genel bakış sayfasına git]]
4. **Açık tarama ve yama durumuna bakın.** Bilinen güvenlik açıkları ve eksik Windows güncellemeleri burada listelenir. [[ports|Açık Tarama sayfasına git]] [[patches|Yama Yönetimi sayfasına git]]
5. **Uyarıları gözden geçirin.** Yeni/riskli cihaz, yasaklı yazılım, kapanan ajan ve açık güvenlik açığı uyarıları burada toplanır; e-posta/webhook bildirimini de buradan açarsınız. [[alerts|Uyarılar sayfasına git]]

Her ekranın sağ üstündeki **"?"** simgesi, o ekranla ilgili wiki sayfasını burada açar.

Takıldığınız bir konu olursa: [[sss|Sık sorulanlar sayfasına git]]

Tanımadığınız bir terim varsa: [[sozluk|Sözlük sayfasına git]]`)
	add("sozluk", "Sözlük", "", `Uygulamada geçen bazı terimlerin kısa açıklaması.

- **Ajan:** bilgisayara kurulan, SYSTEM yetkisiyle çalışan küçük bir Windows hizmeti ("NetworkYonetimiAjan"); yazılım/donanım/oturum/yama bilgisini toplar ve sunucudan gelen tanımlı komutları (kurulum, tarama, port kapatma vb.) uygular.
- **Alt ağ (subnet):** bir IP bloğu (ör. 192.168.30.0/24); güvenlik duvarı arayüzlerinden otomatik öğrenilir veya Ayarlar'da elle eklenir.
- **Zone:** güvenlik duvarındaki arayüz grubu (ör. LAN, DMZ, untrust); bazı zone'lar (untrust/wan/internet gibi) tarama dışında tutulabilir.
- **Lokasyon / Site:** bir alt ağın bağlı olduğu fiziksel yer; o alt ağı öğrenen güvenlik duvarının adından gelir.
- **IPsec tüneli:** iki konum arasındaki şifreli site-to-site VPN bağlantısı.
- **GlobalProtect:** Palo Alto'nun kullanıcı tabanlı SSL VPN çözümü; uzaktaki kullanıcıların ağa bağlanmasını sağlar.
- **CVE:** bilinen bir güvenlik açığına verilen standart kimlik numarası; Açık Tarama'daki bulgularda referans olarak görülür.
- **Zimmet:** bir donanımın belirli bir çalışana teslim edildiğinin kaydı (Envanter Takibi).
- **KVKK:** Kişisel Verilerin Korunması Kanunu; oturum, zimmet ve kullanıcı bazlı raporlar kişisel veri sayılır.
- **MFA / 2FA:** iki adımlı doğrulama; kullanıcı hesaplarına ek bir giriş adımı ekler.
- **Yasaklı yazılım kuralı:** yazılım adında geçen bir ifadeye göre otomatik "yasaklı" uyarısı üreten basit metin eşleşmesi.`)
	add("sss", "Sık sorulanlar", "", `**Bir bilgisayar hiç görünmüyor.** Ajan kurulumu genelde Acronis gibi bir dağıtım aracıyla yapılır; kurulumdan sonra ilk check-in'in gelmesi birkaç dakika sürebilir. [[agents|Ajanlar sayfasına git]]

**Ajan "çevrimdışı" görünüyor ama bilgisayar açık.** Ajan 3 dakikadan uzun süredir sunucuya check-in yapmamış demektir; ağ erişimini, hizmetin çalışıp çalışmadığını ve sunucu adresinin doğru olduğunu kontrol edin.

**Güvenlik duvarı bağlantısı kurulamıyor.** Ayarlar'da girdiğiniz API anahtarının "Operational Requests", günlük (Log) ve XML API okuma iznine sahip, salt okunur bir yönetici hesabına ait olduğundan emin olun; "Bağlantıyı dene" düğmesi hata mesajını gösterir. [[settings:fw|Ayarlar › Güvenlik duvarları sayfasına git]]

**Sunucu HTTP ile mi çalışıyor, HTTPS'e nasıl geçerim?** Dinleme adresi ve HTTPS sertifikası sunucudaki `+"`config.json`"+` dosyasından ayarlanır; ayrıntı Ayarlar › Hakkında'da görülür.

**Bir uyarı yanlış/gereksiz tekrar ediyor.** Uyarıyı "Çözüldü" olarak işaretleyebilir, kök nedeni giderip (yazılımı kaldırma, portu kapatma vb.) tekrar oluşmasını engelleyebilirsiniz. [[alerts|Uyarılar sayfasına git]]

**Ajan veya sunucu güncellemesi nasıl yapılır?** 1.9.1 ve sonrası ajanlar kendini otomatik günceller (Ayarlar'daki moda göre); sunucu güncellemesi ise yeni kurulum dosyasını elle çalıştırmakla yapılır. [[settings:upd|Ayarlar › Güncelleme sayfasına git]]

**Lisans deneme süresi doldu, ne olur?** Sistem salt okunur moda geçer: mevcut veriler görüntülenmeye devam eder ama yazma/işlem uç noktaları kapanır. Lisans anahtarınızı Ayarlar › Lisans'tan yükleyin. [[settings:lic|Ayarlar › Lisans sayfasına git]]

**Palo Alto üzerinde bir değişiklik yapabilir miyim?** Hayır — API erişimi her zaman salt okunurdur (Commit kapalı); bu sunucudan güvenlik duvarı yapılandırması değiştirilemez.

**Oltalama simülasyonunda şifreler kaydediliyor mu?** Hayır, hiçbir zaman — sahte açılış sayfasına girilen parola alanı okunmaz, loglanmaz veya sunucuya gönderilmez; yalnızca kullanıcı adı/e-posta alanı ve tıklama zamanı tutulur. [[phish|Oltalama Simülasyonu sayfasına git]]`)
	add("agents", "Ajanlar", "Yönetim", `Bu ekran, Network Yönetimi ajanı kurulu bilgisayarları listeler.

## Üstteki özet kutuları
Toplam ajan, çevrimiçi, çevrimdışı ve eski sürüm sayıları; bir kutuya tıklayınca tablo o duruma göre süzülür.

## Ne görürsünüz
- Bilgisayar adı, IP, işletim sistemi, son görülme zamanı, kurulu yazılım sayısı, ajan sürümü.
- Çevrimiçi/çevrimdışı durumu (3 dakikadan uzun süredir check-in yapmayan ajan çevrimdışı sayılır).

## Yapabilecekleriniz
- Bir veya birden çok bilgisayar seçip yazılım kurma, ağ taraması (ajan üzerinden) veya envanter yenileme gibi komutlar gönderebilirsiniz.
- Bilgisayar satırına tıklayarak donanım, yazılım, hizmetler, kablosuz ağ ve yama durumu gibi ayrıntıları görebilirsiniz.
- "Kurulum bilgisi" ile yeni bir bilgisayara kurulum için gereken komutu (sunucu adresi + kayıt anahtarı) alırsınız.

## İlgili ekranlar
[[sw|Yazılım Yönetimi sayfasına git]] [[patches|Yama Yönetimi sayfasına git]] [[sess|Oturumlar sayfasına git]]

## Sık sorulan
**Bir bilgisayar hiç görünmüyor:** Ajan kurulumu genelde Acronis gibi bir dağıtım aracıyla yapılır; kurulumdan sonra ilk check-in'in gelmesi birkaç dakika sürebilir.`)

	add("sw", "Yazılım Yönetimi", "Taramalar", `Ağdaki tüm bilgisayarlarda kurulu yazılımların envanterini gösterir.

## Üstteki özet kutuları
Toplam yazılım, yasaklı, birden fazla sürüm ve tek bilgisayarda kurulu sayıları; bir kutuya tıklayınca tablo süzülür.

## Ne görürsünüz
- Yazılım adı, yayıncı, sürüm(ler) ve kurulu olduğu bilgisayar sayısı.
- Yasaklı yazılım listesiyle eşleşen kurulumlar "yasaklı" etiketiyle vurgulanır.
- **Bilgisayar bazında** sekmesinde her bilgisayarın kendi yazılım listesi, **Yazılım taraması** sekmesinde ise son taramalarda kaldırıldığı tespit edilen yazılımların geçmişi vardır.

## Yapabilecekleriniz
- Bu sayfadaki **"Yasaklı yazılım listesi"** kutusundan yasaklı ifadeleri (satır başına bir ifade, yazılım adında geçtiğinde eşleşir) doğrudan buradan düzenleyip kaydedebilirsiniz.
- Tabloyu CSV olarak indirebilirsiniz.`)

	add("ports", "Açık Tarama", "Taramalar", `Ağdaki bilgisayar ve cihazlarda açık portları, bilinen güvenlik açıklarını, hizmet risklerini, uyumluluk durumunu ve isteğe bağlı pentest sonuçlarını tek ekranda toplar. Bu, en çok alt sekmesi olan ekrandır — her biri farklı bir riski gösterir.

## Genel durum sekmeleri
- **Özet:** tüm alt başlıkların (bulgu, hizmet riski, uyumluluk, pentest) tek bakışta özeti.
- **Bulgular:** tespit edilen açık port/servis/CVE bulguları, önem derecesine (kritik/yüksek/orta/düşük) göre süzülebilir liste; bir bulguya tıklayınca neden-çözüm-referans ayrıntısı açılır.
- **Cihazlar:** taranan her cihazın özet durumu (kaç açık port, en yüksek önem derecesi).
- **Açık portlar:** ham port/servis listesi, cihaz ve port bazında.

## Risk ve uyumluluk
- **Servisler:** Windows bilgisayarlardaki çalışan hizmetlerin risk değerlendirmesi (gereksiz/riskli çalışan hizmetler); admin burada hizmeti durdurabilir/başlatabilir, otomatik/elle moduna alabilir.
- **Uyumluluk:** bilinen güvenlik standartlarına (CIS benzeri) göre kontrol sonuçları.
- **Kablosuz:** ajanlı bilgisayarların gördüğü kablosuz ağların (SSID, şifreleme türü) listesi.
- **Harici aygıtlar:** ajanlı bilgisayarlara takılan USB/harici depolama aygıtlarının kaydı.
- **Yedekleme durumu:** ajanlı bilgisayarlarda tespit edilen basit "son yedekleme zamanı" sinyali (Windows Server Backup özeti veya Uygulama olay günlüğündeki bilinen yedekleme ürünü olayları — Acronis, Veeam, vb.). Yedeklerin bütünlüğünü doğrulamaz, yalnızca bir sinyaldir; eşik [[settings|Ayarlar › Uyarılar]]'da ayarlanır. Bunu, Ayarlar › Erişim ve yedek'teki sunucunun **kendi** yapılandırma yedeğiyle (Yedeği indir) karıştırmayın — ikisi tamamen farklı şeylerdir.

## Pentest sekmeleri
**Web pentest**, **Güvenlik duvarı pentest**, **Wifi Ağı pentest** ve **SQL DB pentest**: seçtiğiniz hedefe karşı daha kapsamlı, özel bir tarama başlatmanızı sağlayan ayrı modüllerdir; sonuçları kendi alt sekmelerinde listelenir.

## Diğer
- **Tarama:** port/servis taramasını elle başlatma ve tarama kapsamını (IP aralığı, port listesi) görüntüleme.
- **Rapor:** zaman içindeki eğilim (kaç kritik/yüksek bulgu, geçmiş), CSV indirme.

## Dikkat
Tüm taramalar yalnızca özel (private) IP aralıklarında ve sömürü/kaba kuvvet denemesi yapmadan çalışır; tek seferde en çok 4096 adres taranır.

## İlgili ekranlar
[[patches|Yama Yönetimi sayfasına git]] (eksik Windows güncellemeleri ayrı bir ekrandır)`)

	add("phish", "Oltalama Simülasyonu", "Taramalar", `Çalışanların oltalama (phishing) farkındalığını ölçmek için kontrollü, sahte e-posta kampanyaları oluşturmanızı sağlar.

## Nasıl çalışır
1. Bir şablon seçin veya kendi şablonunuzu yazın.
2. Hedef kullanıcıları AD'den veya elle seçin. [[ad|AD Bilgisayarları sayfasına git]]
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

	add("assets", "Envanter Takibi", "İzleme", `Donanım envanterinin zimmet/iade/hurda süreçlerini ve kurtarma listesini yönetir. Ağda otomatik tespit edilen cihazlardan ayrı, elle tutulan bir demirbaş kaydıdır.

## Yapabilecekleriniz
- Yeni cihaz ekleyebilir, Excel'den toplu içe aktarabilirsiniz.
- Bir cihazı bir çalışana zimmetleyebilir, iade alabilir veya hurdaya ayırabilirsiniz.
- Zimmet/iade tutanak metinleri burada oluşturulur — kişisel veri içerdiğinden İK/hukuk onayı gerekir.
- Kurtarma listesi: arızalı/kayıp cihazların takibi için ayrı bir liste.

## İlgili ekranlar
Ağda otomatik keşfedilen cihazların tam listesi için: [[list|Envanter Tarama sayfasına git]]`)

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
Yalnızca Windows güvenlik güncellemeleri (MsrcSeverity bilgisi olan Microsoft güncellemeleri) taranır; sürücü ve isteğe bağlı özellik güncellemeleri dahil edilmez.

## İlgili ekranlar
[[agents|Ajanlar sayfasına git]] [[ports|Açık Tarama sayfasına git]]`)

	add("hd", "BT Destek", "Yönetim", `Çalışanların BT taleplerini tek ekrandan toplayıp takip etmenizi sağlayan basit bir çağrı (ticket) sistemidir.

## Nasıl çalışır
- Çalışanlar e-postalarını **Ayarlar › BT Destek** altında tanımlı destek kutusuna (ör. destek@leventkimya.com.tr) gönderir.
- Sistem IMAP ile bu kutuyu düzenli aralıklarla kontrol eder, okunmamış her iletiden otomatik bir talep açar (veya konu satırındaki "[Talep #...]" etiketinden mevcut bir talebe ekler).
- Talebin konusu/metni, Ayarlar'da tanımladığınız anahtar kelimelere göre bir kategoriye ve varsa o kategorinin varsayılan teknisyenine atanır.
- Teknisyenler taleplere buradan yanıt yazabilir (yanıt otomatik olarak talep sahibine e-posta gider), iç not düşebilir (e-posta gitmez), durumunu ve atanan kişisini değiştirebilir.
- Talepler elle de ("Yeni talep") oluşturulabilir — e-posta gelmesi şart değildir.

## Durumlar
açık → işlemde → beklemede → çözüldü → kapandı. Müşteri çözülmüş/kapanmış bir talebe tekrar e-posta yazarsa talep otomatik olarak yeniden açılır.

## SLA / yanıt süresi takibi
Her öncelik (acil/yüksek/normal/düşük) için ayrı "ilk yanıt" ve "çözüm" hedef süresi (saat) **Ayarlar › BT Destek**'te tanımlanır (0 = o hedef kapalı). Hedef aşılan açık talepler listede/panelde kırmızı rozetle işaretlenir ve Uyarılar'a düşer; ilk yanıt hedefi aşılan normal/düşük öncelikli talepler otomatik "yüksek"e yükseltilir.

## Hatalı talepleri pasife alma
Yanlışlıkla veya hatalı gönderilmiş talepler yönetici tarafından "Pasife al" ile ana listeden kaldırılabilir (silinmez). "Pasifler" düğmesiyle bu talepler ayrıca görüntülenip gerekirse "Aktif et" ile geri alınabilir.

## Ayarlar › BT Destek
IMAP sunucu/port/kullanıcı/parola/klasör, kontrol sıklığı, giden e-postalarda görünecek gönderen adı/adresi, kategori → anahtar kelime → varsayılan teknisyen eşlemeleri, teknisyen listesi ve SLA hedefleri buradan yönetilir. "Bağlantıyı test et" IMAP girişini doğrular; "Şimdi kontrol et" zamanlamayı beklemeden kutuyu hemen tarar.

## İlgili ekranlar
[[settings|Ayarlar sayfasına git]]`)

	add("settings", "Ayarlar", "Yönetim", `Sunucunun yapılandırıldığı yer: kullanıcılar ve roller, Palo Alto güvenlik duvarları, ağ/DNS ayarları, tarama zamanlaması, güncelleme ve lisans bilgisi.

## Alt sekmeler (örnek)
- **Kullanıcılar:** hesap oluşturma, rol atama (admin/izleyici), profil resimleri.
- **Güvenlik duvarları:** Palo Alto API bağlantı bilgileri (yalnızca okuma; Commit kapalı).
- **Uyarılar:** ajan/disk/yedekleme uyarı eşikleri, e-posta (SMTP) ve webhook (Teams/Slack/Mattermost) bildirimleri.
- **BT Destek:** IMAP, kategori/teknisyen eşlemeleri ve SLA/yanıt süresi hedefleri. [[hd|BT Destek sayfasına git]]
- **Sertifikalar:** izlenecek TLS uç noktaları (host:port) ve bitiş tarihi uyarı eşiği.
- **Güncelleme:** sunucu/ajan sürüm durumu, geçmiş güncellemeler.
- **Lisans:** deneme süresi durumu, lisans anahtarı yükleme.

## Güvenlik notu
Palo Alto API erişimi her zaman salt okunur tutulur — bu sunucu üzerinden güvenlik duvarı yapılandırması değiştirilemez (Commit işlemi kapalıdır).

## Sekmeler
Kullanıcılar · Güvenlik duvarları · DNS ve ağlar · Alt ağlar · Tarama · Trafik · Uyarılar · BT Destek · Sertifikalar · Active Directory · Erişim ve yedek · Denetim kaydı · Güncelleme · Lisans · Hakkında.`)

	add("dash", "Genel Bakış", "İzleme", `Giriş yapınca açılan ana sayfa; sunucunun, ağın ve cihazların özetini tek bakışta gösterir.

## Ne görürsünüz
- Sunucu kaynak kullanımı (işlemci/bellek/disk), çalışma süresi, veritabanı boyutu.
- Güvenlik duvarlarının bağlantı durumu, son tarama zamanı, alt ağ/DNS özeti.
- Son 60 dakikalık anlık trafik akışı (güvenlik duvarı günlüklerinden).
- Çevrimiçi/yeni cihaz sayısı, 24 saatlik trafik, engellenen bağlantı sayısı, ajanlı bilgisayar sayısı.
- En güncel açık uyarılar listesi.

## Yapabilecekleriniz
- **Taramayı başlat:** tüm yapılandırılmış güvenlik duvarlarından anlık bir envanter taraması tetikler.
- **Yenile:** sayfadaki özet verileri yeniden çeker.

## İlgili ekranlar
[[list|Envanter Tarama sayfasına git]] [[ports|Açık Tarama sayfasına git]] [[patches|Yama Yönetimi sayfasına git]] [[alerts|Uyarılar sayfasına git]]`)

	add("list", "Envanter Tarama", "Taramalar", `Ağda tespit edilen tüm cihazların tam listesini ve süzülebilir envanter tablosunu gösterir.

## Ne görürsünüz
- Her cihazın IP/MAC adresi, adı, türü, alt ağı/lokasyonu, çevrimiçi durumu, ilk/son görülme zamanı.
- Yeni görülen cihazlar ayrıca işaretlenir (kenar çubuğundaki rozet de bunu gösterir).

## Yapabilecekleriniz
- Sütun başlıklarına tıklayarak sıralayabilir, her sütunun altındaki kutulardan süzebilirsiniz.
- Birden çok cihazı seçip toplu onaylama/etiketleme gibi işlemler yapabilirsiniz.
- Süzülmüş tabloyu CSV olarak indirebilirsiniz.
- Bir cihaza tıklayınca sağda ayrıntı paneli (trafik, açık portlar, sahiplik vb.) açılır.

## İlgili ekranlar
[[assets|Envanter Takibi sayfasına git]] (elle tutulan zimmet kaydı) [[agents|Ajanlar sayfasına git]]`)

	add("nets", "Alt Ağlar", "Yönetim", `Güvenlik duvarı arayüzlerinden öğrenilen ve elle eklenen alt ağların listesidir. Artık **Ayarlar › Alt ağlar** sekmesinde, "DNS ve ağlar" sekmesinin yanında yer alır.

## Ne görürsünüz
- Her alt ağın adresi, ilişkili arayüz/zone, lokasyon adı, toplam ve çevrimiçi cihaz sayısı.

## Yapabilecekleriniz
- Bir alt ağa tıklayınca Envanter Tarama ekranında o ağın cihazları süzülmüş olarak açılır.
- Lokasyon (site) adı, o alt ağı öğrenen güvenlik duvarının adından gelir; değiştirmek için güvenlik duvarını yeniden adlandırın — bağlı tüm alt ağ ve cihazlara otomatik yansır.
- Güvenlik duvarı arayüzü dışında ek bir ağı taramaya dahil etmek isterseniz "DNS ve ağlar" sekmesindeki **Ek IP blokları** alanına ekleyin; sonraki taramadan itibaren burada listelenir.

## İlgili ekranlar
[[settings:nets|Ayarlar › Alt ağlar sayfasına git]] [[settings:fw|Ayarlar › Güvenlik duvarları sayfasına git]] [[settings:net|Ayarlar › DNS ve ağlar sayfasına git]]`)

	add("schema", "Ağ Şeması", "İzleme", `Güvenlik duvarlarını, alt ağları ve VPN bağlantılarını görsel bir şema üzerinde gösterir.

## Ne görürsünüz
- Altıgen: güvenlik duvarı. Kutular: alt ağlar (çevrimiçi cihaz oranı dolgu çubuğuyla gösterilir).
- Kesikli yeşil çizgi: etkin IPsec/VPN tüneli; kırmızı: kapalı tünel.

## Yapabilecekleriniz
- Yakınlaştır/uzaklaştır, ekrana sığdır veya gerçek boyutta görüntüleyin.
- "Tüm cihazları göster" ile alt ağ kutuları yerine tek tek cihazları görebilirsiniz; bir cihaza tıklayınca ayrıntı paneli açılır.
- Bir alt ağa tıklayınca Envanter Tarama'da o ağ süzülür.

## İlgili ekranlar
[[settings:nets|Ayarlar › Alt ağlar sayfasına git]] [[vpn|VPN sayfasına git]]`)

	add("vpn", "VPN", "İzleme", `Güvenlik duvarlarındaki IPsec site-to-site tünelleri ve GlobalProtect (SSL VPN) kullanıcı bağlantılarını listeler.

## Ne görürsünüz
- IPsec tünellerinin adı, karşı uç, durumu (etkin/kapalı) ve trafiği.
- SSL VPN'e bağlı kullanıcılar, bağlandıkları IP ve süre.

## Dikkat
Bu bilgiler güvenlik duvarının API'sinden yalnızca okunur; buradan tünel/kullanıcı yapılandırması değiştirilemez.`)

	add("alerts", "Uyarılar", "İzleme", `Yeni/riskli cihaz, yasaklı yazılım, kapanan ajan, açık güvenlik açığı gibi otomatik tespit edilen durumların bildirildiği yerdir.

## Üstteki özet kutuları
Toplam, yüksek, orta ve bilgi sayıları; bir kutuya tıklayınca tablo önem derecesine göre süzülür.

## Ne görürsünüz
- Her uyarının türü, önem derecesi, ilgili cihaz/bilgisayar ve zamanı.
- Üstteki açılır menüden "Çözülenler dahil" seçilerek geçmiş/çözülmüş uyarılar da görülebilir.

## Yapabilecekleriniz
- Bir uyarıya tıklayınca ayrıntıları (ve varsa "portu kapat" gibi hızlı işlemler) görünür.
- Bir uyarıyı çözüldü olarak işaretleyebilir veya tümünü okundu yapabilirsiniz.
- Uyarı eşiklerini, e-posta (SMTP) ve webhook bildirimini buradan yapılandırabilirsiniz.
[[settings:alerts|Ayarlar › Uyarılar sayfasına git]]`)

	add("traffic", "Trafik", "İzleme", `Güvenlik duvarı günlüklerinden toplanan ağ trafiğini cihaz, uygulama, alt ağ/lokasyon ve engellenen bağlantılar kırılımında gösterir.

## Üstteki özet kutuları (Cihazlar sekmesi)
Toplam cihaz, indirme ağırlıklı ve yükleme ağırlıklı sayıları; bir kutuya tıklayınca tablo süzülür.

## Alt sekmeler
- **Cihazlar:** hangi cihaz ne kadar veri gönderip aldı.
- **Uygulamalar:** trafiğin uygulama/protokol bazında dağılımı.
- **Alt ağ / Lokasyon:** toplam trafiğin alt ağ veya lokasyon bazında kırılımı.
- **Engellenenler:** güvenlik duvarının reddettiği bağlantı denemeleri.

## İlgili ekranlar
Trafik izlemeyi açma/kapama ve saklama süresi için: [[settings:traf|Ayarlar › Trafik sayfasına git]]`)

	add("ad", "AD Bilgisayarları", "Yönetim", `Active Directory'den senkronize edilen bilgisayar hesaplarının listesidir.

## Ne görürsünüz
- Bilgisayar adı, OU (organizasyon birimi), son oturum açan kullanıcı, AD'deki son değişiklik zamanı.
- Ajanı kurulu olup olmadığı (eşleştirme varsa) burada da görülebilir.

## Kullanım
Oltalama Simülasyonu'nda hedef kullanıcı seçerken ve raporlarda bilgisayar/kullanıcı eşleştirmesi için kullanılır.

## Uzaktan ajan kurulumu (WinRM)
Ajanı olmayan, etkin AD bilgisayar hesapları listede seçilip **"WinRM ile ajan kur"** düğmesiyle toplu kurulum yapılabilir. Yönetici bir kullanıcı adı/parola (yerel veya etki alanı hesabı) girer; sunucu her hedefe WinRM (NTLM) ile bağlanıp ajan paketini indirir, SHA-256'sını doğrular ve "/S /SERVER=... /KEY=..." ile sessiz kurar. Birkaç önemli nokta:
- Hedef bilgisayarda WinRM açık olmalı (çoğu kurumsal ortamda GPO ile zaten açıktır; değilse hedefte elle "Enable-PSRemoting -Force" çalıştırılır) ve girilen hesabın hedefte **yerel yönetici** yetkisi olmalı.
- Yalnızca NTLM desteklenir; Kerberos/CredSSP yoktur — bu nedenle etki alanı hesabıyla da bağlanılsa kimlik doğrulama NTLM üzerinden yürür.
- Girilen parola hiçbir yerde (diskte, günlükte, denetim kaydında) saklanmaz; yalnızca o istek süresince bellekte tutulur ve atılır. Denetim kaydına yalnızca hedef listesi ve sonuç özeti ("3 bilgisayar: 2 başarılı, 1 başarısız") yazılır.
- Hedefte ajan zaten kuruluysa dokunulmadan "zaten kurulu" olarak işaretlenir.
- Gerçek Windows ortamında henüz doğrulanmamıştır (bkz. CLAUDE.md "Gerçek Windows'ta denenmemiş alanlar").

## İlgili ekranlar
AD senkronizasyon ayarları (sunucu adresi, senkronizasyon aralığı) için: [[settings:ad|Ayarlar › Active Directory sayfasına git]]`)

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
- İçerik basit Markdown ile yazılır: `+"`#`"+`, `+"`##`"+` başlık, `+"`**kalın**`"+`, `+"`- madde`"+`, `+"`[bağlantı](https://…)`"+` dış bağlantı. Başka bir wiki sayfasına buton gibi görünen bir bağlantı eklemek için `+"`[[sayfa-slug|Buton metni]]`"+` yazımını kullanabilirsiniz; bir ekranın belirli bir sekmesini açmak için `+"`[[settings:fw|Buton metni]]`"+` gibi sekme anahtarını iki nokta üst üsteyle ekleyin (örn. Ayarlar sekmeleri: users, fw, net, nets, scan, traf, alerts, ad, acc, audit, upd, lic, about).`)
}

// fillMissingWikiDefaults: zaten var olan (boş olmayan) bir wiki deposuna, henüz mevcut
// olmayan varsayılan sayfaları ekler — var olan sayfalara (admin düzenlemiş olabilir)
// dokunmaz. Yeni sürümlerde eklenen sayfaların (ör. sözlük, sık sorulanlar) eski
// kurulumlara da ulaşmasını sağlar. Değişiklik yapıldıysa true döner.
func fillMissingWikiDefaults(w *WikiStore) bool {
	tmp := &WikiStore{Pages: map[string]*WikiPage{}}
	seedWikiDefaults(tmp)
	changed := false
	for slug, p := range tmp.Pages {
		if _, exists := w.Pages[slug]; !exists {
			w.Pages[slug] = p
			changed = true
		}
	}
	return changed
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

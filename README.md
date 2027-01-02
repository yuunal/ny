# Network Yönetimi

Palo Alto güvenlik duvarı (DHCP, ARP, arayüzler, trafik günlükleri) ve yerel DNS'ten cihaz envanteri, ağ haritası ve trafik izleme.

## Kurulum (Windows Server 2019 / 10 / 11)
1. `NetworkYonetimi-Setup-1.0.0.exe` dosyasını sunucuya kopyalayın ve çalıştırın (yönetici onayı ister). Tamam > Tamam.
2. Tarayıcı açılır; ilk ekranda yönetici hesabını oluşturun (bu adım yalnızca sunucunun kendisinden yapılır).
3. Ayarlar > Güvenlik duvarları: ad, adres, API anahtarı girin; "Bağlantıyı dene" > Kaydet.
4. Dashboard > "Taramayı başlat".

Sessiz kurulum: `NetworkYonetimi-Setup-1.0.0.exe /S` (isteğe bağlı `/PORT=8090`). Kaldırma: Programlar ve Özellikler veya `kaldir.exe /uninstall`.

## Dosyalar
- Program: `C:\Program Files\NetworkYonetimi\NetworkYonetimi.exe` (Windows hizmeti "NetworkYonetimi")
- Veri: `C:\ProgramData\NetworkYonetimi\` → `store.json`, `traffic.json`, `secret.key` (birlikte yedekleyin), `config.json` (dinleme adresi, https), `agenv.log`
- Güncelleme: yeni Setup.exe'yi çalıştırın; veriler ve ayarlar korunur.

## config.json
```
{ "listen": "0.0.0.0:8088", "https": false }
```
`https: true` yapınca kendinden imzalı sertifika üretilir (tarayıcı uyarı verir). Değişiklikten sonra hizmeti yeniden başlatın.

## Derleme
`./build.sh` (Go 1.26+) → `dist/NetworkYonetimi-Setup-<sürüm>.exe`. Sürüm numarası `VERSION` dosyasındadır.

## Ajan (v1.1.0)

Ayrı bir Windows hizmeti: `NetworkYonetimiAjan.exe` (sunucudan da indirilir: `/agent/download`).

Kurulum (yönetici olarak):

    NetworkYonetimiAjan.exe /S /SERVER=http://SUNUCU:8088 /KEY=KAYIT_ANAHTARI

Kaldırma: `NetworkYonetimiAjan.exe /uninstall /S`. Elle deneme: `/CONSOLE` (hizmet olmadan).

- Ajan her ~60 sn'de sunucuya bağlanır (dışarı doğru bağlantı; bilgisayarda gelen port açılmaz).
- Komutlar yalnızca tanımlı türlerdir: `uninstall`, `install` (SHA-256 zorunlu, indirilen dosya özeti tutmazsa çalıştırılmaz), `scan` (en çok /22), `refresh`. Rastgele kabuk komutu yoktur.
- Komutlar yalnızca yöneticiler tarafından verilir ve Ayarlar'daki denetim kaydına yazılır.
- Ajan SYSTEM olarak çalışır. Kayıt anahtarını ve sunucuyu koruyun; sunucuyu https ile yayınlayın.
- Ajan verisi: `%ProgramData%\NetworkYonetimiAjan` (agent.json, agent.log).


## 1.27.2 (AD bilgisayarları: seçmeli WinRM kurulumu, uç nokta güvenliği detayı)
- **AD bilgisayarları — WinRM ile seçmeli ajan kurulumu:** listeye seçim kutuları eklendi; bir veya birkaç bilgisayar seçilirse "WinRM ile ajan kur" yalnızca seçilenlere kurulum açar (seçim yoksa eski toplu davranış — ajanı olmayan tüm etkin bilgisayarlar — korunur).
- **Uç nokta güvenliği detayı ve listesi iyileştirildi:** Yazılım Yönetimi › "Uç nokta güvenliği" sekmesindeki bilgisayar detayı artık AD bilgisayarları'ndaki kadar ayrıntılı (her antivirüs/EDR ürünü ayrı kart, imza/gerçek zamanlı koruma durumu, eşleşen yazılım kaydı). Listeleme ızgarası da birden fazla ürün/hizmet kayıtlıysa "+N diğer" rozetiyle bunu gösteriyor.

## 1.27.1 (BT Destek: hazır yanıt şablonları)
- **Hazır yanıt şablonları:** Ayarlar › BT Destek'e eklenen yeni bölümden isim+metin çiftleri olarak tanımlanıyor; talep yanıt ekranında açılır listeden seçilince yanıt kutusuna otomatik doluyor. Metin içindeki `{isim}` talep sahibinin adıyla, `{no}` talep numarasıyla (ör. TKT-000123) değiştiriliyor.

## 1.27.0 (Yönetici özet e-postası, lokasyon sağlık skoru, tutanak bütünlük doğrulama, otomatik tema)
- **Envanter yaşam döngüsü uyarısı:** amortisman süresi dolmuş aktif demirbaşlar için "yenileme zamanı" uyarısı düşüyor; aynı zamanda sık BT Destek talebi alan (son N günde en az X talep) ve amortismanı dolmuş/dolmaya yakın cihazlar için ayrıca "değiştirmeyi düşünün" uyarısı oluşuyor. Eşikler Ayarlar › Uyarılar'dan ayarlanabiliyor.
- **Haftalık/aylık yönetici özet e-postası:** Ayarlar › Uyarılar'a eklenen yeni bölümden açılabiliyor; açık uyarı sayıları, gölge BT bulguları, bekleyen ikinci onaylar ve yama durumunun kısa bir özetini seçilen gün/saatte otomatik e-posta ile gönderiyor ("şimdi gönder" ile anında da denenebiliyor).
- **Konum bazlı ağ sağlık skoru:** Genel bakış'ta, birden fazla lokasyon varsa yeni bir kart beliriyor — her lokasyon için açık port/uyumluluk riski, yedekleme eskiliği ve gölge BT çeşitliliğini tek bir 0-100 skorda birleştirip en sorunlu lokasyonu en üstte gösteriyor.
- **Zimmet/iade/hurda tutanağı bütünlük doğrulama:** yazdırılan/PDF'e kaydedilen her tutanağa artık bir QR kod ve okunabilir bir doğrulama kodu ekleniyor; QR okutulduğunda veya kod girildiğinde (oturum gerekir) belgenin oluşturulduğundan beri değiştirilip değiştirilmediği sunucuda yeniden hesaplanarak gösteriliyor.
- **Karanlık/aydınlık mod otomatik zamanlama:** Hesabım panelinden açılabiliyor; gündüz/gece başlangıç saatlerine göre tema otomatik değişiyor. Tamamen bu tarayıcıya özel bir tercih (tarayıcı hafızasında tutulur); elle tema değiştirmek otomatik modu kapatıyor.

## 1.26.1 (Mobil: panel/sekme taşma düzeltmesi, logoya tıklayınca ana sayfa)
- **Mobil görünümde yatay taşma düzeltildi:** detay paneli (ör. AD bilgisayarları, BT Destek talebi) dar ekranlarda masaüstü genişliğini (340/480/760 px) korumaya devam ediyordu; bu yüzden panel içindeki sekmeler ve alt satırdaki butonlar ekranın sağından kesiliyor/taşıyordu. Artık panel içeriği mobilde ekran genişliğine sığıyor.
- **Yapışkan buton satırları artık sarıyor:** Ayarlar ekranlarındaki "Kaydet / Bağlantıyı test et / Şimdi kontrol et" gibi alt buton satırları (`.sticky`), dar ekranlarda tek satıra sıkışıp taşmak yerine alt satıra sarıyor.
- **"NY" logosuna tıklayınca ana sayfaya dönülüyor:** hem mobil hem masaüstünde üst çubuktaki logoya/başlığa tıklamak Genel bakış ekranını açıyor (önceden tıklanabilir değildi).

## 1.26.0 (IP allowlist/hız sınırlama, parola politikası, yedek geri yükleme testi, gölge BT tespiti, ikinci onay, varlık amortismanı)
- **Entegrasyon API'sine erişim kısıtlamaları:** Ayarlar › Erişim ve yedek'te API anahtarı için artık izinli IP/CIDR listesi ve dakika başına istek sınırı tanımlanabiliyor; listede olmayan bir IP'den gelen istek 403, sınırı aşan istekler 429 ile reddediliyor.
- **Parola politikası ve süre sonu:** yönetici asgari parola uzunluğu, büyük/küçük harf+rakam zorunluluğu ve parola geçerlilik süresi (gün) belirleyebiliyor. Süresi dolan bir kullanıcı (AD kullanıcıları hariç) giriş yaptığında, yeni parola belirleyene kadar kısıtlı bir ekranla karşılaşıyor.
- **Yedekleme geri yükleme testi takibi:** Yedekleme durumu ekranında artık her bilgisayar için "gerçekten geri yüklenebildi mi" elle işaretlenebiliyor (başarılı/başarısız, tarih, not); hiç test edilmemiş veya testi eskimiş yedekler, ajanın raporladığı yedek durumundan bağımsız olarak ayrıca uyarıya düşüyor.
- **Gölge BT / onaylanmamış bulut servisi tespiti:** Trafik ekranına yeni bir "Gölge BT" sekmesi eklendi; Palo Alto trafik günlüklerinde Dropbox, Google Drive, OneDrive, WeTransfer gibi bilinen bulut depolama/dosya paylaşım uygulamaları otomatik tespit edilip listeleniyor, onaylanan servisler ayrı bir listeyle hariç tutulabiliyor ve onaylanmamış kullanım uyarı olarak düşüyor.
- **Riskli işlemler için ikinci onay (four-eyes):** yönetici dilerse kullanıcı silme, toplu yama kurulumu ve güvenlik duvarı tanımı değişikliklerini "ikinci bir yöneticinin onayı olmadan uygulanamaz" hâline getirebiliyor; işlemi isteyen kişi kendi işlemini onaylayamıyor. Yeni "İkinci onay" sekmesinde bekleyen/sonuçlanan işlemler ve kararlar görülebiliyor.
- **Varlık amortisman/değer takibi:** Envanter Takibi kayıtlarına satın alma tarihi ve amortisman süresi (yıl) eklenebiliyor; yeni "Amortisman" sekmesi, seçilen bir tarih itibarıyla (ör. yıl sonu) doğrusal amortisman yöntemiyle her kaydın birikmiş amortismanını ve net defter değerini hesaplayıp toplam/CSV rapor olarak sunuyor.

## 1.25.0 (Entegrasyon API'si, PWA, QR etiketler, yama bakım penceresi, lisans takibi, kullanıcı bazında 2FA)
- **Dışa açık entegrasyon API'si:** Ayarlar › Erişim ve yedek'ten salt-okunur bir API anahtarı oluşturulabiliyor (SIEM/pano/raporlama araçları için). `GET /api/ext/status`, `/devices`, `/alerts`, `/compliance` uçları `X-API-Key` (veya `Authorization: Bearer`) ile çalışır; anahtar yalnızca oluşturulduğu an gösterilir, sunucuda özeti (hash) saklanır.
- **Ana ekrana ekleme (PWA):** Uygulama artık telefon/bilgisayarda ana ekrana eklenebilen bir uygulama gibi kurulabiliyor (manifest + servis çalışanı). Servis çalışanı yalnızca uygulama kabuğunu önbelleğe alıyor; API ve kişisel veri uçlarına hiç dokunmuyor.
- **Envanter Takibi için QR/barkod etiketleri:** her zimmet kaydı için tek tıkla yazdırılabilir QR etiket (tek kayıt veya toplu) üretiliyor; etiketi telefonla okutmak doğrudan ilgili kaydın detay panelini açıyor (oturum açık değilse önce girişe yönlendirip sonra kayda dönüyor).
- **Yama Yönetimi'nde bakım penceresi:** yönetici isterse bir saat aralığı tanımlayarak, elle onayladığı kurulum komutlarının yalnızca bu saatler içinde (ör. geceleri) bilgisayarlara gönderilmesini sağlayabiliyor; kurulum hâlâ yalnızca yönetici tarafından elle başlatılıyor, otomatik/kendiliğinden kurulum yok.
- **Yazılım lisans/sözleşme takibi:** Yazılım Yönetimi'ne yeni bir "Lisans Takibi" sekmesi eklendi — ürün başına koltuk (seat) sayısı ve bitiş tarihi girilebiliyor; kurulu kopya sayısı envanterden anlık hesaplanıyor, koltuk aşımı ve süresi yaklaşan/dolan lisanslar diğer uyarılar gibi Uyarılar'a düşüyor.
- **Kullanıcı bazında 2FA zorunluluğu:** yönetici, Ayarlar › Kullanıcılar'dan belirli bir kullanıcı için iki adımlı doğrulamayı zorunlu kılabiliyor. Zorunlu kılınan ve henüz kurmamış bir kullanıcı giriş yaptığında, kurulumu tamamlayana kadar hesabı kısıtlı bir ekranla karşılaşıyor (yalnızca 2FA kurulumu ve çıkış yapabiliyor).

## 1.24.0 (Kenar çubuğu daraltma, mobil uyumluluk ve görsel ince ayarlar)
- Kenar çubuğu artık daraltılabiliyor: başlık çubuğundaki ok düğmesiyle yalnızca simgeler kalacak şekilde küçültülüp genişletilebiliyor, tercih tarayıcıda hatırlanıyor.
- Boş durum (`Henüz ... yok` gibi) ekranlarına küçük bir simge eklendi; 93 farklı boş-durum görünümünün tamamını kapsıyor.
- Rozet/etiket sistemleri (`.chip`, `.tag`, `.hd-chip`) ortak bir temel üzerine toplandı; görünüşleri aynı kaldı, bakım kolaylaştı.
- Sık tekrarlanan bazı satır-içi stiller (`color:var(--mut)` vb.) ortak yardımcı sınıflara taşındı.
- **Mobil uyumluluk:** dar ekranlarda üst çubuktaki tarama/kullanıcı rozetleri ile tema/çıkış düğmeleri artık kenardan taşıp kesilmiyor; gerektiğinde kendi içinde yatay kaydırılabiliyor, çok dar telefonlarda tarama rozeti gizlenerek yer açılıyor.
- BT Destek ve benzeri ekranlardaki durum kartı şeritleri (3-6 sütun) artık dar ekranlarda otomatik olarak 2-3 sütuna iniyor; önceden sabit sütun sayısı yüzünden telefonlarda kartlar kenardan kesiliyordu.
- Genel bir arka plan/backend gözden geçirmesinden geçti: kimlik doğrulama, Palo Alto API'nin salt-okunur kalması, açık tarama sınırları (özel IP + 4096 adres tavanı) ve WinRM parola işleme gibi kritik noktalarda ek bir sorun bulunmadı.
- Davranış/işlevsellik değişmedi; yalnızca arayüz ve mobil düzen iyileştirmesi.

## 1.23.0 (Arayüz: profesyonel görünüm yenilemesi)
- Kartlar, KPI/durum kutuları, modal pencereler, açılır panel ve araç çubuğuna tutarlı bir gölge/derinlik sistemi eklendi (`--shadow-sm`/`--shadow-md`), hem koyu hem açık temada.
- Köşe yuvarlaklığı tek bir ölçeğe (`--r-sm`/`--r-md`/`--r-pill`) toplandı; kartlar ve modallar daha yumuşak 8px köşelerle görünüyor.
- Buton sistemi netleşti: tehlikeli işlem düğmesi (`.btn.dng`) artık yumuşak kırmızı zeminle ayrışıyor ve üzerine gelince dolu kırmızıya dönüyor; yeni bir "hayalet" (`.btn.ghost`) varyantı eklendi.
- Klavyeyle gezinirken odaklanılan düğme/bağlantı/menü öğesi artık belirgin bir halka ile işaretleniyor (erişilebilirlik); form alanlarında odaklanınca ince bir vurgu halkası beliriyor.
- Harita lejantı ve benzeri yarı saydam yüzeyler artık tema değişkenine bağlı (`--legend-bg`), sabit renk kodu kalmadı.
- Sayfa başlığı ve servis/durum kartlarında ufak tipografi/boyut düzeltmeleriyle görsel hiyerarşi güçlendirildi.
- Davranış/işlevsellik değişmedi; yalnızca CSS düzeyinde görünüm iyileştirmesi.

## 1.22.0 (WinRM ile uzaktan ajan kurulumu)
- AD bilgisayarları sayfasında, ajanı olmayan etkin AD hesapları seçilip **"WinRM ile ajan kur"** düğmesiyle toplu uzaktan kurulum yapılabiliyor: yönetici bir kullanıcı adı/parola girer, sunucu her hedefe WinRM (NTLM) ile bağlanıp ajan paketini indirir, SHA-256'sını doğrular ve sessiz kurar.
- Parola hiçbir yerde saklanmaz; yalnızca istek süresince bellekte tutulur. Denetim kaydına yalnızca hedef listesi ve sonuç özeti yazılır.
- Yalnızca NTLM desteklenir (Kerberos/CredSSP yok); hedefte WinRM açık ve girilen hesap yerel yönetici olmalı.

## 1.21.9 (Küçük düzeltmeler: isim çakışması, yanıltıcı durum etiketi, eksik Wiki içeriği)
- Açık tarama'daki yeni sekme "Yedekleme" iken, Ayarlar › Erişim ve yedek'teki sunucunun kendi yapılandırma yedeği indirme bölümü de aynı adı taşıyordu; karışmaması için sekme ve ilgili uyarı türü "Yedekleme durumu" olarak yeniden adlandırıldı.
- Yama Yönetimi'nde eksik güncellemesi olmayan bir bilgisayar, kurulum hiç tetiklenmediği için yanıltıcı biçimde turuncu "güncellenmedi" etiketiyle görünüyordu; artık bu durumda yeşil "eksik yok" gösteriliyor (sütun adı da netlik için "Kurulum durumu" oldu).
- Wiki'deki Açık Tarama, BT Destek ve Ayarlar sayfalarına, bu oturumda eklenen Sertifikalar, Yedekleme durumu, SLA takibi ve talep pasife alma özelliklerini anlatan bölümler eklendi (daha önce dokümante edilmemişlerdi).

## 1.21.8 (Yedekleme durumu izleme)
- Ajan, bilgisayarda yedekleme yapılıp yapılmadığına dair basit bir sinyal okumaya başladı: önce Windows Server Backup'ın kendi özetine, yoksa Uygulama olay günlüğünde bilinen yedekleme ürünlerinin (Acronis, Veeam, Backup Exec, NetBackup, ShadowProtect, EaseUS Todo Backup vb.) olaylarına bakıyor; bu her ~3 saatte bir, hafif ve salt okunur şekilde yapılıyor. Bu, yedeklerin bütünlüğünü veya geri yüklenebilirliğini doğrulayan bir entegrasyon değil — yalnızca "son ne zaman başarılı göründü" sinyalidir.
- Açık tarama sayfasına yeni "Yedekleme" sekmesi eklendi: ajanlı her bilgisayar için tespit edilen kaynak, son başarılı yedeklemenin üzerinden geçen gün sayısı (renkli), son başarısız deneme ve bilinen bir yedekleme ürünü hiç tespit edilmediği durumlar listeleniyor.
- Ayarlar › Uyarılar'a "Son yedekleme kaç gün eskiyse uyarı" eşiği eklendi (varsayılan 2 gün). Eşik aşıldığında, hiç başarılı yedekleme görülmediğinde veya son deneme başarısız olduğunda Uyarılar'a "Yedekleme" türünde düşüyor; e-posta/webhook (Teams/Slack) bildirimi açıksa oradan da bildirim gidiyor.

## 1.21.7 (Sertifika son kullanma takibi)
- Yeni Ayarlar › Sertifikalar sekmesi: izlenecek TLS uç noktaları (ör. web paneli, mail sunucusu, VPN ağ geçidi — sunucu adı:port ve isteğe bağlı etiket) tanımlanıyor; her hedef 6 saatte bir otomatik kontrol ediliyor, "Şimdi kontrol et" ile anında da tetiklenebiliyor.
- Her hedef için bitiş tarihi, kalan gün sayısı, sertifikayı veren ve sistem kök sertifikalarıyla güvenilir olup olmadığı (kendinden imzalı/dahili CA tespiti) görüntüleniyor.
- Uyarı eşiğine giren (varsayılan 30 gün, Ayarlar'dan değiştirilebilir) veya süresi dolmuş sertifikalar Uyarılar'a "Sertifika" türünde düşüyor; e-posta/webhook (Teams/Slack) bildirimi açıksa oradan da bildirim gidiyor. Kontrol edilemeyen (bağlantı hatası) hedefler de ayrıca bildiriliyor.

## 1.21.6 (BT Destek: öncelik bazlı SLA/yanıt süresi takibi)
- Eski tek ve genel "SLA süresi (saat)" alanı kaldırıldı; yerine Ayarlar › BT Destek'te her öncelik (acil/yüksek/normal/düşük) için ayrı ayrı "ilk yanıt" ve "çözüm" hedef süresi (saat) tanımlanabiliyor. Varsayılanlar: acil 1/4 saat, yüksek 4/24 saat, normal 8/72 saat, düşük 24/168 saat; 0 yazılırsa o hedef kapanır.
- Hedef aşılan açık talepler, talep listesinde ve panelinde kırmızı "İlk yanıt gecikti" / "Çözüm süresi aşıldı" rozetiyle hemen görünüyor; liste üstüne "SLA aşıldı" sayaç kartı eklendi (tıklanınca yalnızca gecikenleri gösterir).
- Aynı aşım Uyarılar'a da düşüyor — dolayısıyla Ayarlar › Uyarılar'da e-posta/webhook (Teams/Slack) bildirimi açıksa oradan da bildirim gidiyor. İlk yanıt hedefi aşılan normal/düşük öncelikli talepler otomatik "yüksek"e yükseltilmeye devam ediyor.
- Not: SLA saati takvim saati olarak işler (mesai saati/hafta sonu ayrımı yapmaz); hedefleri buna göre belirleyin.

## 1.21.5 (Mobil: sol menü gizlenebilir)
- Mobil/dar ekranlarda sol menü artık içeriği sıkıştırmıyor: varsayılan olarak gizli, üst çubuktaki ☰ düğmesiyle kayarak açılıyor, karartılmış arka plana veya bir menü öğesine tıklayınca otomatik kapanıyor. Masaüstü görünümü (sabit, her zaman açık sol menü) değişmedi.

## 1.21.4 (BT Destek: talepleri pasife alma)
- Hatalı/geçersiz gönderilen talepler artık yönetici tarafından "Pasife al" ile listeden kaldırılabiliyor (silinmiyor, yalnızca ana listede görünmüyor). Yöneticiler "Pasifler" düğmesiyle pasife alınmış talepleri ayrıca görüntüleyip gerekirse "Aktif et" ile geri alabilir. Bu işlem hem talep listesindeki satırdan hem de talep panelinden yapılabilir; yalnızca yöneticilere açıktır.

## 1.21.3 (BT Destek: talep ekranı yeniden tasarlandı, gövde karakter seti düzeltmesi)
- Düzeltme: gelen e-postanın gövdesi (iç metni) de "Kimden" başlığıyla aynı karakter seti sorunundan etkileniyordu — ör. ISO-8859-9 kodlu bir gövde "Yusuf �nal" gibi bozuk görünüyordu. Gövde de artık başlıktaki gibi ilan edilen karakter setinden (charset) UTF-8'e çevriliyor.
- Talep paneli (ve listesi) e-posta istemcisine benzer, daha düzenli bir görünüme kavuşturuldu: gönderen için renkli baş harf rozeti, listede konunun altında kısa önizleme metni, öncelik için renkli nokta, panelde durum/öncelik/kategori/teknisyen/demirbaş alanları kompakt bir araç çubuğunda, ileti geçmişi gelen/giden/iç not olarak görsel olarak ayrıştırılmış balonlarda, yanıt kutusu ayrı bir "yazma alanı" olarak gösteriliyor. Panel de daha geniş açılıyor.

## 1.21.2 (BT Destek: Türkçe karakterli gönderen adı ayrıştırma düzeltmesi, "Kontrol et" düğmesi)
- Düzeltme: gelen e-postanın "Kimden" başlığındaki gösterim adı eski e-posta istemcilerinin sıkça kullandığı bir karakter setiyle (ör. `iso-8859-9`/Türkçe) kodlanmışsa, Go'nun varsayılan ayrıştırıcısı bunu tanımayıp hata veriyor ve e-posta adresi boş kaldığı için talep **sessizce** oluşturulmuyordu (IMAP bağlantısı ve arama tamamen başarılı görünse de). Artık `iso-8859-9`, `windows-1254` dahil geniş bir karakter seti listesi destekleniyor; tanınmayan bir set olsa bile hataya düşülmeyip veri olduğu gibi işleniyor.
- BT Destek ana sayfasına (yöneticiler için) doğrudan "Kontrol et" düğmesi eklendi; Ayarlar > BT Destek'e gitmeden posta kutusu elle kontrol edilebiliyor.

## 1.21.1 (OAuth2 IMAP: zaman aşımı düzeltmesi)
- Düzeltme: OAuth2 kimlik doğrulamasında Azure AD'den token alma isteği, IMAP bağlantısı açılırken konan tek seferlik zaman aşımı (deadline) bütçesini tüketip "giriş başarısız: ... i/o timeout" hatasına yol açabiliyordu (ağ/güvenlik duvarı sorunu değildi). Artık her IMAP komutundan (ve XOAUTH2 kimlik doğrulamasından) önce zaman aşımı tazeleniyor.
- Ayarlar > BT Destek'teki OAuth2 açıklama metni, gerçek yetkilendirme yöntemini (Exchange Online PowerShell'de `New-ServicePrincipal` + `Add-MailboxPermission` ile kutuya özel erişim) doğru şekilde yansıtacak şekilde düzeltildi — önceki sürümde yanlışlıkla "Application Access Policy" yazıyordu.

## 1.21.0 (BT Destek: IMAP için OAuth2/XOAUTH2 desteği)
- Microsoft 365/Exchange Online, Basic Authentication (kullanıcı adı/parola) ile IMAP girişini kapatabiliyor ("NO Basic authentication is disabled" hatası). Bu durumda Ayarlar > BT Destek'te "Kimlik doğrulama" alanından "OAuth2 (Azure AD uygulaması)" seçilip, bir Azure AD uygulama kaydının kiracı (tenant) kimliği, istemci (client) kimliği ve istemci parolası (client secret) girilebiliyor. Uygulamaya Exchange Online'da "IMAP.AccessAsApp" izni (admin onaylı) verilip Exchange Online PowerShell'de bir servis sorumlusu (`New-ServicePrincipal`) kaydedilip yalnızca ilgili kutuya `Add-MailboxPermission` ile erişim verilmesi gerekiyor.
- Sunucu, client-credentials akışıyla Azure AD'den erişim anahtarı alıp IMAP'a `AUTHENTICATE XOAUTH2` (RFC 4954) ile giriş yapıyor; istemci parolası diğer sırlar gibi şifreli olarak saklanıyor (ekrana geri gelmez).
- "Bağlantıyı test et" ve otomatik e-posta kontrolü her iki kimlik doğrulama türünü de destekliyor.

## 1.20.0 (BT Destek genişletmeleri: SLA, demirbaş bağlantısı, wiki bağlantısı, AD teknisyen senkronu, teknisyen rolü)
- **SLA/eskalasyon:** Ayarlar > BT Destek'e SLA süresi (saat) eklendi; bir talebe bu süre içinde yanıt verilmezse (son müşteri mesajından beri teknisyen yanıtı yoksa) Uyarılar'a "BT Destek" türünde bir uyarı düşüyor ("Talebi aç" düğmesiyle doğrudan ilgili talebe gidiliyor) ve önceliği düşük/normal ise otomatik "yüksek"e yükseltiliyor. 0: kapalı.
- **Varlık–talep bağlantısı:** Talep oluştururken veya düzenlerken Envanter Takibi'ndeki bir demirbaşa (autocomplete ile) bağlanabiliyor; talep detayında bağlı demirbaşa tıklayınca Envanter Takibi'ndeki kaydı açılıyor. Envanter Takibi'nde ilgili demirbaşın detay panelinde artık "BT Destek talepleri" bölümü var — o demirbaşla ilişkili tüm talepler listelenip tıklanınca açılıyor.
- **Wiki–talep bağlantısı:** Teknisyenler yanıt/iç not kutusuna "+ Wiki bağlantısı ekle" ile bir wiki sayfası linki ekleyebiliyor; talep mesajları artık tam markdown (kalın, liste, kod, dış/iç bağlantı) ile render ediliyor ve eklenen wiki bağlantısına tıklayınca ilgili sayfa panelde açılıyor.
- **AD senkron teknisyen listesi:** Ayarlar > BT Destek > Teknisyenler'e bir AD grubu adı girilip "AD'den senkronla" ile o gruptaki (devre dışı olmayan) kullanıcılar ad/e-posta bilgileriyle teknisyen listesine otomatik ekleniyor; talep atama alanında da teknisyen adları otomatik tamamlanıyor (AD grubu tanımlıysa oradan, değilse daha önce kullanılan teknisyen adlarından).
- **Teknisyen rolü:** Kullanıcılara artık admin/izleyici yanında "teknisyen" rolü de verilebiliyor — BT Destek'te talep oluşturma/yanıtlama/durum-öncelik-teknisyen/demirbaş güncelleme konusunda tam yetkili, ama Ayarlar ve diğer yönetici işlemlerine erişimi yok.
- Düzeltme: talep oluştururken gönderen adı/e-postası ve demirbaş alanları sunucuya hiç gönderilmiyordu (JSON alan eşleşmesi eksikti); düzeltildi.

## 1.19.0 (Uç nokta güvenliği listesi, BT Destek ticket sistemi)
- **Yazılım Yönetimi > Uç nokta güvenliği (yeni sekme):** her bilgisayarın antivirüs/EDR ürünü (ad, sürüm, etkin/devre dışı, gerçek zamanlı koruma, imza güncel/eski), Windows Güvenlik Duvarı profil durumu (Etki Alanı/Özel/Genel açık mı kapalı mı) ve online/offline durumu tek tabloda listeleniyor. Seçilen bilgisayarların tümünde veya tek tek "AV imzasını güncelle" (yalnızca Microsoft Defender için `Update-MpSignature` tetiklenir; üçüncü taraf ürünlerde açık bir hata mesajıyla yönlendiriliyor) ve "Güvenlik duvarını etkinleştir" (üç profili de açar) işlemleri yapılabiliyor; işlem durumu (başlatıldı/devam ediyor/tamamlandı/başarısız) tabloda ve detay panelinde görülüyor.
- **BT Destek (yeni menü):** çalışanların bir destek kutusuna (ör. destek@firma.com) gönderdiği e-postalardan otomatik talep (ticket) oluşturan basit bir çağrı yönetim sistemi. Kutu IMAP ile düzenli aralıklarla kontrol edilir; her yeni e-posta konu/metnine göre tanımlı anahtar kelimelerle bir kategoriye ve varsa o kategorinin varsayılan teknisyenine otomatik atanır (konudaki "[Talep #...]" etiketiyle var olan talebe de eklenebilir — müşteri çözülmüş bir talebe tekrar yazarsa talep otomatik yeniden açılır). Teknisyenler taleplere yanıt yazabilir (otomatik olarak talep sahibine e-posta gider, Uyarılar'daki SMTP sunucusu üzerinden), iç not düşebilir (e-posta gitmez), durum/kategori/öncelik/teknisyen atayabilir. Talepler elle de oluşturulabilir. Tüm ayarlar (IMAP sunucu/port/kullanıcı/parola/klasör/kontrol aralığı, giden e-postada görünen gönderen, kategori → anahtar kelime → varsayılan teknisyen eşlemeleri, teknisyen listesi) Ayarlar > BT Destek'te parametrik; "Bağlantıyı test et" ve "Şimdi kontrol et" düğmeleri var.

## 1.18.9 (Yama kurulum durumu, Açık Tarama Özetinde hızlı kazanımlar ve tıklanabilir kategori tablosu)
- **Yama Yönetimi:** "Seçilenlere tüm yamaları yükle" veya tek bilgisayarın panelinden kurulum başlatıldığında DURUM sütununda artık **güncellenmedi / başlatıldı / devam ediyor / tamamlandı / başarısız** bilgisi gösteriliyor (komut ajana ulaşıp tamamlanana kadar otomatik güncellenir).
- **Açık Tarama > Özet:** "Kategoriye göre hızlı bakış" artık tablo olarak gösteriliyor; satıra tıklayınca ilgili sekmeye gidiyor. Rapor sekmesindeki "Hızlı kazanımlar: önce bunları düzeltin" tablosu Özet'e de eklendi; hem Özet hem Rapor'da satıra tıklayınca ilgili sekmeye (gerekirse önem derecesine göre süzülmüş Bulgular'a) gidiliyor.

## 1.18.8 (Açılır kutu rengi düzeltmesi, Yazılım Yönetimi'nin tüm sekmeleri sütun süzmeli)
- **Koyu temada açılır (select) kutuların beyaz görünme sorunu düzeltildi.** Sayfa hiçbir yerde `color-scheme` bildirmediği için tarayıcı, açılır kutu listelerini (ör. "Tüm türler", "Tüm durumlar" gibi süzgeçler) kendi varsayılan açık temasıyla çiziyordu — koyu arayüzün ortasında beyaz bir kutu gibi parlıyordu. Artık açık/koyu tema tercihine göre tüm açılır kutular, metin kutuları ve kaydırma çubukları uygulamanın kendi renk tonlarıyla uyumlu çiziliyor. Bu düzeltme uygulamanın tamamını (Envanter Tarama, Yama Yönetimi, Ajanlar, vb.) kapsıyor.
- **Yazılım Yönetimi > Bilgisayar bazında:** üstte diğer sekmelerle tutarlı özet kutuları eklendi (toplam bilgisayar, yasaklı yazılımı olan, ajansız, toplam yazılım kaydı); kutulara tıklayınca liste süzülüyor.
- **Yazılım Yönetimi > Yazılım taraması:** elle yazılmış tablo, diğer sayfalardaki gibi sütun bazlı süzgeçli ve sıralanabilir tabloya (sütun süzme, toplu seçim) taşındı.

## 1.18.7 (Açık Tarama rapor grafiği, Ajanlar'da sütun süzme, tüm sekmelerde kutu çerçeve)
- **Rapor eğilim grafiği düzeltildi:** az sayıda günlük kayıt olduğunda çubuklar artık ekranın kenarlarına yapışmak yerine doğal bir aralıkla soldan başlıyor.
- **Günlük/Haftalık/Aylık görünüm** eklendi: uzun aralıklarda (ör. Son 1 yıl) grafik haftalık veya aylık olarak toplulaştırılıp okunabilir hale getirilebiliyor. (Saatlik görünüm eklenmedi — sunucu zaten günde yalnızca bir anlık görüntü tutuyor.)
- **"Açık sorun" kutusundaki önem rozetleri** (kritik/yüksek/orta/düşük) artık tıklanabilir: tıklayınca Bulgular sekmesine o önemle süzülmüş geçiliyor, tekrar tıklayınca süzgeç kalkıyor. Hem Özet hem Rapor sekmesinde.
- **Ajanlar sayfasına sütun bazlı süzme** eklendi (Bilgisayar, IP, İşletim sistemi, Kullanıcı, Yazılım, Son görülme, Sürüm) — üstteki özet kutuları korunarak.
- **Tüm sekmeler artık her zaman ince bir çerçeveyle kutu gibi görünüyor** (önceden yalnızca etkin sekme çerçeveliydi).

## 1.18.6 (Wiki yeniden tasarımı ve içerik güncellemesi)
- **Kenar çubuğu:** her sayfanın yanında küçük bir simge, etkin sayfa sol kenarda teal çizgiyle vurgulanıyor; kategoriler küçük başlıklarla ayrılıyor.
- **İçerikteki "sayfasına git" butonları** artık kendi satırında, düzenli bir düğme olarak görünüyor — hem ana Wiki sayfasında hem ekranların sağ üstündeki "?" popup'ında.
- **İki yeni sayfa:** "Sözlük" (Ajan, Alt ağ, Zone, CVE gibi terimler) ve "Sık sorulanlar".
- **İçerik düzeltmeleri:** Yazılım Yönetimi ve Alt Ağlar sayfalarındaki hatalı yönlendirmeler düzeltildi; Açık Tarama sayfası artık ekrandaki 14 alt sekmenin tamamını doğru anlatıyor.
- **Çapraz bağlantılar:** wiki sayfaları artık birbirine ve Ayarlar'ın ilgili alt sekmesine (ör. "Ayarlar › Alt ağlar") doğrudan bağlantı veriyor.
- Not: içerik düzeltmeleri yalnızca **yeni kurulan** sunucularda tam olarak görünür; mevcut kurulumlar bir sonraki başlatmada yalnızca eksik olan yeni sayfaları (Sözlük, Sık sorulanlar) otomatik alır, zaten var olan sayfaların metni elle düzenlenmedikçe değişmez.

## 1.18.5 (Sekme tasarımı: etkin sekme kutu/çerçeve ile vurgulanıyor)
- Uygulama genelindeki tüm sekmeler (Ayarlar, Yazılım Yönetimi, Yama Yönetimi, Trafik, Envanter Takibi, Oturumlar, Açık tarama, VPN, AD bilgisayarı paneli vb.) yeniden tasarlandı: etkin sekme artık teal renkli bir çerçeve/kutu ile vurgulanıyor, pasif sekmeler düz metin olarak görünüyor.

## 1.18.4 (Alt ağlar Ayarlar'a taşındı, Ajanlar/Uyarılar/Trafik'te süzme kutuları)
- **Alt ağlar:** sol menüden kaldırıldı; Ayarlar › "DNS ve ağlar" sekmesinin yanına yeni bir "Alt ağlar" sekmesi olarak taşındı.
- **Ajanlar:** üstte AD bilgisayarlarındaki gibi tıklanarak süzen özet kutuları eklendi (toplam, çevrimiçi, çevrimdışı, eski sürüm).
- **Uyarılar:** üstte önem derecesine göre tıklanarak süzen özet kutuları eklendi (toplam, yüksek, orta, bilgi).
- **Trafik (Cihazlar sekmesi):** üstte tıklanarak süzen özet kutuları eklendi (toplam cihaz, indirme ağırlıklı, yükleme ağırlıklı).
- **Yazılım:** menüde ve başlıkta "Yazılım Yönetimi" olarak yeniden adlandırıldı.

## 1.18.3 (Lisans dosyası seçimi, elle tetiklenen lisans üretimi)
- **Ayarlar › Lisans:** `.lic` dosyasının içeriğini artık elle kopyalayıp yapıştırmak gerekmiyor; "Dosyadan seç…" düğmesiyle dosya seçilince içerik otomatik dolduruluyor.
- **Lisans üretimi:** GitHub Actions'ta elle tetiklenen "Lisans üret" iş akışı eklendi (`.github/workflows/licensegen.yml`); özel imzalama anahtarı bir GitHub Actions gizli anahtarı (secret) olarak saklanıp müşteri/bilgisayar sınırı/bitiş tarihi girilerek imzalı `license.lic` üretilebiliyor, yerelde Go kurmaya gerek kalmıyor.

## 1.18.2 (Yazılım/Envanter Tarama'da kutularla süzme, kullanıcılar ve roller tasarımı)
- **Yazılım:** üstteki arama kutusu kaldırıldı; Açık tarama'daki gibi tıklanarak süzen özet kutuları eklendi (Toplam yazılım, Yasaklı, Birden fazla sürüm, Tek bilgisayarda kurulu).
- **Envanter Tarama:** AD bilgisayarları ekranındaki gibi üst özet kutuları eklendi (Toplam cihaz, Çevrimiçi, Çevrimdışı, Ajanlı, Ajansız); kutulara tıklayarak tablo süzülüyor.
- **Ayarlar › Kullanıcılar ve roller:** liste artık bir tablo olarak gösteriliyor (kullanıcı, rol, giriş türü, MFA rozetleri); düzenleme alanları satıra tıklayınca açılıyor.

## 1.18.1 (Menü düzeni, kategorili Wiki, her ekrana yardım, yama sürüm sütunu ve süzme)
- **Menü düzeni:** "Yama Yönetimi", "Envanter Tarama" ve "Yazılım" artık "Taramalar" altında; "Yapılandırma" grubu kaldırıldı, içindekiler (Alt ağlar, Ajanlar, AD bilgisayarları) ve Wiki "Yönetim" altına taşındı.
- **Wiki'de kategoriler:** sayfalara kenar çubuğunda gruplama için bir kategori verilebiliyor (kategorisiz sayfalar en üstte listelenir). İçerikte `[[ekran-anahtarı|Buton metni]]` yazımıyla doğrudan ilgili ekrana giden buton eklenebiliyor (örn. başlangıç rehberindeki adım adım "… sayfasına git" butonları).
- **Her ekranda yardım:** ana sayfa dahil artık tüm ekranların sağ üstünde "?" simgesi var (toplam 18 sayfa); eksik olan ekranlar için de başlangıç içeriği yazıldı.
- **Yama Yönetimi:** Bilgisayarlar tablosuna işletim sistemi/sürüm sütunu eklendi; üstteki 4 özet kutusu artık tıklanarak tabloyu süzüyor (Kritik/Önemli, Toplam eksik, Taranmış, Tümü).

## 1.18.0 (Yama Yönetimi, Wiki, her ekrana yardım simgesi)
- **Yama Yönetimi:** yeni nav öğesi. "Bilgisayarlar" sekmesi, ajanlı bilgisayarlarda eksik Windows güvenlik güncellemelerini (KB, önem derecesi, boyut, yeniden başlatma gerekip gerekmediği) listeler; "Şimdi tara" ve "Seçilenleri yükle" ile toplu veya bilgisayar başına kurulum tetiklenir, kurulum ajan üzerinden sessiz yapılır. Sunucu her gün çevrimiçi ajanlara otomatik tarama kuyruklar; kurulum her zaman yöneticinin elle onayıyla yapılır. Yama kurulumu **hiçbir zaman otomatik yeniden başlatma yapmaz**, yalnızca gerektiğinde bildirim gösterir. "Ağ cihazları" sekmesi, Palo Alto gibi ajan çalışmayan cihazların mevcut yazılım sürümünü bilgi amaçlı gösterir (kurulum/push yapılmaz). "Geçmiş" sekmesi yama komutlarının denetim kaydını listeler. Tarama yalnızca güvenlik yamalarını (sürücü/isteğe bağlı özellik güncellemeleri hariç) kapsar.
- **Wiki:** admin'in serbestçe sayfa ekleyip düzenleyebildiği iç bilgi bankası (basit Markdown desteği: başlık, kalın, liste, bağlantı). Sistem, her ekranla eşleşen 8 başlangıç sayfasıyla (Ajanlar, Yazılım, Açık Tarama, Oltalama Simülasyonu, Oturumlar, Envanter Takibi, Yama Yönetimi, Ayarlar) birlikte gelir.
- **Her ekranda "?" yardım simgesi:** sağ üstteki "?" simgesine tıklandığında ilgili wiki sayfası yan panelde açılır; yöneticiler buradan doğrudan "Wiki'de düzenle"ye geçebilir. İçerik yoksa "Wiki'de oluştur" bağlantısı sunulur.
- **Dikkat:** Windows Update tarama/kurulum kodu (`cmd/agent/patch_windows.go`) gerçek Windows donanımında henüz denenmemiş yeni bir alandır; geniş dağıtımdan önce küçük bir test bilgisayarında denenmesi önerilir.

## 1.17.0 (Kullanıcı profili ve resim, lisanslama, sunucu detay paneli, yenilenmiş güncelleme ekranı, otomatik sürüm yayınlama)
- **Kullanıcı profili:** sağ üstteki hesap menüsünden açılan "Hesabım" paneline görünen ad, profil resmi (PNG/JPEG/GIF/WEBP, en fazla 2 MB), parola değiştirme (mevcut parolayı doğrulayarak) ve mevcut iki adımlı doğrulama kurulumu bir arada taşındı. AD hesaplarında parola değişikliği burada yapılamaz. Kullanıcılar listesinde de artık her hesabın profil resmi ve görünen adı gösteriliyor.
- **Lisanslama:** kurulumdan itibaren 30 günlük deneme süresi tanınır; süre dolduğunda veriler görüntülenmeye devam eder ama yeni işlem/kayıt (tarama başlatma, ayar değiştirme vb.) engellenir. Ayarlar › Lisans'tan, imzalı bir `.lic` anahtar dosyası (müşteri adı, bilgisayar sınırı, bitiş tarihi) yüklenebilir; anahtar yerel olarak (çevrimdışı) doğrulanır, bir lisans sunucusuna bağlanılmaz. Deneme/lisans süresi dolduğunda üst kısımda bir uyarı şeridi belirir.
- **Sunucu detay paneli:** üst çubuktaki sunucu rozetine tıklandığında işlemci/bellek/disk göstergeleri, son 30 dakikalık ağ trafiği (güvenlik duvarı günlüklerinden), agent/olay/yedek/sertifika/lisans özetini gösteren bir panel açılır.
- **Güncelleme ekranı yenilendi:** kurulu sürüm, son denetim durumu, geri dönüş hazırlığı, agentların hangi sürümde olduğu ve geçmiş güncelleme kayıtları tek bir ekranda; otomatik yerel yedekleme (günlük, son 14 kopya saklanır) arka planda çalışır.
- **Otomatik sürüm yayınlama:** `v<sürüm>` biçiminde bir etiket push edildiğinde GitHub Actions (`.github/workflows/release.yml`) derlemeyi yapar, bir GitHub Release açıp exe'leri yükler ve `surum.json`'u otomatik günceller; bu adım artık elle yapılmıyor.
- **Dikkat:** lisansın bilgisayar/agent sayısı sınırı yalnızca bilgi amaçlı gösterilir, zorla uygulanmaz (yalnızca süre tabanlı salt okunur kısıtlama uygulanır). "Geri dönüş" rozeti yalnızca bir yedeğin var olup olmadığını gösterir; gerçek bir geri alma işlemi henüz yapılmıyor (gerçek Windows'ta denenmemiş ikili değiştirme/hizmet yeniden başlatma riskinden kaçınıldı). Sunucu detayındaki ağ trafiği, sunucunun kendi ağ kartı sayaçları değil, güvenlik duvarı günlüklerinden toplanan toplam trafiktir.

## 1.16.0 (AD OU filtresi, oltalamada sahte gönderen ve hedefli farkındalık e-postası, kutu sekmeler)
- **Active Directory — yalnızca bir OU'dan aktarım:** Ayarlar › Active Directory'de yeni "Yalnızca bu OU'dan aktar" alanı. Boş bırakılırsa Base DN'in tamamı (tüm bilgisayar ve kullanıcılar) eşitlenir; bir OU adı (`Kullanicilar`) ya da tam yol (`OU=Kullanicilar,DC=firma,DC=local`) girilirse yalnızca o OU ve altındaki alt OU'lardaki hesaplar aktarılır.
- **Oltalama — AD hedef seçiciye "Tümünü seç":** AD kullanıcılarından seç penceresinde artık görünen tüm (e-postası olan, filtreyle daraltılmış) kullanıcıları tek tıkla işaretleyip hedeflere ekleyebilirsiniz; manuel e-posta/ad ekleme de aynı şekilde çalışmaya devam eder.
- **Oltalama — sahte gönderen e-postası:** kampanya oluştururken/düzenlerken "Gönderen adı"na ek olarak artık bir "Gönderen e-postası" da serbestçe yazılabilir (simülasyon amaçlı, gerçek olmayan bir adres/alan adı dahil). Boş bırakılırsa Ayarlar › Uyarılar'daki gerçek SMTP gönderen adresi kullanılır. Farkındalık e-postası her zaman gerçek "BT Destek Ekibi" kimliğiyle gönderilir, bu alandan etkilenmez.
- **Oltalama — hedefli farkındalık e-postası:** "Farkındalık e-postası gönder" penceresine yeni "Seçili hedefler…" seçeneği eklendi; tıklayan/veri giren/tümü seçeneklerinin yanında artık kampanyadaki kişiler tek tek işaretlenip yalnızca onlara gönderim yapılabilir. Her gönderim (seçime göre kaç kişiye gidildiği ve hata sayısı) denetim kaydına işlenir.
- **Arayüz — kutu (segment) sekmeler:** uygulama genelindeki tüm sekme çubukları (Açık tarama, Ayarlar alt sekmeleri, Active Directory, Port taraması vb.) artık alt çizgili eski görünüm yerine yuvarlak köşeli, kutu/pil şeklinde bir denetim olarak gösteriliyor.
- **Açık tarama — sekme konumu:** sekme çubuğu artık önem derecesi (kritik/yüksek/orta/düşük/bilgi) kartlarının üzerinde, sayfanın en üstünde yer alıyor.
- **Dikkat:** OU'ya göre daraltılmış LDAP araması gerçek bir AD/LDAP sunucusuna karşı henüz denenmedi; sahte gönderen e-postasıyla gönderim de gerçek bir SMTP sunucusuna karşı geniş çaplı test edilmedi. İlk kullanımda küçük bir test ile doğrulayın.

## 1.15.0 (Pentest kategorileri, AD kullanıcı eşlemesi, oltalama düzeltmeleri)
- **Açık tarama sekme düzeni:** yeni ilk sekme **Özet** (puan, açık sorun sayısı, son 7 gün, kategoriye göre hızlı bakış ve ilgili sekmeye geçiş). **Rapor** sekmesi en sona taşındı.
- **Web uygulama pentest (domain bazlı):** taranacak alan adı listesi tanımlanır; yalnızca HTTP GET istekleri ve bir TLS el sıkışması yapılır — istismar veya kimlik bilgisi denemesi yoktur. Kontrol edilenler: HSTS, clickjacking koruması (X-Frame-Options / frame-ancestors), X-Content-Type-Options, Content-Security-Policy varlığı, sunucu/çatı sürüm bilgisi ifşası, eski TLS sürümü (1.0/1.1), sertifika süresi (doldu veya 30 günden az kaldı), ve sabit bir hassas yol listesinin (`.git/config`, `.env`, `.aws/credentials` vb.) herkese açık olup olmadığı (yalnızca GET, yalnızca HTTP 200 kontrolü). "Kurallar" bölümünden her kontrol ayrı ayrı kapatılabilir; "Şimdi tara" ile elle tetiklenir.
- **Güvenlik duvarı pentest (Palo Alto):** kural tabanı yalnızca okuma (`config get`) ile çekilir — hiçbir kural değiştirilmez veya commit edilmez. Kaynak/hedef/bölge/servis/uygulaması tamamen "any" olan izin kuralları ve oturum sonu loglaması kapalı izin kuralları işaretlenir. Ayarlar › Güvenlik duvarları'nda tanımlı tüm güvenlik duvarları taranır; API anahtarı eksikse uyarı verir, taramayı durdurmaz.
- **Wifi Ağı pentest:** mevcut pasif kablosuz tarama verisine dayanan ayrı bir sekme; "Kurallar" bölümünden H-WIFICONN (açık/WEP ağ bağlantısı) kontrolü kapatılıp açılabilir.
- **SQL DB pentest:** mevcut MSSQL/PostgreSQL/MongoDB/Oracle banner taramasına dayanan ayrı bir sekme; her kontrol "Kurallar" bölümünden ayrı ayrı kapatılabilir (kapatılan kontrol için yeni bulgu üretilmez ve puana dahil edilmez). Ayrı bir tetikleyicisi yoktur, normal açık taramayla birlikte çalışır.
- **AD Bilgisayarları:** artık her bilgisayar için son oturum açan kullanıcının adı, ad soyadı ve e-posta adresi de gösterilir (AD kullanıcı dizini ayrıca eşitlenir, Oturumlar verisindeki "son kullanıcı" ile eşleştirilir). Yeni uç nokta: `GET /api/ad/users`.
- **Oltalama simülasyonu — hata düzeltmeleri:**
  - Kampanya durumu artık her zaman nihai bir duruma ("tamamlandı") ulaşır; önceki sürümde gönderim bittikten sonra bile "çalışıyor" durumunda takılı kalabiliyordu.
  - Henüz gönderilmemiş ("taslak") bir kampanya artık **düzenlenebilir** (ad, şablon içeriği, hedef listesi vb.); yeni `PUT /api/phish/campaign` ucu.
  - Bağlantıya tıklama artık e-postayı da "açıldı" olarak işaretler (çoğu e-posta istemcisi açılma takibi için kullanılan görseli varsayılan olarak engellediğinden, önceden "Tıklandı: 1" iken "Açıldı: 0" görünebiliyordu).
  - Yeni hedef seçim seçeneği: kampanya oluştururken "AD kullanıcılarından seç" ile e-postası tanımlı AD kullanıcıları listeden işaretlenip hedeflere eklenebilir.
- Yeni KB kontrolleri: `WEB-TLSOLD`, `WEB-CERTEXP`, `WEB-HSTS`, `WEB-XFO`, `WEB-XCTO`, `WEB-CSP`, `WEB-BANNER`, `WEB-EXPOSED-PATH`, `FW-ANYANY`, `FW-NOLOG`.
- **Dikkat:** Güvenlik duvarı pentest özelliği gerçek bir PAN-OS cihazında henüz denenmedi (XML yanıt yapısı demo/test ortamında doğrulanmıştır); web pentest kontrolleri de gerçek, çeşitli internet sitelerine karşı henüz geniş çaplı denenmedi. İlk kullanımda sonuçları gözden geçirin.

## 1.14.0 (Taramalar: kablosuz, web/DB taraması, oltalama simülasyonu)
- Sol menüde yeni **Taramalar** grubu: "Açık tarama" ve yeni **"Oltalama simülasyonu"** buraya taşındı.
- **Kablosuz (WiFi) taraması:** Ajan, bilgisayarın kablosuz arayüzünden görünen ağları (bağlı olduğu ağ + çevredeki ağlar, SSID/güvenlik türü/sinyal) 6 saatte bir okur (`netsh wlan`, salt okunur — hiçbir ağa bağlanmaya veya parola denemeye çalışmaz; Türkçe/İngilizce yerel ayarlara toleranslı, gerçek Windows'ta henüz test edilmedi). Açık tarama altında yeni **Kablosuz** sekmesi: bağlı bilgisayarlar, görülen tüm SSID'ler, aynı ağın hem güvenli hem açık/WEP görülmesi durumunda **olası sahte (rogue) erişim noktası** işareti. Yeni uyumluluk kontrolü H-WIFICONN (açık/WEP ağa bağlıysa uyarır).
- **Web sunucusu taraması:** HTTP yanıtlarındaki `Set-Cookie` başlıklarında eksik `Secure`/`HttpOnly` bayrağı tespiti.
- **Veritabanı taraması (salt tespit, oturum açma denemesi yok):** MSSQL (1433/1434), PostgreSQL (5432), MongoDB (27017 — kimlik doğrulamasız erişime açık mı ayrı işaretlenir), Oracle (1521) servislerinin ağda açık olup olmadığı pasif protokol el sıkışmasıyla (banner) tespit edilir; kimlik bilgisi denenmez.
- **Oltalama simülasyonu:** Kullanıcılara sahte (örnek, içerikleri serbestçe değiştirilebilir) e-posta gönderip açma/tıklama/veri girme oranlarını izleyen yeni bölüm.
  - 5 hazır örnek şablon (BT parola sıfırlama, İK bordro, kargo bildirimi, yönetici acil talep, hesap oturum uyarısı) — tamamı düzenlenebilir, yeni şablon eklenebilir.
  - Her simülasyon ("kampanya") ayrı kaydedilir: hedef listesi (ad + e-posta), gönderen adı, konu, e-posta içeriği ve sahte açılış sayfası kampanya oluşturulduğunda şablondan kopyalanır ve bağımsız olarak düzenlenebilir.
  - Her hedefe benzersiz bir izleme bağlantısı üretilir; e-posta açma (piksel), bağlantıya tıklama ve sahte sayfaya veri girme ayrı ayrı zaman damgasıyla loglanır.
  - **Güvenlik:** sahte sayfaya girilen parola hiçbir zaman okunmaz, saklanmaz veya sunucuya gönderilmez; yalnızca kullanıcı adı/e-posta alanı ve zaman damgası tutulur.
  - Sonuç sayfasında: toplam/gönderilen/açılan/tıklanan/veri giren sayıları ve yüzdeleri, huni (funnel) grafiği, hedef bazlı detay tablosu, CSV dışa aktarma.
  - Tıklayan/veri giren (veya tüm) hedeflere, dikkat edilmesi gereken kurallarla birlikte **farkındalık e-postası** gönderilebilir (konu/içerik düzenlenebilir); gönderimler loglanır.
  - Gönderim, mevcut Ayarlar › Uyarılar SMTP yapılandırmasını kullanır; SMTP tanımlı değilse gönderim engellenir.
  - İzleme uç noktaları (`/p/o/`, `/p/l/`, `/p/s/`) oturumsuz ve herkese açıktır (e-posta alıcılarının erişebilmesi için); kampanya oluştururken girilen "temel adres" bu bağlantıların alıcılara ulaşabilir bir adres olmasını sağlamalıdır.
- Eski ajanlar (<1.14.0) kablosuz verisi göndermez; ajanlar kendini günceller (1.9.1+). Kablosuz toplama kodu gerçek Windows'ta (özellikle Türkçe dışı yerel ayarlarda) henüz test edilmedi; küçük bir bilgisayarda önce deneyin.


## 1.13.0 (Açık tarama: rapor, servisler, uyumluluk, zamanlama)
- **Ajan 1.13.0:** Windows hizmetlerini (durum, başlangıç türü, hesap, dosya yolu) 30 dakikada bir, ~30 yerel güvenlik yapılandırma değerini (SMBv1, RDP/NLA, güvenlik duvarı, parola ilkesi, UAC, LLMNR, NetBIOS, NTLM düzeyi, WDigest, BitLocker, yama tarihi vb.) 6 saatte bir okur. Hepsi salt okunurdur; "iyi/kötü" kararı sunucudadır.
- **Servis yönetimi:** Başlat / Durdur / Yeniden başlat / Otomatik / Elle / Devre dışı. Yalnızca tanımlı komut; hizmet adı doğrulanır, çekirdek sistem hizmetleri ve ajanın kendisi korumalıdır (ajan da reddeder); denetim kaydı tutulur; durdurma/devre dışı bırakma onay ister.
- **Servis riskleri:** Telnet, RemoteRegistry, SNMP, Spooler (sunucuda yüksek), WebClient, PsExec kalıntısı, onaysız uzaktan erişim araçları, tırnaksız hizmet yolu, kullanıcı tarafından yazılabilen konumdan çalışan hizmet, kullanıcı hesabıyla çalışan hizmet vb.
- **Uyumluluk:** 26 kontrol; CIS Controls v8, NIST SP 800-53, ISO/IEC 27001:2022 Ek A ve KVKK m.12 başlıklarına ve MITRE ATT&CK tekniklerine eşlenir (başlık düzeyinde eşleme, resmi benchmark sertifikasyonu değildir). İstisna tanımlanabilir (gerekçeli, denetim kaydı).
- **Rapor sekmesi:** güvenlik puanı ve notu, günlük eğilim, önem/kategori/ATT&CK dağılımı, standart uyum yüzdeleri, en riskli cihazlar, hızlı kazanımlar, olası saldırı yolları, riskli hizmetler, son taramalar. Dışa aktarma: HTML, yazdır/PDF, JSON, CSV (bilgisayarlar, kontroller, hizmetler, geçmiş, bulgular).
- **Geçmiş:** her tarama sonunda ve saatte bir günlük kayıt (`vuln.json`, 800 gün) tutulur.
- **Zamanlayıcı:** gün + saat bazlı planlar (tüm envanter / alt ağlar / IP listesi, profil). Sunucu saatinden sonra 3 saat içinde açılırsa kaçırılan plan çalışır. Eski "her N saatte" ayarı korunur.
- Bilgisayar panelinde yeni sekmeler: Servisler, Uyumluluk.
- Eski ajanlar (<1.13.0) servis/uyumluluk verisi göndermez; ajanlar kendini günceller (1.9.1+).

## 1.12.2
- Açık tarama › Cihazlar ve AD bilgisayarları: "Ajan" (çevrimiçi / çevrimdışı / yok) ve "Ajan sürümü" sütunları, süzülebilir.
- AD bilgisayarları: ajan kurulu / yok / çevrimdışı / eski sürüm sayıları, devre dışı hesap, hiç oturum açmamış ve 90+ gün oturum açmamış hesaplar, işletim sistemi dağılımı.

## 1.12.1
- Yazılım sayfasının altında "Kaldırılan yazılımlar" günlüğü: tarih-saat, bilgisayar, yazılım, sürüm, yayıncı; CSV. Yazılım taramasında listeden kaybolan yazılımlar kaydedilir (sürüm yükseltmesi sayılmaz, liste büyük ölçüde boş gelirse yazılmaz). Zaman, ajanın fark ettiği andır.
- Harici aygıtlar: satıra tıklayınca detay paneli. Acronis cihaz kontrolü gibi ajanın göremediği engeller için "Durumu işaretle" (elle Kapalı / Salt okunur / Açık, "elle" etiketli, denetim kaydı). Acronis kurulu bilgisayarlarda ipucu etiketi.

## 1.12.0
- Yazılım › Bilgisayar bazında: ağaç görünümü (bilgisayar, altında yazılımlar). Arama, yalnızca yasaklı olanlar, tümünü aç / kapat, sayfalama ve CSV.
- Envanter Tarama: ağ taramasında görülmeyen ajanlı bilgisayarlar da listelenir; "Ajan" ve "Uç nokta" sütunları eklendi. Ajanlı satıra tıklayınca Genel / Donanım / Yazılım / Trafik / Açık / Uç nokta güvenliği sekmeleri açılır.
- Uç nokta güvenliği sekmesi (AD bilgisayarları panelinde de): Defender, Güvenlik Merkezi'ne kayıtlı antivirüs ve bilinen EDR hizmetleri; durum, sürüm, imza güncelleme tarih-saati. Ajan 1.12.0 gerekir (saatte bir okur).

## 1.11.0
- Zimmet, iade ve hurda formları örnek forma (04-05-F-01) göre yeniden tasarlandı: logo, doküman no / yayın / revizyon tablosu, kullanıcı ve birim, seri numaralı kalem tablosu, imza alanları. Logo ve doküman bilgileri Envanter Takibi › Ayarlar'dan değiştirilir.
- "Envanter" menüsü "Envanter Tarama" oldu.
- Tüm tablolarda sayfalama: 25 / 50 / 100 / Tümü (varsayılan 50).
- Excel içe aktarma şablonu indirilebilir (Ayarlar / İçe aktar).
- Açık tarama › Harici aygıtlar: ajanlı bilgisayarlarda USB depolama durumu (açık / salt okunur / kapalı), takılı USB diskler, geçmişte takılan sayısı. Ajan 1.11.0 gerekir.

## 1.10.0 – Envanter Takibi
- Yeni menü **Envanter Takibi**: demirbaş listesi (Excel'deki sütunlar + Demirbaş no, güncelleme tarihi, revizyon), her sütunda süzme ve sıralama, çoklu seçim ve toplu işlemler.
- Her değişiklik revizyon olarak saklanır (kim, ne zaman, eski → yeni). Kullanıcı değişince zimmet geçmişi otomatik tutulur.
- Zimmet, iade ve hurda tutanağı (A4, yazdır / PDF). Belge no: ZT/IT/HT-YYYY-NNNN. Metinleri İK / hukuka onaylatın. Şirket, birim ve imza bilgisi Ayarlar sekmesinde.
- Hurda ve Arşiv sekmeleri (geri alınabilir). Kalıcı silme yalnızca arşivden.
- Envanterden aktar: ajan ve ağ cihazlarını kayda dönüştürür; eşleşen kayıtların boş alanlarını (model, işlemci, RAM, disk, OS, seri no, MAC) tamamlar. Dolu alanlar ezilmez.
- Kurtarma listesi: öncelik 1-3, yazdırılabilir "acil durum kurtarma listesi".
- Excel (.xlsx) içe aktarma: Liste, hurdaya ayrılan, yangında kurtarılacak sayfaları. Önce önizleme; aynı dosya tekrar yüklenince yinelenmez.
- assets.json yedek listesinde.

## 1.9.1

- **Ajan kendini güncelliyor** (ajan 1.9.1 ve sonrası): sunucu daha yeni ajan sürümü önerir; ajan dosyayı indirir, SHA-256 ve MZ biçimini doğrular, çalışan dosyayı yeniden adlandırıp yenisini koyar ve yeniden başlar. Ajanlar sayfasında "Ajan güncelleme" kartı: HTTPS'de otomatik (varsayılan), HTTP'de yalnızca yönetici "HTTP'de de" derse, ya da kapalı. Başarısız deneme ajan satırında görünür ve 30 dakika sonra yeniden denenir.
- Eski ajanlar (1.9.0 ve öncesi) bu özelliği içermez; 1.9.1 ajanı son bir kez elle (Acronis) dağıtılmalıdır.

## 1.9.0

- **Oturumlar** sayfası: Günlük (tarih ve bilgisayar bazında açılış, ilk logon, son logoff, kapanış, açık süre; tarih aralığı ve ilk logon / son logoff saat süzgeci; CSV), Bilgisayarlar (açık/kapalı, kaç gündür açık, çekirdek açıklığı, beklenmeyen kapanış), Olaylar (ham kayıt, CSV), Ayarlar (mesai saatleri, saklama, yeniden başlatma uyarısı).
- Ajan (1.9.0): Windows olay günlüğünden (System 6005/6006/6008/41/1074, Security 4624/4634/4647) yalnızca yeni kayıtları, düşük öncelikli `wevtutil` ile 15 dakikada bir okur ve check-in ile gönderir. Eski ajanlar da çalışır: check-in'lerden ilk/son görülme saatleri tutulur.
- İsteğe bağlı uyarı: çekirdek açıklığı eşiği aşan bilgisayarlar (Hızlı Başlatma "Kapat"ı yeniden başlatma saymaz).
- Veri `sessions.json` dosyasında tutulur ve yedeğe dahildir. Logon saatleri kişisel veridir (KVKK).

## 1.8.0

- Yazılım sayfası üç sekme oldu: Yazılım bazında, **Bilgisayar bazında** (bilgisayar, yazılım, yayıncı, sürüm, kurulum tarihi ve politika sütunlarında süzgeç, bilgisayar seçici, yalnızca yasaklı filtresi, CSV) ve **Yazılım taraması** (tüm çevrimiçi veya seçili bilgisayarlarda envanteri yenileme komutu, ilerleme çubuğu).
- AD bilgisayarları: satıra tıklayınca detay paneli (Genel, Donanım, Yazılım, Trafik, Açık). Açık sekmesi açık portları ve Açık tarama bulgularını gösterir, "Bu bilgisayarı tara" düğmesi vardır.
- AD listesindeki "Envanter" durumu, cihaz kaydı olmasa da ajanı olan bilgisayarları eşleştirir.
- Yazılım listelerinde bilgisayar sırası sabitlendi.

## 1.7.1

- Uyarılar ve Genel bakış listelerinin sırası her yenilemede değişiyordu. Sıralama artık sabit: durum, önem, ilk görülme, anahtar. Uyarılar tablosu varsayılan olarak önem sırasına göre açılır. Envanter ve yeni cihaz listelerinde eşitlik durumları da sabit sıralanır.

## 1.7.0 notları: Açık tarama

"Açık portlar" sayfası yerini **Açık tarama** modülüne bıraktı. Ağ taramasından bağımsız çalışır (Tarama sekmesi).

- Kapsam: tüm envanter, seçili alt ağlar, seçili cihazlar veya elle yazılan IP/CIDR. Yalnızca özel (RFC1918) adresler, en çok 4096 adres.
- Profiller: Hızlı (~100 port), Kapsamlı (1-1024 + yaygın), Tüm portlar, Özel liste.
- Kontroller: Telnet/FTP/anonim FTP/vsftpd 2.3.4, VNC, SMBv1 ve SMB imzalama, RDP (NLA/eski güvenlik), SSH sürümü, TLS 1.0/1.1 ve RC4/3DES, sertifika (süre, kendinden imzalı, zayıf anahtar/imza), HTTP (Basic, dizin listeleme, EOL sürüm, güvenlik başlıkları, .git/.env/phpinfo/server-status/actuator/Tomcat), Redis, Memcached, Elasticsearch, Docker API, etcd, Kubelet, ZooKeeper, SNMP public/private, MySQL.
- Güvenli: istismar ve parola denemesi yok; yalnızca okuma amaçlı sorgular (anonim FTP girişi dışında hiçbir kimlik bilgisi denenmez).
- Her bulgu: önem (kritik/yüksek/orta/düşük/bilgi), kanıt, neden, etki, kapatma adımları, referanslar (NVD, CWE, OWASP, Microsoft, üretici belgeleri).
- Bulgu yaşam döngüsü: açık, çözüldü (sonraki taramada görülmezse), risk kabul edildi.
- Alarm: eşik ayarlanabilir (varsayılan yüksek ve üstü), Uyarılar sayfasında "Açık tarama" türünde görünür.
- Zamanlanmış tarama, CSV dışa aktarma, ajanlı cihazlarda "Portu kapat".
- Veriler `vuln.json` dosyasında, yedeğe dahildir.
- Banner'a dayalı bulgular (ör. OpenSSH sürümü) dağıtım yamaları nedeniyle yanlış pozitif olabilir.

## 1.6.0 notları (1.6.1: yapılandırma izni yoksa tüneller işletim komutlarından bulunur)

- **Uyarılar**: satıra tıklayınca ayrıntı paneli açılır. Riskli port uyarılarında cihazda ajan varsa *Portu kapat* düğmesi Windows Güvenlik Duvarı'na gelen bağlantıyı engelleyen bir kural ekler (ajan 1.1.0 veya üzeri). *Çözüldü olarak işaretle* uyarıyı kapatır; port açık kalsa da yeniden açılmaz, port bir kez kapanıp tekrar açılırsa yeni uyarı çıkar.
- **VPN**: IPsec tünelleri ve GlobalProtect (SSL VPN) kullanıcıları Palo Alto XML API'sinden okunur (yapılandırma + işletim komutları; API anahtarının buna izni olmalı). Ağ şemasında ve yeni VPN sayfasında gösterilir. Uzak ağlar tünelin proxy-id ve tünel arayüzüne giden rotalarından bulunur.
- **Taranacak portlar**: `22, 80, 8000-8100` biçimi ve ön ayarlar (Hızlı, Kapsamlı ≈1240 port, İlk 1024, Tümü). Portlar her cihazda eşzamanlı taranır.

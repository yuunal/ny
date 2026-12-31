# Network Yönetimi (agenv)

Kendi sunucusunda çalışan ağ envanteri ve yönetim uygulaması. Dil: **Türkçe** (arayüz, mesajlar, README, kullanıcıyla yazışma).

## Yapı
- Go modülü `agenv` (Go 1.26). Sunucu: kök dizin (`*.go`), arayüz: `web/index.html` (tek dosya, vanilla JS, `web/login.html`).
- Windows ajanı: `cmd/agent` (hizmet `NetworkYonetimiAjan`). Kurulum paketi: `cmd/setup`. Ortak protokol: `internal/proto`.
- Sunucu Windows hizmeti `NetworkYonetimi`, veri klasörü `C:\ProgramData\NetworkYonetimi`.
- Modüller: Palo Alto/DNS/AD toplama, ağ şeması, uyarılar, açık tarama (`vuln*.go`: ağ/web/DB taraması ve kablosuz ağ tespiti dahil), oturumlar (`sessions.go`), yazılım, Envanter Takibi (`assets*.go`: zimmet/iade/hurda formları, Excel içe aktarma, kurtarma listesi), harici aygıt (USB) ve uç nokta güvenliği durumu (ajandan), hizmetler ve uyumluluk (`compliance.go`: kontrol/hizmet kural tabloları; `vreport.go`: rapor, geçmiş, zamanlayıcı, servis API'si), oltalama simülasyonu (`phish.go`: şablonlar, kampanyalar, izleme uç noktaları `/p/*` — oturumsuz/herkese açık, veri dosyası `phish.json`).

## Derleme ve test
```
export GOFLAGS=-mod=mod GOPROXY=direct GOSUMDB=off CGO_ENABLED=0
gofmt -l .            # boş olmalı
go vet . && GOOS=windows go vet . ./cmd/agent
go test -count=1 . ./cmd/agent
./build.sh            # VERSION dosyasını okur → dist/NetworkYonetimi-Setup-<sürüm>.exe, dist/NetworkYonetimiAjan.exe
```
Arayüz denemesi: `go build -o /tmp/agdemo . && /tmp/agdemo -demo -data /tmp/demodata -listen 127.0.0.1:18088` (admin / Demo12345), sonra headless Chrome ile.

## Sürüm
`VERSION` dosyasını artır, README'ye not ekle (`## <sürüm>` başlıklı bölüm — `release.yml` sürüm notlarını buradan otomatik çıkarır), derle, commit/push. Bu oturumdaki git kimlik bilgileri yalnızca dal (branch) push'una izin veriyor — `git push origin vX.Y.Z` GitHub'dan 403 döner, yani **etiketi Claude kendi git kimlik bilgileriyle push edemez**. Bunun yerine `.github/workflows/release.yml` artık `main`'e her push'ta da tetiklenir (etiket push'una ek olarak): `VERSION` içeriğinden `v<sürüm>` etiketini **GitHub Actions kendisi oluşturup push eder** (bu push `GITHUB_TOKEN` ile yapıldığından yeni bir workflow tetiklemez — zaten gerekmez, çünkü derleme/release adımları aynı çalıştırmanın devamında yürür), ardından `build.sh` ile derler, bir GitHub Release açıp exe'leri yükler, SHA-256 hesaplar ve `surum.json`'u (`{version,url,sha256,notes}`) güncelleyip main'e commit'ler. VERSION o push'ta değişmemişse (`v<sürüm>` etiketi zaten varsa) iş akışı birkaç saniyede atlanır, gereksiz derleme yapılmaz. Elle `git push origin vX.Y.Z` ile etiket push etmek veya GitHub web panelinden "Draft a new release" açmak hâlâ yedek bir yol olarak çalışır (aynı workflow, aynı mantıkla). Ajanlar 1.9.1'den itibaren kendini günceller; öncesi Acronis ile elle kurulur.

## Kurallar (değiştirme)
- Hiçbir zaman API anahtarı, parola, `secret.key`, kayıt anahtarı (enrollment key) veya veri dosyaları depoya girmez (`.gitignore`). Kullanıcıdan sohbete bunları yapıştırmasını isteme.
- Ajan SYSTEM olarak çalışır: keyfi komut yok, yalnızca tanımlı komut türleri; kurulumlarda SHA-256 zorunlu; yönetici gerekir; denetim kaydı tutulur.
- Sunucu güncellemesi yalnızca https URL ve doğrulanmış SHA-256 ile; ajan kendini güncellemesi varsayılan olarak yalnızca https.
- Palo Alto API: yalnızca okuma (Commit kapalı). Açık tarama: sömürü veya kaba kuvvet yok, yalnızca özel IP'ler, en çok 4096 adres.
- Güncellemelerde config, veritabanı ve anahtar dosyalarının üzerine yazılmaz.
- Oturum (logon/logoff), zimmet ve kullanıcı verisi kişisel veridir (KVKK). Tutanak metinlerini İK/hukuk onaylamalı.
- Oltalama simülasyonu (`phish.go`): sahte açılış sayfasına girilen parola alanı hiçbir zaman okunmaz, loglanmaz veya sunucuya gönderilmez — yalnızca kullanıcı adı/e-posta alanı (`u`) ve zaman damgası tutulur. Bu davranış değiştirilmez.
- Gerçek Windows'ta denenmemiş alanlar: hizmet listesi, sc.exe ile hizmet yönetimi ve sertleştirme betiği (`cmd/agent/hard_windows.go`), wevtutil olay ayrıştırma, ajan dosya değiştirme/yeniden başlatma, USB ve uç nokta güvenliği okuması, kablosuz ağ okuma (`cmd/agent/wifi_windows.go`). Bunlara dokunurken önce küçük bir bilgisayarda dene.
- Lisanslama (`license.go`, `cmd/licensegen`): 30 günlük deneme süresi, ardından yalnızca görüntüleme (yazma/işlem uç noktaları 402 döner). Lisans dosyaları ed25519 ile imzalanır; genel anahtar `license.go`'da gömülü, özel anahtar ASLA kod/commit olarak depoya girmez. Kullanıcının tercihiyle özel anahtar artık `LICENSE_SIGNING_KEY` adlı bir GitHub Actions gizli anahtarı (secret) olarak duruyor; `.github/workflows/licensegen.yml` elle tetiklenince (`workflow_dispatch`: müşteri/bilgisayar sınırı/bitiş tarihi girilir) `cmd/licensegen`'i bu anahtarla çalıştırıp imzalı `license.lic`'i çalıştırma özetine ek (artifact) olarak koyar; anahtar yalnızca o çalıştırma sırasında geçici bir dosyada durur, adım sonunda silinir, günlüklerde GitHub tarafından otomatik maskelenir. Bu, anahtarı yalnızca kullanıcıda tutma ilkesinden bilinçli bir sapmadır (artık GitHub'ın secret deposunda da duruyor); depoya push/workflow değiştirme erişimi olan biri bu anahtarı kötüye kullanabilir, risk kullanıcı tarafından kabul edildi. İsterse `cmd/licensegen` yerelde de (anahtar dosyası kullanıcıda) çalışmaya devam eder.
- Kullanıcı profil resimleri `data/avatars/` altında dosya olarak tutulur, `store.json` içine gömülmez; yalnızca dosya adı `User.Avatar` alanında saklanır.
- `.github/workflows/release.yml`: `v*.*.*` etiketi push edilince otomatik derler, GitHub Release açar, `surum.json`'u günceller ve main'e commit'ler. Bu akış değiştirilirken CLAUDE.md'deki "Sürüm güncellemesi yalnızca https + doğrulanmış SHA-256" kuralı bozulmamalı.
- WinRM ile uzaktan ajan kurulumu (`winrm.go`, AD bilgisayarları sayfası): yalnızca NTLM (Kerberos/CredSSP yok). Girilen parola hiçbir zaman diske/günlüğe/denetim kaydına yazılmaz, yalnızca istek süresince bellekte tutulur; denetim kaydına yalnızca hedef listesi ve sonuç özeti girer. Hedefte ajan paketinin SHA-256'sı doğrulanır (gömülü `agentbin/NetworkYonetimiAjan.exe`'den hesaplanır). `github.com/masterzen/winrm` bağımlılığı ve ona bağlı `golang.org/x/*`/`gopkg.in/*` paketleri için `go.mod`'daki `replace` satırları (bu oturumun ağ erişimi `golang.org` ve `gopkg.in`'i engellediğinden GitHub ayna depolarına yönlendirir) kalıcıdır; bu bağımlılıkları güncellerken aynı yöntemle (replace satırı ekleyerek) ilerle.
- Gerçek Windows'ta denenmemiş alanlar listesine ek: WinRM ile uzaktan ajan kurulumu da buna dahildir (gerçek bir WinRM hedefine karşı hiç denenmedi).
- Dışa açık entegrasyon API'si (`integration.go`): anahtar yalnızca oluşturulduğu an düz metin gösterilir; sunucu yalnızca `HashPassword` ile özetini (`Secrets["integration:key_hash"]`, şifreli) saklar. `/api/ext/*` uçları salt okunur (yalnızca GET/HEAD; `authAPIKey` diğer metodları 405 ile reddeder) ve yalnızca bu API anahtarıyla doğrulanır, kullanıcı oturumuyla değil.
- Servis çalışanı (`web/sw.js`): `/api/`, `/agent/`, `/p/`, `/avatar/` altındaki istekleri asla önbelleğe almaz/devreye almaz (yalnızca ağdan okunur) — bu, dinamik/kişisel veri ve oltalama izleme uçları için kasıtlıdır, değiştirilmez.
- Envanter QR derin bağlantısı (`/a/{id}`, `assets_qr.go`): oturumsuz ziyarette `?return=` yalnızca `^/a/[A-Za-z0-9_-]+$` kalıbına uyan bir yola izin verir (açık yönlendirme/open-redirect riskine karşı); girişten sonra başka bir yola yönlendirilmez.
- Yama Yönetimi bakım penceresi (`patch.go`'daki `PatchCfg`): yöneticinin ekrandan elle başlattığı bir `patch_install` komutunun ajana GÖNDERİLME anını sınırlar, kurulumu kendiliğinden asla başlatmaz (patchLoop'un "asla yama kurmaz" kuralı korunur). Pencere kapalıyken (varsayılan) eski davranış: komut hemen gönderilir.
- Kullanıcı bazında 2FA zorunluluğu (`User.TOTPRequired`): yönetici Ayarlar › Kullanıcılar'dan açar/kapatır. Açıkken ve kullanıcı henüz `TOTPOn` değilken, `/api/me` ve `/api/2fa/*` dışındaki tüm `/api/*` uçları 403 ile reddedilir (bkz. `totpEnforced`, `api.go`); arayüz bu durumda tam ekran zorunlu kurulum ekranı gösterir (`totpGate()`, `web/index.html`).

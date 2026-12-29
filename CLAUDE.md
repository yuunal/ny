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
`VERSION` dosyasını artır, README'ye not ekle, derle. `surum.json` (depoda) şu biçimde: `{version,url,sha256,notes}`; url GitHub release `v<sürüm>` içindeki Setup exe'sine gider. Önce release'e exe yüklenir, sonra `surum.json` güncellenir. Ajanlar 1.9.1'den itibaren kendini günceller; öncesi Acronis ile elle kurulur.

## Kurallar (değiştirme)
- Hiçbir zaman API anahtarı, parola, `secret.key`, kayıt anahtarı (enrollment key) veya veri dosyaları depoya girmez (`.gitignore`). Kullanıcıdan sohbete bunları yapıştırmasını isteme.
- Ajan SYSTEM olarak çalışır: keyfi komut yok, yalnızca tanımlı komut türleri; kurulumlarda SHA-256 zorunlu; yönetici gerekir; denetim kaydı tutulur.
- Sunucu güncellemesi yalnızca https URL ve doğrulanmış SHA-256 ile; ajan kendini güncellemesi varsayılan olarak yalnızca https.
- Palo Alto API: yalnızca okuma (Commit kapalı). Açık tarama: sömürü veya kaba kuvvet yok, yalnızca özel IP'ler, en çok 4096 adres.
- Güncellemelerde config, veritabanı ve anahtar dosyalarının üzerine yazılmaz.
- Oturum (logon/logoff), zimmet ve kullanıcı verisi kişisel veridir (KVKK). Tutanak metinlerini İK/hukuk onaylamalı.
- Oltalama simülasyonu (`phish.go`): sahte açılış sayfasına girilen parola alanı hiçbir zaman okunmaz, loglanmaz veya sunucuya gönderilmez — yalnızca kullanıcı adı/e-posta alanı (`u`) ve zaman damgası tutulur. Bu davranış değiştirilmez.
- Gerçek Windows'ta denenmemiş alanlar: hizmet listesi, sc.exe ile hizmet yönetimi ve sertleştirme betiği (`cmd/agent/hard_windows.go`), wevtutil olay ayrıştırma, ajan dosya değiştirme/yeniden başlatma, USB ve uç nokta güvenliği okuması, kablosuz ağ okuma (`cmd/agent/wifi_windows.go`). Bunlara dokunurken önce küçük bir bilgisayarda dene.

## Yapılmayacaklar
- Panelden uzaktan ajan kurulumu (WinRM/GPO) kullanıcı tarafından şimdilik istenmedi; kurulum Acronis ile.

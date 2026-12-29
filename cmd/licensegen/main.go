// licensegen: Network Yönetimi için imzalı lisans dosyası üretir.
//
// Bu araç yalnızca lisans sahibinde (Levent Kimya / Yusuf Ünal) çalıştırılır; özel imzalama
// anahtarı asla bu depoya girmez. Sunucu tarafında yalnızca genel anahtar (license.go içinde)
// bulunur ve imzayı doğrulamak için kullanılır.
//
// Kullanım:
//
//	go run ./cmd/licensegen -key ~/ny-license-private.key -customer "Levent Kimya" \
//	    -computers 100 -expires 2027-12-31 -out license.lic
//
// Süresiz lisans için -expires değerini boş bırakın (ya da hiç vermeyin).
// Özel anahtarı ilk kez üretmek için: -genkey ~/ny-license-private.key
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

type licensePayload struct {
	Customer  string `json:"customer"`
	Computers int    `json:"computers"`
	Expires   string `json:"expires"`
	Issued    string `json:"issued"`
}

type licenseFile struct {
	Payload licensePayload `json:"payload"`
	Sig     string         `json:"sig"`
}

// canonicalPayload: license.go'daki ile birebir aynı alan sırası/biçimi olmalı, yoksa
// sunucu tarafındaki doğrulama imzayı reddeder.
func canonicalPayload(p licensePayload) []byte {
	b, _ := json.Marshal(struct {
		Customer  string `json:"customer"`
		Computers int    `json:"computers"`
		Expires   string `json:"expires"`
		Issued    string `json:"issued"`
	}{p.Customer, p.Computers, p.Expires, p.Issued})
	return b
}

func main() {
	genkey := flag.String("genkey", "", "yeni bir özel anahtar üretip bu dosyaya yazar (public kısmı da yazdırılır); diğer bayraklar yok sayılır")
	keyPath := flag.String("key", "", "mevcut özel anahtar dosyası (base64, genkey ile üretilir)")
	customer := flag.String("customer", "", "müşteri/firma adı")
	computers := flag.Int("computers", 0, "bilgisayar/ajan sınırı (0 = sınırsız)")
	expires := flag.String("expires", "", "bitiş tarihi YYYY-MM-DD (boş = süresiz)")
	out := flag.String("out", "license.lic", "çıktı dosyası")
	flag.Parse()

	if *genkey != "" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		must(os.WriteFile(*genkey, []byte(base64.StdEncoding.EncodeToString(priv)), 0o600))
		fmt.Println("Özel anahtar yazıldı:", *genkey, "(bu dosyayı güvenli saklayın, depoya eklemeyin)")
		fmt.Println("Genel anahtar (license.go içindeki licensePublicKeyB64 ile eşleşmeli):")
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return
	}

	if *keyPath == "" || *customer == "" {
		fmt.Fprintln(os.Stderr, "kullanım: licensegen -key <özel-anahtar> -customer \"Ad\" [-computers N] [-expires YYYY-MM-DD] [-out license.lic]")
		fmt.Fprintln(os.Stderr, "          licensegen -genkey <yeni-özel-anahtar-dosyası>   (yalnızca ilk kurulumda bir kez)")
		os.Exit(1)
	}
	if *expires != "" {
		if _, err := time.Parse("2006-01-02", *expires); err != nil {
			fmt.Fprintln(os.Stderr, "expires biçimi YYYY-MM-DD olmalı")
			os.Exit(1)
		}
	}
	rawKey, err := os.ReadFile(*keyPath)
	must(err)
	priv, err := base64.StdEncoding.DecodeString(string(rawKey))
	must(err)
	if len(priv) != ed25519.PrivateKeySize {
		fmt.Fprintln(os.Stderr, "özel anahtar boyutu geçersiz")
		os.Exit(1)
	}
	p := licensePayload{Customer: *customer, Computers: *computers, Expires: *expires, Issued: time.Now().Format("2006-01-02")}
	sig := ed25519.Sign(ed25519.PrivateKey(priv), canonicalPayload(p))
	lf := licenseFile{Payload: p, Sig: base64.StdEncoding.EncodeToString(sig)}
	b, err := json.MarshalIndent(lf, "", "  ")
	must(err)
	must(os.WriteFile(*out, b, 0o644))
	fmt.Println("Lisans yazıldı:", *out)
	fmt.Printf("  Müşteri: %s\n  Bilgisayar sınırı: %s\n  Bitiş: %s\n", p.Customer, limitStr(p.Computers), ifEmptyStr(p.Expires, "süresiz"))
}

func limitStr(n int) string {
	if n <= 0 {
		return "sınırsız"
	}
	return fmt.Sprintf("%d", n)
}

func ifEmptyStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

package main

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

// Not: gerçek imzalama özel anahtarı bu depoda yoktur (bkz. cmd/licensegen), bu yüzden
// burada yalnızca deneme süresi/salt-okunur mantığı ve geçersiz/sahte imzaların reddi test
// edilir; gerçek bir lisansın kabul edilmesi cmd/licensegen ile üretilen bir dosyayla elle
// doğrulanmıştır (bkz. sürüm notları).
func TestLicenseTrialExpiry(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{st: st}
	ls := a.licenseStatus()
	if !ls.Trial || ls.TrialDaysLeft != trialDays || ls.ReadOnly {
		t.Fatalf("yeni kurulum tam deneme süresiyle başlamalı: %+v", ls)
	}
	st.D.Meta.InstallDate = "2000-01-01T00:00:00"
	ls = a.licenseStatus()
	if ls.Trial || !ls.ReadOnly {
		t.Fatalf("deneme süresi dolunca salt-okunur olmalı: %+v", ls)
	}
}

func TestLicenseRejectsTamperedPayload(t *testing.T) {
	// Gerçek genel anahtarla imzalanmamış/değiştirilmiş bir lisans her zaman reddedilmeli.
	p := LicensePayload{Customer: "X", Computers: 10, Expires: "2099-01-01", Issued: "2026-01-01"}
	lf := LicenseFile{Payload: p, Sig: base64.StdEncoding.EncodeToString([]byte("not-a-real-signature-not-a-real-signature-not!!"))}
	b, _ := json.Marshal(lf)
	if _, err := verifyLicense(b); err == nil {
		t.Fatal("sahte imza kabul edildi")
	}
}

func TestLicensePutRejectsInvalidSignature(t *testing.T) {
	_, _, c, done := setupAdmin(t)
	defer done()
	p := LicensePayload{Customer: "Test A.Ş.", Computers: 50, Expires: "2099-01-01"}
	lf := LicenseFile{Payload: p, Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}
	b, _ := json.Marshal(lf)
	if code, r := c.do("PUT", "/api/license", map[string]any{"File": string(b)}, true); code == 200 {
		t.Fatalf("geçersiz imzalı lisans kabul edildi: %v", r)
	}
}

func TestLicenseBlocksMutationWhenExpired(t *testing.T) {
	_, app, c, done := setupAdmin(t)
	defer done()
	app.st.mu.Lock()
	app.st.D.Meta.InstallDate = "2000-01-01T00:00:00"
	app.st.mu.Unlock()
	// okuma uçları çalışmaya devam etmeli
	if code, _ := c.do("GET", "/api/state", nil, false); code != 200 {
		t.Fatalf("deneme bitince GET engellenmemeli: %d", code)
	}
	// mutasyon (tarama başlatma) engellenmeli
	if code, _ := c.do("POST", "/api/scan", nil, true); code != 402 {
		t.Fatalf("deneme bitince mutasyon 402 dönmeli, döndü: %d", code)
	}
	// lisans uçlarının kendisi her zaman erişilebilir olmalı (yoksa kimse lisans yükleyemez)
	if code, _ := c.do("GET", "/api/license", nil, false); code != 200 {
		t.Fatalf("lisans durumu her zaman okunabilmeli: %d", code)
	}
}

func TestProfileUpdateAndAvatar(t *testing.T) {
	_, app, c, done := setupAdmin(t)
	defer done()
	if code, _ := c.do("PUT", "/api/me", map[string]any{"DisplayName": "Yusuf Ünal"}, true); code != 200 {
		t.Fatalf("profil güncellenemedi: %d", code)
	}
	app.st.mu.RLock()
	u := app.st.findUser("admin")
	dn := u.DisplayName
	app.st.mu.RUnlock()
	if dn != "Yusuf Ünal" {
		t.Fatalf("görünen ad kaydedilmedi: %q", dn)
	}
	// 1x1 şeffaf PNG
	png := "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	code, r := c.do("PUT", "/api/me/avatar", map[string]any{"DataURL": png}, true)
	if code != 200 {
		t.Fatalf("avatar yüklenemedi: %d %v", code, r)
	}
	fname, _ := r["avatar"].(string)
	if fname == "" {
		t.Fatalf("avatar dosya adı dönmedi: %v", r)
	}
	// başka parolasız yetkisiz erişimde de servis edilebilmeli (giriş yapılmış herhangi biri)
	if code, _ := c.do("GET", "/avatar/"+fname, nil, false); code != 200 {
		t.Fatalf("avatar servis edilemedi: %d", code)
	}
	// kaldırma
	if code, _ := c.do("PUT", "/api/me/avatar", map[string]any{"DataURL": ""}, true); code != 200 {
		t.Fatalf("avatar kaldırılamadı: %d", code)
	}
}

func TestBackupToFileAndPrune(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{st: st, tr: NewTraffic(dir), ag: NewAgentStore(dir), al: NewAlertStore(dir)}
	for i := 0; i < 3; i++ {
		if err := a.backupToFile(); err != nil {
			t.Fatalf("yedek alınamadı: %v", err)
		}
	}
	bi := backupStats(dir)
	if bi.Count == 0 || bi.Last == "" {
		t.Fatalf("yedek istatistikleri boş: %+v", bi)
	}
}

func TestServerDetailEndpoint(t *testing.T) {
	_, _, c, done := setupAdmin(t)
	defer done()
	code, r := c.do("GET", "/api/server/detail", nil, false)
	if code != 200 {
		t.Fatalf("sunucu detay ucu: %d", code)
	}
	if r["version"] != Version {
		t.Fatalf("sürüm dönmedi: %v", r)
	}
	if _, ok := r["license"].(map[string]any); !ok {
		t.Fatalf("lisans bilgisi yok: %v", r)
	}
}

func TestProfilePasswordChangeRequiresCurrent(t *testing.T) {
	_, _, c, done := setupAdmin(t)
	defer done()
	if code, _ := c.do("PUT", "/api/me", map[string]any{"CurrentPassword": "yanlis", "NewPassword": "YeniSifre123"}, true); code == 200 {
		t.Fatalf("yanlış mevcut parolayla değişikliğe izin verildi")
	}
	if code, _ := c.do("PUT", "/api/me", map[string]any{"CurrentPassword": "Sifre12345", "NewPassword": "YeniSifre123"}, true); code != 200 {
		t.Fatalf("doğru mevcut parolayla değişiklik reddedildi: %d", code)
	}
}

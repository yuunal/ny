package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agenv/internal/proto"
)

// maybeUpdate: sunucu daha yeni bir ajan önerdiyse bir kez dener; hata olursa 30 dakika sonra yeniden.
func (a *Agent) maybeUpdate(ctx context.Context, o *proto.UpdateOffer) {
	if o == nil || len(o.SHA256) != 64 || o.Version == "" || o.Version == Version {
		return
	}
	a.mu.Lock()
	if a.updating || time.Since(a.updTry) < 30*time.Minute {
		a.mu.Unlock()
		return
	}
	a.updating, a.updTry = true, time.Now()
	a.mu.Unlock()
	go func() {
		err := a.selfUpdate(ctx, o)
		a.mu.Lock()
		a.updating = false
		if err != nil {
			a.updErr = err.Error()
		}
		a.mu.Unlock()
		if err != nil {
			logf("ajan güncellenemedi (%s → %s): %v", Version, o.Version, err)
		}
	}()
}

// selfUpdate: yeni dosyayı sunucudan indirir, SHA-256 ve biçim denetiminden geçirir, çalışan dosyayı
// yeniden adlandırıp yenisini yerine koyar ve çıkar. Hizmet kurtarma ayarı / restartSelf yeniden başlatır.
func (a *Agent) selfUpdate(ctx context.Context, o *proto.UpdateOffer) error {
	if !strings.HasPrefix(strings.ToLower(a.cfg.Server), "https://") && !o.AllowHTTP {
		return errors.New("http sunucuda güncelleme yönetici onayı olmadan yapılmaz")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(a.cfg.Server, "/")+"/agent/download", nil)
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("indirme HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if err := checkNewExe(b, o.SHA256); err != nil {
		return err
	}
	tmpDir := filepath.Join(a.dir, "tmp")
	os.MkdirAll(tmpDir, 0o700)
	tmp := filepath.Join(tmpDir, "ajan-yeni.exe")
	if err := os.WriteFile(tmp, b, 0o700); err != nil {
		return fmt.Errorf("geçici dosya yazılamadı (antivirüs engelliyor olabilir): %v", err)
	}
	old := exe + ".old"
	os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("çalışan dosya yeniden adlandırılamadı: %v", err)
	}
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		os.Rename(old, exe) // geri al
		return fmt.Errorf("yeni dosya yazılamadı (antivirüs engelliyor olabilir): %v", err)
	}
	os.Remove(tmp)
	logf("ajan güncellendi: %s → %s; yeniden başlatılıyor", Version, o.Version)
	time.Sleep(500 * time.Millisecond)
	restartSelf()
	return nil
}

// checkNewExe: SHA-256 eşleşmeli, dosya Windows yürütülebilir biçiminde (MZ) ve makul boyutta olmalı.
func checkNewExe(b []byte, want string) error {
	if len(b) < 1<<20 {
		return errors.New("indirilen dosya çok küçük")
	}
	if !bytes.HasPrefix(b, []byte("MZ")) {
		return errors.New("indirilen dosya yürütülebilir değil")
	}
	h := sha256.Sum256(b)
	if !strings.EqualFold(hex.EncodeToString(h[:]), want) {
		return errors.New("SHA-256 eşleşmiyor; dosya reddedildi")
	}
	return nil
}

// cleanOld: önceki güncellemeden kalan .old dosyasını siler.
func cleanOld() {
	if exe, err := os.Executable(); err == nil {
		os.Remove(exe + ".old")
	}
}

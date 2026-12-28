//go:build windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	svcName = "NetworkYonetimiAjan"
	uninstK = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetworkYonetimiAjan`
	title   = "Network Yönetimi Ajanı"
)

var silent bool

func box(text string, flags uint32) {
	if silent {
		fmt.Fprintln(os.Stderr, text)
		return
	}
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(title)
	windows.MessageBox(0, t, c, flags|0x10000)
}

func loadConfig(dir string) Config {
	var c Config
	if b, err := os.ReadFile(filepath.Join(dir, "agent.json")); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

func setupLog(dir string) {
	p := filepath.Join(dir, "agent.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 3<<20 {
		os.Remove(p + ".1")
		os.Rename(p, p+".1")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
	log.SetFlags(log.LstdFlags)
}

type winSvc struct{ dir string }

func (w *winSvc) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	cfg := loadConfig(w.dir)
	if cfg.Server == "" || cfg.Key == "" {
		logf("agent.json içinde sunucu veya anahtar yok; hizmet duruyor")
		return false, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { NewAgent(w.dir, cfg).Run(ctx); close(done) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			cancel()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
			}
			return false, 0
		}
	}
	cancel()
	return false, 0
}

func progDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "NetworkYonetimiAjan")
}

func sh(name string, args ...string) {
	hidden(exec.Command(name, args...)).Run()
}

func stopSvc(m *mgr.Mgr) {
	s, err := m.OpenService(svcName)
	if err != nil {
		return
	}
	defer s.Close()
	if st, err := s.Query(); err != nil || st.State == svc.Stopped {
		return
	}
	s.Control(svc.Stop)
	for i := 0; i < 40; i++ {
		time.Sleep(500 * time.Millisecond)
		if st, err := s.Query(); err == nil && st.State == svc.Stopped {
			return
		}
	}
}

func install(server, key string) error {
	dir, dd := progDir(), defaultDataDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("klasör oluşturulamadı: %v", err)
	}
	if err := os.MkdirAll(dd, 0o700); err != nil {
		return fmt.Errorf("veri klasörü oluşturulamadı: %v", err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("hizmet yöneticisine bağlanılamadı: %v", err)
	}
	defer m.Disconnect()
	migrateLegacyAgent(m)
	stopSvc(m)
	self, _ := os.Executable()
	b, err := os.ReadFile(self)
	if err != nil {
		return err
	}
	target := filepath.Join(dir, "networkyonetimi-ajan.exe")
	var werr error
	for i := 0; i < 10; i++ {
		if werr = os.WriteFile(target, b, 0o755); werr == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if werr != nil {
		return fmt.Errorf("dosya yazılamadı (antivirüs engelliyor olabilir): %v", werr)
	}
	// ayar: yeni sunucu/anahtar verildiyse yaz, yoksa mevcut kalsın
	cfg := loadConfig(dd)
	if server != "" && key != "" {
		if cfg.Server != server || cfg.Key != key {
			cfg = Config{Server: server, Key: key}
		}
		bb, _ := json.MarshalIndent(cfg, "", "  ")
		os.WriteFile(filepath.Join(dd, "agent.json"), bb, 0o600)
	}
	if cfg.Server == "" || cfg.Key == "" {
		return fmt.Errorf("sunucu adresi ve kayıt anahtarı gerekli: /SERVER=http://sunucu:8088 /KEY=...")
	}
	sh("icacls", dd, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
	if s, err := m.OpenService(svcName); err == nil {
		c, _ := s.Config()
		c.BinaryPathName = `"` + target + `"`
		s.UpdateConfig(c)
		s.Close()
	} else {
		s, err := m.CreateService(svcName, target, mgr.Config{DisplayName: "Network Yönetimi Ajanı", Description: "Network Yönetimi sunucusuna envanter bildirir ve yönetici komutlarını uygular", StartType: mgr.StartAutomatic, DelayedAutoStart: true})
		if err != nil {
			return fmt.Errorf("hizmet oluşturulamadı: %v", err)
		}
		s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}}, 86400)
		s.Close()
	}
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstK, registry.ALL_ACCESS); err == nil {
		k.SetStringValue("DisplayName", "Network Yönetimi Ajanı")
		k.SetStringValue("DisplayVersion", Version)
		k.SetStringValue("Publisher", "Levent Kimya BT")
		k.SetStringValue("UninstallString", `"`+target+`" /uninstall /S`)
		k.SetDWordValue("NoModify", 1)
		k.Close()
	}
	s, err := m.OpenService(svcName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return fmt.Errorf("hizmet başlatılamadı: %v", err)
	}
	return nil
}

func uninstall() {
	if m, err := mgr.Connect(); err == nil {
		stopSvc(m)
		if s, err := m.OpenService(svcName); err == nil {
			s.Delete()
			s.Close()
		}
		m.Disconnect()
	}
	registry.DeleteKey(registry.LOCAL_MACHINE, uninstK)
	cmd := fmt.Sprintf(`ping -n 3 127.0.0.1 >nul & rmdir /s /q "%s" & rmdir /s /q "%s"`, progDir(), defaultDataDir())
	hidden(exec.Command("cmd.exe", "/c", cmd)).Start()
}

func relaunchAdmin() error {
	exe, _ := os.Executable()
	v, _ := windows.UTF16PtrFromString("runas")
	f, _ := windows.UTF16PtrFromString(exe)
	a, _ := windows.UTF16PtrFromString(strings.Join(os.Args[1:], " "))
	return windows.ShellExecute(0, v, f, a, nil, windows.SW_NORMAL)
}

func main() {
	if is, _ := svc.IsWindowsService(); is {
		dd := defaultDataDir()
		os.MkdirAll(dd, 0o700)
		setupLog(dd)
		if err := svc.Run(svcName, &winSvc{dd}); err != nil {
			logf("hizmet hatası: %v", err)
		}
		return
	}
	var server, key string
	un, console := false, false
	for _, a := range os.Args[1:] {
		u := strings.ToUpper(a)
		switch {
		case u == "/S" || u == "/SILENT" || u == "-S":
			silent = true
		case u == "/UNINSTALL":
			un = true
		case u == "-CONSOLE":
			console = true
		case strings.HasPrefix(u, "/SERVER="):
			server = strings.TrimRight(a[8:], "/")
		case strings.HasPrefix(u, "/KEY="):
			key = a[5:]
		}
	}
	if console { // elle deneme: hizmet olmadan, konsolda çalıştır
		cfg := loadConfig(defaultDataDir())
		if server != "" {
			cfg.Server, cfg.Key = server, key
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		NewAgent(defaultDataDir(), cfg).Run(ctx)
		return
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		if silent {
			fmt.Fprintln(os.Stderr, "yönetici yetkisi gerekli")
			os.Exit(5)
		}
		if relaunchAdmin() != nil {
			box("Yönetici olarak çalıştırın.", 0x10)
		}
		return
	}
	if un {
		uninstall()
		box("Network Yönetimi Ajanı kaldırıldı.", 0x40)
		return
	}
	if server != "" {
		if u, err := url.Parse(server); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			box("Sunucu adresi http:// veya https:// ile başlamalı.", 0x10)
			os.Exit(2)
		}
	}
	if err := install(server, key); err != nil {
		box("Ajan kurulamadı:\n\n"+err.Error()+"\n\nÖrnek:\nNetworkYonetimiAjan.exe /S /SERVER=http://192.168.30.32:8088 /KEY=kayit-anahtari", 0x10)
		os.Exit(1)
	}
	// sunucuya ulaşılabiliyor mu? (yalnızca bilgi için)
	cfg := loadConfig(defaultDataDir())
	msg := "Network Yönetimi Ajanı kuruldu ve çalışıyor."
	c := http.Client{Timeout: 5 * time.Second}
	if r, err := c.Get(strings.TrimRight(cfg.Server, "/") + "/login"); err != nil {
		msg += "\n\nUyarı: sunucuya şu an ulaşılamadı (" + cfg.Server + "). Ajan bağlanana kadar yeniden deneyecek."
	} else {
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	box(msg, 0x40)
	_ = syscall.Getpid
}

// Eski adla ("AgEnvanteriAjan") kurulu ajanı yeni ada taşır; kimlik ve ayarlar (agent.json) korunur.
func migrateLegacyAgent(m *mgr.Mgr) {
	const old = "AgEnvanteriAjan"
	pd, pf := os.Getenv("ProgramData"), os.Getenv("ProgramFiles")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	if pf == "" {
		pf = `C:\Program Files`
	}
	oldData, newData := filepath.Join(pd, old), defaultDataDir()
	if s, err := m.OpenService(old); err == nil {
		if st, e := s.Query(); e == nil && st.State != svc.Stopped {
			s.Control(svc.Stop)
			for i := 0; i < 40; i++ {
				time.Sleep(500 * time.Millisecond)
				if st, e := s.Query(); e == nil && st.State == svc.Stopped {
					break
				}
			}
		}
		s.Delete()
		s.Close()
	}
	registry.DeleteKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`+old)
	if _, e := os.Stat(filepath.Join(newData, "agent.json")); e != nil {
		os.MkdirAll(newData, 0o700)
		for _, f := range []string{"agent.json", "agent.log"} {
			if b, e := os.ReadFile(filepath.Join(oldData, f)); e == nil {
				os.WriteFile(filepath.Join(newData, f), b, 0o600)
			}
		}
	}
	os.RemoveAll(filepath.Join(pf, old))
}

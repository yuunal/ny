//go:build windows

package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

//go:embed agenv.exe.gz
var payload []byte

var version = "1.0.0"

const (
	svcName = "NetworkYonetimi"
	fwRule  = "NetworkYonetimi"
	uninstK = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetworkYonetimi`
	title   = "Network Yönetimi Kurulumu"
	defPort = 8088
	mbOK    = 0x0
	mbOKCan = 0x1
	mbYesNo = 0x4
	mbInfo  = 0x40
	mbQues  = 0x20
	mbErr   = 0x10
	mbWarn  = 0x30
	idOK    = 1
	idYes   = 6
	logName = "agenv-setup.log"
)

var (
	silent  bool
	logFile *os.File
)

func logf(f string, a ...any) {
	line := time.Now().Format("15:04:05 ") + fmt.Sprintf(f, a...) + "\r\n"
	if logFile != nil {
		logFile.WriteString(line)
	}
}

func box(text string, flags uint32) int32 {
	if silent {
		return idOK
	}
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(title)
	r, _ := windows.MessageBox(0, t, c, flags|0x10000) // MB_SETFOREGROUND
	return r
}

func isAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

func relaunchAsAdmin() error {
	exe, _ := os.Executable()
	verb, _ := windows.UTF16PtrFromString("runas")
	f, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString(strings.Join(os.Args[1:], " "))
	return windows.ShellExecute(0, verb, f, args, nil, windows.SW_NORMAL)
}

func run(name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := c.CombinedOutput()
	logf("%s %v -> %v %s", name, args, err, strings.TrimSpace(string(out)))
	return string(out), err
}

func installDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "NetworkYonetimi")
}

func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "NetworkYonetimi")
}

const exeName = "NetworkYonetimi.exe"

// Eski adla ("AgEnvanteri") kurulmuş sürümü yeni ada taşır: hizmeti kaldırır, veri klasörünü yeni yere alır.
func migrateLegacy(m *mgr.Mgr) {
	const old = "AgEnvanteri"
	s, err := m.OpenService(old)
	pf, pd := os.Getenv("ProgramFiles"), os.Getenv("ProgramData")
	if pf == "" {
		pf = `C:\Program Files`
	}
	if pd == "" {
		pd = `C:\ProgramData`
	}
	oldData := filepath.Join(pd, old)
	if err != nil {
		if _, e := os.Stat(oldData); e != nil {
			return
		}
	} else {
		s.Close()
		stopNamed(m, old)
		if s, err := m.OpenService(old); err == nil {
			s.Delete()
			s.Close()
		}
		logf("eski hizmet kaldırıldı: %s", old)
	}
	run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+old)
	registry.DeleteKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`+old)
	if pub := os.Getenv("PUBLIC"); pub != "" {
		os.Remove(filepath.Join(pub, "Desktop", "Ağ Envanteri.url"))
	}
	newData := dataDir()
	if _, e := os.Stat(oldData); e == nil {
		if _, e2 := os.Stat(newData); e2 != nil {
			if e := os.Rename(oldData, newData); e != nil {
				logf("klasör taşınamadı (%v), kopyalanıyor", e)
				copyTree(oldData, newData)
			} else {
				logf("veri klasörü taşındı: %s -> %s", oldData, newData)
			}
		}
	}
	os.RemoveAll(filepath.Join(pf, old))
}

func copyTree(src, dst string) {
	filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(src, p)
		t := filepath.Join(dst, rel)
		if fi.IsDir() {
			return os.MkdirAll(t, 0o700)
		}
		if b, e := os.ReadFile(p); e == nil {
			os.WriteFile(t, b, 0o600)
		}
		return nil
	})
}

func portFree(p int) bool {
	l, err := net.Listen("tcp", ":"+strconv.Itoa(p))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

func stopService(m *mgr.Mgr) { stopNamed(m, svcName) }

func stopNamed(m *mgr.Mgr, name string) {
	s, err := m.OpenService(name)
	if err != nil {
		return
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return
	}
	s.Control(svc.Stop)
	for i := 0; i < 40; i++ {
		time.Sleep(500 * time.Millisecond)
		if st, err := s.Query(); err == nil && st.State == svc.Stopped {
			return
		}
	}
	logf("servis 20 sn içinde durmadı")
}

func serviceExists() bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	if err != nil {
		return false
	}
	s.Close()
	return true
}

func readPort(dd string) int {
	b, err := os.ReadFile(filepath.Join(dd, "config.json"))
	if err != nil {
		return 0
	}
	var c struct {
		Listen string `json:"listen"`
	}
	if json.Unmarshal(b, &c) != nil {
		return 0
	}
	_, ps, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(ps)
	return p
}

func install(port int) error {
	dir, dd := installDir(), dataDir()
	logf("kurulum başladı: dizin=%s veri=%s port=%d", dir, dd, port)
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("Hizmet yöneticisine bağlanılamadı: %v", err)
	}
	defer m.Disconnect()
	migrateLegacy(m)
	upgrade := serviceExists()
	if upgrade {
		stopService(m)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("Klasör oluşturulamadı (%s): %v", dir, err)
	}
	if err := os.MkdirAll(dd, 0o700); err != nil {
		return fmt.Errorf("Veri klasörü oluşturulamadı (%s): %v", dd, err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("Kurulum paketi bozuk: %v", err)
	}
	exe, err := io.ReadAll(gz)
	if err != nil {
		return fmt.Errorf("Kurulum paketi açılamadı: %v", err)
	}
	target := filepath.Join(dir, exeName)
	if err := writeFileRetry(target, exe); err != nil {
		return fmt.Errorf("Dosya yazılamadı (%s): %v\n\nAntivirüs (ör. Acronis) dosyayı engellemiş olabilir; kurulum klasörünü istisna listesine ekleyip tekrar deneyin.", target, err)
	}
	self, _ := os.Executable()
	if b, err := os.ReadFile(self); err == nil {
		os.WriteFile(filepath.Join(dir, "kaldir.exe"), b, 0o755)
	}
	// ayar dosyası: yalnızca ilk kurulumda
	cfg := filepath.Join(dd, "config.json")
	if _, err := os.Stat(cfg); err != nil {
		os.WriteFile(cfg, []byte(fmt.Sprintf("{\n  \"listen\": \"0.0.0.0:%d\",\n  \"https\": false\n}\n", port)), 0o644)
	} else if p := readPort(dd); p > 0 {
		port = p
	}
	// veri klasörünü yalnızca SYSTEM ve yöneticilere aç
	run("icacls", dd, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
	// hizmet
	if upgrade {
		if s, err := m.OpenService(svcName); err == nil {
			c, _ := s.Config()
			c.BinaryPathName = `"` + target + `"`
			s.UpdateConfig(c)
			s.Close()
		}
	} else {
		s, err := m.CreateService(svcName, target, mgr.Config{DisplayName: "Network Yönetimi", Description: "Ağ cihazı envanteri ve harita sunucusu", StartType: mgr.StartAutomatic, DelayedAutoStart: true})
		if err != nil {
			return fmt.Errorf("Windows hizmeti oluşturulamadı: %v", err)
		}
		s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}}, 86400)
		s.Close()
	}
	// güvenlik duvarı
	run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+fwRule)
	run("netsh", "advfirewall", "firewall", "add", "rule", "name="+fwRule, "dir=in", "action=allow", "protocol=TCP", "localport="+strconv.Itoa(port), "profile=domain,private")
	// Programlar ve Özellikler kaydı
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstK, registry.ALL_ACCESS); err == nil {
		k.SetStringValue("DisplayName", "Network Yönetimi")
		k.SetStringValue("DisplayVersion", version)
		k.SetStringValue("Publisher", "Levent Kimya BT")
		k.SetStringValue("InstallLocation", dir)
		k.SetStringValue("DisplayIcon", target)
		k.SetStringValue("UninstallString", `"`+filepath.Join(dir, "kaldir.exe")+`" /uninstall`)
		k.SetDWordValue("NoModify", 1)
		k.SetDWordValue("NoRepair", 1)
		k.SetDWordValue("EstimatedSize", uint32(len(exe)/1024*2))
		k.Close()
	}
	// masaüstü kısayolu
	if pub := os.Getenv("PUBLIC"); pub != "" {
		os.WriteFile(filepath.Join(pub, "Desktop", "Network Yönetimi.url"), []byte(fmt.Sprintf("[InternetShortcut]\r\nURL=http://localhost:%d/\r\nIconFile=%s\r\nIconIndex=0\r\n", port, target)), 0o644)
	}
	// başlat
	s, err := m.OpenService(svcName)
	if err != nil {
		return fmt.Errorf("Hizmet bulunamadı: %v", err)
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return fmt.Errorf("Hizmet başlatılamadı: %v\n\nBüyük olasılıkla %d portu başka bir uygulamada kullanılıyor. %s\\config.json içindeki portu değiştirip hizmeti yeniden başlatın.", err, port, dd)
	}
	for i := 0; i < 40; i++ {
		time.Sleep(500 * time.Millisecond)
		c := http.Client{Timeout: 2 * time.Second}
		if r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/login", port)); err == nil {
			r.Body.Close()
			logf("sunucu yanıt veriyor")
			return nil
		}
	}
	return fmt.Errorf("Hizmet başlatıldı ama web arayüzü yanıt vermiyor. Ayrıntı: %s\\agenv.log", dd)
}

func writeFileRetry(p string, b []byte) error {
	var err error
	for i := 0; i < 10; i++ {
		if err = os.WriteFile(p, b, 0o755); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

func hostIP() string {
	c, err := net.Dial("udp", "192.0.2.1:9")
	if err != nil {
		return "localhost"
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

func openURL(u string) {
	v, _ := windows.UTF16PtrFromString("open")
	f, _ := windows.UTF16PtrFromString(u)
	windows.ShellExecute(0, v, f, nil, nil, windows.SW_NORMAL)
}

func doInstall(args []string) int {
	port := defPort
	for _, a := range args {
		if strings.HasPrefix(strings.ToUpper(a), "/PORT=") {
			if p, err := strconv.Atoi(a[6:]); err == nil && p > 0 && p < 65536 {
				port = p
			}
		}
	}
	dd := dataDir()
	existing := serviceExists()
	if p := readPort(dd); existing && p > 0 {
		port = p
	}
	if box(fmt.Sprintf("Network Yönetimi %s kurulum sihirbazına hoş geldiniz.\n\nBu program, ağınızdaki cihazları Palo Alto güvenlik duvarından ve DNS'ten toplayıp envanter, harita ve trafik ekranlarıyla sunar.\n\nDevam etmek için Tamam'a basın.", version), mbOKCan|mbInfo) != idOK {
		return 2
	}
	if !existing && !portFree(port) {
		for p := port + 1; p < port+20; p++ {
			if portFree(p) {
				box(fmt.Sprintf("%d portu başka bir uygulama tarafından kullanılıyor.\nBunun yerine %d portu kullanılacak.", port, p), mbOK|mbWarn)
				port = p
				break
			}
		}
	}
	mode := "Yeni kurulum"
	if existing {
		mode = "Güncelleme (veriler ve ayarlar korunur)"
	}
	if box(fmt.Sprintf("%s\n\nProgram klasörü:  %s\nVeri klasörü:        %s\nWeb arayüzü portu: %d\n\nUygulama bir Windows hizmeti olarak kurulur ve bilgisayar açıldığında kendiliğinden başlar. Güvenlik duvarında bu port için gelen bağlantıya izin verilir.\n\nKurulumu başlatmak için Tamam'a basın.", mode, installDir(), dd, port), mbOKCan|mbQues) != idOK {
		return 2
	}
	if err := install(port); err != nil {
		logf("HATA: %v", err)
		box("Kurulum tamamlanamadı:\n\n"+err.Error()+"\n\nGünlük: "+filepath.Join(os.TempDir(), logName), mbOK|mbErr)
		return 1
	}
	url := fmt.Sprintf("http://%s:%d", hostIP(), port)
	first := "İlk girişte tarayıcıda yönetici hesabını oluşturacaksınız (bu adım yalnızca bu bilgisayardan yapılabilir)."
	if existing {
		first = "Mevcut kullanıcılarınız ve ayarlarınız korundu."
	}
	box(fmt.Sprintf("Kurulum tamamlandı.\n\nWeb arayüzü: %s\n\n%s\n\nTamam'a basınca tarayıcı açılacak.", url, first), mbOK|mbInfo)
	if !silent {
		openURL(fmt.Sprintf("http://localhost:%d/", port))
	}
	return 0
}

func doUninstall() int {
	if box("Network Yönetimi bilgisayardan kaldırılsın mı?", mbYesNo|mbQues) != idYes {
		return 2
	}
	delData := box("Veri klasörü de silinsin mi?\n\nEvet: envanter, kullanıcılar ve kayıtlı API anahtarları silinir.\nHayır: veriler saklanır (sonradan yeniden kurarsanız geri gelir).", mbYesNo|mbWarn) == idYes
	dir, dd := installDir(), dataDir()
	if m, err := mgr.Connect(); err == nil {
		stopService(m)
		if s, err := m.OpenService(svcName); err == nil {
			s.Delete()
			s.Close()
		}
		m.Disconnect()
	}
	run("netsh", "advfirewall", "firewall", "delete", "rule", "name="+fwRule)
	registry.DeleteKey(registry.LOCAL_MACHINE, uninstK)
	if pub := os.Getenv("PUBLIC"); pub != "" {
		os.Remove(filepath.Join(pub, "Desktop", "Network Yönetimi.url"))
	}
	os.Remove(filepath.Join(dir, exeName))
	rm := fmt.Sprintf(`ping -n 3 127.0.0.1 >nul & rmdir /s /q "%s"`, dir)
	if delData {
		rm += fmt.Sprintf(` & rmdir /s /q "%s"`, dd)
	}
	c := exec.Command("cmd.exe", "/c", rm)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	c.Start()
	box("Network Yönetimi kaldırıldı.", mbOK|mbInfo)
	return 0
}

func main() {
	var args []string
	uninstall := false
	for _, a := range os.Args[1:] {
		switch strings.ToLower(a) {
		case "/s", "/silent", "-s":
			silent = true
		case "/uninstall":
			uninstall = true
		default:
			args = append(args, a)
		}
	}
	if !isAdmin() {
		if err := relaunchAsAdmin(); err != nil {
			box("Kurulum için yönetici yetkisi gerekir.\n\nSetup.exe dosyasına sağ tıklayıp 'Yönetici olarak çalıştır' seçin.", mbOK|mbErr)
			os.Exit(1)
		}
		return
	}
	logFile, _ = os.Create(filepath.Join(os.TempDir(), logName))
	defer func() {
		if logFile != nil {
			logFile.Close()
		}
	}()
	if uninstall {
		os.Exit(doUninstall())
	}
	os.Exit(doInstall(args))
}

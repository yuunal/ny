//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"

	"agenv/internal/proto"
)

func logf(f string, a ...any) { log.Printf(f, a...) }

func defaultDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "NetworkYonetimiAjan")
}

func hidden(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

const psInv = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$cs=Get-CimInstance Win32_ComputerSystem;$bios=Get-CimInstance Win32_BIOS;$os=Get-CimInstance Win32_OperatingSystem
$cpus=@(Get-CimInstance Win32_Processor);$d=@(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")
[pscustomobject]@{user=$cs.UserName;domain=$cs.Domain;model=(("$($cs.Manufacturer) $($cs.Model)").Trim());serial=$bios.SerialNumber;
cpu=$cpus[0].Name;cores=[int](($cpus|Measure-Object NumberOfCores -Sum).Sum);ram=[math]::Round($cs.TotalPhysicalMemory/1GB,1);
os=$os.Caption;osver=$os.Version;boot=$os.LastBootUpTime.ToString('s');
dt=[math]::Round((($d|Measure-Object Size -Sum).Sum)/1GB,1);df=[math]::Round((($d|Measure-Object FreeSpace -Sum).Sum)/1GB,1)}|ConvertTo-Json -Compress`

func collectInventory() proto.Inventory {
	h, _ := os.Hostname()
	inv := proto.Inventory{Hostname: h}
	u16 := utf16.Encode([]rune(psInv))
	b := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		b = append(b, byte(c), byte(c>>8))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := hidden(exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))).Output()
	if err != nil {
		logf("donanım bilgisi alınamadı: %v", err)
		return inv
	}
	var r struct {
		User, Domain, Model, Serial, CPU, OS, OSVer, Boot string
		Cores                                             int
		RAM, DT, DF                                       float64
	}
	// ConvertTo-Json alan adları küçük harfli; büyük/küçük harf duyarsız eşleşir
	if err := json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(string(out)), "\ufeff")), &r); err != nil {
		logf("donanım çıktısı okunamadı: %v", err)
		return inv
	}
	inv.User, inv.Domain, inv.Model, inv.Serial, inv.CPU = r.User, r.Domain, strings.TrimSpace(r.Model), r.Serial, r.CPU
	inv.Cores, inv.RAMGB, inv.OS, inv.OSVersion, inv.BootTime = r.Cores, r.RAM, r.OS, r.OSVer, r.Boot
	inv.DiskTotalGB, inv.DiskFreeGB = r.DT, r.DF
	return inv
}

var guidRe = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

const uninstRoot = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

func views() []struct {
	tag   string
	flags uint32
} {
	return []struct {
		tag   string
		flags uint32
	}{{"64", registry.WOW64_64KEY}, {"32", registry.WOW64_32KEY}}
}

func collectSoftware() []proto.SW {
	var out []proto.SW
	seen := map[string]bool{}
	for _, v := range views() {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstRoot, registry.ENUMERATE_SUB_KEYS|registry.READ|v.flags)
		if err != nil {
			continue
		}
		names, _ := root.ReadSubKeyNames(-1)
		root.Close()
		for _, n := range names {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstRoot+`\`+n, registry.READ|v.flags)
			if err != nil {
				continue
			}
			str := func(name string) string { s, _, _ := k.GetStringValue(name); return strings.TrimSpace(s) }
			dw := func(name string) uint64 { x, _, _ := k.GetIntegerValue(name); return x }
			name := str("DisplayName")
			rt := strings.ToLower(str("ReleaseType"))
			skip := name == "" || dw("SystemComponent") == 1 || str("ParentKeyName") != "" ||
				rt == "update" || rt == "hotfix" || rt == "security update" || rt == "update rollup" ||
				regexp.MustCompile(`^KB\d+`).MatchString(n)
			if !skip {
				id := v.tag + ":" + n
				dup := name + "|" + str("DisplayVersion")
				if !seen[dup] {
					seen[dup] = true
					out = append(out, proto.SW{Key: id, Name: name, Version: str("DisplayVersion"), Publisher: str("Publisher"),
						InstallDate: str("InstallDate"), Silent: str("QuietUninstallString") != "" || dw("WindowsInstaller") == 1 || guidRe.MatchString(n)})
				}
			}
			k.Close()
		}
	}
	return out
}

func exitOK(err error) (int, bool) {
	if err == nil {
		return 0, true
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		c := ee.ExitCode()
		return c, c == 3010 || c == 1641 // yeniden başlatma gerekli ama başarılı
	}
	return -1, false
}

func runRaw(ctx context.Context, cmdline string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, "cmd.exe")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000, CmdLine: `cmd.exe /D /S /C "` + cmdline + `"`}
	out, err := c.CombinedOutput()
	code, ok := exitOK(err)
	msg := fmt.Sprintf("çıkış kodu %d", code)
	if code == 3010 || code == 1641 {
		msg += " (başarılı, yeniden başlatma gerekli)"
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		msg += "\n" + truncStr(s, 4000)
	}
	if ok {
		return msg, nil
	}
	return msg, errors.New("işlem başarısız")
}

func uninstallSoftware(ctx context.Context, key, args string) (string, error) {
	i := strings.Index(key, ":")
	if i < 0 {
		return "", errors.New("geçersiz anahtar")
	}
	var flags uint32
	switch key[:i] {
	case "64":
		flags = registry.WOW64_64KEY
	case "32":
		flags = registry.WOW64_32KEY
	default:
		return "", errors.New("geçersiz anahtar")
	}
	name := key[i+1:]
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstRoot+`\`+name, registry.READ|flags)
	if err != nil {
		return "", errors.New("yazılım kaydı bulunamadı (zaten kaldırılmış olabilir)")
	}
	defer k.Close()
	str := func(n string) string { s, _, _ := k.GetStringValue(n); return strings.TrimSpace(s) }
	dn := str("DisplayName")
	quiet, unin := str("QuietUninstallString"), str("UninstallString")
	isMSI := guidRe.MatchString(name) && (strings.Contains(strings.ToLower(unin), "msiexec") || func() bool { x, _, _ := k.GetIntegerValue("WindowsInstaller"); return x == 1 }())
	var cmd string
	switch {
	case isMSI:
		cmd = `msiexec.exe /x ` + name + ` /qn /norestart`
		if args != "" {
			cmd += " " + args
		}
	case quiet != "":
		cmd = quiet
		if args != "" {
			cmd += " " + args
		}
	case unin != "" && args != "":
		cmd = unin + " " + args
	default:
		return "", fmt.Errorf("%q için sessiz kaldırma komutu yok. Yönetici, kaldırıcıya uygun bağımsız değişkeni (ör. /S veya /VERYSILENT) vermeli", dn)
	}
	logf("kaldırılıyor: %s -> %s", dn, cmd)
	out, err := runRaw(ctx, cmd)
	return fmt.Sprintf("%s\n%s", dn, out), err
}

func runInstaller(ctx context.Context, path, kind, args string) (string, error) {
	var cl string
	if kind == "msi" {
		cl = `msiexec.exe /i "` + path + `" /qn /norestart`
	} else {
		cl = `"` + path + `"`
	}
	if args != "" {
		cl += " " + args
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	var c *exec.Cmd
	if kind == "msi" {
		c = exec.CommandContext(ctx, "msiexec.exe")
	} else {
		c = exec.CommandContext(ctx, path)
	}
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000, CmdLine: cl} // kabuk yok: zincirleme komut çalışmaz
	out, err := c.CombinedOutput()
	code, ok := exitOK(err)
	msg := fmt.Sprintf("çıkış kodu %d", code)
	if code == 3010 || code == 1641 {
		msg += " (başarılı, yeniden başlatma gerekli)"
	}
	if s := strings.TrimSpace(string(out)); s != "" {
		msg += "\n" + truncStr(s, 4000)
	}
	if ok {
		return msg, nil
	}
	return msg, errors.New("kurulum başarısız")
}

// setPortBlock: Windows Güvenlik Duvarı'nda belirli bir TCP portu için gelen bağlantıyı engelleyen kural ekler/kaldırır.
// Kabuk kullanılmaz; yalnızca doğrulanmış sayısal port ve sabit kural adı verilir.
func setPortBlock(ctx context.Context, port int, block bool) (string, error) {
	if port < 1 || port > 65535 {
		return "", errors.New("geçersiz port")
	}
	name := fmt.Sprintf("NY Port Kapat TCP %d", port)
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "netsh.exe", args...)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, err := c.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	run("advfirewall", "firewall", "delete", "rule", "name="+name) // aynı kural varsa tekrar eklememek için
	if !block {
		return fmt.Sprintf("TCP %d engeli kaldırıldı", port), nil
	}
	out, err := run("advfirewall", "firewall", "add", "rule", "name="+name, "dir=in", "action=block", "protocol=TCP",
		"localport="+strconv.Itoa(port), "profile=any", "description=Network Yönetimi tarafından kapatıldı")
	if err != nil {
		return out, fmt.Errorf("kural eklenemedi: %v", err)
	}
	return fmt.Sprintf("TCP %d gelen bağlantıları engellendi (kural: %s). %s", port, name, out), nil
}

// ---- oturum olayları (açılış/kapanış/logon/logoff) ----

const sessMax = 5000

func wevtQuery(ctx context.Context, logName, query string) ([]proto.SessEvent, error) {
	c := exec.CommandContext(ctx, "wevtutil.exe", "qe", logName, "/q:"+query, "/f:xml", "/rd:false", "/c:"+strconv.Itoa(sessMax))
	// görünmez pencere + düşük öncelik: kullanıcıyı yavaşlatmaz
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000 | 0x00004000}
	out, err := c.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("%s: %v: %s", logName, err, truncStr(strings.TrimSpace(string(ee.Stderr)), 160))
		}
		return nil, fmt.Errorf("%s: %v", logName, err)
	}
	return parseSessXML(strings.NewReader(string(out)))
}

// collectSess: since'den sonraki olayları okur. resume, sonraki turun başlangıç zamanıdır.
func collectSess(ctx context.Context, since time.Time) ([]proto.SessEvent, time.Time, error) {
	started := time.Now()
	resume := started.Add(-5 * time.Minute)
	sys, sec, secWide := sessQueries(since)
	var all []proto.SessEvent
	var firstErr error
	trunc := func(ev []proto.SessEvent) {
		if len(ev) >= sessMax {
			if t, err := time.Parse(time.RFC3339, ev[len(ev)-1].T); err == nil && t.Before(resume) {
				resume = t
			}
		}
	}
	if ev, err := wevtQuery(ctx, "System", sys); err != nil {
		firstErr = err
	} else {
		all = append(all, ev...)
		trunc(ev)
	}
	ev, err := wevtQuery(ctx, "Security", sec)
	if err != nil { // dar sorgu desteklenmiyorsa yalnızca olay kimliğiyle dene, ayıklamayı kod yapar
		ev, err = wevtQuery(ctx, "Security", secWide)
	}
	if err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else {
		all = append(all, ev...)
		trunc(ev)
	}
	if len(all) == 0 && firstErr != nil {
		return nil, since, firstErr
	}
	return all, resume, nil
}

// restartSelf: hizmet kurtarma ayarı yoksa da ajan ayağa kalksın diye ayrı bir süreçle başlatma komutu verir, sonra çıkar.
func restartSelf() {
	c := exec.Command("cmd.exe", "/c", "ping -n 8 127.0.0.1 >nul & sc start "+svcName)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000 | 0x00000008}
	c.Start()
	os.Exit(1) // 0 dışı çıkış: hizmet yöneticisi kurtarma eylemiyle de yeniden başlatır
}

const psUSB = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$d=@(Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' -or $_.MediaType -eq 'Removable Media' })
ConvertTo-Json -Compress -InputObject @($d | ForEach-Object { [pscustomobject]@{name=("$($_.Model)").Trim();gb=[math]::Round($_.Size/1GB,1)} })`

func regDW(root registry.Key, path, name string) (uint32, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return uint32(v), err == nil
}

// collectUSB: harici depolama ilkesini (kayıt defteri) ve takılı USB diskleri okur. Hafif ve salt okunurdur.
func collectUSB(ctx context.Context) *proto.USBInfo {
	u := &proto.USBInfo{State: "acik", Src: "Kısıtlama yok", At: time.Now().UTC().Format(time.RFC3339)}
	const pol = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`
	const disks = pol + `\{53f56307-b6bf-11d0-94f2-00a0c91efb8b}`
	switch {
	case func() bool { v, ok := regDW(registry.LOCAL_MACHINE, pol, "Deny_All"); return ok && v == 1 }():
		u.State, u.Src = "kapali", "Grup ilkesi: tüm çıkarılabilir depolama engelli (Deny_All)"
	case func() bool { v, ok := regDW(registry.LOCAL_MACHINE, disks, "Deny_Read"); return ok && v == 1 }():
		u.State, u.Src = "kapali", "Grup ilkesi: çıkarılabilir disk okuma engelli (Deny_Read)"
	case func() bool {
		v, ok := regDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\USBSTOR`, "Start")
		return ok && v == 4
	}():
		u.State, u.Src = "kapali", "USBSTOR sürücüsü devre dışı (Start=4)"
	case func() bool { v, ok := regDW(registry.LOCAL_MACHINE, disks, "Deny_Write"); return ok && v == 1 }():
		u.State, u.Src = "salt-okunur", "Grup ilkesi: çıkarılabilir disk yazma engelli (Deny_Write)"
	case func() bool {
		v, ok := regDW(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\StorageDevicePolicies`, "WriteProtect")
		return ok && v == 1
	}():
		u.State, u.Src = "salt-okunur", "StorageDevicePolicies: WriteProtect=1"
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\USBSTOR`, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY); err == nil {
		cls, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, c := range cls {
			if kk, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\USBSTOR\`+c, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY); err == nil {
				n, _ := kk.ReadSubKeyNames(-1)
				kk.Close()
				u.Hist += len(n)
			}
		}
	}
	u16 := utf16.Encode([]rune(psUSB))
	b := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		b = append(b, byte(c), byte(c>>8))
	}
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	out, err := hidden(exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))).Output()
	if err == nil {
		out = bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf")))
		if len(out) > 0 {
			if json.Unmarshal(out, &u.Dev) != nil {
				var one proto.USBDev
				if json.Unmarshal(out, &one) == nil && one.Name != "" {
					u.Dev = []proto.USBDev{one}
				}
			}
		}
	}
	if len(u.Dev) > 8 {
		u.Dev = u.Dev[:8]
	}
	return u
}

const psSec = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$o=@()
$m=Get-MpComputerStatus
if($m){
 $sa='';if($m.AntivirusSignatureLastUpdated){$sa=$m.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('s')+'Z'}
 $u=-1;if($m.AntivirusSignatureAge -ne $null){if([int]$m.AntivirusSignatureAge -le 3){$u=1}else{$u=0}}
 $o+=[pscustomobject]@{name='Microsoft Defender Antivirus';kind='defender';on=[bool]$m.AntivirusEnabled;rt=[bool]$m.RealTimeProtectionEnabled;ver="$($m.AMProductVersion)";sig="$($m.AntivirusSignatureVersion)";sig_at=$sa;upd=$u}
}
foreach($p in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)){
 if($p.displayName -like 'Windows Defender*' -or $p.displayName -like 'Microsoft Defender*'){continue}
 $s=[int]$p.productState;$u=0;if(($s -band 0x10) -eq 0){$u=1}
 $o+=[pscustomobject]@{name="$($p.displayName)";kind='av';on=[bool]($s -band 0x1000);rt=[bool]($s -band 0x1000);ver='';sig='';sig_at='';upd=$u}
}
$rx='cortex|traps|crowdstrike|falcon|sentinel|sophos|eset |kaspersky|symantec|endpoint protection|trend micro|bitdefender|mcafee|cylance|carbon black|defender for endpoint|advanced threat protection|cisco secure endpoint|webroot|malwarebytes|f-secure|acronis cyber protect|harmony endpoint|check point endpoint'
$n=0
foreach($s in @(Get-CimInstance Win32_Service | Where-Object { $_.DisplayName -match $rx })){
 if($n -ge 10){break};$n++
 $o+=[pscustomobject]@{name="$($s.DisplayName)";kind='service';on=($s.State -eq 'Running');rt=$false;ver='';sig='';sig_at='';upd=-1}
}
ConvertTo-Json -Compress -InputObject @($o)`

// collectSec: antivirüs / EDR durumunu okur (Defender, Güvenlik Merkezi kayıtları ve bilinen hizmetler). Salt okunurdur.
func collectSec(ctx context.Context) *proto.SecInfo {
	u16 := utf16.Encode([]rune(psSec))
	b := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		b = append(b, byte(c), byte(c>>8))
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := hidden(exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))).Output()
	if err != nil {
		logf("güvenlik durumu okunamadı: %v", err)
		return nil
	}
	out = bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf")))
	s := &proto.SecInfo{At: time.Now().UTC().Format(time.RFC3339), Prods: []proto.SecProd{}}
	if len(out) == 0 {
		return s
	}
	if json.Unmarshal(out, &s.Prods) != nil {
		var one proto.SecProd
		if json.Unmarshal(out, &one) != nil {
			return nil
		}
		s.Prods = []proto.SecProd{one}
	}
	return s
}

// psBackup: önce Windows Server Backup'ın kendi özetine bakar (varsa en güvenilir kaynak);
// yoksa Uygulama olay günlüğünde bilinen yedekleme ürünlerinin olaylarını arar ve en güncel
// başarılı/başarısız olayın zamanını döner. Bu kesin bir doğrulama değil, basit bir sinyaldir.
const psBackup = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$res=@{found=$false;last=$null;source=$null;last_err=$null}
try{
  Import-Module WindowsServerBackup -ErrorAction Stop
  $sum=Get-WBSummary -ErrorAction Stop
  if($sum -and $sum.LastSuccessfulBackupTime){
    $res.found=$true;$res.source='Windows Server Backup';$res.last=$sum.LastSuccessfulBackupTime.ToString('s')
  }
}catch{}
if(-not $res.found){
  $srcs=@('Microsoft-Windows-Backup','Acronis Agent','Acronis VSS Provider','Acronis Cyber Protect','Veeam Agent','Veeam Backup','VeritasBackupExec','NetBackup','ShadowProtect','EaseUS Todo Backup')
  foreach($s in $srcs){
    $ev=$null
    try{$ev=Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName=$s} -MaxEvents 80 -ErrorAction Stop}catch{continue}
    if(-not $ev){continue}
    $ok=$ev|Where-Object{$_.LevelDisplayName -notin @('Error','Critical')}|Select-Object -First 1
    $bad=$ev|Where-Object{$_.LevelDisplayName -in @('Error','Critical')}|Select-Object -First 1
    if($ok){
      $t=$ok.TimeCreated.ToString('s')
      if(-not $res.last -or $t -gt $res.last){$res.found=$true;$res.source=$s;$res.last=$t}
    }
    if($bad){
      $t=$bad.TimeCreated.ToString('s')
      if(-not $res.last_err -or $t -gt $res.last_err){$res.last_err=$t}
    }
  }
}
$res|ConvertTo-Json -Compress`

// collectBackup: bu bilgisayarda tespit edilebilen yedekleme durumu sinyalini okur.
// Hafif ve salt okunurdur; Windows olmayan sistemlerde platform_other.go'daki karşılığı nil döner.
func collectBackup(ctx context.Context) *proto.BackupInfo {
	u16 := utf16.Encode([]rune(psBackup))
	b := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		b = append(b, byte(c), byte(c>>8))
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := hidden(exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))).Output()
	info := &proto.BackupInfo{At: time.Now().UTC().Format(time.RFC3339)}
	if err != nil {
		logf("yedekleme durumu okunamadı: %v", err)
		return info
	}
	out = bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf")))
	if len(out) == 0 {
		return info
	}
	var r struct {
		Found   bool   `json:"found"`
		Last    string `json:"last"`
		Source  string `json:"source"`
		LastErr string `json:"last_err"`
	}
	if json.Unmarshal(out, &r) != nil {
		logf("yedekleme çıktısı okunamadı")
		return info
	}
	info.Found, info.Source = r.Found, truncStr(r.Source, 80)
	if t, perr := time.Parse("2006-01-02T15:04:05", r.Last); perr == nil {
		info.Last = t.Format("2006-01-02T15:04:05")
	}
	if t, perr := time.Parse("2006-01-02T15:04:05", r.LastErr); perr == nil {
		info.LastErr = t.Format("2006-01-02T15:04:05")
	}
	return info
}

const psAVUpdate = `$ErrorActionPreference='Stop'
$m=Get-MpComputerStatus
if(-not $m){Write-Output 'NODEF';exit 3}
Update-MpSignature
Write-Output 'OK'`

// updateAV: yalnızca Microsoft Defender için gerçek zamanlı imza güncellemesi tetikler.
// Üçüncü taraf uç nokta ürünleri kendi güncelleme sunucusunu kullanır; ajan bunları yönetmez.
func updateAV(ctx context.Context) (string, error) {
	u16 := utf16.Encode([]rune(psAVUpdate))
	b := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		b = append(b, byte(c), byte(c>>8))
	}
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	out, err := hidden(exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))).Output()
	txt := strings.TrimSpace(string(out))
	if strings.Contains(txt, "NODEF") {
		return "", errors.New("bu bilgisayarda Microsoft Defender bulunamadı (üçüncü taraf ürün kullanılıyorsa uzaktan imza güncellemesi desteklenmiyor, ürünün kendi konsolundan güncelleyin)")
	}
	if err != nil {
		return "", fmt.Errorf("imza güncellenemedi: %v", err)
	}
	return "imza güncellemesi tetiklendi", nil
}

const psFwEnable = `$ErrorActionPreference='Stop'
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
Write-Output 'OK'`

// enableFirewall: Windows Güvenlik Duvarı'nın her üç profilini de (Etki Alanı/Özel/Genel) etkinleştirir.
func enableFirewall(ctx context.Context) (string, error) {
	u16 := utf16.Encode([]rune(psFwEnable))
	b := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		b = append(b, byte(c), byte(c>>8))
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err := hidden(exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))).Output()
	if err != nil {
		return "", fmt.Errorf("güvenlik duvarı etkinleştirilemedi: %v", err)
	}
	return "güvenlik duvarı profilleri etkinleştirildi", nil
}

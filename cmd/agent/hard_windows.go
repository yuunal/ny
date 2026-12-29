//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"agenv/internal/proto"
)

func runPS(ctx context.Context, script string, to time.Duration) ([]byte, error) {
	u16 := utf16.Encode([]rune(script))
	b := make([]byte, 0, len(u16)*2)
	for _, c := range u16 {
		b = append(b, byte(c), byte(c>>8))
	}
	cctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	out, err := hidden(exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))).Output()
	return bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf"))), err
}

const psSvc = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$o=@(Get-CimInstance Win32_Service | ForEach-Object { [pscustomobject]@{n=$_.Name;d=$_.DisplayName;s=$_.State;m=$_.StartMode;a=$_.StartName;p=$_.PathName} })
ConvertTo-Json -InputObject $o -Compress`

// collectSvc: hizmet listesini okur (salt okunur).
func collectSvc(ctx context.Context) []proto.Svc {
	out, err := runPS(ctx, psSvc, 90*time.Second)
	if err != nil || len(out) == 0 {
		logf("hizmetler okunamadı: %v", err)
		return nil
	}
	var raw []struct{ N, D, S, M, A, P string }
	if json.Unmarshal(out, &raw) != nil {
		return nil
	}
	l := make([]proto.Svc, 0, len(raw))
	for _, r := range raw {
		s, m := "other", "other"
		switch strings.ToLower(r.S) {
		case "running":
			s = "running"
		case "stopped":
			s = "stopped"
		}
		switch strings.ToLower(r.M) {
		case "auto":
			m = "auto"
		case "manual":
			m = "manual"
		case "disabled":
			m = "disabled"
		}
		l = append(l, proto.Svc{N: r.N, D: r.D, S: s, M: m, A: r.A, P: r.P})
	}
	return l
}

// Yalnızca okuma yapan sertleştirme betiği. Değerler ham olarak döner; "iyi/kötü" kararını sunucu verir.
const psHard = `$ErrorActionPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$f=@{}
function R($p,$n){ try{ $v=(Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n; if($v -ne $null){ return [string]$v } }catch{}; return $null }
function S($k,$v){ if($v -ne $null -and "$v" -ne ''){ $f[$k]="$v" } }
$sc=Get-SmbServerConfiguration
if($sc){ S 'smb1' $sc.EnableSMB1Protocol; S 'smbsign_srv' $sc.RequireSecuritySignature }
S 'smbsign_cli' (R 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature')
S 'rdp_deny' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections')
S 'rdp_nla' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication')
S 'rdp_enc' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'MinEncryptionLevel')
Get-NetFirewallProfile | ForEach-Object { S ('fw_'+$_.Name.ToLower()) $_.Enabled }
S 'uac' (R 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA')
S 'uac_admin' (R 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin')
S 'inactivity' (R 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs')
S 'llmnr' (R 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast')
$nb=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
$f['netbios']=[string]$nb.Count
S 'lmlevel' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel')
S 'nolmhash' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'NoLMHash')
S 'lsa_ppl' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL')
S 'wdigest' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential')
S 'autologon' (R 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon')
S 'autorun' (R 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun')
S 'psblock' (R 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging')
S 'remote_assist' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp')
S 'ssl3' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' 'Enabled')
S 'tls10' (R 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' 'Enabled')
$g=Get-LocalUser -Name Guest; if($g){ S 'guest' $g.Enabled }
$ad=@(Get-LocalGroupMember -Group 'Administrators'); if($ad){ $f['local_admins']=[string]$ad.Count }
$tmp=Join-Path $env:TEMP ('nyh'+[guid]::NewGuid().ToString('N')+'.inf')
secedit /export /cfg $tmp /areas SECURITYPOLICY | Out-Null
if(Test-Path $tmp){ foreach($l in Get-Content $tmp){ if($l -match '^\s*(MinimumPasswordLength|MaximumPasswordAge|LockoutBadCount|PasswordComplexity|MinimumPasswordAge|PasswordHistorySize)\s*=\s*(-?\d+)'){ $f['pw_'+$Matches[1].ToLower()]=$Matches[2] } }; Remove-Item $tmp -Force }
$h=Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
if($h -and $h.InstalledOn){ $f['hotfix_last']=$h.InstalledOn.ToUniversalTime().ToString('yyyy-MM-dd') }
$bl=Get-BitLockerVolume -MountPoint $env:SystemDrive; if($bl){ $f['bitlocker']=[string]$bl.ProtectionStatus }
$m=Get-MpComputerStatus; if($m){ S 'defender_rt' $m.RealTimeProtectionEnabled; S 'defender_sig_age' $m.AntivirusSignatureAge; S 'defender_tamper' $m.IsTamperProtected }
try{ $f['secureboot']=[string](Confirm-SecureBootUEFI) }catch{}
$f['ps_ver']=[string]$PSVersionTable.PSVersion.Major
ConvertTo-Json -InputObject $f -Compress`

// collectHard: yerel güvenlik yapılandırmasını okur (salt okunur).
func collectHard(ctx context.Context) *proto.HardInfo {
	out, err := runPS(ctx, psHard, 3*time.Minute)
	if err != nil || len(out) == 0 {
		logf("sertleştirme verisi okunamadı: %v", err)
		return nil
	}
	f := map[string]string{}
	if json.Unmarshal(out, &f) != nil {
		return nil
	}
	return &proto.HardInfo{At: time.Now().UTC().Format(time.RFC3339), F: f}
}

var svcNameRe = regexp.MustCompile(`^[A-Za-z0-9_.$@\- ]{1,80}$`)

// Ajanın kendisi ve sistemi bozacak çekirdek hizmetler: ajan da reddeder (sunucu atlatılsa bile).
var svcProtected = map[string]bool{
	"networkyonetimiajan": true, "rpcss": true, "rpceptmapper": true, "dcomlaunch": true, "lsm": true, "samss": true,
	"eventlog": true, "wininit": true, "winlogon": true, "lanmanworkstation": true, "lanmanserver": true, "netlogon": true,
	"ntds": true, "dnscache": true, "dhcp": true, "bfe": true, "mpssvc": true, "cryptsvc": true, "profsvc": true,
	"gpsvc": true, "schedule": true, "termservice": true, "windefend": true, "trustedinstaller": true, "wuauserv": true,
}

// controlSvc: tek bir hizmeti başlatır/durdurur/yeniden başlatır ya da başlangıç türünü değiştirir (sc.exe ile; keyfi komut yok).
func controlSvc(ctx context.Context, name, act string) (string, error) {
	if !svcNameRe.MatchString(name) {
		return "", errors.New("geçersiz hizmet adı")
	}
	lname := strings.ToLower(name)
	switch act {
	case "stop", "restart", "disabled", "manual":
		if svcProtected[lname] {
			return "", fmt.Errorf("%s korumalı bir hizmet: durdurulamaz/devre dışı bırakılamaz", name)
		}
	case "start", "auto":
	default:
		return "", errors.New("geçersiz işlem")
	}
	sc := func(args ...string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		out, err := hidden(exec.CommandContext(cctx, "sc.exe", args...)).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	var res []string
	step := func(args ...string) error {
		o, err := sc(args...)
		if len(o) > 400 {
			o = o[:400]
		}
		res = append(res, o)
		return err
	}
	switch act {
	case "start":
		if err := step("start", name); err != nil {
			return strings.Join(res, "\n"), fmt.Errorf("başlatılamadı: %v", err)
		}
	case "stop":
		if err := step("stop", name); err != nil {
			return strings.Join(res, "\n"), fmt.Errorf("durdurulamadı: %v", err)
		}
	case "restart":
		step("stop", name)
		time.Sleep(3 * time.Second)
		if err := step("start", name); err != nil {
			return strings.Join(res, "\n"), fmt.Errorf("yeniden başlatılamadı: %v", err)
		}
	case "auto", "manual", "disabled":
		mode := map[string]string{"auto": "auto", "manual": "demand", "disabled": "disabled"}[act]
		if err := step("config", name, "start=", mode); err != nil {
			return strings.Join(res, "\n"), fmt.Errorf("başlangıç türü değiştirilemedi: %v", err)
		}
	}
	return name + ": " + act + " tamam. " + strings.Join(res, " "), nil
}

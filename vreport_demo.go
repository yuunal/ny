package main

import (
	"fmt"
	"math/rand"
	"time"

	"agenv/internal/proto"
)

func demoSvc(i int) []proto.Svc {
	l := []proto.Svc{
		{N: "Spooler", D: "Yazdırma Biriktiricisi", S: "running", M: "auto", A: "LocalSystem", P: `C:\Windows\System32\spoolsv.exe`},
		{N: "wuauserv", D: "Windows Update", S: "running", M: "manual", A: "LocalSystem", P: `C:\Windows\system32\svchost.exe -k netsvcs -p`},
		{N: "WinDefend", D: "Microsoft Defender Antivirus Service", S: "running", M: "auto", A: "LocalSystem", P: `"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"`},
		{N: "RemoteRegistry", D: "Uzak Kayıt Defteri", S: "stopped", M: "disabled", A: `NT AUTHORITY\LocalService`, P: `C:\Windows\system32\svchost.exe -k localService -p`},
		{N: "WebClient", D: "WebClient", S: "running", M: "manual", A: `NT AUTHORITY\LocalService`, P: `C:\Windows\system32\svchost.exe -k LocalService`},
		{N: "DiagTrack", D: "Bağlı Kullanıcı Deneyimleri ve Telemetri", S: "running", M: "auto", A: "LocalSystem", P: `C:\Windows\System32\svchost.exe -k utcsvc -p`},
		{N: "Dnscache", D: "DNS İstemcisi", S: "running", M: "auto", A: `NT AUTHORITY\NetworkService`, P: `C:\Windows\system32\svchost.exe -k NetworkService -p`},
		{N: "BITS", D: "Arka Plan Akıllı Aktarım Hizmeti", S: "stopped", M: "manual", A: "LocalSystem", P: `C:\Windows\System32\svchost.exe -k netsvcs -p`},
		{N: "NetworkYonetimiAjan", D: "Network Yönetimi Ajanı", S: "running", M: "auto", A: "LocalSystem", P: `"C:\Program Files\NetworkYonetimi\ajan.exe"`},
	}
	switch i {
	case 0:
		l = append(l, proto.Svc{N: "TeamViewer", D: "TeamViewer", S: "running", M: "auto", A: "LocalSystem", P: `"C:\Program Files\TeamViewer\TeamViewer_Service.exe"`},
			proto.Svc{N: "UretimBarkod", D: "Üretim Barkod Servisi", S: "running", M: "auto", A: "LocalSystem", P: `C:\Program Files\Barkod Sistemi\servis.exe -k`})
	case 1:
		l = append(l, proto.Svc{N: "TlntSvr", D: "Telnet", S: "running", M: "auto", A: `NT AUTHORITY\LocalService`, P: `C:\Windows\System32\tlntsvr.exe`},
			proto.Svc{N: "SyncAgent", D: "Senkron Aracı", S: "running", M: "auto", A: "LocalSystem", P: `C:\Users\Public\sync\agent.exe`},
			proto.Svc{N: "SQLBackup", D: "Yedek Hizmeti", S: "running", M: "auto", A: `LEVENTKIMYA\svc_yedek`, P: `"C:\Program Files\Yedek\yedek.exe"`})
	case 2:
		l = append(l, proto.Svc{N: "PSEXESVC", D: "PsExec", S: "stopped", M: "manual", A: "LocalSystem", P: `C:\Windows\PSEXESVC.exe`},
			proto.Svc{N: "SNMP", D: "SNMP Hizmeti", S: "running", M: "auto", A: "LocalSystem", P: `C:\Windows\System32\snmp.exe`})
	}
	return l
}

func demoHard(i int) *proto.HardInfo {
	f := map[string]string{
		"smb1": "False", "smbsign_srv": "False", "smbsign_cli": "0", "rdp_deny": "0", "rdp_nla": "1",
		"fw_domain": "True", "fw_private": "True", "fw_public": "True", "uac": "1", "uac_admin": "5", "inactivity": "900",
		"llmnr": "", "netbios": "1", "lmlevel": "3", "nolmhash": "1", "lsa_ppl": "0", "autologon": "0", "autorun": "255",
		"psblock": "0", "guest": "False", "local_admins": "2", "pw_minimumpasswordlength": "12", "pw_passwordcomplexity": "1",
		"pw_lockoutbadcount": "5", "hotfix_last": time.Now().AddDate(0, 0, -20).Format("2006-01-02"), "bitlocker": "1",
		"defender_rt": "True", "secureboot": "True", "tls10": "0", "ssl3": "0", "wdigest": "0",
	}
	delete(f, "llmnr")
	switch i {
	case 1:
		f["smb1"], f["rdp_nla"], f["bitlocker"], f["local_admins"], f["pw_minimumpasswordlength"] = "True", "0", "0", "6", "6"
		f["pw_lockoutbadcount"], f["hotfix_last"], f["fw_public"], f["wdigest"] = "0", time.Now().AddDate(0, 0, -140).Format("2006-01-02"), "False", "1"
	case 2:
		f["autologon"], f["guest"], f["lmlevel"], f["secureboot"] = "1", "True", "1", "False"
		f["hotfix_last"] = time.Now().AddDate(0, 0, -75).Format("2006-01-02")
	}
	return &proto.HardInfo{At: nowISO(), F: f}
}

func demoWifi(i int) *proto.WifiInfo {
	switch i {
	case 0:
		return &proto.WifiInfo{At: nowISO(), HasAdp: true, Nets: []proto.WifiNet{
			{SSID: "LeventKimya-Ofis", Auth: "wpa2", Cipher: "CCMP", Signal: 78, Conn: true},
			{SSID: "LeventKimya-Misafir", Auth: "wpa2", Cipher: "CCMP", Signal: 54},
			{SSID: "komsu_ag", Auth: "wep", Cipher: "WEP", Signal: 22},
		}}
	case 1:
		return &proto.WifiInfo{At: nowISO(), HasAdp: true, Nets: []proto.WifiNet{
			{SSID: "LeventKimya-Ofis", Auth: "open", Cipher: "", Signal: 61, Conn: true},
			{SSID: "TP-LINK_Misafir", Auth: "open", Cipher: "", Signal: 40},
		}}
	}
	return &proto.WifiInfo{At: nowISO(), HasAdp: false}
}

func demoPatch(i int) *proto.PatchInfo {
	switch i {
	case 0:
		return &proto.PatchInfo{At: nowISO(), Items: []proto.PatchItem{
			{ID: "11111111-0000-0000-0000-000000000001", KB: "KB5034123", Title: "2026-12 Windows 11 için Birikimli Güvenlik Güncelleştirmesi", Severity: "Critical", SizeMB: 612.4, Reboot: true},
			{ID: "11111111-0000-0000-0000-000000000002", KB: "KB5033920", Title: ".NET Framework için Güvenlik Güncelleştirmesi", Severity: "Important", SizeMB: 58.2, Reboot: false},
		}}
	case 1:
		return &proto.PatchInfo{At: nowISO(), Items: []proto.PatchItem{
			{ID: "11111111-0000-0000-0000-000000000003", KB: "KB5034122", Title: "2026-12 Windows 10 için Birikimli Güvenlik Güncelleştirmesi", Severity: "Critical", SizeMB: 540.1, Reboot: true},
			{ID: "11111111-0000-0000-0000-000000000004", KB: "KB5030300", Title: "Microsoft Edge için Güvenlik Güncelleştirmesi", Severity: "Moderate", SizeMB: 180.0, Reboot: false},
			{ID: "11111111-0000-0000-0000-000000000005", KB: "KB5029001", Title: "Microsoft Office için Güvenlik Güncelleştirmesi", Severity: "Low", SizeMB: 22.7, Reboot: false},
		}}
	}
	return &proto.PatchInfo{At: nowISO()} // güncel, eksik yama yok
}

func demoBackup(i int) *proto.BackupInfo {
	now := time.Now()
	switch i {
	case 0:
		return &proto.BackupInfo{At: nowISO(), Found: true, Source: "Acronis Agent", Last: now.AddDate(0, 0, -1).Format("2006-01-02T15:04:05")}
	case 1:
		return &proto.BackupInfo{At: nowISO(), Found: true, Source: "Acronis Agent", Last: now.AddDate(0, 0, -9).Format("2006-01-02T15:04:05"), LastErr: now.AddDate(0, 0, -1).Format("2006-01-02T15:04:05")}
	}
	return &proto.BackupInfo{At: nowISO(), Found: false} // bu bilgisayarda bilinen bir yedekleme ürünü tespit edilmedi
}

// seedDemoHistory: deneme için 45 günlük geçmiş ve örnek zamanlama.
func seedDemoHistory(a *App) {
	rnd := rand.New(rand.NewSource(7))
	v := a.vu
	v.mu.Lock()
	crit, high, med, low := 9, 22, 41, 30
	for d := 45; d >= 1; d-- {
		day := time.Now().AddDate(0, 0, -d)
		step := func(n, max int) int {
			n += rnd.Intn(5) - 2
			if d%9 == 0 {
				n -= 2 + rnd.Intn(3)
			}
			if n < 0 {
				n = 0
			}
			if n > max {
				n = max
			}
			return n
		}
		crit, high, med, low = step(crit, 14), step(high, 40), step(med, 70), step(low, 50)
		risk := 100 - (100 - (crit*25+high*10+med*4+low)/24)
		if risk > 100 {
			risk = 100
		}
		v.Snaps = append(v.Snaps, VSnap{D: day.Format("2006-01-02"), T: day.Format("2006-01-02T03:00:00"), Open: [5]int{0, low, med, high, crit}, SvcRisk: [5]int{0, 3, 3, 1, 0}, CtlFail: [5]int{0, 3, 4, 3, 1}, Hosts: 38 + d%3, Agents: 3, CtlOK: 40 + (45-d)/3, CtlBad: 22 - (45-d)/6, Risk: risk})
	}
	v.Sched = []VSched{{ID: "demo1", Name: "Haftalık kapsamlı tarama", On: true, Days: []int{0}, At: "02:30", Mode: "all", Profile: "kapsamli"},
		{ID: "demo2", Name: "Gece hızlı tarama", On: false, Days: []int{1, 2, 3, 4, 5}, At: "23:00", Mode: "all", Profile: "hizli"}}
	v.Exempt = map[string]string{"svc:S-REMOTE|teamviewer": "Destek ekibi onaylı (" + fmt.Sprint("admin, 2026-12-01") + ")"}
	v.dirty = true
	v.mu.Unlock()
	a.takeSnap("")
}

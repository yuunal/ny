package main

import (
	"fmt"
	"math"
	"math/rand"
	"time"

	"agenv/internal/proto"
)

// seedDemo: yalnızca -demo ile; arayüz denemesi için sahte veri üretir.
func seedDemo(a *App) {
	st := a.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.D.Users) == 0 {
		st.D.Users = []User{{Name: "admin", Hash: HashPassword("Demo12345"), Role: "admin", Created: nowISO()}, {Name: "izleyici", Hash: HashPassword("Demo12345"), Role: "viewer", Created: nowISO()}, {Name: "teknisyen", Hash: HashPassword("Demo12345"), Role: "teknisyen", Created: nowISO()}}
	}
	st.D.Settings.Firewalls = []FW{
		{ID: "antalya", Name: "Antalya", Host: "192.168.30.2", SkipZones: []string{"untrust"}, ActiveScan: true, Traffic: true},
		{ID: "istanbul", Name: "İstanbul", Host: "192.168.60.2", SkipZones: []string{"untrust"}, Traffic: true},
	}
	st.D.Settings.DNSServer = "192.168.30.3"
	rnd := rand.New(rand.NewSource(7))
	subs := []SubnetInfo{{"192.168.30.0/24", "ethernet1/2", "LAN", "Antalya"}, {"192.168.20.0/24", "ethernet1/3", "Ofis", "Antalya"}, {"192.168.40.0/24", "ethernet1/4", "Sunucu", "Antalya"}, {"192.168.60.0/24", "ethernet1/2", "LAN", "İstanbul"}, {"192.168.50.0/24", "", "", ""}}
	st.D.Meta = Meta{FirstScan: time.Now().AddDate(0, 0, -30).Format("2006-01-02T15:04:05"), LastScan: nowISO(), Subnets: subs, Firewalls: []string{"Antalya", "İstanbul"}}
	a.vpn.info = VPNInfo{Updated: nowISO(), Errors: map[string]string{}, FWIPs: map[string]string{"85.105.10.20": "İstanbul", "212.58.1.5": "Antalya"},
		Tunnels: []VPNTunnel{
			{FW: "Antalya", Name: "Istanbul_P1", Gateway: "GW_Istanbul", Peer: "85.105.10.20", LocalIf: "ethernet1/1", TunnelIf: "tunnel.1", State: "up", Local: []string{"192.168.30.0/24"}, Remote: []string{"192.168.60.0/24"}, RemoteBy: "rota"},
			{FW: "Antalya", Name: "Siaflex_Ant", Gateway: "GW_Siaflex", Peer: "88.230.44.9", LocalIf: "ethernet1/1", TunnelIf: "tunnel.2", State: "up", Local: []string{"192.168.30.0/24"}, Remote: []string{"192.168.50.0/24"}, RemoteBy: "proxy-id + rota"},
			{FW: "Antalya", Name: "SiaFlex-Ipsec", Gateway: "GW_Siaflex2", Peer: "88.230.44.9", LocalIf: "ethernet1/1", TunnelIf: "tunnel.3", State: "up", Local: []string{"192.168.30.0/24"}, Remote: []string{}, RemoteBy: ""},
			{FW: "İstanbul", Name: "Istanbul_P1", Gateway: "GW_Antalya", Peer: "212.58.1.5", LocalIf: "ethernet1/1", TunnelIf: "tunnel.1", State: "up", Local: []string{"192.168.60.0/24"}, Remote: []string{"192.168.30.0/24", "192.168.20.0/24", "192.168.40.0/24"}, RemoteBy: "rota"},
		},
		Gateways: []VPNGateway{{FW: "Antalya", Name: "GP-Gateway", Addr: "ethernet1/1", TunnelIf: "tunnel.5", Pool: []string{"10.10.10.0/24"}, Users: 3}},
		Users: []VPNUser{
			{FW: "Antalya", Gateway: "GP-Gateway", User: "leventkimya\\aykinaktas", Computer: "NB-AYKIN", Client: "Windows 6.1.2", Public: "176.88.10.4", Virtual: "10.10.10.11", Login: "2026-12-26 09:12:40"},
			{FW: "Antalya", Gateway: "GP-Gateway", User: "leventkimya\\bilalkaya", Computer: "NB-BILAL", Client: "Windows 6.1.2", Public: "78.171.3.60", Virtual: "10.10.10.12", Login: "2026-12-26 10:03:02"},
			{FW: "Antalya", Gateway: "GP-Gateway", User: "leventkimya\\ozankoceri", Computer: "MBP-OZAN", Client: "macOS 6.2.0", Public: "95.10.77.1", Virtual: "10.10.10.13", Login: "2026-12-26 11:40:19"},
		}}
	a.vpn.fixed = true // demo verisi yenilenmez
	types := []string{"Windows bilgisayar", "Windows bilgisayar", "Windows bilgisayar", "Sunucu", "Yazıcı", "Ağ cihazı", "Kamera", "Mobil / rastgele MAC", "Sanal makine", "Linux/Unix", "Web arayüzlü cihaz"}
	names := []string{"yunal", "aykinaktas", "ulfetemral", "bilalkaya", "ozankoceri", "muhasebe", "satinalma", "uretim", "kalite", "depo"}
	n := 0
	for si, s := range subs {
		count := []int{34, 22, 9, 14, 8}[si]
		for i := 0; i < count; i++ {
			n++
			ip := fmt.Sprintf("%s.%d", s.Subnet[:len(s.Subnet)-5], 10+i*3+si)
			mac := fmt.Sprintf("00:1a:%02x:%02x:%02x:%02x", si+1, i, rnd.Intn(255), rnd.Intn(255))
			t := types[rnd.Intn(len(types))]
			if si == 2 {
				t = []string{"Sunucu", "Sanal makine", "Sunucu"}[i%3]
			}
			nm := fmt.Sprintf("%s-%02d", names[rnd.Intn(len(names))], i)
			fs := time.Now().AddDate(0, 0, -rnd.Intn(40)).Format("2006-01-02T15:04:05")
			if n%17 == 0 {
				fs = time.Now().Add(-time.Duration(rnd.Intn(40)) * time.Hour).Format("2006-01-02T15:04:05")
			}
			on := rnd.Intn(10) > 1
			ports := []int{}
			if t == "Windows bilgisayar" || t == "Sunucu" {
				ports = []int{135, 445, 3389}
			} else if t == "Yazıcı" {
				ports = []int{9100, 80, 21}
			}
			st.D.Devices[mac] = &Device{ID: mac, IP: ip, MAC: mac, DNSName: nm + ".leventkimya.com", Hostname: nm, Vendor: "Dell", Iface: s.Iface, Zone: s.Zone, Subnet: s.Subnet,
				Sources: []string{"ARP", "DHCP"}, Ports: ports, DType: t, Online: on, FirstSeen: fs, LastSeen: nowISO(), Site: s.Site}
		}
	}
	a.tr.mu.Lock()
	now := time.Now().Truncate(time.Minute)
	for _, d := range st.D.Devices {
		w := rnd.Float64() * rnd.Float64()
		for m := 0; m < 24*60; m += 1 {
			tm := now.Add(-time.Duration(m) * time.Minute)
			if rnd.Float64() < 0.5 {
				continue
			}
			f := 0.5 + 0.5*math.Sin(float64(tm.Hour())/24*2*math.Pi-2)
			a.tr.B[bucketStr(tm)+"|"+d.IP] = &TB{In: int64(w * f * 4e6 * rnd.Float64()), Out: int64(w * f * 8e5 * rnd.Float64()), Sess: int64(1 + rnd.Intn(40))}
		}
	}
	day := now.Format("2006-01-02")
	apps := []string{"ssl", "web-browsing", "ms-update", "dns", "office365-base", "ms-ds-smbv3", "youtube-base", "teamviewer"}
	for _, d := range st.D.Devices {
		for i, ap := range apps {
			if rnd.Intn(3) == 0 && i > 1 {
				continue
			}
			a.tr.Apps[day+"|"+d.IP+"|"+ap] = &TB{In: int64(rnd.Float64() * 3e8 / float64(i+1)), Out: int64(rnd.Float64() * 4e7 / float64(i+1)), Sess: int64(1 + rnd.Intn(300))}
		}
		if rnd.Intn(4) == 0 {
			n := int64(1 + rnd.Intn(60))
			a.tr.Deny[day+"|"+d.IP] = n
			a.tr.Deny[day+"|*"] += n
		}
	}
	for i := 1; i < 7; i++ {
		a.tr.Deny[now.AddDate(0, 0, -i).Format("2006-01-02")+"|*"] = int64(50 + rnd.Intn(400))
	}
	a.ag.mu.Lock()
	for i, h := range []string{"PC-MUHASEBE1", "PC-URETIM2", "PC-SATIN3"} {
		id := fmt.Sprintf("demo-agent-%d", i)
		sw := []proto.SW{{Key: "k1", Name: "Google Chrome", Version: fmt.Sprintf("12%d.0", i), Publisher: "Google LLC", Silent: true}, {Key: "k2", Name: "7-Zip", Version: "23.01", Publisher: "Igor Pavlov", Silent: true}}
		if i != 1 {
			sw = append(sw, proto.SW{Key: "k3", Name: "TeamViewer 15", Version: "15.4", Publisher: "TeamViewer GmbH"})
		}
		a.ag.Agents[id] = &AgentRec{ID: id, Inv: proto.Inventory{Hostname: h, IP: "192.168.30." + fmt.Sprint(120+i), AgentVersion: "1.1.0", OS: "Microsoft Windows 11 Pro", OSVersion: "10.0.22631", User: "LEVENTKIMYA\\kullanici" + fmt.Sprint(i), Domain: "leventkimya.com", Model: "Dell OptiPlex 7090", Serial: "SVC" + fmt.Sprint(4000+i), CPU: "Intel Core i7-10700", Cores: 8, RAMGB: 16, DiskTotalGB: 476, DiskFreeGB: float64(120 - 40*i), BootTime: nowISO()}, LastSeen: nowISO(), Software: sw, SWUpdated: nowISO()}
		usbs := []*proto.USBInfo{{State: "acik", Src: "Kısıtlama yok", Hist: 14, Dev: []proto.USBDev{{Name: "SanDisk Ultra USB Device", GB: 29.8}}}, {State: "salt-okunur", Src: "Grup ilkesi: çıkarılabilir disk yazma engelli (Deny_Write)", Hist: 3}, {State: "kapali", Src: "USBSTOR sürücüsü devre dışı (Start=4)"}}
		u := *usbs[i%3]
		u.At = nowISO()
		a.ag.Agents[id].USB = &u
		a.ag.SWLog = append(a.ag.SWLog, SWRemoved{T: time.Now().UTC().Add(-time.Duration(i+1) * 7 * time.Hour).Format(time.RFC3339), ID: id, Host: a.ag.Agents[id].Inv.Hostname, Name: []string{"AnyDesk", "uTorrent", "VLC media player"}[i%3], Version: "7.0.1", Pub: "Demo"})
		now := time.Now().UTC()
		sec := &proto.SecInfo{At: now.Format(time.RFC3339), Prods: []proto.SecProd{{Name: "Microsoft Defender Antivirus", Kind: "defender", On: i != 1, RT: i != 1, Ver: "4.18.24090.11", Sig: "1.421.1203.0", SigAt: now.Add(-time.Duration(5+i*40) * time.Hour).Format(time.RFC3339), Upd: map[bool]int{true: 1, false: 0}[i == 0]}}}
		if i == 0 {
			sec.Prods = append(sec.Prods, proto.SecProd{Name: "Cortex XDR", Kind: "service", On: true, Upd: -1})
		}
		if i == 2 {
			sec.Prods = nil
		}
		a.ag.Agents[id].Sec = sec
		a.ag.Agents[id].Svc, a.ag.Agents[id].SvcAt = demoSvc(i), nowISO()
		a.ag.Agents[id].Hard = demoHard(i)
		a.ag.Agents[id].Wifi = demoWifi(i)
		a.ag.Agents[id].Patch = demoPatch(i)
		a.ag.Agents[id].Backup = demoBackup(i)
	}
	a.ag.mu.Unlock()
	a.ad.mu.Lock()
	a.ad.At = nowISO()
	a.ad.Comps = []ADComp{
		{Name: "PC-MUHASEBE1", DNS: "pc-muhasebe1.leventkimya.com", OS: "Windows 11 Pro", OSVer: "10.0 (22631)", OU: "Bilgisayarlar/Muhasebe", LastLogon: nowISO(), Created: "2023-02-10T09:00:00", Desc: "Muhasebe"},
		{Name: "PC-URETIM2", DNS: "pc-uretim2.leventkimya.com", OS: "Windows 10 Pro", OSVer: "10.0 (19045)", OU: "Bilgisayarlar/Üretim", LastLogon: nowISO(), Created: "2022-05-01T09:00:00"},
		{Name: "PC-DEPO5", DNS: "pc-depo5.leventkimya.com", OS: "Windows 10 Pro", OSVer: "10.0 (19045)", OU: "Bilgisayarlar/Depo", LastLogon: nowISO(), Created: "2021-09-01T09:00:00", Desc: "Depo — ajan henüz kurulmadı (WinRM ile kurulum demosu için)"},
		{Name: "ESKI-PC-07", DNS: "eski-pc-07.leventkimya.com", OS: "Windows 7 Professional", OU: "Bilgisayarlar/Eski", LastLogon: "2025-03-01T10:00:00", Created: "2016-01-01T09:00:00", Disabled: true},
	}
	// Not: sam adları seedDemoSess (sessions.go) içindeki oturum demo verisiyle eşleşsin diye
	// aynı kullanıcı adları (aykinaktas, bilalkaya) kullanılır; böylece AD Bilgisayarları
	// ekranındaki "son kullanıcı" eşlemesi demo'da da gerçekçi görünür.
	a.ad.Users = []ADUser{
		{Sam: "aykinaktas", Name: "Ayşe Aktaş", Mail: "aykinaktas@leventkimya.com"},
		{Sam: "bilalkaya", Name: "Bilal Kaya", Mail: "bilalkaya@leventkimya.com"},
		{Sam: "ozankoceri", Name: "Ozan Koçeri", Mail: "ozankoceri@leventkimya.com"},
		{Sam: "eski.hesap", Name: "Eski Hesap", Mail: "eski.hesap@leventkimya.com", Disabled: true},
	}
	a.ad.mu.Unlock()
	st.D.Devices["00:1a:ff:00:00:01"] = &Device{ID: "00:1a:ff:00:00:01", IP: "192.168.30.120", MAC: "00:1a:ff:00:00:01", DNSName: "pc-muhasebe1.leventkimya.com", Hostname: "pc-muhasebe1", Vendor: "Dell", Subnet: "192.168.30.0/24", Sources: []string{"ARP"}, Ports: []int{21, 445, 3389}, DType: "Windows bilgisayar", Online: true, FirstSeen: nowISO(), LastSeen: nowISO(), Site: "Antalya"}
	st.D.Settings.Software.Banned = []string{"TeamViewer", "AnyDesk"}
	st.D.Settings.Helpdesk = defaultHDCfg()
	st.D.Settings.Helpdesk.Enabled = true
	st.D.Settings.Helpdesk.IMAPHost, st.D.Settings.Helpdesk.IMAPUser = "mail.leventkimya.com.tr", "destek@leventkimya.com.tr"
	st.D.Settings.Helpdesk.FromAddr = "destek@leventkimya.com.tr"
	st.D.Settings.Helpdesk.LastPoll = nowISO()
	st.D.Settings.Helpdesk.Technicians = []HDTech{{Name: "Yusuf Ünal", Email: "yusuf@leventkimya.com.tr"}, {Name: "Mert Demir", Email: "mert@leventkimya.com.tr"}}
	a.hd.mu.Lock()
	seedHD := []*Ticket{
		{ID: randHex(8), No: 101, Subject: "Yazıcıdan çıktı alamıyorum", FromName: "Ayşe Aktaş", FromMail: "aykinaktas@leventkimya.com", Category: "Donanım", Priority: "normal", Status: "işlemde", Assignee: "Mert Demir", Source: "e-posta",
			Created: time.Now().Add(-26 * time.Hour).Format("2006-01-02T15:04:05"), Updated: time.Now().Add(-2 * time.Hour).Format("2006-01-02T15:04:05"),
			Messages: []TicketMsg{{ID: randHex(6), At: time.Now().Add(-26 * time.Hour).Format("2006-01-02T15:04:05"), Dir: "gelen", From: "Ayşe Aktaş", Body: "Merhaba, muhasebedeki yazıcı kağıt sıkışması veriyor, çıktı alamıyorum."},
				{ID: randHex(6), At: time.Now().Add(-2 * time.Hour).Format("2006-01-02T15:04:05"), Dir: "giden", From: "Mert Demir", Body: "Merhaba, yerinde kontrol için geliyorum.", By: "Mert Demir"}}},
		{ID: randHex(8), No: 102, Subject: "VPN bağlantısı kopuyor", FromName: "Bilal Kaya", FromMail: "bilalkaya@leventkimya.com", Category: "Ağ / İnternet", Priority: "yüksek", Status: "açık", Source: "e-posta",
			Created: time.Now().Add(-5 * time.Hour).Format("2006-01-02T15:04:05"), Updated: time.Now().Add(-5 * time.Hour).Format("2006-01-02T15:04:05"),
			Messages: []TicketMsg{{ID: randHex(6), At: time.Now().Add(-5 * time.Hour).Format("2006-01-02T15:04:05"), Dir: "gelen", From: "Bilal Kaya", Body: "Evden bağlanırken VPN sürekli düşüyor, dosyalara erişemiyorum."}}},
		{ID: randHex(8), No: 103, Subject: "Office lisansı etkinleştirilmiyor", FromName: "Ozan Koçeri", FromMail: "ozankoceri@leventkimya.com", Category: "Yazılım", Priority: "normal", Status: "çözüldü", Assignee: "Yusuf Ünal", Source: "e-posta", ClosedAt: time.Now().Add(-1 * 24 * time.Hour).Format("2006-01-02T15:04:05"),
			Created: time.Now().Add(-3 * 24 * time.Hour).Format("2006-01-02T15:04:05"), Updated: time.Now().Add(-1 * 24 * time.Hour).Format("2006-01-02T15:04:05"),
			Messages: []TicketMsg{{ID: randHex(6), At: time.Now().Add(-3 * 24 * time.Hour).Format("2006-01-02T15:04:05"), Dir: "gelen", From: "Ozan Koçeri", Body: "Yeni bilgisayarımda Office açılışta lisans istiyor."},
				{ID: randHex(6), At: time.Now().Add(-1 * 24 * time.Hour).Format("2006-01-02T15:04:05"), Dir: "giden", From: "Yusuf Ünal", Body: "Lisans ataması yapıldı, etkinleştirme tamamlandı.", By: "Yusuf Ünal"}}},
		{ID: randHex(8), No: 104, Subject: "Yeni personel için hesap talebi", FromName: "İK", FromMail: "ik@leventkimya.com.tr", Category: "Hesap / Yetki", Priority: "normal", Status: "beklemede", Assignee: "Yusuf Ünal", Source: "manuel",
			Created: time.Now().Add(-8 * time.Hour).Format("2006-01-02T15:04:05"), Updated: time.Now().Add(-8 * time.Hour).Format("2006-01-02T15:04:05"),
			Messages: []TicketMsg{{ID: randHex(6), At: time.Now().Add(-8 * time.Hour).Format("2006-01-02T15:04:05"), Dir: "not", From: "admin", Body: "1 Ocak'ta başlayacak yeni personel için AD hesabı ve e-posta açılması gerekiyor.", By: "admin"}}},
	}
	for _, t := range seedHD {
		a.hd.Tickets[t.ID] = t
	}
	a.hd.NextNo = 105
	a.hd.dirty = false
	a.hd.mu.Unlock()
	st.D.Settings.Certs = CertCfg{WarnDays: 30, Targets: []CertTarget{
		{ID: "c1", Host: "panel.leventkimya.com.tr", Port: 443, Label: "BT Panel (bu uygulama)"},
		{ID: "c2", Host: "mail.leventkimya.com.tr", Port: 443, Label: "Posta sunucusu"},
		{ID: "c3", Host: "vpn.leventkimya.com.tr", Port: 443, Label: "VPN ağ geçidi"},
		{ID: "c4", Host: "eski-portal.leventkimya.com.tr", Port: 443, Label: "Eski tedarikçi portalı"},
	}}
	a.ct.set(&CertResult{ID: "c1", Host: "panel.leventkimya.com.tr", Port: 443, Label: "BT Panel (bu uygulama)", CheckedAt: nowISO(), NotAfter: time.Now().AddDate(0, 0, 85).Format("2006-01-02T15:04:05"), Issuer: "R11 (Let's Encrypt)", Subject: "panel.leventkimya.com.tr", DaysLeft: 85, Trusted: true})
	a.ct.set(&CertResult{ID: "c2", Host: "mail.leventkimya.com.tr", Port: 443, Label: "Posta sunucusu", CheckedAt: nowISO(), NotAfter: time.Now().AddDate(0, 0, 12).Format("2006-01-02T15:04:05"), Issuer: "R11 (Let's Encrypt)", Subject: "mail.leventkimya.com.tr", DaysLeft: 12, Trusted: true})
	a.ct.set(&CertResult{ID: "c3", Host: "vpn.leventkimya.com.tr", Port: 443, Label: "VPN ağ geçidi", CheckedAt: nowISO(), NotAfter: time.Now().AddDate(0, 0, -4).Format("2006-01-02T15:04:05"), Issuer: "Dahili CA", Subject: "vpn.leventkimya.com.tr", DaysLeft: -4, Trusted: false})
	a.ct.set(&CertResult{ID: "c4", Host: "eski-portal.leventkimya.com.tr", Port: 443, Label: "Eski tedarikçi portalı", CheckedAt: nowISO(), Err: "bağlantı zaman aşımına uğradı"})
	a.tr.dirty = false
	a.tr.mu.Unlock()
	a.scan = ScanState{Phase: "Tamamlandı", Finished: nowISO(), Warnings: []string{}}
}

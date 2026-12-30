package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var builtinOUI = map[string]string{
	"00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware",
	"00:15:5d": "Microsoft Hyper-V", "52:54:00": "QEMU/KVM", "00:16:3e": "Xen",
	"b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
	"00:1b:17": "Palo Alto Networks",
}

func vendorOf(mac string) string {
	if len(mac) < 8 {
		return ""
	}
	if v, ok := builtinOUI[mac[:8]]; ok {
		return v
	}
	if b, err := strconv.ParseUint(mac[:2], 16, 8); err == nil && b&2 != 0 {
		return "Rastgele MAC"
	}
	return ""
}

type Cand struct {
	IP, MAC, Hostname, DNSName, Iface, Site string
	Sources                                 map[string]bool
	Alive                                   bool
	Ports                                   []int
}

var (
	reNameKamera = regexp.MustCompile(`(^|[-_])(cam|nvr|dvr)`)
	rePrinter    = regexp.MustCompile(`printer|yazici|yazıcı|prn|mfp`)
	reNet        = regexp.MustCompile(`^(sw|switch|ap|wlc|fw|rtr|router)[-_0-9]`)
	reSrv        = regexp.MustCompile(`srv|server|sunucu|(^|[-_])dc\d|sql|erp`)
)

func hasAny(ports map[int]bool, list ...int) bool {
	for _, p := range list {
		if ports[p] {
			return true
		}
	}
	return false
}

func classify(c *Cand, vendor, dnsServer string) string {
	ports := map[int]bool{}
	for _, p := range c.Ports {
		ports[p] = true
	}
	name := strings.ToLower(firstNonEmpty(c.DNSName, c.Hostname))
	v := strings.ToLower(vendor)
	switch {
	case dnsServer != "" && c.IP == dnsServer:
		return "DNS sunucusu"
	case hasAny(ports, 9100, 515, 631) || rePrinter.MatchString(name):
		return "Yazıcı"
	case reNameKamera.MatchString(name):
		return "Kamera"
	case strings.Contains(v, "vmware") || strings.Contains(v, "hyper-v") || strings.Contains(v, "qemu") || strings.Contains(v, "xen"):
		return "Sanal makine"
	case reNet.MatchString(name) || (ports[161] && !hasAny(ports, 445, 3389)):
		return "Ağ cihazı"
	case reSrv.MatchString(name) && hasAny(ports, 22, 135, 139, 445, 3389):
		return "Sunucu"
	case hasAny(ports, 3389, 445, 135, 139):
		return "Windows bilgisayar"
	case ports[22]:
		return "Linux/Unix"
	case v == "rastgele mac":
		return "Mobil / rastgele MAC"
	case hasAny(ports, 80, 443, 8080):
		return "Web arayüzlü cihaz"
	}
	return "Bilinmiyor"
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// ---- ağ yoklama ----
func ping(ip string, timeout time.Duration) bool {
	ms := int(timeout / time.Millisecond)
	var name string
	var args []string
	switch runtime.GOOS {
	case "windows":
		name, args = "ping", []string{"-n", "1", "-w", strconv.Itoa(ms), ip}
	case "darwin":
		name, args = "ping", []string{"-c", "1", "-W", strconv.Itoa(max(ms, 1000)), ip}
	default:
		name, args = "ping", []string{"-c", "1", "-W", "1", ip}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	hideWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" { // "Hedef ulaşılamıyor" yanıtında da çıkış kodu 0 olabilir
		return strings.Contains(strings.ToUpper(string(out)), "TTL=")
	}
	return true
}

// tcpOpen: portları eşzamanlı dener (conc: aynı anda en çok bağlantı). Sonuç sıralıdır.
func tcpOpen(ip string, ports []int, timeout time.Duration, conc int) []int {
	if conc < 1 {
		conc = 1
	}
	if conc > len(ports) {
		conc = len(ports)
	}
	var (
		mu    sync.Mutex
		found []int
		wg    sync.WaitGroup
	)
	ch := make(chan int)
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range ch {
				c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(p)), timeout)
				if err == nil {
					c.Close()
					mu.Lock()
					found = append(found, p)
					mu.Unlock()
				}
			}
		}()
	}
	for _, p := range ports {
		ch <- p
	}
	close(ch)
	wg.Wait()
	sort.Ints(found)
	return found
}

var arpRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3}).*?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})`)

func localARP() map[string]string {
	out := map[string]string{}
	for _, args := range [][]string{{"arp", "-a"}, {"ip", "neigh", "show"}} {
		cmd := exec.Command(args[0], args[1:]...)
		hideWindow(cmd)
		b, err := cmd.Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if m := arpRe.FindStringSubmatch(line); m != nil {
				if mac := normMAC(m[2]); mac != "" && mac != "ff:ff:ff:ff:ff:ff" {
					out[m[1]] = mac
				}
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}

// ---- DNS ----
type DNSClient struct {
	server string
	r      *net.Resolver
}

func NewDNS(server string) *DNSClient {
	d := &DNSClient{server: server}
	if server != "" {
		d.r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		}}
	}
	return d
}

func (d *DNSClient) PTR(ip string) string {
	if d.r == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	names, err := d.r.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// ---- tarama durumu ----
type ScanState struct {
	Running  bool     `json:"running"`
	Phase    string   `json:"phase"`
	Done     int      `json:"done"`
	Total    int      `json:"total"`
	Warnings []string `json:"warnings"`
	Error    string   `json:"error"`
	Started  string   `json:"started"`
	Finished string   `json:"finished"`
}

type App struct {
	al    *AlertStore
	ad    *ADStore
	st    *Store
	scanM sync.Mutex
	scan  ScanState
	tr    *Traffic
	ag    *AgentStore
	start time.Time
	vpn   *vpnCache
	vu    *VulnStore
	ss    *SessStore
	as    *AssetStore
	ph    *PhishStore
	wk    *WikiStore
	hd    *HDStore
	ct    *CertStore
}

func (a *App) setScan(f func(s *ScanState)) {
	a.scanM.Lock()
	f(&a.scan)
	a.scanM.Unlock()
}

func (a *App) warn(msg string) {
	a.setScan(func(s *ScanState) { s.Warnings = append(s.Warnings, msg) })
}

func (a *App) scanSnapshot() ScanState {
	a.scanM.Lock()
	defer a.scanM.Unlock()
	s := a.scan
	s.Warnings = append([]string{}, s.Warnings...)
	return s
}

type subnetT struct {
	net    netip.Prefix
	iface  string
	zone   string
	site   string
	active bool
}

func parseNets(list []string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range list {
		if p, err := netip.ParsePrefix(strings.TrimSpace(x)); err == nil {
			out = append(out, p.Masked())
		} else if ad, err := netip.ParseAddr(strings.TrimSpace(x)); err == nil {
			out = append(out, netip.PrefixFrom(ad, ad.BitLen()))
		}
	}
	return out
}

func hostsOf(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	a := p.Masked().Addr()
	for ; p.Contains(a); a = a.Next() {
		out = append(out, a)
		if !a.Next().IsValid() {
			break
		}
	}
	if len(out) > 2 {
		out = out[1 : len(out)-1]
	}
	return out
}

func (a *App) StartScan() bool {
	a.scanM.Lock()
	if a.scan.Running {
		a.scanM.Unlock()
		return false
	}
	a.scan = ScanState{Running: true, Phase: "Başlıyor", Started: nowISO()}
	a.scanM.Unlock()
	go a.runScan()
	return true
}

func (a *App) settings() Settings {
	a.st.mu.RLock()
	defer a.st.mu.RUnlock()
	return a.st.D.Settings
}

func (a *App) runScan() {
	var scanErr string
	defer func() {
		if r := recover(); r != nil {
			scanErr = fmt.Sprint("beklenmeyen hata: ", r)
		}
		a.setScan(func(s *ScanState) {
			s.Running, s.Finished = false, nowISO()
			if scanErr != "" {
				s.Error, s.Phase = scanErr, "Hata"
			}
		})
	}()
	cfg := a.settings()
	excl := parseNets(cfg.Exclude)
	isEx := func(ip string) bool {
		ad, err := netip.ParseAddr(ip)
		if err != nil {
			return true
		}
		for _, n := range excl {
			if n.Contains(ad) {
				return true
			}
		}
		return false
	}
	a.st.mu.RLock()
	prev := append([]SubnetInfo{}, a.st.D.Meta.Subnets...)
	a.st.mu.RUnlock()

	var subnets []subnetT
	fwIPs := map[string]bool{}
	var leases []struct {
		Lease
		site string
	}
	var arps []struct {
		ArpEnt
		site string
	}
	failed := map[string]bool{}
	if len(cfg.Firewalls) == 0 {
		a.warn("Güvenlik duvarı tanımlı değil; yalnızca ek IP blokları taranacak (Ayarlar > Güvenlik duvarları).")
	}
	for _, fw := range cfg.Firewalls {
		pan := NewPAN(fw, a.st.SecretGet("fw:"+fw.ID))
		skip := map[string]bool{}
		for _, z := range fw.SkipZones {
			skip[strings.ToLower(z)] = true
		}
		a.setScan(func(s *ScanState) { s.Phase = fw.Name + ": arayüzler alınıyor" })
		ifs, err := pan.Interfaces()
		if err != nil {
			a.warn(fmt.Sprintf("%s: arayüzler alınamadı: %v", fw.Name, err))
			failed[fw.Name] = true
		}
		for _, i := range ifs {
			fwIPs[i.Prefix.Addr().String()] = true
			if skip[strings.ToLower(i.Zone)] || !i.Prefix.Addr().Is4() || i.Prefix.Bits() > 30 || i.Prefix.Addr().IsLinkLocalUnicast() {
				continue
			}
			subnets = append(subnets, subnetT{i.Prefix.Masked(), i.Name, i.Zone, fw.Name, fw.ActiveScan})
		}
		if failed[fw.Name] {
			for _, p := range prev {
				if p.Site == fw.Name {
					if pf, err := netip.ParsePrefix(p.Subnet); err == nil {
						subnets = append(subnets, subnetT{pf, p.Iface, p.Zone, fw.Name, fw.ActiveScan})
					}
				}
			}
		}
		a.setScan(func(s *ScanState) { s.Phase = fw.Name + ": DHCP kiraları alınıyor" })
		if ls, err := pan.Leases(); err != nil {
			a.warn(fmt.Sprintf("%s: DHCP kiraları alınamadı: %v", fw.Name, err))
			failed[fw.Name] = true
		} else {
			for _, l := range ls {
				leases = append(leases, struct {
					Lease
					site string
				}{l, fw.Name})
			}
		}
		a.setScan(func(s *ScanState) { s.Phase = fw.Name + ": ARP tablosu alınıyor" })
		if as, err := pan.Arp(); err != nil {
			a.warn(fmt.Sprintf("%s: ARP tablosu alınamadı: %v", fw.Name, err))
			failed[fw.Name] = true
		} else {
			for _, e := range as {
				arps = append(arps, struct {
					ArpEnt
					site string
				}{e, fw.Name})
			}
		}
	}
	for _, n := range parseNets(cfg.Networks) {
		dup := false
		for _, s := range subnets {
			if s.net == n {
				dup = true
			}
		}
		if !dup {
			subnets = append(subnets, subnetT{n, "", "", "", true})
		}
	}
	if len(subnets) == 0 {
		scanErr = "Taranacak alt ağ bulunamadı (güvenlik duvarı bağlantısını veya ek IP bloklarını kontrol edin)."
		return
	}
	findSubnet := func(ip string) *subnetT {
		ad, err := netip.ParseAddr(ip)
		if err != nil {
			return nil
		}
		var best *subnetT
		for i := range subnets {
			if subnets[i].net.Contains(ad) && (best == nil || subnets[i].net.Bits() > best.net.Bits()) {
				best = &subnets[i]
			}
		}
		return best
	}
	cands := map[string]*Cand{}
	cand := func(ip string) *Cand {
		c := cands[ip]
		if c == nil {
			c = &Cand{IP: ip, Sources: map[string]bool{}}
			cands[ip] = c
		}
		return c
	}
	for _, l := range leases {
		if !fwIPs[l.IP] && findSubnet(l.IP) != nil && !isEx(l.IP) {
			c := cand(l.IP)
			if c.MAC == "" {
				c.MAC = l.MAC
			}
			c.Hostname, c.Iface, c.Site = l.Hostname, l.Iface, l.site
			c.Sources["DHCP"] = true
		}
	}
	for _, e := range arps {
		if !fwIPs[e.IP] && findSubnet(e.IP) != nil && !isEx(e.IP) {
			c := cand(e.IP)
			if c.MAC == "" {
				c.MAC = e.MAC
			}
			c.Iface, c.Site = firstNonEmpty(c.Iface, e.Iface), firstNonEmpty(c.Site, e.site)
			c.Sources["ARP"] = true
		}
	}

	// aktif tarama
	var targets []string
	for _, s := range subnets {
		if !s.active {
			continue
		}
		if s.net.Bits() < 32 && (1<<(32-s.net.Bits()))-2 > cfg.Scan.MaxHosts {
			a.warn(fmt.Sprintf("%s çok büyük, taranmadı (alt ağ başına en çok adres).", s.net))
			continue
		}
		for _, h := range hostsOf(s.net) {
			ip := h.String()
			if !fwIPs[ip] && !isEx(ip) {
				targets = append(targets, ip)
			}
		}
	}
	a.setScan(func(s *ScanState) { s.Phase, s.Total, s.Done = "Cihazlar taranıyor", len(targets), 0 })
	to := time.Duration(cfg.Scan.Timeout * float64(time.Second))
	scanPorts, _ := parsePortSpec(cfg.Scan.PortSpec)
	// toplam eşzamanlı bağlantı ~800 ile sınırlı: ana makine sayısı çarpı ana makine başına port işçisi
	perHost := 800 / max(1, cfg.Scan.Threads)
	perHost = min(128, max(4, perHost))
	type res struct {
		ip    string
		alive bool
		ports []int
	}
	var mu sync.Mutex
	results := make([]res, 0, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(1, cfg.Scan.Threads))
	var done int
	for _, ip := range targets {
		mu.Lock()
		known := cands[ip] != nil
		mu.Unlock()
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string, known bool) {
			defer func() { <-sem; wg.Done() }()
			alive := ping(ip, to)
			var ports []int
			if !alive && !known {
				ports = tcpOpen(ip, []int{445, 3389, 22, 443, 80}, to, 5)
				alive = len(ports) > 0
			}
			if alive || known {
				ports = tcpOpen(ip, scanPorts, to, perHost)
				alive = alive || len(ports) > 0
			}
			mu.Lock()
			results = append(results, res{ip, alive, ports})
			done++
			d := done
			mu.Unlock()
			if d%8 == 0 {
				a.setScan(func(s *ScanState) { s.Done = d })
			}
		}(ip, known)
	}
	wg.Wait()
	a.setScan(func(s *ScanState) { s.Done = len(targets) })
	for _, r := range results {
		if r.alive {
			c := cand(r.ip)
			c.Alive, c.Ports = true, r.ports
			c.Sources["Tarama"] = true
		} else if c := cands[r.ip]; c != nil {
			c.Ports = r.ports
		}
	}
	for ip, mac := range localARP() {
		if c := cands[ip]; c != nil && c.MAC == "" {
			c.MAC = mac
		}
	}
	// DNS ters sorgular
	dns := NewDNS(cfg.DNSServer)
	var todo []string
	for ip, c := range cands {
		if c.DNSName == "" {
			todo = append(todo, ip)
		}
	}
	a.setScan(func(s *ScanState) { s.Phase, s.Total, s.Done = "DNS ters sorguları", len(todo), 0 })
	names := make([]string, len(todo))
	sem2 := make(chan struct{}, 32)
	var wg2 sync.WaitGroup
	for i, ip := range todo {
		wg2.Add(1)
		sem2 <- struct{}{}
		go func(i int, ip string) {
			defer func() { <-sem2; wg2.Done() }()
			names[i] = dns.PTR(ip)
		}(i, ip)
	}
	wg2.Wait()
	for i, ip := range todo {
		cands[ip].DNSName = names[i]
	}

	a.setScan(func(s *ScanState) { s.Phase = "Envanter güncelleniyor" })
	a.upsert(cands, findSubnet, failed, cfg.DNSServer)
	a.st.mu.Lock()
	m := &a.st.D.Meta
	if m.FirstScan == "" {
		m.FirstScan = nowISO()
	}
	m.Subnets = m.Subnets[:0]
	for _, s := range subnets {
		m.Subnets = append(m.Subnets, SubnetInfo{s.net.String(), s.iface, s.zone, s.site})
	}
	m.Firewalls = m.Firewalls[:0]
	for _, f := range cfg.Firewalls {
		m.Firewalls = append(m.Firewalls, f.Name)
	}
	m.LastScan = nowISO()
	a.st.saveLocked()
	a.st.mu.Unlock()
	a.setScan(func(s *ScanState) { s.Phase = "Tamamlandı" })
}

func (a *App) upsert(cands map[string]*Cand, find func(string) *subnetT, failed map[string]bool, dnsServer string) {
	now := nowISO()
	a.st.mu.Lock()
	defer a.st.mu.Unlock()
	devs := a.st.D.Devices
	byIP := map[string]string{}
	for id, d := range devs {
		byIP[d.IP] = id
	}
	seen := map[string]bool{}
	for ip, c := range cands {
		if !(c.Alive || len(c.Sources) > 0) {
			continue
		}
		if c.MAC != "" {
			if old, ok := devs["ip:"+ip]; ok && devs[c.MAC] == nil {
				old.ID = c.MAC
				devs[c.MAC] = old
				delete(devs, "ip:"+ip)
			}
		}
		id := c.MAC
		if id == "" {
			id = byIP[ip]
		}
		if id == "" {
			id = "ip:" + ip
		}
		vendor := vendorOf(c.MAC)
		s := find(ip)
		online := c.Alive || c.Sources["ARP"]
		d := devs[id]
		if d == nil {
			d = &Device{ID: id, FirstSeen: now}
			devs[id] = d
		}
		d.IP = ip
		d.MAC = firstNonEmpty(c.MAC, d.MAC)
		d.Hostname = firstNonEmpty(c.Hostname, d.Hostname)
		d.DNSName = firstNonEmpty(c.DNSName, d.DNSName)
		d.Vendor = firstNonEmpty(vendor, d.Vendor)
		if s != nil {
			d.Iface = firstNonEmpty(c.Iface, s.iface)
			d.Zone, d.Subnet, d.Site = s.zone, s.net.String(), s.site
		} else {
			d.Iface, d.Zone, d.Subnet, d.Site = c.Iface, "", "", c.Site
		}
		d.Sources = d.Sources[:0]
		for k := range c.Sources {
			d.Sources = append(d.Sources, k)
		}
		sort.Strings(d.Sources)
		sort.Ints(c.Ports)
		d.Ports = c.Ports
		d.DType = classify(c, vendor, dnsServer)
		d.Online = online
		if online {
			d.LastSeen = now
		}
		seen[id] = true
	}
	for id, d := range devs {
		if !seen[id] && !failed[d.Site] {
			d.Online = false
		}
	}
}

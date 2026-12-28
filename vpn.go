package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// VPN: Palo Alto IPsec tünelleri ve GlobalProtect (SSL VPN) bilgisi.

type VPNTunnel struct {
	FW       string   `json:"fw"`
	Name     string   `json:"name"`
	Gateway  string   `json:"gateway"`
	Peer     string   `json:"peer"`
	LocalIf  string   `json:"local_if"`
	TunnelIf string   `json:"tunnel_if"`
	State    string   `json:"state"` // up | down | unknown
	Local    []string `json:"local"`
	Remote   []string `json:"remote"`
	RemoteBy string   `json:"remote_by"` // proxy-id | rota | ""
	Default  bool     `json:"default_route"`
}

type VPNGateway struct {
	FW       string   `json:"fw"`
	Name     string   `json:"name"`
	Addr     string   `json:"addr"`
	TunnelIf string   `json:"tunnel_if"`
	Pool     []string `json:"pool"`
	Users    int      `json:"users"`
}

type VPNUser struct {
	FW       string `json:"fw"`
	Gateway  string `json:"gateway"`
	User     string `json:"user"`
	Computer string `json:"computer"`
	Client   string `json:"client"`
	Public   string `json:"public_ip"`
	Virtual  string `json:"virtual_ip"`
	Login    string `json:"login"`
}

type VPNInfo struct {
	Updated  string            `json:"updated"`
	Tunnels  []VPNTunnel       `json:"tunnels"`
	Gateways []VPNGateway      `json:"gateways"`
	Users    []VPNUser         `json:"users"`
	Errors   map[string]string `json:"errors"` // "güvenlik duvarı: bölüm" -> hata
	FWIPs    map[string]string `json:"fw_ips"` // güvenlik duvarı arayüz IP'si -> güvenlik duvarı adı
}

type vpnCache struct {
	fixed    bool // deneme verisi: yenilenmez
	mu       sync.Mutex
	info     VPNInfo
	at       time.Time
	fetching bool
}

const cfgBase = "/config/devices/entry[@name='localhost.localdomain']"

func memberList(n *Node) []string {
	var out []string
	if n == nil {
		return out
	}
	n.walk(nil, func(x, _ *Node) {
		if x.XMLName.Local == "member" {
			if t := strings.TrimSpace(x.Text); t != "" {
				out = append(out, t)
			}
		}
	})
	return out
}

// netErr: PAN-OS yanıtı değil, bağlantı hatası mı? (ilk bağlantı hatasında kalan çağrılar atlanır)
func netErr(err error) bool {
	m := err.Error()
	return !(strings.HasPrefix(m, "HTTP ") || strings.HasPrefix(m, "PAN-OS yanıtı") || strings.HasPrefix(m, "XML okunamadı") || strings.HasPrefix(m, "API anahtarı"))
}

func (p *PAN) cfgGet(xpath string) (*Node, error) {
	return p.Call(map[string]string{"type": "config", "action": "get", "xpath": xpath})
}

// entriesOf: <result> altındaki ilk düzey <entry name=...> düğümleri.
func entriesOf(root *Node) []*Node {
	var out []*Node
	root.walk(nil, func(n, parent *Node) {
		if n.XMLName.Local == "entry" && n.attr("name") != "" && parent != nil && (parent.XMLName.Local == "result" || parent.XMLName.Local == "ipsec" || parent.XMLName.Local == "gateway" || parent.XMLName.Local == "global-protect-gateway") {
			out = append(out, n)
		}
	})
	return out
}

func childText(n *Node, path ...string) string {
	cur := n
	for _, p := range path {
		var nx *Node
		for _, k := range cur.Kids {
			if k.XMLName.Local == p {
				nx = k
				break
			}
		}
		if nx == nil {
			return ""
		}
		cur = nx
	}
	return strings.TrimSpace(cur.Text)
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// VPNData: tek bir güvenlik duvarından VPN bilgisini toplar; bölüm bazında hata döner.
func (p *PAN) VPNData(fw string) (tunnels []VPNTunnel, gws []VPNGateway, users []VPNUser, errs map[string]string) {
	errs = map[string]string{}
	p.hc.Timeout = 12 * time.Second
	dead := false
	defer func() {
		if dead {
			for k := range errs {
				if k != fw+": bağlantı" {
					delete(errs, k)
				}
			}
		}
	}()
	// IKE ağ geçitleri (eş adresi)
	peer := map[string][2]string{}
	if root, err := p.cfgGet(cfgBase + "/network/ike/gateway"); err != nil {
		errs[fw+": IKE ağ geçitleri"] = err.Error()
		if netErr(err) {
			errs[fw+": bağlantı"] = err.Error()
			dead = true
			return
		}
	} else {
		root.walk(nil, func(n, _ *Node) {
			if n.XMLName.Local == "entry" && n.attr("name") != "" && n.find("peer-address") != nil {
				ip := childText(n, "peer-address", "ip")
				if ip == "" && n.find("dynamic") != nil {
					ip = "dinamik"
				}
				peer[n.attr("name")] = [2]string{ip, childText(n, "local-address", "interface")}
			}
		})
	}
	// IPsec tünelleri
	if root, err := p.cfgGet(cfgBase + "/network/tunnel/ipsec"); err != nil {
		errs[fw+": IPsec tünelleri"] = err.Error()
	} else {
		root.walk(nil, func(n, _ *Node) {
			if n.XMLName.Local != "entry" || n.attr("name") == "" || n.find("tunnel-interface") == nil && n.find("ike-gateway") == nil {
				return
			}
			t := VPNTunnel{FW: fw, Name: n.attr("name"), State: "unknown", Local: []string{}, Remote: []string{}}
			if g := n.find("ike-gateway"); g != nil {
				for _, k := range g.Kids {
					if k.XMLName.Local == "entry" {
						t.Gateway = k.attr("name")
					}
				}
				if t.Gateway == "" {
					t.Gateway = strings.TrimSpace(g.Text)
				}
			}
			t.TunnelIf = childText(n, "tunnel-interface")
			if pr, ok := peer[t.Gateway]; ok {
				t.Peer, t.LocalIf = pr[0], pr[1]
			}
			if pid := n.find("proxy-id"); pid != nil {
				for _, e := range pid.Kids {
					if e.XMLName.Local != "entry" {
						continue
					}
					if l := childText(e, "local"); l != "" {
						t.Local = append(t.Local, l)
					}
					if r := childText(e, "remote"); r != "" {
						t.Remote = append(t.Remote, r)
					}
				}
			}
			t.Local, t.Remote = uniq(t.Local), uniq(t.Remote)
			if len(t.Remote) > 0 {
				t.RemoteBy = "proxy-id"
			}
			tunnels = append(tunnels, t)
		})
	}
	// yapılandırma okunamadıysa (API anahtarının yapılandırma izni yoksa) yalnızca işletim komutlarıyla tünelleri bul
	if len(tunnels) == 0 {
		gwPeer := map[string]string{}
		if root, err := p.Op("<show><vpn><gateway></gateway></vpn></show>"); err == nil {
			root.walk(nil, func(n, _ *Node) {
				if f := n.fields(); n.XMLName.Local == "entry" && f["name"] != "" {
					gwPeer[f["name"]] = firstNonEmpty(f["peerip"], f["peer-ip"], f["peer-address"])
				}
			})
		}
		seen := map[string]bool{}
		add := func(root *Node) {
			root.walk(nil, func(n, _ *Node) {
				if n.XMLName.Local != "entry" {
					return
				}
				f := n.fields()
				nm := f["name"]
				if i := strings.Index(nm, ":"); i > 0 {
					nm = nm[:i]
				}
				tif := firstNonEmpty(f["inner-if"], f["tunnel-interface"])
				if nm == "" || !strings.HasPrefix(tif, "tunnel.") || seen[nm] {
					return
				}
				seen[nm] = true
				gwn := firstNonEmpty(f["gw"], f["gateway"], f["ike-gateway"])
				t := VPNTunnel{FW: fw, Name: nm, Gateway: gwn, TunnelIf: tif, LocalIf: f["outer-if"], State: "unknown", Local: []string{}, Remote: []string{}}
				t.Peer = firstNonEmpty(f["peerip"], f["peer-ip"], gwPeer[gwn])
				tunnels = append(tunnels, t)
			})
		}
		if root, err := p.Op("<show><vpn><tunnel></tunnel></vpn></show>"); err == nil {
			add(root)
		} else if netErr(err) {
			errs[fw+": bağlantı"] = err.Error()
			return
		}
		if root, err := p.Op("<show><vpn><flow></flow></vpn></show>"); err == nil {
			add(root)
		}
		if len(tunnels) > 0 {
			errs[fw+": not"] = "Yapılandırma okunamadı; tüneller işletim komutlarından bulundu (proxy-id ve ağ geçidi adı eksik olabilir). API anahtarının rolüne XML API › Yapılandırma iznini verin."
		}
	}
	// canlı durum
	if root, err := p.Op("<show><vpn><flow></flow></vpn></show>"); err != nil {
		errs[fw+": tünel durumu"] = err.Error()
	} else {
		active := map[string]bool{}
		seen := map[string]bool{}
		root.walk(nil, func(n, _ *Node) {
			if n.XMLName.Local != "entry" {
				return
			}
			f := n.fields()
			nm := f["name"]
			if nm == "" || f["state"] == "" {
				return
			}
			if i := strings.Index(nm, ":"); i > 0 {
				nm = nm[:i]
			}
			seen[nm] = true
			if st := strings.ToLower(f["state"]); st == "active" || st == "up" {
				active[nm] = true
			}
		})
		for i := range tunnels {
			switch {
			case active[tunnels[i].Name]:
				tunnels[i].State = "up"
			default:
				tunnels[i].State = "down"
			}
		}
		_ = seen
	}
	// rotalardan uzak ağlar: tünel arayüzüne giden rotalar
	if len(tunnels) > 0 {
		if root, err := p.Op("<show><routing><route></route></routing></show>"); err != nil {
			errs[fw+": rota tablosu"] = err.Error()
		} else {
			byIf := map[string][]string{}
			def := map[string]bool{}
			root.walk(nil, func(n, _ *Node) {
				if n.XMLName.Local != "entry" {
					return
				}
				f := n.fields()
				ifn, dst := f["interface"], f["destination"]
				if !strings.HasPrefix(ifn, "tunnel.") || dst == "" {
					return
				}
				fl := f["flags"]
				if strings.Contains(fl, "C") || strings.Contains(fl, "H") {
					return
				}
				if dst == "0.0.0.0/0" {
					def[ifn] = true
					return
				}
				if pf, err := netip.ParsePrefix(dst); err == nil && pf.Addr().Is4() {
					byIf[ifn] = append(byIf[ifn], pf.Masked().String())
				}
			})
			for i := range tunnels {
				t := &tunnels[i]
				if rs := uniq(byIf[t.TunnelIf]); len(rs) > 0 {
					merged := append(append([]string{}, t.Remote...), rs...)
					t.Remote = uniq(merged)
					if t.RemoteBy == "" {
						t.RemoteBy = "rota"
					} else {
						t.RemoteBy = "proxy-id + rota"
					}
				}
				t.Default = def[t.TunnelIf]
			}
		}
	}
	// GlobalProtect ağ geçitleri
	if root, err := p.cfgGet(cfgBase + "/vsys/entry[@name='vsys1']/global-protect/global-protect-gateway"); err != nil {
		errs[fw+": GlobalProtect ağ geçitleri"] = err.Error()
	} else {
		root.walk(nil, func(n, _ *Node) {
			if n.XMLName.Local != "entry" || n.attr("name") == "" || n.find("local-address") == nil && n.find("remote-user-tunnel") == nil && n.find("remote-user-tunnel-configs") == nil {
				return
			}
			g := VPNGateway{FW: fw, Name: n.attr("name"), Pool: []string{}}
			g.TunnelIf = childText(n, "tunnel-interface")
			g.Addr = firstNonEmpty(childText(n, "local-address", "ip", "ipv4"), childText(n, "local-address", "interface"))
			var pool []string
			n.walk(nil, func(x, _ *Node) {
				if x.XMLName.Local == "ip-pool" {
					pool = append(pool, memberList(x)...)
				}
			})
			g.Pool = uniq(pool)
			gws = append(gws, g)
		})
	}
	// bağlı kullanıcılar (SSL VPN / GlobalProtect)
	if root, err := p.Op("<show><global-protect-gateway><current-user></current-user></global-protect-gateway></show>"); err != nil {
		if !strings.Contains(err.Error(), "No ") {
			errs[fw+": GlobalProtect kullanıcıları"] = err.Error()
		}
	} else {
		root.walk(nil, func(n, _ *Node) {
			if n.XMLName.Local != "entry" {
				return
			}
			f := n.fields()
			if f["username"] == "" {
				return
			}
			users = append(users, VPNUser{FW: fw, Gateway: firstNonEmpty(f["gateway"], f["tunnel"]), User: f["username"], Computer: f["computer"], Client: firstNonEmpty(f["client"], f["app-version"]), Public: f["public-ip"], Virtual: firstNonEmpty(f["virtual-ip"], f["private-ip"]), Login: f["login-time"]})
		})
	}
	return
}

func (a *App) collectVPN() VPNInfo {
	cfg := a.settings()
	info := VPNInfo{Updated: nowISO(), Tunnels: []VPNTunnel{}, Gateways: []VPNGateway{}, Users: []VPNUser{}, Errors: map[string]string{}, FWIPs: map[string]string{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, fw := range cfg.Firewalls {
		key := a.st.SecretGet("fw:" + fw.ID)
		if key == "" {
			continue
		}
		wg.Add(1)
		go func(fw FW, key string) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					mu.Lock()
					info.Errors[fw.Name] = fmt.Sprint("beklenmeyen hata: ", r)
					mu.Unlock()
				}
			}()
			pan := NewPAN(fw, key)
			t, g, u, e := pan.VPNData(fw.Name)
			ips := map[string]string{}
			if len(t) > 0 {
				if ifs, err := pan.Interfaces(); err == nil {
					for _, i := range ifs {
						ips[i.Prefix.Addr().String()] = fw.Name
					}
				}
			}
			mu.Lock()
			for ip, n := range ips {
				info.FWIPs[ip] = n
			}
			info.Tunnels = append(info.Tunnels, t...)
			info.Gateways = append(info.Gateways, g...)
			info.Users = append(info.Users, u...)
			for k, v := range e {
				info.Errors[k] = v
			}
			mu.Unlock()
		}(fw, key)
	}
	wg.Wait()
	for i := range info.Gateways {
		g := &info.Gateways[i]
		for _, u := range info.Users {
			if u.FW == g.FW && (u.Gateway == g.Name || strings.HasPrefix(u.Gateway, g.Name)) {
				g.Users++
			}
		}
	}
	// ağ geçidi adı eşleşmeyen kullanıcılar tek ağ geçidine sayılır
	for _, fw := range cfg.Firewalls {
		var idx []int
		n := 0
		for i, g := range info.Gateways {
			if g.FW == fw.Name {
				idx = append(idx, i)
				n += g.Users
			}
		}
		total := 0
		for _, u := range info.Users {
			if u.FW == fw.Name {
				total++
			}
		}
		if len(idx) == 1 && n < total {
			info.Gateways[idx[0]].Users = total
		}
	}
	sort.Slice(info.Tunnels, func(i, j int) bool {
		return info.Tunnels[i].FW+info.Tunnels[i].Name < info.Tunnels[j].FW+info.Tunnels[j].Name
	})
	return info
}

// vpnGet: en çok 40 sn eski önbelleği verir; yoksa ilk toplamayı bekler.
func (a *App) vpnGet() VPNInfo {
	c := a.vpn
	c.mu.Lock()
	if c.fixed {
		defer c.mu.Unlock()
		return c.info
	}
	if c.at.IsZero() {
		c.mu.Unlock()
		inf := a.collectVPN()
		c.mu.Lock()
		c.info, c.at = inf, time.Now()
		c.mu.Unlock()
		return inf
	}
	if time.Since(c.at) > 40*time.Second && !c.fetching {
		c.fetching = true
		go func() {
			inf := a.collectVPN()
			c.mu.Lock()
			c.info, c.at, c.fetching = inf, time.Now(), false
			c.mu.Unlock()
		}()
	}
	inf := c.info
	c.mu.Unlock()
	return inf
}

func (s *Server) vpnList(w http.ResponseWriter, r *http.Request, _ *User) {
	if r.URL.Query().Get("fresh") == "1" && !s.app.vpn.fixed {
		s.app.vpn.mu.Lock()
		s.app.vpn.at = time.Time{}
		s.app.vpn.mu.Unlock()
	}
	jsonOut(w, 200, s.app.vpnGet())
}

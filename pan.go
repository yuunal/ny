package main

import (
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Node: PAN-OS XML yanıtı için genel ağaç.
type Node struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	Text    string     `xml:",chardata"`
	Kids    []*Node    `xml:",any"`
}

func (n *Node) attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (n *Node) walk(parent *Node, fn func(n, parent *Node)) {
	fn(n, parent)
	for _, k := range n.Kids {
		k.walk(n, fn)
	}
}

func (n *Node) fields() map[string]string {
	m := map[string]string{}
	for _, k := range n.Kids {
		m[k.XMLName.Local] = strings.TrimSpace(k.Text)
	}
	return m
}

func (n *Node) find(tag string) *Node {
	var out *Node
	n.walk(nil, func(x, _ *Node) {
		if out == nil && x.XMLName.Local == tag {
			out = x
		}
	})
	return out
}

func (n *Node) allText() string {
	var b strings.Builder
	n.walk(nil, func(x, _ *Node) { b.WriteString(x.Text); b.WriteString(" ") })
	return strings.Join(strings.Fields(b.String()), " ")
}

type PAN struct {
	Host string
	Key  string
	hc   *http.Client
}

func NewPAN(fw FW, key string) *PAN {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: !fw.VerifySSL}, MaxIdleConnsPerHost: 2}
	return &PAN{Host: fw.Host, Key: key, hc: &http.Client{Timeout: 30 * time.Second, Transport: tr}}
}

func (p *PAN) Call(params map[string]string) (*Node, error) {
	if p.Key == "" {
		return nil, errors.New("API anahtarı tanımlı değil")
	}
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	req, _ := http.NewRequest("GET", "https://"+p.Host+"/api/?"+q.Encode(), nil)
	req.Header.Set("X-PAN-KEY", p.Key)
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode != 200 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 160 {
			msg = msg[:160]
		}
		return nil, fmt.Errorf("HTTP %d %s", resp.StatusCode, msg)
	}
	var root Node
	if err := xml.Unmarshal(body, &root); err != nil {
		return nil, fmt.Errorf("XML okunamadı: %v", err)
	}
	if root.attr("status") != "success" {
		t := root.allText()
		if len(t) > 200 {
			t = t[:200]
		}
		return nil, errors.New("PAN-OS yanıtı: " + t)
	}
	return &root, nil
}

func (p *PAN) Op(cmd string) (*Node, error) {
	return p.Call(map[string]string{"type": "op", "cmd": cmd})
}

var macClean = regexp.MustCompile(`[^0-9a-fA-F]`)

func normMAC(m string) string {
	m = macClean.ReplaceAllString(m, "")
	if len(m) != 12 {
		return ""
	}
	m = strings.ToLower(m)
	parts := make([]string, 6)
	for i := 0; i < 6; i++ {
		parts[i] = m[i*2 : i*2+2]
	}
	return strings.Join(parts, ":")
}

type IfInfo struct {
	Name, Zone string
	Prefix     netip.Prefix
}

type Lease struct{ IP, MAC, Hostname, Iface string }
type ArpEnt struct{ IP, MAC, Iface string }

func (p *PAN) Interfaces() ([]IfInfo, error) {
	root, err := p.Op("<show><interface>all</interface></show>")
	if err != nil {
		return nil, err
	}
	var out []IfInfo
	root.walk(nil, func(n, _ *Node) {
		if n.XMLName.Local != "entry" {
			return
		}
		f := n.fields()
		pf, err := netip.ParsePrefix(f["ip"])
		if err != nil || f["name"] == "" {
			return
		}
		out = append(out, IfInfo{f["name"], f["zone"], pf})
	})
	return out, nil
}

var leaseTxt = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:\-]{17})`)

func (p *PAN) Leases() ([]Lease, error) {
	root, err := p.Op("<show><dhcp><server><lease><interface>all</interface></lease></server></dhcp></show>")
	if err != nil {
		return nil, err
	}
	var out []Lease
	root.walk(nil, func(n, parent *Node) {
		if n.XMLName.Local != "entry" {
			return
		}
		f := n.fields()
		if f["ip"] != "" {
			iface := ""
			if parent != nil {
				iface = parent.attr("name")
			}
			out = append(out, Lease{f["ip"], normMAC(f["mac"]), f["hostname"], iface})
		}
	})
	if len(out) == 0 {
		for _, m := range leaseTxt.FindAllStringSubmatch(root.allText(), -1) {
			out = append(out, Lease{IP: m[1], MAC: normMAC(m[2])})
		}
	}
	return out, nil
}

func (p *PAN) Arp() ([]ArpEnt, error) {
	root, err := p.Op("<show><arp><entry name='all'/></arp></show>")
	if err != nil {
		return nil, err
	}
	var out []ArpEnt
	root.walk(nil, func(n, _ *Node) {
		if n.XMLName.Local != "entry" {
			return
		}
		f := n.fields()
		if f["ip"] != "" && f["status"] != "i" && normMAC(f["mac"]) != "" {
			out = append(out, ArpEnt{f["ip"], normMAC(f["mac"]), f["interface"]})
		}
	})
	return out, nil
}

var clockRe = regexp.MustCompile(`([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(?:[A-Za-z0-9+\-]+\s+)?(\d{4})`)

// ClockOffset: güvenlik duvarı saati ile bu sunucunun saati arasındaki fark (15 dk'ya yuvarlanmış), saniye.
func (p *PAN) ClockOffset() (float64, error) {
	root, err := p.Op("<show><clock></clock></show>")
	if err != nil {
		return 0, err
	}
	m := clockRe.FindStringSubmatch(root.allText())
	if m == nil {
		return 0, errors.New("saat okunamadı")
	}
	fw, err := time.Parse("Jan 2 15:04:05 2006", fmt.Sprintf("%s %s %s %s", m[1], m[2], m[3], m[4]))
	if err != nil {
		return 0, err
	}
	n := time.Now()
	local := time.Date(n.Year(), n.Month(), n.Day(), n.Hour(), n.Minute(), n.Second(), 0, time.UTC)
	d := fw.Sub(local).Seconds()
	return float64(int64(d/900+sign(d)*0.5)) * 900, nil
}

func sign(f float64) float64 {
	if f < 0 {
		return -1
	}
	return 1
}

func (p *PAN) TrafficLogs(query string, nlogs, maxPages int) ([]map[string]string, error) {
	var out []map[string]string
	for page := 0; page < maxPages; page++ {
		params := map[string]string{"type": "log", "log-type": "traffic", "nlogs": fmt.Sprint(nlogs),
			"skip": fmt.Sprint(page * nlogs), "dir": "backward"}
		if query != "" {
			params["query"] = query
		}
		r, err := p.Call(params)
		if err != nil {
			return nil, err
		}
		jn := r.find("job")
		if jn == nil || strings.TrimSpace(jn.Text) == "" {
			break
		}
		job := strings.TrimSpace(jn.Text)
		var entries []map[string]string
		done := false
		for i := 0; i < 40; i++ {
			res, err := p.Call(map[string]string{"type": "log", "action": "get", "job-id": job})
			if err != nil {
				return nil, err
			}
			st := ""
			if j := res.find("job"); j != nil {
				if s := j.find("status"); s != nil {
					st = strings.TrimSpace(s.Text)
				}
			}
			if st == "FIN" {
				res.walk(nil, func(n, _ *Node) {
					if n.XMLName.Local == "entry" {
						entries = append(entries, n.fields())
					}
				})
				done = true
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if !done {
			return nil, errors.New("günlük sorgusu zaman aşımına uğradı")
		}
		out = append(out, entries...)
		if len(entries) < nlogs {
			break
		}
	}
	return out, nil
}

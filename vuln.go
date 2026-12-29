package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- depo

type VFinding struct {
	Key      string `json:"key"`
	Check    string `json:"check"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Proto    string `json:"proto"`
	Sev      int    `json:"sev"`
	Evidence string `json:"evidence"`
	First    string `json:"first"`
	Last     string `json:"last"`
	Status   string `json:"status"` // open | accepted | resolved
	Note     string `json:"note,omitempty"`
	By       string `json:"by,omitempty"`
}

type VCfg struct {
	Enabled  bool   `json:"enabled"`
	Hours    int    `json:"hours"`
	Profile  string `json:"profile"`
	AlertMin string `json:"alert_min"` // kritik | yüksek | orta | kapalı
	WebPaths bool   `json:"web_paths"`
	SNMP     bool   `json:"snmp"`
}

type VScanRec struct {
	ID       string `json:"id"`
	Started  string `json:"started"`
	Finished string `json:"finished"`
	By       string `json:"by"`
	Target   string `json:"target"`
	Profile  string `json:"profile"`
	Hosts    int    `json:"hosts"`
	New      int    `json:"new"`
	Crit     int    `json:"crit"`
	High     int    `json:"high"`
	Stopped  bool   `json:"stopped"`
	Error    string `json:"error,omitempty"`
}

type VState struct {
	Running bool   `json:"running"`
	Started string `json:"started"`
	Target  string `json:"target"`
	Profile string `json:"profile"`
	Phase   string `json:"phase"`
	Total   int    `json:"total"`
	Done    int    `json:"done"`
	Found   int    `json:"found"`
	By      string `json:"by"`
	Error   string `json:"error,omitempty"`
}

type VulnStore struct {
	mu       sync.Mutex
	path     string
	Findings map[string]*VFinding `json:"findings"`
	Scans    []VScanRec           `json:"scans"`
	Snaps    []VSnap              `json:"snaps"`  // gün bazlı kayıt (geçmiş)
	Sched    []VSched             `json:"sched"`  // zamanlanmış taramalar
	Exempt   map[string]string    `json:"exempt"` // istisnalar (kontrol / hizmet kuralı)
	Cfg      VCfg                 `json:"cfg"`
	PT       PentestCfg           `json:"pt"` // web/güvenlik duvarı pentest ayarları
	dirty    bool
	state    VState
	cancel   context.CancelFunc
	lastAuto time.Time
}

func NewVulnStore(dir string) *VulnStore {
	v := &VulnStore{path: filepath.Join(dir, "vuln.json"), Findings: map[string]*VFinding{}, Cfg: VCfg{Hours: 24, Profile: "kapsamli", AlertMin: "yüksek", WebPaths: true, SNMP: true},
		PT: PentestCfg{WebOff: map[string]bool{}, FWOff: map[string]bool{}, DBOff: map[string]bool{}, WifiOff: map[string]bool{}}}
	if b, err := os.ReadFile(v.path); err == nil {
		json.Unmarshal(b, v)
		if v.Findings == nil {
			v.Findings = map[string]*VFinding{}
		}
		if v.PT.WebOff == nil {
			v.PT.WebOff = map[string]bool{}
		}
		if v.PT.FWOff == nil {
			v.PT.FWOff = map[string]bool{}
		}
		if v.PT.DBOff == nil {
			v.PT.DBOff = map[string]bool{}
		}
		if v.PT.WifiOff == nil {
			v.PT.WifiOff = map[string]bool{}
		}
	}
	return v
}

func (v *VulnStore) persist() {
	v.mu.Lock()
	if !v.dirty {
		v.mu.Unlock()
		return
	}
	b, _ := json.Marshal(v)
	v.dirty = false
	v.mu.Unlock()
	tmp := v.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, v.path)
	}
}

// ---------------------------------------------------------------- port profilleri

const portSpecQuick = "21-23,25,53,80,110,111,135,139,143,161,389,443,445,512-514,623,636,873,993,995,1080,1433,1521,1723,2049,2181,2375,3000,3128,3306,3389,4444,5000,5432,5555,5900-5902,5985,5986,6000,6379,6443,7001,8000,8008,8080-8089,8443,8888,9000,9090,9100,9200,10000,10250,11211,27017"

func profileSpec(profile, custom string) (string, string) {
	switch profile {
	case "hizli":
		return portSpecQuick, "Hızlı"
	case "tum":
		return "1-65535", "Tüm portlar"
	case "ozel":
		return custom, "Özel"
	}
	return portSpecFull, "Kapsamlı"
}

// ---------------------------------------------------------------- sonda yardımcıları

type vhit struct {
	Check    string
	Port     int
	Proto    string
	Evidence string
}

type probe struct {
	ip      string
	to      time.Duration
	web     bool
	mu      sync.Mutex
	hits    []vhit
	handled map[int]bool
	off     map[string]bool // devre dışı kontrol ID'leri (bkz. PentestCfg.DBOff)
}

func (p *probe) hit(check string, port int, proto, ev string) {
	if p.off != nil && p.off[check] {
		return
	}
	p.mu.Lock()
	p.hits = append(p.hits, vhit{check, port, proto, truncate(ev, 300)})
	p.mu.Unlock()
}

func (p *probe) mark(port int) {
	p.mu.Lock()
	p.handled[port] = true
	p.mu.Unlock()
}

func (p *probe) dial(port int) (net.Conn, error) {
	return net.DialTimeout("tcp", net.JoinHostPort(p.ip, strconv.Itoa(port)), p.to)
}

func readSome(c net.Conn, d time.Duration, max int) []byte {
	c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, max)
	n, _ := c.Read(buf)
	return buf[:n]
}

func printable(b []byte, n int) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 32 && c < 127 {
			sb.WriteByte(c)
		} else if c == '\n' || c == '\r' || c == '\t' {
			sb.WriteByte(' ')
		}
		if sb.Len() >= n {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}

func tcpOpenCtx(ctx context.Context, ip string, ports []int, to time.Duration, conc int) []int {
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
				if ctx.Err() != nil {
					continue
				}
				c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(p)), to)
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
		if ctx.Err() != nil {
			break
		}
		ch <- p
	}
	close(ch)
	wg.Wait()
	sort.Ints(found)
	return found
}

// ---------------------------------------------------------------- hizmet sondaları

var (
	reOpenSSH   = regexp.MustCompile(`^SSH-(\d\.\d+)-OpenSSH_(\d+)\.(\d+)`)
	reEOLserver = regexp.MustCompile(`(?i)(Apache/(1\.|2\.[0-2]\.)|Microsoft-IIS/[5-7]\.|PHP/[0-7]\.)`)
	reVerHdr    = regexp.MustCompile(`\d+\.\d+`)
	reEnvLine   = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=`)
)

func (p *probe) probePort(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	bd := p.to
	if bd < 1200*time.Millisecond {
		bd = 1200 * time.Millisecond
	}
	banner := readSome(c, bd, 512)
	c.Close()
	bs := string(banner)
	switch {
	case port == 3389:
		p.mark(port)
		p.rdp(port)
	case port == 445:
		p.mark(port)
		p.smb(port)
	case strings.HasPrefix(bs, "SSH-"):
		p.mark(port)
		p.ssh(port, bs)
	case strings.HasPrefix(bs, "RFB "):
		p.mark(port)
		p.vnc(port, bs)
	case port == 23 || (len(banner) > 0 && banner[0] == 0xff):
		p.mark(port)
		p.hit("NY-TELNET", port, "tcp", "Telnet bağlantısı kabul edildi. "+printable(banner, 80))
	case port == 21 || strings.HasPrefix(bs, "220") && strings.Contains(strings.ToLower(bs), "ftp"):
		p.mark(port)
		p.ftp(port)
	case port == 512 || port == 513:
		p.mark(port)
		p.hit("NY-RSH", port, "tcp", fmt.Sprintf("%d/TCP bağlantı kabul ediyor", port))
	case len(banner) > 5 && banner[4] == 0x0a && port != 80 && port != 443 && bytes.IndexByte(banner[5:], 0) > 0 && reVerHdr.MatchString(string(banner[5:])):
		p.mark(port)
		p.mysql(port, banner)
	case port == 6379:
		p.mark(port)
		p.redis(port)
	case port == 11211:
		p.mark(port)
		p.memcached(port)
	case port == 2181:
		p.mark(port)
		p.zk(port)
	case port == 1433 || port == 1434:
		p.mark(port)
		p.mssql(port)
	case port == 5432:
		p.mark(port)
		p.postgres(port)
	case port == 27017:
		p.mark(port)
		p.mongo(port)
	case port == 1521:
		p.mark(port)
		p.oracle(port)
	case strings.HasPrefix(bs, "220") || strings.HasPrefix(bs, "+OK") || strings.HasPrefix(bs, "* OK"):
		p.mark(port)
		p.hit("NY-BANNER", port, "tcp", printable(banner, 120))
	default:
		if len(banner) > 0 && !strings.HasPrefix(bs, "HTTP/") {
			p.hit("NY-BANNER", port, "tcp", printable(banner, 120))
		}
		if p.tlsProbe(port) {
			p.mark(port)
			p.webProbe(port, true)
		} else if p.webProbe(port, false) {
			p.mark(port)
		}
	}
}

func (p *probe) ssh(port int, banner string) {
	b := strings.TrimSpace(strings.SplitN(banner, "\n", 2)[0])
	p.hit("NY-BANNER", port, "tcp", b)
	if strings.HasPrefix(b, "SSH-1.") && !strings.HasPrefix(b, "SSH-1.99") {
		p.hit("NY-SSH1", port, "tcp", b)
	}
	if m := reOpenSSH.FindStringSubmatch(b); m != nil {
		maj, _ := strconv.Atoi(m[2])
		mi, _ := strconv.Atoi(m[3])
		v := maj*100 + mi
		if (v >= 805 && v < 908) || v < 404 {
			p.hit("NY-SSH-REGRESSHION", port, "tcp", b+" (sürüm bannerına dayalı; dağıtım yamayı geri taşımış olabilir)")
		}
		if v < 700 {
			p.hit("NY-SSH-OLD", port, "tcp", b)
		}
	}
}

func (p *probe) ftp(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	b := string(readSome(c, 2*time.Second, 512))
	line := strings.TrimSpace(strings.SplitN(b, "\n", 2)[0])
	p.hit("NY-FTP-CLEAR", port, "tcp", line)
	if strings.Contains(b, "vsFTPd 2.3.4") {
		p.hit("NY-FTP-VSFTPD234", port, "tcp", line)
	}
	c.Write([]byte("USER anonymous\r\n"))
	r := string(readSome(c, 2*time.Second, 256))
	anon := strings.HasPrefix(r, "230")
	if strings.HasPrefix(r, "331") {
		c.Write([]byte("PASS network-yonetimi@example.com\r\n"))
		r = string(readSome(c, 2*time.Second, 256))
		anon = strings.HasPrefix(r, "230")
	}
	if anon {
		p.hit("NY-FTP-ANON", port, "tcp", "anonymous kullanıcısı kabul edildi: "+strings.TrimSpace(strings.SplitN(r, "\n", 2)[0]))
	}
	c.Write([]byte("QUIT\r\n"))
}

func (p *probe) vnc(port int, banner string) {
	p.hit("NY-BANNER", port, "tcp", strings.TrimSpace(banner))
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	readSome(c, 2*time.Second, 16)
	c.Write([]byte("RFB 003.008\n"))
	r := readSome(c, 2*time.Second, 64)
	none := false
	if len(r) >= 2 && r[0] > 0 && int(r[0]) <= len(r)-1 {
		for _, t := range r[1 : 1+int(r[0])] {
			if t == 1 {
				none = true
			}
		}
	} else if len(r) >= 4 && binary.BigEndian.Uint32(r[:4]) == 1 {
		none = true
	}
	if none {
		p.hit("NY-VNC-NOAUTH", port, "tcp", "güvenlik türü 'None' sunuluyor")
	} else {
		p.hit("NY-VNC", port, "tcp", strings.TrimSpace(banner))
	}
}

func (p *probe) redis(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte("PING\r\n"))
	if r := string(readSome(c, 2*time.Second, 64)); strings.HasPrefix(r, "+PONG") {
		p.hit("NY-REDIS-NOAUTH", port, "tcp", "PING komutuna parolasız +PONG yanıtı")
	}
}

func (p *probe) memcached(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte("version\r\n"))
	if r := string(readSome(c, 2*time.Second, 64)); strings.HasPrefix(r, "VERSION ") {
		p.hit("NY-MEMCACHED", port, "tcp", strings.TrimSpace(r))
	}
}

func (p *probe) zk(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	c.Write([]byte("ruok"))
	if r := string(readSome(c, 2*time.Second, 16)); strings.HasPrefix(r, "imok") {
		p.hit("NY-ZK", port, "tcp", "ruok komutuna imok yanıtı")
	}
}

// mssql: TDS ön oturum (pre-login) paketi gönderir, yalnızca yanıtın geçerli bir TDS yanıtı olup olmadığına
// bakar. Kimlik doğrulaması denenmez.
func (p *probe) mssql(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	pre := []byte{
		0x12, 0x01, 0x00, 0x2f, 0x00, 0x00, 0x01, 0x00,
		0x00, 0x00, 0x1a, 0x00, 0x06, 0x01, 0x00, 0x20, 0x00, 0x01, 0x02, 0x00, 0x21, 0x00, 0x01, 0x03, 0x00, 0x22, 0x00, 0x04, 0x00, 0x00, 0x26, 0x00, 0x01, 0xff,
		0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	c.Write(pre)
	r := readSome(c, 2*time.Second, 64)
	if len(r) >= 8 && r[0] == 0x04 {
		p.hit("NY-MSSQL-EXPOSED", port, "tcp", "TDS ön oturum yanıtı alındı (SQL Server)")
	}
}

// postgres: PostgreSQL SSLRequest paketi gönderir; 'S' (destekler) veya 'N' (desteklemez) tek baytlık
// yanıt servisi doğrular. Kimlik doğrulaması denenmez.
func (p *probe) postgres(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	msg := make([]byte, 8)
	binary.BigEndian.PutUint32(msg[0:4], 8)
	binary.BigEndian.PutUint32(msg[4:8], 80877103) // SSLRequest kodu
	c.Write(msg)
	r := readSome(c, 2*time.Second, 8)
	if len(r) >= 1 && (r[0] == 'S' || r[0] == 'N') {
		p.hit("NY-PGSQL-EXPOSED", port, "tcp", "SSLRequest yanıtı: "+string(r[0]))
	}
}

// mongo: kimlik doğrulamadan admin.$cmd {isMaster:1} komutu dener. Yalnızca servisin var olduğunu ve
// kimlik doğrulama gerektirip gerektirmediğini saptar; veri okumaz/yazmaz.
func (p *probe) mongo(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	bdoc := []byte{0x13, 0, 0, 0, 0x10, 'i', 's', 'M', 'a', 's', 't', 'e', 'r', 0, 1, 0, 0, 0, 0}
	coll := []byte("admin.$cmd\x00")
	body := make([]byte, 0, 4+len(coll)+4+4+len(bdoc))
	b4 := make([]byte, 4)
	binary.LittleEndian.PutUint32(b4, 0)
	body = append(body, b4...)
	body = append(body, coll...)
	binary.LittleEndian.PutUint32(b4, 0)
	body = append(body, b4...)
	binary.LittleEndian.PutUint32(b4, 0xffffffff)
	body = append(body, b4...)
	body = append(body, bdoc...)
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(16+len(body)))
	binary.LittleEndian.PutUint32(hdr[4:8], 1)
	binary.LittleEndian.PutUint32(hdr[8:12], 0)
	binary.LittleEndian.PutUint32(hdr[12:16], 2004) // OP_QUERY
	c.Write(append(hdr, body...))
	r := readSome(c, 2*time.Second, 512)
	if len(r) < 16 {
		return
	}
	if bytes.Contains(r, append([]byte{0x08}, append([]byte("ismaster\x00"), 1)...)) {
		p.hit("NY-MONGO-NOAUTH", port, "tcp", "isMaster komutu kimlik doğrulamadan kabul edildi")
	} else {
		p.hit("NY-MONGO-EXPOSED", port, "tcp", "MongoDB bağlantı noktası ağdan erişilebilir")
	}
}

// oracle: kısa bir TNS CONNECT paketi gönderir; dinleyicinin herhangi bir geçerli TNS yanıtıyla
// (kabul/ret/işaretçi) karşılık vermesi servisin varlığını doğrular. Kimlik doğrulaması denenmez.
func (p *probe) oracle(port int) {
	c, err := p.dial(port)
	if err != nil {
		return
	}
	defer c.Close()
	data := "(CONNECT_DATA=(COMMAND=STATUS))"
	pkt := make([]byte, 0, 8+len(data))
	ln := make([]byte, 2)
	binary.BigEndian.PutUint16(ln, uint16(8+len(data)))
	pkt = append(pkt, ln...) // uzunluk
	pkt = append(pkt, 0, 0)  // sağlama toplamı (0)
	pkt = append(pkt, 0x01)  // paket türü: CONNECT
	pkt = append(pkt, 0)     // ayrılmış
	pkt = append(pkt, 0, 0)  // başlık sağlama toplamı
	pkt = append(pkt, []byte(data)...)
	c.Write(pkt)
	r := readSome(c, 2*time.Second, 64)
	if len(r) >= 8 {
		switch r[4] {
		case 2, 4, 11, 12: // ACCEPT / REFUSE / MARKER / REDIRECT
			p.hit("NY-ORACLE-EXPOSED", port, "tcp", "TNS yanıt paketi alındı (tür "+strconv.Itoa(int(r[4]))+")")
		}
	}
}

func (p *probe) mysql(port int, banner []byte) {
	end := bytes.IndexByte(banner[5:], 0)
	ver := string(banner[5 : 5+end])
	p.hit("NY-MYSQL-EXPOSED", port, "tcp", "sürüm "+ver)
	v := strings.TrimPrefix(ver, "5.5.5-")
	if strings.HasPrefix(v, "5.") || strings.HasPrefix(v, "4.") || strings.HasPrefix(v, "3.") {
		p.hit("NY-MYSQL-EOL", port, "tcp", "sürüm "+ver)
	}
}

// RDP: X.224 bağlantı isteği ile güvenlik katmanı pazarlığı
func (p *probe) rdpNeg(port int, req byte) (sel int, ok bool) {
	c, err := p.dial(port)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	pkt := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, req, 0, 0, 0}
	c.Write(pkt)
	r := readSome(c, 2*time.Second, 64)
	if len(r) < 11 || r[0] != 3 || r[5] != 0xd0 {
		return 0, false
	}
	if len(r) >= 19 && r[11] == 2 {
		return int(binary.LittleEndian.Uint32(r[15:19])), true
	}
	if len(r) >= 19 && r[11] == 3 {
		return -1, true // zorunlu güvenlik katmanı iste
	}
	return 0, true // pazarlık yok: eski RDP güvenliği
}

func (p *probe) rdp(port int) {
	p.hit("NY-RDP-OPEN", port, "tcp", "3389/TCP erişilebilir")
	if sel, ok := p.rdpNeg(port, 0); ok && sel == 0 {
		p.hit("NY-RDP-LEGACY", port, "tcp", "TLS/NLA istenmeden standart RDP güvenliği kabul edildi")
	}
	if sel, ok := p.rdpNeg(port, 3); ok && sel == 1 {
		p.hit("NY-RDP-NONLA", port, "tcp", "TLS seçildi, NLA (CredSSP) zorunlu değil")
	}
}

// SMB
func (p *probe) smb(port int) {
	// SMB1
	if c, err := p.dial(port); err == nil {
		hdr := []byte{0xff, 'S', 'M', 'B', 0x72, 0, 0, 0, 0, 0x18, 0x53, 0xc8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 0, 0, 0}
		dia := append([]byte{0x02}, []byte("NT LM 0.12\x00")...)
		body := append([]byte{0, byte(len(dia)), 0}, dia...)
		msg := append(hdr, body...)
		pkt := append([]byte{0, 0, 0, byte(len(msg))}, msg...)
		c.Write(pkt)
		r := readSome(c, 2*time.Second, 128)
		c.Close()
		if len(r) > 12 && bytes.Equal(r[4:8], []byte{0xff, 'S', 'M', 'B'}) && binary.LittleEndian.Uint32(r[9:13]) == 0 {
			p.hit("NY-SMB1", port, "tcp", "SMB 1.0 (NT LM 0.12) lehçesi kabul edildi")
		}
	}
	// SMB2: imzalama
	if c, err := p.dial(port); err == nil {
		defer c.Close()
		hdr := make([]byte, 64)
		copy(hdr, []byte{0xfe, 'S', 'M', 'B'})
		binary.LittleEndian.PutUint16(hdr[4:], 64)
		binary.LittleEndian.PutUint16(hdr[14:], 1)
		body := make([]byte, 36)
		binary.LittleEndian.PutUint16(body[0:], 36)
		binary.LittleEndian.PutUint16(body[2:], 4)
		binary.LittleEndian.PutUint16(body[4:], 1)
		rand.Read(body[12:28])
		for _, d := range []uint16{0x0202, 0x0210, 0x0300, 0x0302} {
			body = binary.LittleEndian.AppendUint16(body, d)
		}
		msg := append(hdr, body...)
		pkt := append([]byte{0, 0, 0, byte(len(msg))}, msg...)
		c.Write(pkt)
		r := readSome(c, 2*time.Second, 256)
		if len(r) >= 74 && bytes.Equal(r[4:8], []byte{0xfe, 'S', 'M', 'B'}) && binary.LittleEndian.Uint32(r[12:16]) == 0 {
			mode := binary.LittleEndian.Uint16(r[70:72])
			dialect := binary.LittleEndian.Uint16(r[72:74])
			if mode&2 == 0 {
				p.hit("NY-SMB-SIGN", port, "tcp", fmt.Sprintf("imzalama zorunlu değil (güvenlik modu 0x%02x, lehçe 0x%04x)", mode, dialect))
			}
		}
	}
}

// TLS: sertifika, eski protokol, zayıf şifreler. El sıkışma başarılıysa true.
func (p *probe) tlsProbe(port int) bool {
	addr := net.JoinHostPort(p.ip, strconv.Itoa(port))
	dial := func(cfg *tls.Config) (*tls.ConnectionState, error) {
		d := &net.Dialer{Timeout: p.to + time.Second}
		c, err := tls.DialWithDialer(d, "tcp", addr, cfg)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		st := c.ConnectionState()
		return &st, nil
	}
	st, err := dial(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if err != nil || st == nil {
		return false
	}
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		now := time.Now()
		switch {
		case now.After(leaf.NotAfter):
			p.hit("NY-CERT-EXPIRED", port, "tcp", "bitiş: "+leaf.NotAfter.Format("2006-01-02")+" · "+leaf.Subject.String())
		case leaf.NotAfter.Sub(now) < 30*24*time.Hour:
			p.hit("NY-CERT-EXPIRING", port, "tcp", "bitiş: "+leaf.NotAfter.Format("2006-01-02")+" · "+leaf.Subject.String())
		}
		if leaf.Issuer.String() == leaf.Subject.String() && leaf.CheckSignatureFrom(leaf) == nil {
			p.hit("NY-CERT-SELF", port, "tcp", leaf.Subject.String())
		}
		if k, ok := leaf.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
			p.hit("NY-CERT-WEAKKEY", port, "tcp", fmt.Sprintf("RSA %d bit", k.N.BitLen()))
		}
		switch leaf.SignatureAlgorithm {
		case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1, x509.MD2WithRSA:
			p.hit("NY-CERT-WEAKSIG", port, "tcp", leaf.SignatureAlgorithm.String())
		}
	}
	var old []string
	for _, v := range []struct {
		id uint16
		n  string
	}{{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}} {
		if s, err := dial(&tls.Config{InsecureSkipVerify: true, MinVersion: v.id, MaxVersion: v.id}); err == nil && s != nil {
			old = append(old, v.n)
		}
	}
	if len(old) > 0 {
		p.hit("NY-TLS-OLD", port, "tcp", strings.Join(old, ", ")+" kabul ediliyor")
	}
	weak := []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}
	if s, err := dial(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: weak}); err == nil && s != nil {
		p.hit("NY-TLS-WEAKCIPHER", port, "tcp", tls.CipherSuiteName(s.CipherSuite))
	}
	return true
}

// Web: sayfa, başlıklar, bilinen açık yollar ve kimlik doğrulamasız API'ler. Web yanıtı alındıysa true.
func (p *probe) webProbe(port int, useTLS bool) bool {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	addr := net.JoinHostPort(p.ip, strconv.Itoa(port))
	hc := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: p.to + time.Second}).DialContext(ctx, n, addr)
		}}}
	get := func(path string) (int, http.Header, string, error) {
		req, _ := http.NewRequest("GET", scheme+"://"+addr+path, nil)
		req.Header.Set("User-Agent", "NetworkYonetimi-Tarayici/1.7")
		resp, err := hc.Do(req)
		if err != nil {
			return 0, nil, "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		return resp.StatusCode, resp.Header, string(b), nil
	}
	code, hdr, body, err := get("/")
	if err != nil || code == 0 {
		return false
	}
	if sv := hdr.Get("Server") + " " + hdr.Get("X-Powered-By"); strings.TrimSpace(sv) != "" {
		if reEOLserver.MatchString(sv) {
			p.hit("NY-HTTP-EOL", port, "tcp", strings.TrimSpace(sv))
		} else if reVerHdr.MatchString(sv) {
			p.hit("NY-HTTP-VERSION", port, "tcp", "Server: "+strings.TrimSpace(sv))
		}
	}
	if !useTLS && strings.Contains(strings.ToLower(hdr.Get("WWW-Authenticate")), "basic") {
		p.hit("NY-HTTP-BASIC", port, "tcp", "WWW-Authenticate: "+hdr.Get("WWW-Authenticate"))
	}
	if strings.Contains(body, "<title>Index of /") || strings.Contains(body, "<h1>Index of /") {
		p.hit("NY-HTTP-LISTING", port, "tcp", scheme+"://"+addr+"/")
	}
	if code == 200 && strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "text/html") {
		var miss []string
		if hdr.Get("X-Content-Type-Options") == "" {
			miss = append(miss, "X-Content-Type-Options")
		}
		if hdr.Get("X-Frame-Options") == "" && !strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors") {
			miss = append(miss, "X-Frame-Options")
		}
		if hdr.Get("Content-Security-Policy") == "" {
			miss = append(miss, "Content-Security-Policy")
		}
		if useTLS && hdr.Get("Strict-Transport-Security") == "" {
			miss = append(miss, "Strict-Transport-Security")
		}
		if len(miss) >= 2 {
			p.hit("NY-HTTP-HEADERS", port, "tcp", "Eksik: "+strings.Join(miss, ", "))
		}
	}
	for _, sc := range hdr.Values("Set-Cookie") {
		lc := strings.ToLower(sc)
		missC := []string{}
		if useTLS && !strings.Contains(lc, "secure") {
			missC = append(missC, "Secure")
		}
		if !strings.Contains(lc, "httponly") {
			missC = append(missC, "HttpOnly")
		}
		if len(missC) > 0 {
			p.hit("NY-HTTP-COOKIE", port, "tcp", "Eksik: "+strings.Join(missC, ", ")+" ("+truncate(strings.SplitN(sc, "=", 2)[0], 40)+")")
			break
		}
	}
	if strings.Contains(body, `"cluster_name"`) && strings.Contains(body, `"tagline"`) {
		p.hit("NY-ES-NOAUTH", port, "tcp", scheme+"://"+addr+"/ kümesi parolasız yanıt veriyor")
	}
	switch port {
	case 2375, 4243:
		if c2, _, b2, e := get("/version"); e == nil && c2 == 200 && strings.Contains(b2, "ApiVersion") {
			p.hit("NY-DOCKER-API", port, "tcp", "GET /version parolasız yanıt verdi")
		}
	case 2379:
		if c2, _, b2, e := get("/version"); e == nil && c2 == 200 && strings.Contains(b2, "etcdserver") {
			p.hit("NY-ETCD", port, "tcp", "GET /version parolasız yanıt verdi")
		}
	case 10250:
		if c2, _, b2, e := get("/pods"); e == nil && c2 == 200 && strings.Contains(b2, "PodList") {
			p.hit("NY-KUBELET", port, "tcp", "GET /pods parolasız yanıt verdi")
		}
	}
	if p.web && code != 0 {
		soft, _, _, e := get("/ny-" + strconv.Itoa(rand.Intn(1e9)))
		if e == nil && soft != 200 {
			type pc struct {
				path, id string
				ok       func(code int, h http.Header, b string) bool
			}
			for _, t := range []pc{
				{"/.git/HEAD", "NY-WEB-GIT", func(c int, h http.Header, b string) bool {
					return c == 200 && strings.HasPrefix(strings.TrimSpace(b), "ref:")
				}},
				{"/.env", "NY-WEB-ENV", func(c int, h http.Header, b string) bool {
					return c == 200 && !strings.Contains(strings.ToLower(h.Get("Content-Type")), "html") && reEnvLine.MatchString(b)
				}},
				{"/phpinfo.php", "NY-WEB-PHPINFO", func(c int, h http.Header, b string) bool { return c == 200 && strings.Contains(b, "PHP Version") }},
				{"/server-status", "NY-WEB-STATUS", func(c int, h http.Header, b string) bool {
					return c == 200 && strings.Contains(b, "Apache Server Status")
				}},
				{"/actuator/env", "NY-WEB-ACTUATOR", func(c int, h http.Header, b string) bool {
					return c == 200 && (strings.Contains(b, "propertySources") || strings.Contains(b, "activeProfiles"))
				}},
				{"/manager/html", "NY-WEB-TOMCAT", func(c int, h http.Header, b string) bool {
					return (c == 401 && strings.Contains(h.Get("WWW-Authenticate"), "Tomcat")) || (c == 200 && strings.Contains(b, "Tomcat Web Application Manager"))
				}},
			} {
				if c2, h2, b2, e2 := get(t.path); e2 == nil && t.ok(c2, h2, b2) {
					p.hit(t.id, port, "tcp", fmt.Sprintf("%s://%s%s → HTTP %d", scheme, addr, t.path, c2))
				}
			}
		}
	}
	return true
}

// SNMP v2c okuma denemesi (yalnızca sysDescr.0 okunur)
func snmpGet(ip, community string, to time.Duration) (string, bool) {
	tail := []byte{0xa0, 0x1c, 0x02, 0x04, 0x71, 0xb4, 0xb5, 0x68, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00}
	body := append([]byte{0x02, 0x01, 0x01, 0x04, byte(len(community))}, []byte(community)...)
	body = append(body, tail...)
	pkt := append([]byte{0x30, byte(len(body))}, body...)
	c, err := net.DialTimeout("udp", net.JoinHostPort(ip, "161"), to)
	if err != nil {
		return "", false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(to + 700*time.Millisecond))
	if _, err := c.Write(pkt); err != nil {
		return "", false
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil || n < 12 || buf[0] != 0x30 {
		return "", false
	}
	runs := regexp.MustCompile(`[\x20-\x7e]{5,}`).FindAll(buf[:n], -1)
	ev := ""
	for _, r := range runs {
		if s := string(r); s != community {
			ev = s
		}
	}
	return truncate(ev, 120), true
}

// ---------------------------------------------------------------- ana makine tarama

type VOpts struct {
	WebPaths bool
	SNMP     bool
	Off      map[string]bool // devre dışı bırakılan kontrol ID'leri (pentest kuralları)
}

func (a *App) scanHostVuln(ctx context.Context, ip string, ports []int, o VOpts, to time.Duration, perHost int) ([]vhit, []int) {
	open := tcpOpenCtx(ctx, ip, ports, to, perHost)
	p := &probe{ip: ip, to: to, web: o.WebPaths, handled: map[int]bool{}, off: o.Off}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, port := range open {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(port int) {
			defer func() {
				recover()
				<-sem
				wg.Done()
			}()
			p.probePort(port)
		}(port)
	}
	if o.SNMP {
		wg.Add(1)
		go func() {
			defer func() { recover(); wg.Done() }()
			if ev, ok := snmpGet(ip, "public", to); ok {
				p.hit("NY-SNMP-PUBLIC", 161, "udp", "sysDescr: "+ev)
			}
			if ev, ok := snmpGet(ip, "private", to); ok {
				p.hit("NY-SNMP-PRIVATE", 161, "udp", "sysDescr: "+ev)
			}
		}()
	}
	wg.Wait()
	// doğrulanamayan riskli portlar için genel bulgu
	for _, port := range open {
		if p.handled[port] {
			continue
		}
		if i, ok := portInfo[port]; ok && i.Risk != "" {
			id := "NY-EXPOSED-LOW"
			if i.Risk == "yüksek" {
				id = "NY-EXPOSED-HIGH"
			}
			already := false
			for _, h := range p.hits {
				if h.Port == port && h.Check != "NY-BANNER" && h.Check != "NY-HTTP-VERSION" && h.Check != "NY-HTTP-HEADERS" {
					already = true
				}
			}
			if !already {
				ev := fmt.Sprintf("%d/TCP · %s", port, i.Name)
				if i.Note != "" {
					ev += " · " + i.Note
				}
				p.hit(id, port, "tcp", ev)
			}
		}
	}
	return p.hits, open
}

// ---------------------------------------------------------------- hedefler

type VReq struct {
	Mode     string   `json:"mode"` // all | subnets | devices | custom
	Subnets  []string `json:"subnets"`
	IPs      []string `json:"ips"`
	Custom   string   `json:"custom"`
	Profile  string   `json:"profile"`
	Ports    string   `json:"ports"`
	WebPaths *bool    `json:"web_paths"`
	SNMP     *bool    `json:"snmp"`
}

func privateAddr(a netip.Addr) bool {
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return true
	}
	cg := netip.MustParsePrefix("100.64.0.0/10")
	return cg.Contains(a)
}

type vtarget struct {
	ip       string
	discover bool // canlı mı diye önce yoklanır
}

func (a *App) vulnTargets(r VReq) ([]vtarget, string, error) {
	var out []vtarget
	seen := map[string]bool{}
	add := func(ip string, disc bool) {
		if !seen[ip] {
			seen[ip] = true
			out = append(out, vtarget{ip, disc})
		}
	}
	addCIDR := func(s string) error {
		pf, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !pf.Addr().Is4() {
			return fmt.Errorf("geçersiz ağ bloğu: %q", s)
		}
		if !privateAddr(pf.Addr()) {
			return fmt.Errorf("yalnızca özel ağ adresleri taranabilir: %s", s)
		}
		if pf.Bits() < 20 {
			return fmt.Errorf("ağ bloğu en fazla /20 olabilir: %s", s)
		}
		pf = pf.Masked()
		last := pf.Addr()
		for ad := pf.Addr(); pf.Contains(ad); ad = ad.Next() {
			last = ad
		}
		for ad := pf.Addr(); pf.Contains(ad); ad = ad.Next() {
			if pf.Bits() <= 30 && (ad == pf.Addr() || ad == last) {
				continue
			}
			add(ad.String(), true)
		}
		return nil
	}
	label := ""
	switch r.Mode {
	case "all":
		label = "Tüm envanter (çevrimiçi cihazlar)"
		for _, d := range a.devices() {
			if d.Online && d.IP != "" {
				add(d.IP, false)
			}
		}
	case "subnets":
		if len(r.Subnets) == 0 {
			return nil, "", fmt.Errorf("en az bir alt ağ seçin")
		}
		label = strings.Join(r.Subnets, ", ")
		for _, s := range r.Subnets {
			if err := addCIDR(s); err != nil {
				return nil, "", err
			}
		}
	case "devices":
		if len(r.IPs) == 0 {
			return nil, "", fmt.Errorf("en az bir cihaz seçin")
		}
		for _, s := range r.IPs {
			ad, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil || !privateAddr(ad) {
				return nil, "", fmt.Errorf("geçersiz veya özel olmayan adres: %q", s)
			}
			add(ad.String(), false)
		}
		label = fmt.Sprintf("%d seçili cihaz", len(out))
		if len(out) == 1 {
			label = out[0].ip
		}
	case "custom":
		label = truncate(strings.TrimSpace(r.Custom), 80)
		for _, f := range strings.FieldsFunc(r.Custom, func(c rune) bool { return c == ',' || c == ';' || c == '\n' || c == ' ' || c == '\r' || c == '\t' }) {
			if strings.Contains(f, "/") {
				if err := addCIDR(f); err != nil {
					return nil, "", err
				}
				continue
			}
			ad, err := netip.ParseAddr(f)
			if err != nil || !ad.Is4() || !privateAddr(ad) {
				return nil, "", fmt.Errorf("geçersiz veya özel olmayan adres: %q", f)
			}
			add(ad.String(), false)
		}
	default:
		return nil, "", fmt.Errorf("geçersiz tarama kapsamı")
	}
	if len(out) == 0 {
		return nil, "", fmt.Errorf("taranacak adres yok")
	}
	if len(out) > 4096 {
		return nil, "", fmt.Errorf("en çok 4096 adres taranabilir (%d seçildi)", len(out))
	}
	return out, label, nil
}

// ---------------------------------------------------------------- tarama yürütme

func (a *App) StartVuln(r VReq, by string) error {
	v := a.vu
	targets, label, err := a.vulnTargets(r)
	if err != nil {
		return err
	}
	spec, pname := profileSpec(r.Profile, r.Ports)
	ports, err := parsePortSpec(spec)
	if err != nil || len(ports) == 0 {
		return fmt.Errorf("port listesi geçersiz")
	}
	v.mu.Lock()
	if v.state.Running {
		v.mu.Unlock()
		return fmt.Errorf("bir açık tarama zaten çalışıyor")
	}
	opts := VOpts{WebPaths: v.Cfg.WebPaths, SNMP: v.Cfg.SNMP, Off: v.PT.DBOff}
	if r.WebPaths != nil {
		opts.WebPaths = *r.WebPaths
	}
	if r.SNMP != nil {
		opts.SNMP = *r.SNMP
	}
	ctx, cancel := context.WithCancel(context.Background())
	v.cancel = cancel
	v.state = VState{Running: true, Started: nowISO(), Target: label, Profile: pname, Phase: "Hazırlanıyor", Total: len(targets), By: by}
	v.mu.Unlock()
	go a.runVuln(ctx, targets, ports, opts, label, pname, by)
	return nil
}

func (a *App) runVuln(ctx context.Context, targets []vtarget, ports []int, o VOpts, label, pname, by string) {
	v := a.vu
	started := nowISO()
	var rec VScanRec
	defer func() {
		if r := recover(); r != nil {
			v.mu.Lock()
			v.state.Error = fmt.Sprint("beklenmeyen hata: ", r)
			v.mu.Unlock()
		}
		v.mu.Lock()
		rec.Finished = nowISO()
		rec.Stopped = ctx.Err() != nil
		rec.Error = v.state.Error
		v.Scans = append(v.Scans, rec)
		if len(v.Scans) > 200 {
			v.Scans = v.Scans[len(v.Scans)-200:]
		}
		v.state.Running, v.state.Phase = false, "Tamamlandı"
		if rec.Stopped {
			v.state.Phase = "Durduruldu"
		}
		v.dirty = true
		v.cancel = nil
		v.mu.Unlock()
		a.evalAlerts()
		v.persist()
		a.takeSnap(rec.ID)
	}()
	rec = VScanRec{ID: randHex(6), Started: started, By: by, Target: label, Profile: pname}
	cfg := a.settings()
	to := time.Duration(cfg.Scan.Timeout * float64(time.Second))
	if to < 300*time.Millisecond {
		to = 300 * time.Millisecond
	}
	perHost, hostPar := 32, 20
	if len(ports) > 2000 {
		perHost, hostPar = 256, 2
	}
	v.mu.Lock()
	v.state.Phase = "Cihazlar taranıyor"
	v.mu.Unlock()
	sem := make(chan struct{}, hostPar)
	var wg sync.WaitGroup
	var mu sync.Mutex
	hosts := 0
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(t vtarget) {
			defer func() { <-sem; wg.Done() }()
			defer func() { recover() }()
			if ctx.Err() != nil {
				return
			}
			if t.discover {
				alive := ping(t.ip, to)
				if !alive {
					alive = len(tcpOpenCtx(ctx, t.ip, []int{445, 3389, 22, 443, 80, 135, 8080}, to, 7)) > 0
				}
				if !alive {
					v.mu.Lock()
					v.state.Done++
					v.mu.Unlock()
					return
				}
			}
			hits, _ := a.scanHostVuln(ctx, t.ip, ports, o, to, perHost)
			if ctx.Err() != nil {
				return // yarım kalan ana makinenin sonuçları kaydedilmez
			}
			n, hi, cr := v.ingest(t.ip, hits, ports, o.SNMP)
			mu.Lock()
			hosts++
			rec.New += n
			rec.High += hi
			rec.Crit += cr
			mu.Unlock()
			v.mu.Lock()
			v.state.Done++
			v.state.Found += len(hits)
			v.mu.Unlock()
		}(t)
	}
	wg.Wait()
	rec.Hosts = hosts
}

// ingest: bir ana makinenin sonuçlarını kaydeder; bu taramada görülmeyen bulguları çözülmüş sayar.
func (v *VulnStore) ingest(ip string, hits []vhit, scanned []int, snmp bool) (newN, high, crit int) {
	now := nowISO()
	scannedSet := make(map[int]bool, len(scanned))
	for _, p := range scanned {
		scannedSet[p] = true
	}
	seen := map[string]bool{}
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, h := range hits {
		kb := kbMap[h.Check]
		if kb == nil {
			continue
		}
		key := fmt.Sprintf("%s|%s|%d|%s", h.Check, ip, h.Port, h.Proto)
		seen[key] = true
		f := v.Findings[key]
		if f == nil {
			f = &VFinding{Key: key, Check: h.Check, IP: ip, Port: h.Port, Proto: h.Proto, First: now, Status: "open"}
			v.Findings[key] = f
			if kb.Sev >= sevMed {
				newN++
			}
		} else if f.Status == "resolved" {
			f.Status, f.First, f.Note, f.By = "open", now, "", ""
			if kb.Sev >= sevMed {
				newN++
			}
		}
		f.Sev, f.Evidence, f.Last = kb.Sev, h.Evidence, now
		if f.Status != "accepted" {
			if kb.Sev == sevHigh {
				high++
			} else if kb.Sev == sevCrit {
				crit++
			}
		}
	}
	for key, f := range v.Findings {
		if f.IP != ip || seen[key] || f.Status == "resolved" {
			continue
		}
		testable := (f.Proto == "tcp" && scannedSet[f.Port]) || (f.Proto == "udp" && f.Port == 161 && snmp)
		if testable {
			f.Status, f.Last = "resolved", now
		}
	}
	v.dirty = true
	return
}

func (a *App) vulnLoop(stop <-chan struct{}) {
	tk := time.NewTicker(time.Minute)
	defer tk.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tk.C:
			v := a.vu
			v.mu.Lock()
			cfg, running, last := v.Cfg, v.state.Running, v.lastAuto
			if len(v.Scans) > 0 {
				if t, err := time.ParseInLocation("2006-01-02T15:04:05", v.Scans[len(v.Scans)-1].Started, time.Local); err == nil && t.After(last) {
					last = t
				}
			}
			v.mu.Unlock()
			if cfg.Enabled && !running && cfg.Hours > 0 && time.Since(last) >= time.Duration(cfg.Hours)*time.Hour {
				v.mu.Lock()
				v.lastAuto = time.Now()
				v.mu.Unlock()
				a.StartVuln(VReq{Mode: "all", Profile: cfg.Profile}, "zamanlanmış")
			}
			v.persist()
		}
	}
}

// ---------------------------------------------------------------- alarm

func vulnAlertMin(s string) int {
	switch s {
	case "kritik":
		return sevCrit
	case "orta":
		return sevMed
	case "kapalı":
		return 99
	}
	return sevHigh
}

// ---------------------------------------------------------------- HTTP

type vOut struct {
	*VFinding
	Host  string `json:"host"`
	Type  string `json:"type"`
	Site  string `json:"site"`
	Title string `json:"title"`
	Cat   string `json:"cat"`
}

func (s *Server) vulnList(w http.ResponseWriter, r *http.Request, _ *User) {
	a := s.app
	byIP := map[string]devOut{}
	for _, d := range a.devices() {
		byIP[d.IP] = d
	}
	v := a.vu
	v.mu.Lock()
	out := make([]vOut, 0, len(v.Findings))
	for _, f := range v.Findings {
		kb := kbMap[f.Check]
		if kb == nil {
			continue
		}
		d := byIP[f.IP]
		out = append(out, vOut{f, firstNonEmpty(strings.Split(firstNonEmpty(d.DNSName, d.Hostname), ".")[0], ""), d.Type, d.Site, kb.Title, kb.Cat})
	}
	state, cfg := v.state, v.Cfg
	scans := append([]VScanRec{}, v.Scans...)
	v.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sev != out[j].Sev {
			return out[i].Sev > out[j].Sev
		}
		if ki, kj := ipKey(out[i].IP), ipKey(out[j].IP); ki != kj {
			return ki < kj
		}
		return out[i].Port < out[j].Port
	})
	jsonOut(w, 200, map[string]any{"findings": out, "state": state, "cfg": cfg, "scans": scans, "sev_names": sevNames})
}

func (s *Server) vulnKB(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, kbMap)
}

func (s *Server) vulnStatus(w http.ResponseWriter, r *http.Request, _ *User) {
	v := s.app.vu
	v.mu.Lock()
	st := v.state
	v.mu.Unlock()
	jsonOut(w, 200, st)
}

func (s *Server) vulnScan(w http.ResponseWriter, r *http.Request, u *User) {
	var in VReq
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if err := s.app.StartVuln(in, u.Name); err != nil {
		errOut(w, 400, err.Error())
		return
	}
	s.audit(u.Name, "açık tarama başlattı", fmt.Sprintf("%s · %s", in.Mode, truncate(strings.Join(append(append([]string{}, in.Subnets...), in.IPs...), ","), 120)))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) vulnStop(w http.ResponseWriter, r *http.Request, u *User) {
	v := s.app.vu
	v.mu.Lock()
	if v.cancel != nil {
		v.cancel()
	}
	v.mu.Unlock()
	s.audit(u.Name, "açık taramayı durdurdu", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) vulnFinding(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Keys   []string `json:"keys"`
		Action string   `json:"action"` // accept | reopen
		Note   string   `json:"note"`
	}
	if readJSON(r, &in) != nil || len(in.Keys) == 0 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	v := s.app.vu
	v.mu.Lock()
	n := 0
	for _, k := range in.Keys {
		f := v.Findings[k]
		if f == nil {
			continue
		}
		switch in.Action {
		case "accept":
			if f.Status == "open" {
				f.Status, f.Note, f.By = "accepted", truncate(strings.TrimSpace(in.Note), 300), u.Name
				n++
			}
		case "reopen":
			if f.Status == "accepted" {
				f.Status, f.Note, f.By = "open", "", ""
				n++
			}
		}
	}
	v.dirty = true
	v.mu.Unlock()
	s.app.evalAlerts()
	s.audit(u.Name, "açık bulgusu: "+in.Action, fmt.Sprintf("%d bulgu %s", n, truncate(in.Note, 100)))
	jsonOut(w, 200, map[string]any{"ok": true, "n": n})
}

func (s *Server) vulnCfgPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in VCfg
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if in.Hours < 1 || in.Hours > 720 {
		errOut(w, 400, "aralık 1 ile 720 saat arasında olmalı")
		return
	}
	switch in.Profile {
	case "hizli", "kapsamli", "tum":
	default:
		in.Profile = "kapsamli"
	}
	switch in.AlertMin {
	case "kritik", "yüksek", "orta", "kapalı":
	default:
		in.AlertMin = "yüksek"
	}
	v := s.app.vu
	v.mu.Lock()
	v.Cfg = in
	v.dirty = true
	v.mu.Unlock()
	s.app.evalAlerts()
	s.audit(u.Name, "açık tarama ayarları", fmt.Sprintf("zamanlama=%v/%dsa alarm≥%s", in.Enabled, in.Hours, in.AlertMin))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) vulnClosePort(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Key string `json:"key"`
	}
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	v := s.app.vu
	v.mu.Lock()
	f := v.Findings[b.Key]
	var ip string
	var port int
	if f != nil {
		ip, port = f.IP, f.Port
	}
	v.mu.Unlock()
	if f == nil || f.Proto != "tcp" || port == 0 {
		errOut(w, 404, "bu bulgu için port kapatılamaz")
		return
	}
	var ag *AgentRec
	g := s.app.ag
	g.mu.Lock()
	for _, x := range g.Agents {
		if x.Inv.IP == ip || x.RemoteIP == ip {
			if ag == nil || s.app.agentOnline(x) {
				ag = x
			}
		}
	}
	g.mu.Unlock()
	if ag == nil {
		errOut(w, 409, "Bu cihazda Network Yönetimi ajanı yok. Servisi cihazın kendisinden kapatın ve ardından yeniden tarayın.")
		return
	}
	if ag.Inv.AgentVersion == "" || verNewer("1.1.0", ag.Inv.AgentVersion) {
		errOut(w, 409, "Cihazdaki ajan eski sürüm ("+ag.Inv.AgentVersion+"). Ajanlar sayfasındaki kurulum komutunu bu bilgisayarda yeniden çalıştırıp ajanı güncelleyin.")
		return
	}
	g.mu.Lock()
	g.Cmds = append(g.Cmds, &CmdRec{ID: randHex(8), AgentID: ag.ID, Host: ag.Inv.Hostname, Type: "blockport", Params: map[string]string{"port": strconv.Itoa(port)}, Status: "pending", By: u.Name, Created: nowISO(), Updated: nowISO()})
	g.dirty = true
	g.mu.Unlock()
	s.audit(u.Name, "komut: blockport", fmt.Sprintf("%s (%s) TCP %d (açık bulgusu)", ag.Inv.Hostname, ip, port))
	jsonOut(w, 200, map[string]any{"ok": true, "host": ag.Inv.Hostname, "online": s.app.agentOnline(ag)})
}

func (s *Server) vulnExport(w http.ResponseWriter, r *http.Request, _ *User) {
	a := s.app
	byIP := map[string]devOut{}
	for _, d := range a.devices() {
		byIP[d.IP] = d
	}
	v := a.vu
	v.mu.Lock()
	var fs []*VFinding
	for _, f := range v.Findings {
		fs = append(fs, f)
	}
	v.mu.Unlock()
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Sev != fs[j].Sev {
			return fs[i].Sev > fs[j].Sev
		}
		return ipKey(fs[i].IP) < ipKey(fs[j].IP)
	})
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=acik-tarama.csv")
	w.Write([]byte("\xef\xbb\xbf"))
	cw := csv.NewWriter(w)
	cw.Write([]string{"Önem", "IP", "Cihaz", "Port", "Protokol", "Kontrol", "Başlık", "Kanıt", "Durum", "İlk görülme", "Son görülme", "Not"})
	for _, f := range fs {
		kb := kbMap[f.Check]
		if kb == nil {
			continue
		}
		d := byIP[f.IP]
		cw.Write([]string{sevNames[f.Sev], f.IP, firstNonEmpty(strings.Split(firstNonEmpty(d.DNSName, d.Hostname), ".")[0], ""), strconv.Itoa(f.Port), f.Proto, f.Check, kb.Title, f.Evidence, f.Status, f.First, f.Last, f.Note})
	}
	cw.Flush()
}

// seedDemoVuln: deneme verisi için örnek bulgular
func seedDemoVuln(a *App) {
	devs := a.devices()
	v := a.vu
	now := nowISO()
	add := func(ip, check string, port int, proto, ev string) {
		kb := kbMap[check]
		key := fmt.Sprintf("%s|%s|%d|%s", check, ip, port, proto)
		v.Findings[key] = &VFinding{Key: key, Check: check, IP: ip, Port: port, Proto: proto, Sev: kb.Sev, Evidence: ev, First: now, Last: now, Status: "open"}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	n := 0
	for _, d := range devs {
		n++
		switch {
		case d.Type == "Yazıcı":
			add(d.IP, "NY-FTP-CLEAR", 21, "tcp", "220 FTP server ready")
			if n%2 == 0 {
				add(d.IP, "NY-FTP-ANON", 21, "tcp", "anonymous kullanıcısı kabul edildi: 230 Login successful")
			}
			add(d.IP, "NY-SNMP-PUBLIC", 161, "udp", "sysDescr: HP ETHERNET MULTI-ENVIRONMENT")
			add(d.IP, "NY-HTTP-BASIC", 80, "tcp", "WWW-Authenticate: Basic realm=\"Printer\"")
		case d.Type == "Windows bilgisayar" && n%3 == 0:
			add(d.IP, "NY-SMB-SIGN", 445, "tcp", "imzalama zorunlu değil (güvenlik modu 0x01, lehçe 0x0311)")
			add(d.IP, "NY-RDP-NONLA", 3389, "tcp", "TLS seçildi, NLA (CredSSP) zorunlu değil")
		case d.Type == "Sunucu" && n%2 == 0:
			add(d.IP, "NY-SMB1", 445, "tcp", "SMB 1.0 (NT LM 0.12) lehçesi kabul edildi")
			add(d.IP, "NY-TLS-OLD", 443, "tcp", "TLS 1.0, TLS 1.1 kabul ediliyor")
			add(d.IP, "NY-CERT-SELF", 443, "tcp", "CN=srv-"+strconv.Itoa(n))
		case d.Type == "Kamera":
			add(d.IP, "NY-TELNET", 23, "tcp", "Telnet bağlantısı kabul edildi.")
			add(d.IP, "NY-CERT-EXPIRED", 443, "tcp", "bitiş: 2024-03-02 · CN=IPCAM")
		case d.Type == "Linux/Unix" && n%4 == 0:
			add(d.IP, "NY-SSH-REGRESSHION", 22, "tcp", "SSH-2.0-OpenSSH_9.2p1 Debian-2 (sürüm bannerına dayalı)")
			add(d.IP, "NY-REDIS-NOAUTH", 6379, "tcp", "PING komutuna parolasız +PONG yanıtı")
		case d.Type == "Web arayüzlü cihaz":
			add(d.IP, "NY-HTTP-HEADERS", 80, "tcp", "Eksik: X-Content-Type-Options, Content-Security-Policy")
			add(d.IP, "NY-HTTP-VERSION", 80, "tcp", "Server: lighttpd/1.4.35")
		}
	}
	v.Scans = []VScanRec{{ID: "demo", Started: now, Finished: now, By: "admin", Target: "Tüm envanter", Profile: "Kapsamlı", Hosts: len(devs), New: 12, Crit: 3, High: 9}}
	v.dirty = false
}

func (v *VulnStore) alertMin() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.Cfg.AlertMin
}

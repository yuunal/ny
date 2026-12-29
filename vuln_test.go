package main

import (
	"agenv/internal/proto"
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func listen(t *testing.T, h func(c net.Conn)) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); h(c) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func newVApp(t *testing.T) *App {
	return &App{vu: NewVulnStore(t.TempDir()), ss: NewSessStore(t.TempDir())}
}

func hasCheck(h []vhit, id string, port int) bool {
	for _, x := range h {
		if x.Check == id && (port == 0 || x.Port == port) {
			return true
		}
	}
	return false
}

func TestVulnProbes(t *testing.T) {
	ftp := listen(t, func(c net.Conn) {
		c.Write([]byte("220 (vsFTPd 2.3.4)\r\n"))
		r := bufio.NewReader(c)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(l, "USER"):
				c.Write([]byte("331 Please specify the password.\r\n"))
			case strings.HasPrefix(l, "PASS"):
				c.Write([]byte("230 Login successful.\r\n"))
			default:
				return
			}
		}
	})
	redisPort := 0
	if l, err := net.Listen("tcp", "127.0.0.1:6379"); err == nil {
		defer l.Close()
		redisPort = 6379
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					b := make([]byte, 64)
					c.Read(b)
					c.Write([]byte("+PONG\r\n"))
				}()
			}
		}()
	}
	ssh := listen(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-OpenSSH_9.2p1 Debian\r\n"))
		time.Sleep(200 * time.Millisecond)
	})
	vnc := listen(t, func(c net.Conn) {
		c.Write([]byte("RFB 003.008\n"))
		b := make([]byte, 16)
		c.Read(b)
		c.Write([]byte{1, 1})
	})
	telnet := listen(t, func(c net.Conn) { c.Write([]byte{0xff, 0xfd, 0x18}); time.Sleep(200 * time.Millisecond) })
	mux := http.NewServeMux()
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ref: refs/heads/main\n")) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "Apache/2.2.15 (CentOS)")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><title>Index of /</title></html>"))
	})
	hs := httptest.NewServer(mux)
	defer hs.Close()
	httpPort := hs.Listener.Addr().(*net.TCPAddr).Port
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()
	tlsPort := ts.Listener.Addr().(*net.TCPAddr).Port

	a := newVApp(t)
	ports := []int{ftp, ssh, vnc, telnet, httpPort, tlsPort}
	if redisPort != 0 {
		ports = append(ports, redisPort)
	}
	hits, open := a.scanHostVuln(context.Background(), "127.0.0.1", ports, VOpts{WebPaths: true}, time.Second, 8)
	if len(open) != len(ports) {
		t.Fatalf("açık port sayısı %d != %d", len(open), len(ports))
	}
	for _, c := range []struct {
		id   string
		port int
	}{{"NY-FTP-CLEAR", ftp}, {"NY-FTP-ANON", ftp}, {"NY-FTP-VSFTPD234", ftp}, {"NY-SSH-REGRESSHION", ssh}, {"NY-VNC-NOAUTH", vnc}, {"NY-TELNET", telnet}, {"NY-HTTP-EOL", httpPort}, {"NY-HTTP-LISTING", httpPort}, {"NY-WEB-GIT", httpPort}, {"NY-CERT-SELF", tlsPort}} {
		if !hasCheck(hits, c.id, c.port) {
			t.Errorf("bulgu yok: %s port %d; hits=%v", c.id, c.port, hits)
		}
	}
	if redisPort != 0 && !hasCheck(hits, "NY-REDIS-NOAUTH", 6379) {
		t.Errorf("redis bulgusu yok: %v", hits)
	}
	for _, h := range hits {
		if kbMap[h.Check] == nil {
			t.Errorf("KB'de yok: %s", h.Check)
		}
	}
}

func TestVulnLifecycleAndAlerts(t *testing.T) {
	a := newVApp(t)
	v := a.vu
	hits := []vhit{{"NY-TELNET", 23, "tcp", "x"}, {"NY-HTTP-HEADERS", 80, "tcp", "y"}}
	n, hi, _ := v.ingest("10.0.0.5", hits, []int{23, 80}, false)
	if n != 0 && hi != 1 {
		t.Fatalf("n=%d hi=%d", n, hi)
	}
	if len(v.Findings) != 2 {
		t.Fatal("2 bulgu bekleniyor")
	}
	// telnet kapandı -> çözüldü
	v.ingest("10.0.0.5", hits[1:], []int{23, 80}, false)
	if f := v.Findings["NY-TELNET|10.0.0.5|23|tcp"]; f.Status != "resolved" {
		t.Fatal("telnet çözülmüş olmalı", f.Status)
	}
	// taranmayan port çözülmez
	v.ingest("10.0.0.5", nil, []int{443}, false)
	if f := v.Findings["NY-HTTP-HEADERS|10.0.0.5|80|tcp"]; f.Status != "open" {
		t.Fatal("taranmayan port bulgusu açık kalmalı")
	}
	// yeniden çıkınca açılır, kabul edilince korunur
	v.ingest("10.0.0.5", hits[:1], []int{23}, false)
	k := "NY-TELNET|10.0.0.5|23|tcp"
	if v.Findings[k].Status != "open" {
		t.Fatal("yeniden açılmalı")
	}
	v.Findings[k].Status = "accepted"
	v.ingest("10.0.0.5", hits[:1], []int{23}, false)
	if v.Findings[k].Status != "accepted" {
		t.Fatal("kabul korunmalı")
	}
}

func TestVulnTargetsValidation(t *testing.T) {
	a := newVApp(t)
	for _, r := range []VReq{
		{Mode: "custom", Custom: "8.8.8.8"},
		{Mode: "custom", Custom: "10.0.0.0/8"},
		{Mode: "subnets", Subnets: []string{"1.2.3.0/24"}},
		{Mode: "devices"},
		{Mode: "x"},
	} {
		if _, _, err := a.vulnTargets(r); err == nil {
			t.Errorf("hata bekleniyordu: %+v", r)
		}
	}
	tg, _, err := a.vulnTargets(VReq{Mode: "custom", Custom: "192.168.1.0/30, 192.168.2.5"})
	if err != nil || len(tg) != 3 {
		t.Fatalf("%v %d", err, len(tg))
	}
}

func TestVulnRDPAndSMB(t *testing.T) {
	// RDP: istenen protokolü TLS (1) olarak seçen sahte sunucu
	rdp := listen(t, func(c net.Conn) {
		b := make([]byte, 64)
		n, _ := c.Read(b)
		if n < 19 {
			return
		}
		sel := byte(0)
		if b[15] != 0 {
			sel = 1
		}
		c.Write([]byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, sel, 0, 0, 0})
	})
	p := &probe{ip: "127.0.0.1", to: time.Second, handled: map[int]bool{}}
	p.rdp(rdp)
	if !hasCheck(p.hits, "NY-RDP-NONLA", rdp) {
		t.Errorf("NLA bulgusu yok: %v", p.hits)
	}
	// SMB2: imzalama zorunlu değil
	smb := listen(t, func(c net.Conn) {
		b := make([]byte, 256)
		n, _ := c.Read(b)
		if n > 8 && b[4] == 0xfe {
			r := make([]byte, 4+64+65)
			copy(r[4:], []byte{0xfe, 'S', 'M', 'B'})
			r[3] = byte(len(r) - 4)
			r[4+64+2] = 1 // güvenlik modu: imza etkin, zorunlu değil
			r[4+64+4], r[4+64+5] = 0x10, 0x02
			c.Write(r)
		}
	})
	p2 := &probe{ip: "127.0.0.1", to: time.Second, handled: map[int]bool{}}
	p2.smb(smb)
	if !hasCheck(p2.hits, "NY-SMB-SIGN", smb) {
		t.Errorf("SMB imza bulgusu yok: %v", p2.hits)
	}
}

func TestSvcRisksAndControls(t *testing.T) {
	r := &AgentRec{Inv: proto.Inventory{OS: "Microsoft Windows Server 2019"}, Svc: []proto.Svc{
		{N: "Spooler", S: "running", M: "auto", A: "LocalSystem", P: `C:\Windows\System32\spoolsv.exe`},
		{N: "TlntSvr", S: "stopped", M: "disabled"},
		{N: "Kotu", S: "running", M: "auto", A: "LocalSystem", P: `C:\Program Files\Kotu Yazilim\kotu.exe -k`},
		{N: "Temp", S: "running", M: "auto", A: "LocalSystem", P: `C:\Users\Public\x.exe`},
		{N: "Iyi", S: "running", M: "auto", A: "LocalSystem", P: `"C:\Program Files\Iyi Yazilim\iyi.exe" -k`},
		{N: "WinDefend", S: "running", M: "auto", A: "LocalSystem", P: `"C:\ProgramData\Microsoft\Windows Defender\Platform\1\MsMpEng.exe"`},
	}}
	got := map[string]int{}
	for _, x := range svcRisks(r) {
		got[x.Rule+"|"+x.Svc] = x.Sev
	}
	if got["S-SPOOLER|Spooler"] != sevHigh {
		t.Fatalf("sunucuda spooler yüksek olmalı: %v", got)
	}
	if _, ok := got["S-TELNET|TlntSvr"]; ok {
		t.Fatal("devre dışı hizmet risk üretmemeli")
	}
	if got["S-UNQUOTED|Kotu"] != sevHigh || got["S-WRITABLE|Temp"] != sevHigh {
		t.Fatalf("tırnaksız / yazılabilir yol bulunamadı: %v", got)
	}
	if _, ok := got["S-UNQUOTED|Iyi"]; ok {
		t.Fatal("tırnaklı yol yanlış işaretlendi")
	}
	if _, ok := got["S-WRITABLE|WinDefend"]; ok {
		t.Fatal("Defender ProgramData yolu yanlış işaretlendi")
	}
	r.Hard = &proto.HardInfo{F: map[string]string{"smb1": "True", "rdp_deny": "0", "rdp_nla": "1", "hotfix_last": "2020-01-01", "pw_minimumpasswordlength": "12", "bitlocker": "1"}}
	st := ctlStatus(r)
	if st["H-SMB1"] != cFail || st["H-RDPNLA"] != cOK || st["H-PATCH"] != cFail || st["H-PWLEN"] != cOK || st["H-BITLOCKER"] != cOK {
		t.Fatalf("beklenmeyen durum: %v", st)
	}
	if _, ok := st["H-GUEST"]; ok {
		t.Fatal("veri yokken bilinmiyor olmalı")
	}
	if s, _ := osSupport("Microsoft Windows 10 Pro"); s != cFail {
		t.Fatal("Windows 10 desteği bitti")
	}
	if s, _ := osSupport("Microsoft Windows 11 Pro"); s != cOK {
		t.Fatal("Windows 11 desteklenmeli")
	}
}

func TestSnapUpsertAndSchedValidate(t *testing.T) {
	if gradeOf(95) != "A" || gradeOf(70) != "C" || gradeOf(10) != "F" {
		t.Fatal("not hesabı yanlış")
	}
	if scoreOf([5]int{0, 1, 1, 1, 1}) != 40 {
		t.Fatal("ağırlıklar yanlış")
	}
}

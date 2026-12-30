package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"agenv/internal/proto"
)

var Version = "1.1.0"

type Config struct {
	Server string `json:"server"`
	Key    string `json:"key"`
	ID     string `json:"id"`
	Token  string `json:"token"`
	Pin    string `json:"pin"` // https için sunucu sertifikası parmak izi (ilk bağlantıda kaydedilir)
}

type State struct {
	Done       []string `json:"done"`
	SessCursor string   `json:"sess_cursor,omitempty"` // olay günlüğü okuma imleci (teslim edilen son zaman)
}

type Agent struct {
	dir    string
	cfg    Config
	mu     sync.Mutex
	state  State
	busy   map[string]bool
	res    []proto.Result
	hc     *http.Client
	wake   chan struct{}
	svcNow chan struct{} // hizmet listesini hemen yenile
	swHash string
	slowAt time.Time
	slow   proto.Inventory

	sessPend  []proto.SessEvent // sunucuya henüz iletilmemiş oturum olayları
	usb       *proto.USBInfo    // son okunan harici depolama durumu
	sec       *proto.SecInfo    // son okunan uç nokta güvenliği durumu
	svc       []proto.Svc       // son okunan hizmet listesi
	svcAt     string
	svcSend   bool // hizmet listesi sunucuya henüz iletilmedi
	hard      *proto.HardInfo
	hardSend  bool
	wifi      *proto.WifiInfo
	wifiSend  bool
	patch     *proto.PatchInfo
	patchSend bool
	backup    *proto.BackupInfo // son okunan yedekleme durumu sinyali
	sessNext  string            // bekleyenler iletilince imlece yazılacak zaman
	updating  bool              // kendini güncelleme sürüyor
	updTry    time.Time         // son güncelleme denemesi
	updErr    string            // son güncelleme hatası (check-in ile bildirilir)
	sessDays  int               // sunucudan: ilk okumada geriye kaç gün (0 bilinmiyor, <0 kapalı)
}

func NewAgent(dir string, cfg Config) *Agent {
	a := &Agent{dir: dir, cfg: cfg, busy: map[string]bool{}, wake: make(chan struct{}, 1), svcNow: make(chan struct{}, 1)}
	if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		json.Unmarshal(b, &a.state)
	}
	a.hc = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // sertifika zinciri yerine parmak izi sabitlenir
		VerifyConnection:   a.verifyPin,
	}}}
	return a
}

func (a *Agent) verifyPin(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("sertifika yok")
	}
	h := sha256.Sum256(cs.PeerCertificates[0].Raw)
	fp := hex.EncodeToString(h[:])
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.Pin == "" {
		a.cfg.Pin = fp
		return nil
	}
	if a.cfg.Pin != fp {
		return errors.New("sunucu sertifikası kayıtlı parmak iziyle eşleşmiyor")
	}
	return nil
}

func (a *Agent) saveConfig() {
	a.mu.Lock()
	b, _ := json.MarshalIndent(a.cfg, "", "  ")
	a.mu.Unlock()
	writeFile600(filepath.Join(a.dir, "agent.json"), b)
}

func writeFile600(p string, b []byte) {
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, p)
	}
}

func (a *Agent) markDone(id string) {
	a.mu.Lock()
	a.state.Done = append(a.state.Done, id)
	if len(a.state.Done) > 200 {
		a.state.Done = a.state.Done[len(a.state.Done)-200:]
	}
	b, _ := json.Marshal(a.state)
	a.mu.Unlock()
	writeFile600(filepath.Join(a.dir, "state.json"), b)
}

func (a *Agent) isDone(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy[id] {
		return true
	}
	for _, d := range a.state.Done {
		if d == id {
			return true
		}
	}
	return false
}

func (a *Agent) post(path string, in, out any) (int, error) {
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest("POST", strings.TrimRight(a.cfg.Server, "/")+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if a.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != 200 {
		return resp.StatusCode, fmt.Errorf("HTTP %d %s", resp.StatusCode, truncStr(string(body), 120))
	}
	if out != nil {
		return 200, json.Unmarshal(body, out)
	}
	return 200, nil
}

func truncStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (a *Agent) enroll() error {
	host, _ := os.Hostname()
	var r proto.EnrollResp
	if _, err := a.post("/agent/enroll", proto.EnrollReq{Key: a.cfg.Key, Hostname: host}, &r); err != nil {
		return err
	}
	a.mu.Lock()
	a.cfg.ID, a.cfg.Token = r.ID, r.Token
	a.mu.Unlock()
	a.saveConfig()
	return nil
}

func (a *Agent) inventory() proto.Inventory {
	if time.Since(a.slowAt) > 15*time.Minute || a.slow.Hostname == "" {
		a.slow, a.slowAt = collectInventory(), time.Now()
	}
	inv := a.slow
	inv.AgentVersion = Version
	inv.IP, inv.MAC = outboundAddr(a.cfg.Server)
	return inv
}

func outboundAddr(server string) (string, string) {
	host := "192.0.2.1"
	if u, err := url.Parse(server); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	c, err := net.Dial("udp", net.JoinHostPort(host, "9"))
	if err != nil {
		return "", ""
	}
	ip := c.LocalAddr().(*net.UDPAddr).IP
	c.Close()
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, ad := range addrs {
			if n, ok := ad.(*net.IPNet); ok && n.IP.Equal(ip) {
				return ip.String(), strings.ToLower(i.HardwareAddr.String())
			}
		}
	}
	return ip.String(), ""
}

func hashSW(sw []proto.SW) string {
	sort.Slice(sw, func(i, j int) bool { return sw[i].Key < sw[j].Key })
	b, _ := json.Marshal(sw)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

func (a *Agent) checkin(withSW bool) (*proto.CheckInResp, error) {
	a.mu.Lock()
	results := a.res
	a.res = nil
	a.mu.Unlock()
	in := proto.CheckIn{Inv: a.inventory(), SWHash: a.swHash, Results: results, CanUpdate: true}
	a.mu.Lock()
	in.UpdErr = a.updErr
	in.USB = a.usb
	in.Sec = a.sec
	svcSent, hardSent := a.svcSend, a.hardSend
	if svcSent {
		in.Svc, in.SvcAt = a.svc, a.svcAt
	}
	if hardSent {
		in.Hard = a.hard
	}
	wifiSent := a.wifiSend
	if wifiSent {
		in.Wifi = a.wifi
	}
	patchSent := a.patchSend
	if patchSent {
		in.Patch = a.patch
	}
	in.Backup = a.backup
	nSess := len(a.sessPend)
	if nSess > 3000 {
		nSess = 3000
	}
	in.Sess = append([]proto.SessEvent(nil), a.sessPend[:nSess]...)
	sessNext := a.sessNext
	a.mu.Unlock()
	if withSW || a.swHash == "" {
		sw := collectSoftware()
		a.swHash = hashSW(sw)
		in.SWHash, in.Software = a.swHash, sw
		if in.Software == nil {
			in.Software = []proto.SW{}
		}
	}
	var out proto.CheckInResp
	code, err := a.post("/agent/checkin", in, &out)
	if err != nil {
		a.mu.Lock()
		a.res = append(results, a.res...) // sonuçlar kaybolmasın
		a.mu.Unlock()
		if code == 401 {
			return nil, errUnauthorized
		}
		return nil, err
	}
	a.mu.Lock()
	if svcSent {
		a.svcSend = false
	}
	if hardSent {
		a.hardSend = false
	}
	if wifiSent {
		a.wifiSend = false
	}
	if patchSent {
		a.patchSend = false
	}
	a.sessDays = out.SessDays
	if nSess > 0 {
		a.sessPend = a.sessPend[nSess:]
	}
	save := len(a.sessPend) == 0 && sessNext != "" && a.state.SessCursor != sessNext
	if save {
		a.state.SessCursor = sessNext
	}
	b, _ := json.Marshal(a.state)
	a.mu.Unlock()
	if save {
		writeFile600(filepath.Join(a.dir, "state.json"), b)
	}
	return &out, nil
}

// sessLoop: olay günlüğünü seyrek ve artımlı okur (açılıştan 45 sn sonra, sonra 15 dakikada bir).
func (a *Agent) sessLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(45 * time.Second):
	}
	for ctx.Err() == nil {
		a.collectSessOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(15*time.Minute + time.Duration(rand.Intn(120))*time.Second):
		}
	}
}

// usbLoop: harici depolama durumunu 30 dakikada bir okur (açılıştan 90 sn sonra ilk okuma).
func (a *Agent) usbLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(90 * time.Second):
	}
	for ctx.Err() == nil {
		if u := collectUSB(ctx); u != nil {
			a.mu.Lock()
			a.usb = u
			a.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30*time.Minute + time.Duration(rand.Intn(180))*time.Second):
		}
	}
}

// secLoop: antivirüs / EDR durumunu saatte bir okur (açılıştan 2 dk sonra ilk okuma).
func (a *Agent) secLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Minute):
	}
	for ctx.Err() == nil {
		if s := collectSec(ctx); s != nil {
			a.mu.Lock()
			a.sec = s
			a.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour + time.Duration(rand.Intn(300))*time.Second):
		}
	}
}

// backupLoop: yedekleme durumu sinyalini 3 saatte bir okur (açılıştan 2.5 dk sonra ilk okuma).
// Bu, az değişen ve ucuz bir kontrol olduğundan sık okumaya gerek yoktur.
func (a *Agent) backupLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(150 * time.Second):
	}
	for ctx.Err() == nil {
		if b := collectBackup(ctx); b != nil {
			a.mu.Lock()
			a.backup = b
			a.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3*time.Hour + time.Duration(rand.Intn(600))*time.Second):
		}
	}
}

// svcLoop: hizmet listesini 30 dakikada bir, sertleştirme verisini 6 saatte bir okur (açılıştan 3 dk sonra ilk okuma).
func (a *Agent) svcLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Minute):
	}
	var lastHard time.Time
	for ctx.Err() == nil {
		a.refreshSvc(ctx)
		if time.Since(lastHard) > 6*time.Hour {
			if h := collectHard(ctx); h != nil {
				a.mu.Lock()
				a.hard, a.hardSend = h, true
				a.mu.Unlock()
			}
			if w := collectWifi(ctx); w != nil {
				a.mu.Lock()
				a.wifi, a.wifiSend = w, true
				a.mu.Unlock()
			}
			lastHard = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-a.svcNow:
			time.Sleep(2 * time.Second)
		case <-time.After(30*time.Minute + time.Duration(rand.Intn(180))*time.Second):
		}
	}
}

func (a *Agent) refreshSvc(ctx context.Context) {
	if l := collectSvc(ctx); l != nil {
		a.mu.Lock()
		a.svc, a.svcAt, a.svcSend = l, time.Now().UTC().Format(time.RFC3339), true
		a.mu.Unlock()
	}
}

func (a *Agent) collectSessOnce(ctx context.Context) {
	a.mu.Lock()
	days, next, cur, pend := a.sessDays, a.sessNext, a.state.SessCursor, len(a.sessPend)
	a.mu.Unlock()
	if days <= 0 || pend > 20000 { // sunucu henüz yanıtlamadı / toplama kapalı / iletim tıkalı
		return
	}
	since := time.Now().AddDate(0, 0, -days)
	for _, s := range []string{next, cur} {
		if s != "" {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				since = t
				break
			}
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	evs, resume, err := collectSess(cctx, since)
	if err != nil {
		logf("oturum olayları okunamadı: %v", err)
		return
	}
	a.mu.Lock()
	a.sessPend = append(a.sessPend, evs...)
	a.sessNext = resume.UTC().Format(time.RFC3339)
	a.mu.Unlock()
	if len(evs) > 0 {
		logf("oturum olayları: %d yeni kayıt", len(evs))
	}
}

var errUnauthorized = errors.New("yetkisiz")

// Run: ana döngü.
func (a *Agent) Run(ctx context.Context) {
	jobs := make(chan proto.Command, 64)
	cleanOld()
	go a.worker(ctx, jobs)
	go a.sessLoop(ctx)
	go a.usbLoop(ctx)
	go a.secLoop(ctx)
	go a.svcLoop(ctx)
	go a.backupLoop(ctx)
	needSW := false
	fails := 0
	for ctx.Err() == nil {
		interval := 60
		if a.cfg.Token == "" {
			if err := a.enroll(); err != nil {
				logf("kayıt başarısız: %v", err)
				fails++
				a.sleep(ctx, min(300, 15*(1+fails)))
				continue
			}
			logf("sunucuya kaydoldu: %s", a.cfg.ID)
		}
		resp, err := a.checkin(needSW)
		switch {
		case errors.Is(err, errUnauthorized):
			logf("belirteç reddedildi; yeniden kayıt olunacak")
			a.mu.Lock()
			a.cfg.Token = ""
			a.mu.Unlock()
			continue
		case err != nil:
			fails++
			logf("check-in başarısız: %v", err)
			interval = min(300, 30*fails)
		default:
			fails = 0
			a.maybeUpdate(ctx, resp.Update)
			needSW = resp.NeedSoftware
			if resp.IntervalSec >= 15 {
				interval = resp.IntervalSec
			}
			for _, c := range resp.Commands {
				if a.isDone(c.ID) {
					continue
				}
				a.mu.Lock()
				a.busy[c.ID] = true
				a.mu.Unlock()
				select {
				case jobs <- c:
				default:
					a.mu.Lock()
					delete(a.busy, c.ID)
					a.mu.Unlock()
				}
			}
			if needSW {
				continue // yazılım listesini hemen gönder
			}
		}
		a.sleep(ctx, interval)
	}
}

func (a *Agent) sleep(ctx context.Context, sec int) {
	d := time.Duration(sec)*time.Second + time.Duration(rand.Intn(5000))*time.Millisecond
	select {
	case <-ctx.Done():
	case <-a.wake:
	case <-time.After(d):
	}
}

func (a *Agent) worker(ctx context.Context, jobs chan proto.Command) {
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-jobs:
			out, err := a.exec(ctx, c)
			r := proto.Result{ID: c.ID, OK: err == nil, Output: truncStr(out, 50000)}
			if err != nil {
				r.Output = strings.TrimSpace(out + "\n" + err.Error())
			}
			a.markDone(c.ID)
			a.mu.Lock()
			delete(a.busy, c.ID)
			a.res = append(a.res, r)
			a.mu.Unlock()
			logf("komut %s (%s): ok=%v", c.ID, c.Type, r.OK)
			if c.Type == "install" || c.Type == "uninstall" {
				a.swHash = "" // liste yeniden gönderilsin
			}
			select {
			case a.wake <- struct{}{}:
			default:
			}
		}
	}
}

func (a *Agent) exec(ctx context.Context, c proto.Command) (string, error) {
	switch c.Type {
	case "refresh":
		a.slowAt = time.Time{}
		a.swHash = ""
		return "yenilendi", nil
	case "uninstall":
		return uninstallSoftware(ctx, c.Params["key"], c.Params["args"])
	case "install":
		return a.install(ctx, c.Params)
	case "scan":
		return tcpScan(ctx, c.Params["cidr"], c.Params["ports"])
	case "svc":
		out, err := controlSvc(ctx, c.Params["name"], c.Params["act"])
		select { // işlemden sonra listeyi hemen yenile
		case a.svcNow <- struct{}{}:
		default:
		}
		return out, err
	case "collect":
		select {
		case a.svcNow <- struct{}{}:
		default:
		}
		a.mu.Lock()
		a.hard = nil
		a.mu.Unlock()
		if h := collectHard(ctx); h != nil {
			a.mu.Lock()
			a.hard, a.hardSend = h, true
			a.mu.Unlock()
		}
		if w := collectWifi(ctx); w != nil {
			a.mu.Lock()
			a.wifi, a.wifiSend = w, true
			a.mu.Unlock()
		}
		if b := collectBackup(ctx); b != nil {
			a.mu.Lock()
			a.backup = b
			a.mu.Unlock()
		}
		return "hizmetler, güvenlik yapılandırması, kablosuz ve yedekleme durumu yeniden okunuyor", nil
	case "blockport", "unblockport":
		n, err := strconv.Atoi(c.Params["port"])
		if err != nil {
			return "", errors.New("geçersiz port")
		}
		return setPortBlock(ctx, n, c.Type == "blockport")
	case "patch_scan":
		info := scanPatches(ctx)
		a.mu.Lock()
		a.patch, a.patchSend = info, true
		a.mu.Unlock()
		select {
		case a.wake <- struct{}{}:
		default:
		}
		if info.Err != "" {
			return "", errors.New(info.Err)
		}
		return fmt.Sprintf("%d eksik güvenlik güncellemesi bulundu", len(info.Items)), nil
	case "patch_install":
		out, err := installPatches(ctx, c.Params["ids"])
		// Kurulumdan sonra listeyi tazelemek için yeniden tara.
		info := scanPatches(ctx)
		a.mu.Lock()
		a.patch, a.patchSend = info, true
		a.mu.Unlock()
		select {
		case a.wake <- struct{}{}:
		default:
		}
		return out, err
	case "av_update":
		out, err := updateAV(ctx)
		if s := collectSec(ctx); s != nil {
			a.mu.Lock()
			a.sec = s
			a.mu.Unlock()
		}
		select {
		case a.wake <- struct{}{}:
		default:
		}
		return out, err
	case "fw_enable":
		out, err := enableFirewall(ctx)
		if h := collectHard(ctx); h != nil {
			a.mu.Lock()
			a.hard, a.hardSend = h, true
			a.mu.Unlock()
		}
		select {
		case a.wake <- struct{}{}:
		default:
		}
		return out, err
	}
	return "", fmt.Errorf("bilinmeyen komut: %s", c.Type)
}

// install: dosyayı indirir, SHA-256'yı doğrular, ancak o zaman çalıştırır.
func (a *Agent) install(ctx context.Context, p map[string]string) (string, error) {
	want := strings.ToLower(p["sha256"])
	if len(want) != 64 {
		return "", errors.New("SHA-256 özeti zorunlu")
	}
	tmpDir := filepath.Join(a.dir, "tmp")
	os.MkdirAll(tmpDir, 0o700)
	ext := ".exe"
	if p["kind"] == "msi" {
		ext = ".msi"
	}
	dst := filepath.Join(tmpDir, "inst-"+strconv.FormatInt(time.Now().UnixNano(), 36)+ext)
	defer os.Remove(dst)
	var src io.ReadCloser
	u := p["url"]
	if strings.HasPrefix(u, `\\`) {
		f, err := os.Open(u)
		if err != nil {
			return "", fmt.Errorf("paylaşım açılamadı: %v", err)
		}
		src = f
	} else {
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		hc := &http.Client{Timeout: 30 * time.Minute}
		resp, err := hc.Do(req)
		if err != nil {
			return "", fmt.Errorf("indirilemedi: %v", err)
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return "", fmt.Errorf("indirme hatası: HTTP %d", resp.StatusCode)
		}
		src = resp.Body
	}
	defer src.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(src, 4<<30))
	f.Close()
	if err != nil {
		return "", fmt.Errorf("indirme kesildi: %v", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return "", fmt.Errorf("SHA-256 uyuşmuyor, kurulum yapılmadı (beklenen %s…, gelen %s…)", want[:12], got[:12])
	}
	out, err := runInstaller(ctx, dst, p["kind"], p["args"])
	return fmt.Sprintf("%d bayt indirildi, özet doğrulandı.\n%s", n, out), err
}

// tcpScan: ajanın bulunduğu ağdan TCP bağlantı taraması (en çok 1024 adres).
func tcpScan(ctx context.Context, cidr, portList string) (string, error) {
	_, nw, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", err
	}
	ones, bits := nw.Mask.Size()
	if bits != 32 || ones < 22 {
		return "", errors.New("ağ bloğu /22 veya daha dar olmalı")
	}
	var ports []int
	for _, f := range strings.FieldsFunc(portList, func(r rune) bool { return r == ',' || r == ' ' }) {
		p, err := strconv.Atoi(f)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("geçersiz port: %s", f)
		}
		ports = append(ports, p)
	}
	if len(ports) == 0 || len(ports) > 40 {
		return "", errors.New("1-40 port verin")
	}
	var ips []net.IP
	for ip := nw.IP.Mask(nw.Mask); nw.Contains(ip); ip = nextIP(ip) {
		ips = append(ips, append(net.IP{}, ip...))
	}
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	type hit struct {
		ip    string
		ports []int
	}
	var mu sync.Mutex
	var hits []hit
	sem := make(chan struct{}, 128)
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(ip net.IP) {
			defer func() { <-sem; wg.Done() }()
			var open []int
			for _, p := range ports {
				if ctx.Err() != nil {
					return
				}
				c, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(p)), 400*time.Millisecond)
				if err == nil {
					c.Close()
					open = append(open, p)
				}
			}
			if len(open) > 0 {
				mu.Lock()
				hits = append(hits, hit{ip.String(), open})
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool { return ipNum(hits[i].ip) < ipNum(hits[j].ip) })
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d adres tarandı, %d adreste açık port bulundu\n", cidr, len(ips), len(hits))
	for _, h := range hits {
		ps := make([]string, len(h.ports))
		for i, p := range h.ports {
			ps[i] = strconv.Itoa(p)
		}
		fmt.Fprintf(&b, "%s: %s\n", h.ip, strings.Join(ps, ","))
	}
	return b.String(), nil
}

func nextIP(ip net.IP) net.IP {
	n := append(net.IP{}, ip...)
	for i := len(n) - 1; i >= 0; i-- {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
	return n
}

func ipNum(s string) uint32 {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

type Config struct {
	Listen string `json:"listen"`
	HTTPS  bool   `json:"https"`
}

func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "NetworkYonetimi")
		}
	}
	return "data"
}

func loadConfig(dir, listen string) Config {
	c := Config{Listen: "0.0.0.0:8088"}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		json.Unmarshal(b, &c)
	} else {
		b, _ := json.MarshalIndent(c, "", "  ")
		os.WriteFile(filepath.Join(dir, "config.json"), b, 0o644)
	}
	if listen != "" {
		c.Listen = listen
	}
	return c
}

func selfSigned(dir string) (tls.Certificate, error) {
	cp, kp := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	if c, err := tls.LoadX509KeyPair(cp, kp); err == nil {
		return c, nil
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	host, _ := os.Hostname()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host, Organization: []string{"Ag Envanteri"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{host, "localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	if ip := outboundIP(); ip != "" {
		tpl.IPAddresses = append(tpl.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return tls.LoadX509KeyPair(cp, kp)
}

// run: sunucuyu başlatır, ctx iptal edilince kapanır.
func run(ctx context.Context, dir, listen string, demo bool) error {
	st, err := OpenStore(dir)
	if err != nil {
		return err
	}
	cfg := loadConfig(dir, listen)
	app := &App{st: st, tr: NewTraffic(dir), ag: NewAgentStore(dir), al: NewAlertStore(dir), ad: NewADStore(dir), vpn: &vpnCache{}, vu: NewVulnStore(dir), ss: NewSessStore(dir), as: NewAssetStore(dir), ph: NewPhishStore(dir), wk: NewWikiStore(dir), hd: NewHDStore(dir), ct: NewCertStore(), start: time.Now()}
	if demo {
		seedDemo(app)
		seedDemoVuln(app)
		seedDemoHistory(app)
		seedDemoSess(app)
		seedDemoAssets(app)
	}
	srv := &Server{app: app, cfg: cfg, fails: map[string][]time.Time{}, apiReqs: map[string][]time.Time{}, secure: cfg.HTTPS}
	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("%s dinlenemiyor (port başka bir uygulamada kullanılıyor olabilir): %v", cfg.Listen, err)
	}
	if cfg.HTTPS {
		cert, err := selfSigned(dir)
		if err != nil {
			return err
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	go app.adLoop(ctx.Done())
	if !demo {
		go app.vulnLoop(ctx.Done())
		go app.schedLoop(ctx.Done())
		go app.sessLoop(ctx.Done())
		go app.updateLoop(ctx.Done())
		go app.backupLoop(ctx.Done())
		go app.patchLoop(ctx.Done())
		go app.helpdeskLoop(ctx.Done())
		go app.certLoop(ctx.Done())
	} else {
		app.finalizeUpdate()
	}
	log.Printf("Network Yönetimi %s dinliyor: %s (https=%v, veri=%s)", Version, cfg.Listen, cfg.HTTPS, dir)
	if !demo {
		app.RestartTraffic()
	}
	go func() { // zamanlayıcı ve trafik kaydı
		tk := time.NewTicker(30 * time.Second)
		defer tk.Stop()
		first := time.After(20 * time.Second)
		for {
			select {
			case <-ctx.Done():
				return
			case <-first:
				if !demo && app.shouldScan(true) {
					app.StartScan()
				}
			case <-tk.C:
				app.tr.persist()
				app.ag.persist()
				if time.Since(app.al.evalAt) > time.Minute {
					app.evalAlerts()
				}
				app.al.persist()
				app.digestTick()
				if !demo && app.shouldScan(false) {
					app.StartScan()
				}
			}
		}
	}()
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		return err
	}
	sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hs.Shutdown(sh)
	app.tr.persist()
	app.ag.persist()
	app.al.persist()
	st.Save()
	return nil
}

func (a *App) shouldScan(startup bool) bool {
	c := a.settings()
	if len(c.Firewalls) == 0 && len(c.Networks) == 0 {
		return false
	}
	a.st.mu.RLock()
	last := a.st.D.Meta.LastScan
	a.st.mu.RUnlock()
	if last == "" {
		return true
	}
	if startup || !c.Schedule.Enabled || c.Schedule.ScanMinutes <= 0 {
		return false
	}
	t, err := time.ParseInLocation("2006-01-02T15:04:05", last, time.Local)
	return err != nil || time.Since(t) >= time.Duration(c.Schedule.ScanMinutes)*time.Minute
}

func setupLog(dir string) {
	p := filepath.Join(dir, "agenv.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 5<<20 {
		os.Remove(p + ".1")
		os.Rename(p, p+".1")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
}

func main() {
	dir := flag.String("data", defaultDataDir(), "veri klasörü")
	listen := flag.String("listen", "", "dinleme adresi (örn. 0.0.0.0:8088)")
	demo := flag.Bool("demo", false, "demo verisiyle çalış (yalnızca deneme için)")
	ver := flag.Bool("version", false, "sürümü yaz")
	flag.Parse()
	if *ver {
		fmt.Println(Version)
		return
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "veri klasörü oluşturulamadı:", err)
		os.Exit(1)
	}
	if runAsService(*dir, *listen, *demo) {
		return
	}
	log.SetFlags(log.LstdFlags)
	ctx, stop := notifyContext()
	defer stop()
	if err := run(ctx, *dir, *listen, *demo); err != nil {
		log.Println("HATA:", err)
		fmt.Fprintln(os.Stderr, "HATA:", err)
		os.Exit(1)
	}
}

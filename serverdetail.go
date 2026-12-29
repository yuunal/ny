package main

import (
	"archive/zip"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ---------- üstteki sunucu rozetine tıklayınca açılan detay paneli ----------

const backupRetain = 14 // kaç günlük otomatik yedek saklanır

// backupToFile: store/traffic/agents/alerts/vuln/sessions/assets/secret/config dosyalarını
// data klasörü altındaki backups/ içine zip olarak yazar ve eskileri budar.
// GET /api/backup (features.go) ile aynı içerikleri üretir, yalnızca diske yazar.
func (a *App) backupToFile() error {
	dir := a.st.dir
	bdir := filepath.Join(dir, "backups")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		return err
	}
	a.st.mu.Lock()
	a.tr.persist()
	a.ag.persist()
	a.al.persist()
	dst := filepath.Join(bdir, "yedek-"+time.Now().Format("2006-01-02-1504")+".zip")
	f, err := os.Create(dst)
	if err != nil {
		a.st.mu.Unlock()
		return err
	}
	zw := zip.NewWriter(f)
	for _, name := range []string{"store.json", "traffic.json", "agents.json", "alerts.json", "vuln.json", "sessions.json", "assets.json", "secret.key", "config.json"} {
		sf, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		fw, err := zw.Create(name)
		if err == nil {
			io.Copy(fw, sf)
		}
		sf.Close()
	}
	zw.Close()
	f.Close()
	a.st.mu.Unlock()
	pruneBackups(bdir, backupRetain)
	return nil
}

func pruneBackups(bdir string, keep int) {
	es, err := os.ReadDir(bdir)
	if err != nil {
		return
	}
	names := make([]string, 0, len(es))
	for _, e := range es {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // dosya adları tarih-saat ile başladığından sözlük sırası = zaman sırası
	for len(names) > keep {
		os.Remove(filepath.Join(bdir, names[0]))
		names = names[1:]
	}
}

type backupInfo struct {
	Count int    `json:"count"`
	Bytes int64  `json:"bytes"`
	Last  string `json:"last,omitempty"`
}

func backupStats(dir string) backupInfo {
	es, err := os.ReadDir(filepath.Join(dir, "backups"))
	if err != nil {
		return backupInfo{}
	}
	var bi backupInfo
	var lastMod time.Time
	for _, e := range es {
		if e.IsDir() {
			continue
		}
		bi.Count++
		if info, err := e.Info(); err == nil {
			bi.Bytes += info.Size()
			if info.ModTime().After(lastMod) {
				lastMod = info.ModTime()
			}
		}
	}
	if !lastMod.IsZero() {
		bi.Last = lastMod.Format("2006-01-02T15:04:05")
	}
	return bi
}

// backupLoop: açılıştan kısa süre sonra ve ardından her gün bir kez otomatik yedek alır.
func (a *App) backupLoop(stop <-chan struct{}) {
	first := time.NewTimer(90 * time.Second)
	tk := time.NewTicker(24 * time.Hour)
	defer first.Stop()
	defer tk.Stop()
	for {
		select {
		case <-stop:
			return
		case <-first.C:
			a.backupToFile()
		case <-tk.C:
			a.backupToFile()
		}
	}
}

type certInfo struct {
	Kind     string `json:"kind"` // "self" | "yok" (http)
	DaysLeft int    `json:"days_left,omitempty"`
}

func readCertInfo(dir string, https bool) certInfo {
	if !https {
		return certInfo{Kind: "yok"}
	}
	b, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		return certInfo{Kind: "yok"}
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return certInfo{Kind: "yok"}
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return certInfo{Kind: "yok"}
	}
	days := int(time.Until(c.NotAfter).Hours() / 24)
	return certInfo{Kind: "self", DaysLeft: days}
}

func (s *Server) serverDetail(w http.ResponseWriter, r *http.Request, _ *User) {
	a := s.app
	dir := a.st.dir
	a.st.mu.RLock()
	nusers := len(a.st.D.Users)
	a.st.mu.RUnlock()
	size := int64(0)
	if fi, err := os.Stat(filepath.Join(dir, "store.json")); err == nil {
		size = fi.Size()
	}
	a.ag.mu.Lock()
	agTotal, agOn := 0, 0
	for _, x := range a.ag.Agents {
		agTotal++
		if a.agentOnline(x) {
			agOn++
		}
	}
	a.ag.mu.Unlock()
	inS, outS := a.tr.inOutSeries(30)
	recent1h := 0
	cutoff := time.Now().Add(-time.Hour).Format("2006-01-02T15:04:05")
	a.ag.mu.Lock()
	for i := len(a.ag.Audit) - 1; i >= 0 && a.ag.Audit[i].Time >= cutoff; i-- {
		recent1h++
	}
	a.ag.mu.Unlock()
	jsonOut(w, 200, map[string]any{
		"ip": outboundIP(), "version": Version, "uptime_sec": int(time.Since(a.start).Seconds()),
		"sys": sysStat(dir), "net_in": inS, "net_out": outS,
		"agents_online": agOn, "agents_total": agTotal,
		"store_bytes": size, "users": nusers,
		"backups": backupStats(dir), "cert": readCertInfo(dir, s.secure),
		"license": a.licenseStatus(), "recent_events_1h": recent1h,
	})
}

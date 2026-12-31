package main

import (
	"net/http"
	"regexp"
	"time"

	"agenv/internal/proto"
)

// patchLoop: açılıştan bir süre sonra ve ardından her gün bir kez, çevrimiçi ajanlara
// otomatik "patch_scan" komutu kuyruklar — böylece Yama Yönetimi ekranı elle "Şimdi tara"
// denmeden de güncel kalır. Kurulum (patch_install) HER ZAMAN yönetici tarafından ekrandan
// elle tetiklenir; bu döngü asla yama kurmaz.
func (a *App) patchLoop(stop <-chan struct{}) {
	first := time.NewTimer(5 * time.Minute)
	tk := time.NewTicker(24 * time.Hour)
	defer first.Stop()
	defer tk.Stop()
	for {
		select {
		case <-stop:
			return
		case <-first.C:
			a.queuePatchScanAll()
		case <-tk.C:
			a.queuePatchScanAll()
		}
	}
}

func (a *App) queuePatchScanAll() {
	ag := a.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	for id, rec := range ag.Agents {
		if !a.agentOnline(rec) {
			continue
		}
		ag.Cmds = append(ag.Cmds, &CmdRec{
			ID: randHex(8), AgentID: id, Host: rec.Inv.Hostname, Type: "patch_scan",
			Params: map[string]string{}, Status: "pending", By: "zamanlayıcı", Created: nowISO(), Updated: nowISO(),
		})
	}
	ag.dirty = true
}

var hhmmRe = regexp.MustCompile(`^([01]\d|2[0-3]):([0-5]\d)$`)

// patchInstallHeld: bakım penceresi açıksa ve şu an pencere dışındaysa true döner —
// bu durumda zaten yönetici tarafından onaylanmış bir "patch_install" komutu, pencere
// açılana kadar ajana GÖNDERİLMEZ (durumu "pending" kalır, otomatik yeniden denenir).
// Pencere kapalıysa (varsayılan) asla bekletmez.
func (a *App) patchInstallHeld() bool {
	c := a.settings().Patch
	if !c.WindowEnabled || !hhmmRe.MatchString(c.WindowStart) || !hhmmRe.MatchString(c.WindowEnd) {
		return false
	}
	now := time.Now().Format("15:04")
	if c.WindowStart <= c.WindowEnd {
		return !(now >= c.WindowStart && now < c.WindowEnd)
	}
	// gece yarısını geçen pencere (ör. 22:00-06:00)
	return !(now >= c.WindowStart || now < c.WindowEnd)
}

func (s *Server) patchWindowGet(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, s.app.settings().Patch)
}

func (s *Server) patchWindowPut(w http.ResponseWriter, r *http.Request, u *User) {
	var b PatchCfg
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if b.WindowEnabled && (!hhmmRe.MatchString(b.WindowStart) || !hhmmRe.MatchString(b.WindowEnd)) {
		errOut(w, 400, "saat SS:DD biçiminde olmalı (ör. 02:00)")
		return
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Patch = b
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "yama bakım penceresi güncellendi", map[bool]string{true: "açık", false: "kapalı"}[b.WindowEnabled]+" "+b.WindowStart+"-"+b.WindowEnd)
	jsonOut(w, 200, map[string]any{"ok": true})
}

type patchAgentOut struct {
	ID          string            `json:"id"`
	Host        string            `json:"host"`
	Online      bool              `json:"online"`
	OS          string            `json:"os"`
	OSVersion   string            `json:"os_version"`
	At          string            `json:"at,omitempty"`
	Err         string            `json:"err,omitempty"`
	Items       []proto.PatchItem `json:"items"`
	Critical    int               `json:"critical"`
	InstallStat string            `json:"install_status,omitempty"` // pending | sent | done | failed | timeout
	InstallAt   string            `json:"install_at,omitempty"`
	InstallHeld bool              `json:"install_held,omitempty"` // "pending" ama bakım penceresi dışında bekliyor
}

// son "patch_install" komutunun durumunu bilgisayar başına döner.
func lastInstallByAgent(cmds []*CmdRec) map[string]*CmdRec {
	return lastCmdByAgent(cmds, "patch_install")
}

// patchesList: GET /api/patches — her bilgisayarın son yama taraması + özet sayılar.
func (s *Server) patchesList(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	lastInstall := lastInstallByAgent(ag.Cmds)
	held := s.app.patchInstallHeld()
	out := []patchAgentOut{}
	totalMissing, totalCritical, scanned := 0, 0, 0
	for id, rec := range ag.Agents {
		po := patchAgentOut{ID: id, Host: rec.Inv.Hostname, Online: s.app.agentOnline(rec), OS: rec.Inv.OS, OSVersion: rec.Inv.OSVersion}
		if c, ok := lastInstall[id]; ok {
			po.InstallStat, po.InstallAt = c.Status, c.Created
			po.InstallHeld = held && c.Status == "pending"
		}
		if rec.Patch != nil {
			po.At, po.Err, po.Items = rec.Patch.At, rec.Patch.Err, rec.Patch.Items
			if po.Items == nil {
				po.Items = []proto.PatchItem{}
			}
			scanned++
			for _, it := range po.Items {
				totalMissing++
				if it.Severity == "Critical" || it.Severity == "Important" {
					po.Critical++
					totalCritical++
				}
			}
		} else {
			po.Items = []proto.PatchItem{}
		}
		out = append(out, po)
	}
	jsonOut(w, 200, map[string]any{
		"agents": out, "total_missing": totalMissing, "total_critical": totalCritical,
		"scanned": scanned, "total_agents": len(ag.Agents),
	})
}

// patchesNetwork: GET /api/patches/network — yapılandırılmış Palo Alto güvenlik duvarlarının
// mevcut PAN-OS sürümünü canlı sorgular (yalnızca bilgi amaçlı; kurulum/push yapılmaz,
// çünkü bu cihazlarda ajan çalışmaz). "show system info" salt okunur bir komuttur.
func (s *Server) patchesNetwork(w http.ResponseWriter, r *http.Request, _ *User) {
	type row struct {
		Name     string `json:"name"`
		Host     string `json:"host"`
		OK       bool   `json:"ok"`
		Hostname string `json:"hostname,omitempty"`
		Model    string `json:"model,omitempty"`
		Version  string `json:"version,omitempty"`
		Err      string `json:"err,omitempty"`
	}
	s.app.st.mu.RLock()
	fws := append([]FW(nil), s.app.st.D.Settings.Firewalls...)
	s.app.st.mu.RUnlock()
	out := make([]row, 0, len(fws))
	for _, fw := range fws {
		rw := row{Name: fw.Name, Host: fw.Host}
		key := s.app.st.SecretGet("fw:" + fw.ID)
		if key == "" {
			rw.Err = "API anahtarı yok"
			out = append(out, rw)
			continue
		}
		pan := NewPAN(fw, key)
		root, err := pan.Op("<show><system><info></info></system></show>")
		if err != nil {
			rw.Err = truncate(err.Error(), 150)
			out = append(out, rw)
			continue
		}
		info := map[string]string{}
		if e := root.find("system"); e != nil {
			info = e.fields()
		}
		rw.OK = true
		rw.Hostname, rw.Model, rw.Version = info["hostname"], info["model"], info["sw-version"]
		out = append(out, rw)
	}
	jsonOut(w, 200, map[string]any{"devices": out})
}

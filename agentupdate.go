package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sync"

	"agenv/internal/proto"
)

var (
	agentSumOnce sync.Once
	agentSum     string
)

// agentSHA: pakete gömülü ajan dosyasının SHA-256 özeti (yoksa boş).
func agentSHA() string {
	agentSumOnce.Do(func() {
		if b, err := agentFS.ReadFile("agentbin/NetworkYonetimiAjan.exe"); err == nil && len(b) > 1<<20 {
			h := sha256.Sum256(b)
			agentSum = hex.EncodeToString(h[:])
		}
	})
	return agentSum
}

// updateOffer: ag.mu kilitli çağrılır. https bağlantıda (parmak izi sabitli) varsayılan olarak güncellenir;
// http'de yalnızca yönetici "always" seçtiyse.
func (a *AgentStore) updateOffer(agentVer string, https bool) *proto.UpdateOffer {
	mode := a.UpdateMode
	if mode == "" {
		mode = "https"
	}
	sum := agentSHA()
	if mode == "off" || sum == "" || !verNewer(Version, agentVer) {
		return nil
	}
	if !https && mode != "always" {
		return nil
	}
	return &proto.UpdateOffer{Version: Version, SHA256: sum, AllowHTTP: !https}
}

func (s *Server) agentUpdateGet(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	mode := ag.UpdateMode
	if mode == "" {
		mode = "https"
	}
	counts := map[string]int{}
	failed := 0
	for _, x := range ag.Agents {
		counts[x.Inv.AgentVersion]++
		if x.UpdErr != "" {
			failed++
		}
	}
	jsonOut(w, 200, map[string]any{"version": Version, "sha256": agentSHA(), "mode": mode, "https": r.TLS != nil, "counts": counts, "failed": failed})
}

func (s *Server) agentUpdatePut(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		Mode string `json:"mode"`
	}
	if readJSON(r, &b) != nil || (b.Mode != "off" && b.Mode != "https" && b.Mode != "always") {
		errOut(w, 400, "geçersiz mod")
		return
	}
	ag := s.app.ag
	ag.mu.Lock()
	ag.UpdateMode, ag.dirty = b.Mode, true
	ag.mu.Unlock()
	s.audit(u.Name, "ajan güncelleme modu", b.Mode)
	jsonOut(w, 200, map[string]any{"ok": true})
}

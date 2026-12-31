package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
)

// ---- riskli işlemler için ikinci onay (four-eyes) ----
// Açıkken, seçili işlem türleri hemen uygulanmaz: isteği oluşturan yönetici bir "bekleyen
// işlem" kaydı oluşturur, BAŞKA bir yönetici onaylayınca işlem orijinal işleyiciye (handler)
// aynı istekmiş gibi yeniden geçirilir (replay) ve o zaman uygulanır. Bu, mevcut işleyicilerin
// iş mantığını değiştirmeden (doğrulama/iş kuralları tek bir yerde kalır) işin önüne bir onay
// adımı ekler: ilgili işleyicinin başında fourEyesGate çağrılır; "X-Four-Eyes-Replay" başlığı
// taşıyan yeniden oynatma çağrısında kapı atlanır.

// fourEyesGate: bu işlem türü için ikinci onay açıksa, isteği bekleyen işlemler kuyruğuna
// ekler, kullanıcıya "onay bekliyor" yanıtını yazar ve true döner — çağıran fonksiyon bu
// durumda HİÇBİR değişiklik yapmadan hemen dönmelidir. Kapalıysa veya bu bir onaylı yeniden
// oynatma çağrısıysa false döner ve çağıran normal şekilde devam eder.
func (s *Server) fourEyesGate(w http.ResponseWriter, r *http.Request, u *User, kind, summary string, body any) bool {
	if r.Header.Get("X-Four-Eyes-Replay") != "" {
		return false
	}
	fe := s.app.settings().FourEyes
	on := false
	switch kind {
	case "user_delete":
		on = fe.UserDelete
	case "patch_bulk":
		on = fe.PatchBulk
	case "fw_rules":
		on = fe.FWRules
	}
	if !on {
		return false
	}
	pj, err := json.Marshal(body)
	if err != nil {
		errOut(w, 400, "geçersiz istek")
		return true
	}
	st := s.app.st
	st.mu.Lock()
	id := randHex(8)
	st.D.PendingOps = append(st.D.PendingOps, &PendingOp{ID: id, Kind: kind, Summary: truncate(summary, 200), Payload: pj, By: u.Name, Created: nowISO(), Status: "bekliyor"})
	if n := len(st.D.PendingOps); n > 500 {
		st.D.PendingOps = st.D.PendingOps[n-500:]
	}
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "ikinci onay bekleyen işlem oluşturuldu", summary)
	jsonOut(w, 202, map[string]any{"ok": true, "pending": true, "id": id, "msg": "Bu işlem, başka bir yöneticinin onayını bekliyor."})
	return true
}

func (s *Server) fourEyesSettingsGet(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, s.app.settings().FourEyes)
}

func (s *Server) fourEyesSettingsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in FourEyesCfg
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.FourEyes = in
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "ikinci onay ayarları güncellendi", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) pendingOpsList(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.st
	st.mu.RLock()
	out := make([]*PendingOp, len(st.D.PendingOps))
	copy(out, st.D.PendingOps)
	st.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	jsonOut(w, 200, out)
}

// fourEyesDecide: bekleyen bir işlemi onaylar (ve uygular) veya reddeder. İşlemi isteyen
// kişi kendi işlemini onaylayamaz.
func (s *Server) fourEyesDecide(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		ID      string
		Approve bool
		Note    string
	}
	if readJSON(r, &in) != nil || in.ID == "" {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.st
	st.mu.Lock()
	var op *PendingOp
	for _, p := range st.D.PendingOps {
		if p.ID == in.ID {
			op = p
			break
		}
	}
	if op == nil || op.Status != "bekliyor" {
		st.mu.Unlock()
		errOut(w, 404, "bekleyen işlem yok")
		return
	}
	if op.By == u.Name {
		st.mu.Unlock()
		errOut(w, 403, "işlemi isteyen kişi kendi işlemini onaylayamaz")
		return
	}
	note := truncate(in.Note, 200)
	if !in.Approve {
		op.Status, op.DecidedBy, op.DecidedAt, op.Note = "reddedildi", u.Name, nowISO(), note
		st.saveLocked()
		st.mu.Unlock()
		s.audit(u.Name, "ikinci onay reddedildi", op.Summary)
		jsonOut(w, 200, map[string]any{"ok": true})
		return
	}
	op.Status, op.DecidedBy, op.DecidedAt, op.Note = "uygulandi", u.Name, nowISO(), note
	payload := append([]byte{}, op.Payload...)
	kind, summary := op.Kind, op.Summary
	st.saveLocked()
	st.mu.Unlock()
	status, body := s.replayFourEyes(kind, payload, u)
	st.mu.Lock()
	for _, p := range st.D.PendingOps {
		if p.ID == in.ID {
			if status >= 300 {
				p.Result = fmt.Sprintf("hata (%d): %s", status, body)
			} else {
				p.Result = "uygulandı"
			}
			break
		}
	}
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "ikinci onay verildi, işlem uygulandı", summary)
	if status >= 300 {
		errOut(w, status, "Onaylandı ama uygulanırken hata oluştu: "+body)
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true})
}

// replayFourEyes: onaylanan bir bekleyen işlemi, orijinal işleyicisine (handler) "onaylı
// yeniden oynatma" olarak yeniden geçirir. Bu çağrı HTTP katmanının dışından, onaylayan
// yöneticinin kimliğiyle (u) doğrudan yapılır — ayrıca bir oturum/yetki denetimi gerekmez,
// çünkü onay uç noktasının kendisi zaten admin yetkisi gerektirir.
func (s *Server) replayFourEyes(kind string, payload []byte, u *User) (int, string) {
	var req *http.Request
	switch kind {
	case "user_delete":
		var b struct{ Name string }
		json.Unmarshal(payload, &b)
		req, _ = http.NewRequest("DELETE", "/api/users?name="+url.QueryEscape(b.Name), nil)
	case "patch_bulk":
		req, _ = http.NewRequest("POST", "/api/agents/command", bytes.NewReader(payload))
	case "fw_rules":
		req, _ = http.NewRequest("PUT", "/api/settings", bytes.NewReader(payload))
	default:
		return 400, "bilinmeyen işlem türü"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "ag")
	req.Header.Set("X-Four-Eyes-Replay", "1")
	rec := httptest.NewRecorder()
	switch kind {
	case "user_delete":
		s.userDelete(rec, req, u)
	case "patch_bulk":
		s.agentCommand(rec, req, u)
	case "fw_rules":
		s.settingsPut(rec, req, u)
	}
	return rec.Code, rec.Body.String()
}

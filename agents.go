package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"agenv/internal/proto"
)

type AgentRec struct {
	ID         string            `json:"id"`
	TokenHash  string            `json:"token_hash"`
	Inv        proto.Inventory   `json:"inv"`
	RemoteIP   string            `json:"remote_ip"`
	Software   []proto.SW        `json:"software"`
	SWHash     string            `json:"sw_hash"`
	SWUpdated  string            `json:"sw_updated"`
	FirstSeen  string            `json:"first_seen"`
	LastSeen   string            `json:"last_seen"`
	UpdErr     string            `json:"upd_err,omitempty"`
	USB        *proto.USBInfo    `json:"usb,omitempty"`
	USBMan     string            `json:"usb_man,omitempty"`      // elle işaretlenen durum: acik | salt-okunur | kapali
	USBManNote string            `json:"usb_man_note,omitempty"` // elle işaretin açıklaması
	Sec        *proto.SecInfo    `json:"sec,omitempty"`
	Svc        []proto.Svc       `json:"svc,omitempty"`
	SvcAt      string            `json:"svc_at,omitempty"`
	Hard       *proto.HardInfo   `json:"hard,omitempty"`
	Wifi       *proto.WifiInfo   `json:"wifi,omitempty"`
	Patch      *proto.PatchInfo  `json:"patch,omitempty"`
	Backup     *proto.BackupInfo `json:"backup,omitempty"`
	// yedekleme geri yükleme testi: yöneticinin elle işaretlediği, bk.Found'dan bağımsız bir kayıt
	// (ajan raporu her geldiğinde Backup tamamen değiştirilir, bu alanlar ondan etkilenmez).
	RestoreTestAt     string `json:"restore_test_at,omitempty"`     // son test tarihi (ISO)
	RestoreTestResult string `json:"restore_test_result,omitempty"` // basarili | basarisiz
	RestoreTestNote   string `json:"restore_test_note,omitempty"`   // yöneticinin notu
	RestoreTestBy     string `json:"restore_test_by,omitempty"`     // kaydı girmiş kullanıcı
}

type CmdRec struct {
	ID      string            `json:"id"`
	AgentID string            `json:"agent_id"`
	Host    string            `json:"host"`
	Type    string            `json:"type"`
	Params  map[string]string `json:"params"`
	Status  string            `json:"status"` // pending | sent | done | failed | timeout
	Output  string            `json:"output"`
	By      string            `json:"by"`
	Created string            `json:"created"`
	Sent    string            `json:"sent"`
	Updated string            `json:"updated"`
}

// lastCmdByAgent: belirli bir komut türünden bilgisayar başına en son gönderileni döner
// (Cmds ekleme sırasına göre kronolojik tutulduğu için dilimde en son rastlanan kayıttır).
func lastCmdByAgent(cmds []*CmdRec, typ string) map[string]*CmdRec {
	m := map[string]*CmdRec{}
	for _, c := range cmds {
		if c.Type == typ {
			m[c.AgentID] = c
		}
	}
	return m
}

type AuditRec struct {
	Time   string `json:"time"`
	User   string `json:"user"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

type AgentStore struct {
	mu     sync.Mutex
	path   string
	dirty  bool
	Agents map[string]*AgentRec `json:"agents"`
	Cmds   []*CmdRec            `json:"cmds"`
	Audit  []AuditRec           `json:"audit"`

	UpdateMode string `json:"update_mode"` // off | https (varsayılan) | always

	SWLog []SWRemoved `json:"sw_log,omitempty"` // kaldırıldığı tespit edilen yazılımlar
}

// SWRemoved: bir bilgisayarda yazılım listesinden kaybolan yazılım. T, tespit zamanıdır (gerçek kaldırma zamanı değil).
type SWRemoved struct {
	T       string `json:"t"`
	ID      string `json:"id"`
	Host    string `json:"host"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Pub     string `json:"publisher"`
}

func NewAgentStore(dir string) *AgentStore {
	a := &AgentStore{path: filepath.Join(dir, "agents.json"), Agents: map[string]*AgentRec{}}
	if b, err := os.ReadFile(a.path); err == nil {
		json.Unmarshal(b, a)
		if a.Agents == nil {
			a.Agents = map[string]*AgentRec{}
		}
	}
	return a
}

func (a *AgentStore) persist() {
	a.mu.Lock()
	if !a.dirty {
		a.mu.Unlock()
		return
	}
	// eski komutları ve denetim kayıtlarını buda
	cut := time.Now().AddDate(0, 0, -30).Format("2006-01-02T15:04:05")
	keep := a.Cmds[:0]
	for _, c := range a.Cmds {
		if c.Created >= cut || c.Status == "pending" || c.Status == "sent" {
			keep = append(keep, c)
		}
	}
	a.Cmds = keep
	if len(a.Audit) > 2000 {
		a.Audit = a.Audit[len(a.Audit)-2000:]
	}
	b, _ := json.Marshal(a)
	a.dirty = false
	a.mu.Unlock()
	tmp := a.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, a.path)
	}
}

func (a *AgentStore) audit(user, action, detail string) { // kilitli çağrılmalı
	a.Audit = append(a.Audit, AuditRec{nowISO(), user, action, truncate(detail, 400)})
	a.dirty = true
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// EnrollKey: ajanların kayıt olurken kullandığı ortak anahtar (şifreli saklanır).
func (s *Server) enrollKey(regen bool) string {
	st := s.app.st
	if !regen {
		if k := st.SecretGet("agent:key"); k != "" {
			return k
		}
	}
	k := randHex(12)
	st.mu.Lock()
	st.SecretSet("agent:key", k)
	st.saveLocked()
	st.mu.Unlock()
	return k
}

// ---- ajan uç noktaları ----
func (s *Server) agentAuth(w http.ResponseWriter, r *http.Request) *AgentRec {
	ip := clientIP(r)
	if s.tooManyFails(ip) {
		errOut(w, 429, "çok fazla başarısız deneme")
		return nil
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	i := strings.Index(tok, ".")
	fail := func() *AgentRec {
		s.failM.Lock()
		s.fails[ip] = append(s.fails[ip], time.Now())
		s.failM.Unlock()
		errOut(w, 401, "yetkisiz")
		return nil
	}
	if i <= 0 {
		return fail()
	}
	ag := s.app.ag
	var cp *AgentRec
	ag.mu.Lock()
	if rec := ag.Agents[tok[:i]]; rec != nil && subtle.ConstantTimeCompare([]byte(rec.TokenHash), []byte(sha(tok[i+1:]))) == 1 {
		c := *rec
		cp = &c
	}
	ag.mu.Unlock()
	if cp == nil {
		return fail()
	}
	return cp
}

var hostNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,63}$`)

func (s *Server) agentEnroll(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.tooManyFails(ip) {
		errOut(w, 429, "çok fazla başarısız deneme")
		return
	}
	var b proto.EnrollReq
	if readJSON(r, &b) != nil || !hostNameRe.MatchString(b.Hostname) {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if subtle.ConstantTimeCompare([]byte(b.Key), []byte(s.enrollKey(false))) != 1 {
		s.failM.Lock()
		s.fails[ip] = append(s.fails[ip], time.Now())
		s.failM.Unlock()
		errOut(w, 401, "kayıt anahtarı hatalı")
		return
	}
	token := randHex(24)
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	var rec *AgentRec
	for _, x := range ag.Agents { // aynı bilgisayar yeniden kurulursa kaydı koru
		if strings.EqualFold(x.Inv.Hostname, b.Hostname) {
			rec = x
		}
	}
	if rec == nil {
		rec = &AgentRec{ID: randHex(8), FirstSeen: nowISO()}
		rec.Inv.Hostname = b.Hostname
		ag.Agents[rec.ID] = rec
	}
	rec.TokenHash, rec.RemoteIP, rec.LastSeen = sha(token), ip, nowISO()
	ag.audit("ajan", "kayıt", b.Hostname+" ("+ip+")")
	ag.dirty = true
	jsonOut(w, 200, proto.EnrollResp{ID: rec.ID, Token: rec.ID + "." + token})
}

func (s *Server) agentCheckin(w http.ResponseWriter, r *http.Request) {
	me := s.agentAuth(w, r)
	if me == nil {
		return
	}
	var in proto.CheckIn
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	rec := ag.Agents[me.ID]
	if rec == nil {
		errOut(w, 401, "yetkisiz")
		return
	}
	in.Inv.Hostname = truncate(in.Inv.Hostname, 63)
	rec.Inv, rec.RemoteIP, rec.LastSeen = in.Inv, clientIP(r), nowISO()
	s.app.ss.Ingest(rec.ID, in.Inv, in.Sess, time.Now())
	rec.UpdErr = truncate(in.UpdErr, 200)
	if in.USB != nil {
		rec.USB = cleanUSB(in.USB)
	}
	if in.Sec != nil {
		rec.Sec = cleanSec(in.Sec)
	}
	if in.Svc != nil {
		rec.Svc, rec.SvcAt = cleanSvc(in.Svc), truncate(in.SvcAt, 40)
	}
	if in.Hard != nil {
		rec.Hard = cleanHard(in.Hard)
	}
	if in.Wifi != nil {
		rec.Wifi = cleanWifi(in.Wifi)
	}
	if in.Patch != nil {
		rec.Patch = cleanPatch(in.Patch)
	}
	if in.Backup != nil {
		rec.Backup = cleanBackup(in.Backup)
	}
	need, rescan := false, false
	if in.Software != nil {
		if len(in.Software) > 5000 {
			in.Software = in.Software[:5000]
		}
		ag.noteRemoved(rec, in.Software)
		rec.Software, rec.SWHash, rec.SWUpdated = in.Software, in.SWHash, nowISO()
	} else if in.SWHash != rec.SWHash {
		need = true
	}
	for _, res := range in.Results {
		for _, c := range ag.Cmds {
			if c.ID == res.ID && c.AgentID == rec.ID && (c.Status == "sent" || c.Status == "pending") {
				c.Status = map[bool]string{true: "done", false: "failed"}[res.OK]
				c.Output, c.Updated = truncate(res.Output, 60000), nowISO()
				if c.Type == "uninstall" || c.Type == "install" {
					rec.SWHash = "" // listeyi yenilet
				}
				if (c.Type == "blockport" || c.Type == "unblockport") && res.OK {
					rescan = true
				}
			}
		}
	}
	resp := proto.CheckInResp{NeedSoftware: need || rec.SWHash == "", IntervalSec: 60, SessDays: s.app.ss.sessDaysFor(), Commands: []proto.Command{}}
	now := time.Now()
	for _, c := range ag.Cmds {
		if c.AgentID != rec.ID {
			continue
		}
		resend := false
		if c.Status == "sent" {
			if t, err := time.ParseInLocation("2006-01-02T15:04:05", c.Sent, time.Local); err == nil {
				if now.Sub(t) > 3*time.Minute && now.Sub(t) < 2*time.Hour {
					resend = true // ajan yeniden başladıysa tekrar verilir; ajan aynı kimliği iki kez çalıştırmaz
				} else if now.Sub(t) >= 2*time.Hour {
					c.Status, c.Output, c.Updated = "timeout", "ajandan 2 saat içinde yanıt gelmedi", nowISO()
				}
			}
		}
		if c.Status == "pending" || resend {
			if c.Type == "patch_install" && s.app.patchInstallHeld() {
				continue // bakım penceresi dışında: "pending" kalır, pencere açılınca gönderilir
			}
			c.Status, c.Sent = "sent", nowISO()
			resp.Commands = append(resp.Commands, proto.Command{ID: c.ID, Type: c.Type, Params: c.Params})
		}
	}
	if in.CanUpdate {
		resp.Update = ag.updateOffer(in.Inv.AgentVersion, r.TLS != nil)
	}
	ag.dirty = true
	if rescan {
		go s.app.StartScan() // port kapatıldı: durumu hemen doğrula
	}
	jsonOut(w, 200, resp)
}

func (s *Server) agentDownload(w http.ResponseWriter, r *http.Request) {
	b, err := agentFS.ReadFile("agentbin/NetworkYonetimiAjan.exe")
	if err != nil {
		http.Error(w, "ajan paketi bu sürümde yok", 404)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=NetworkYonetimiAjan.exe")
	w.Write(b)
}

// ---- yönetici uç noktaları ----
func (a *App) agentOnline(rec *AgentRec) bool {
	t, err := time.ParseInLocation("2006-01-02T15:04:05", rec.LastSeen, time.Local)
	return err == nil && time.Since(t) < 3*time.Minute
}

type agentOut struct {
	ID        string          `json:"id"`
	Inv       proto.Inventory `json:"inv"`
	RemoteIP  string          `json:"remote_ip"`
	FirstSeen string          `json:"first_seen"`
	LastSeen  string          `json:"last_seen"`
	Online    bool            `json:"online"`
	SWCount   int             `json:"sw_count"`
	SWUpdated string          `json:"sw_updated"`
	UpdErr    string          `json:"upd_err,omitempty"`
	Sec       *proto.SecInfo  `json:"sec,omitempty"`
}

func (s *Server) agentsList(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	out := []agentOut{}
	for _, x := range ag.Agents {
		out = append(out, agentOut{x.ID, x.Inv, x.RemoteIP, x.FirstSeen, x.LastSeen, s.app.agentOnline(x), len(x.Software), x.SWUpdated, x.UpdErr, x.Sec})
	}
	ag.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Inv.Hostname) < strings.ToLower(out[j].Inv.Hostname)
	})
	jsonOut(w, 200, out)
}

func (s *Server) agentSoftware(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	rec := ag.Agents[r.URL.Query().Get("id")]
	if rec == nil {
		errOut(w, 404, "ajan yok")
		return
	}
	sw := rec.Software
	if sw == nil {
		sw = []proto.SW{}
	}
	jsonOut(w, 200, map[string]any{"software": sw, "updated": rec.SWUpdated})
}

// tüm ajanlardaki yazılımların özeti
func (s *Server) softwareAgg(w http.ResponseWriter, r *http.Request, _ *User) {
	type pc struct {
		ID      string `json:"id"`
		Host    string `json:"host"`
		Version string `json:"version"`
		Key     string `json:"key"`
		Silent  bool   `json:"silent"`
	}
	type vcnt struct {
		V string `json:"v"`
		N int    `json:"n"`
	}
	type row struct {
		Name      string   `json:"name"`
		Publisher string   `json:"publisher"`
		Versions  []string `json:"versions"`
		Count     int      `json:"count"`
		PCs       []pc     `json:"pcs"`
		Banned    string   `json:"banned"`
		Vers      []vcnt   `json:"vers"`
	}
	ag := s.app.ag
	ag.mu.Lock()
	m := map[string]*row{}
	for _, a := range ag.Agents {
		for _, x := range a.Software {
			k := strings.ToLower(x.Name)
			rw := m[k]
			if rw == nil {
				rw = &row{Name: x.Name, Publisher: x.Publisher}
				m[k] = rw
			}
			rw.PCs = append(rw.PCs, pc{a.ID, a.Inv.Hostname, x.Version, x.Key, x.Silent})
			rw.Count++
			found := false
			for i := range rw.Vers {
				if rw.Vers[i].V == x.Version {
					rw.Vers[i].N++
					found = true
				}
			}
			if !found {
				rw.Versions = append(rw.Versions, x.Version)
				rw.Vers = append(rw.Vers, vcnt{x.Version, 1})
			}
		}
	}
	ag.mu.Unlock()
	banned := s.app.settings().Software.Banned
	out := make([]*row, 0, len(m))
	for _, v := range m {
		v.Banned = bannedMatch(banned, v.Name)
		sort.Slice(v.PCs, func(i, j int) bool {
			if a, b := strings.ToLower(v.PCs[i].Host), strings.ToLower(v.PCs[j].Host); a != b {
				return a < b
			}
			return v.PCs[i].ID < v.PCs[j].ID
		})
		sort.Slice(v.Vers, func(i, j int) bool { return v.Vers[i].N > v.Vers[j].N })
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Count > out[j].Count || (out[i].Count == out[j].Count && strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name))
	})
	jsonOut(w, 200, out)
}

func (s *Server) agentDelete(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.URL.Query().Get("id")
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	rec := ag.Agents[id]
	if rec == nil {
		errOut(w, 404, "ajan yok")
		return
	}
	delete(ag.Agents, id)
	keep := ag.Cmds[:0]
	for _, c := range ag.Cmds {
		if c.AgentID != id {
			keep = append(keep, c)
		}
	}
	ag.Cmds = keep
	ag.audit(u.Name, "ajan silindi", rec.Inv.Hostname)
	jsonOut(w, 200, map[string]any{"ok": true})
}

var (
	sha256Re  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	keyNameRe = regexp.MustCompile(`^[A-Za-z0-9]{1,4}:[A-Za-z0-9._{}\- ]{1,200}$`)
	argsRe    = regexp.MustCompile(`^[A-Za-z0-9 _./:=\-\\"'{},]{0,300}$`)
)

func validateCommand(typ string, p map[string]string) (string, bool) {
	switch typ {
	case "refresh":
		return "", true
	case "uninstall":
		if !keyNameRe.MatchString(p["key"]) {
			return "geçersiz yazılım anahtarı", false
		}
		if !argsRe.MatchString(p["args"]) {
			return "bağımsız değişkenlerde geçersiz karakter var", false
		}
	case "install":
		u := p["url"]
		if !(strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") || strings.HasPrefix(u, `\\`)) || len(u) > 500 || strings.ContainsAny(u, "\"'`&|<>^\r\n") {
			return "adres http(s):// veya \\\\sunucu\\paylaşım biçiminde olmalı", false
		}
		if !sha256Re.MatchString(p["sha256"]) {
			return "SHA-256 özeti zorunludur (64 onaltılık karakter)", false
		}
		if p["kind"] != "msi" && p["kind"] != "exe" {
			return "tür msi veya exe olmalı", false
		}
		if !argsRe.MatchString(p["args"]) {
			return "bağımsız değişkenlerde geçersiz karakter var", false
		}
	case "collect":
		return "", true
	case "svc":
		if !svcNameRe.MatchString(p["name"]) {
			return "geçersiz hizmet adı", false
		}
		switch p["act"] {
		case "stop", "restart", "disabled", "manual":
			if svcProtected[strings.ToLower(p["name"])] {
				return p["name"] + " korumalı bir hizmet: durdurulamaz veya devre dışı bırakılamaz", false
			}
		case "start", "auto":
		default:
			return "geçersiz işlem", false
		}
	case "blockport", "unblockport":
		n, err := strconv.Atoi(p["port"])
		if err != nil || n < 1 || n > 65535 {
			return "port 1-65535 arasında olmalı", false
		}
	case "scan":
		if !regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}/(2[2-9]|3[0-2])$`).MatchString(p["cidr"]) {
			return "ağ bloğu /22 veya daha dar olmalı (örn. 192.168.20.0/24)", false
		}
		if !regexp.MustCompile(`^[0-9, ]{1,200}$`).MatchString(p["ports"]) {
			return "port listesi geçersiz", false
		}
		np := 0
		for _, f := range strings.FieldsFunc(p["ports"], func(r rune) bool { return r == ',' || r == ' ' }) {
			n, err := strconv.Atoi(f)
			if err != nil || n < 1 || n > 65535 {
				return "port 1-65535 arasında olmalı", false
			}
			np++
		}
		if np == 0 || np > 40 {
			return "1-40 port verin", false
		}
	case "patch_scan":
		return "", true
	case "patch_install":
		ids := p["ids"]
		if ids != "all" && !patchIDListRe.MatchString(ids) {
			return "geçersiz güncelleme kimliği listesi", false
		}
	case "av_update", "fw_enable":
		return "", true
	default:
		return "bilinmeyen komut türü", false
	}
	return "", true
}

func (s *Server) agentCommand(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		IDs    []string          `json:"ids"`
		Type   string            `json:"type"`
		Params map[string]string `json:"params"`
	}
	if readJSON(r, &b) != nil || len(b.IDs) == 0 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if len(b.IDs) > 500 {
		errOut(w, 400, "tek seferde en çok 500 bilgisayar")
		return
	}
	if b.Params == nil {
		b.Params = map[string]string{}
	}
	for k, v := range b.Params {
		if len(k) > 20 || len(v) > 600 {
			errOut(w, 400, "parametre çok uzun")
			return
		}
	}
	if msg, ok := validateCommand(b.Type, b.Params); !ok {
		errOut(w, 400, msg)
		return
	}
	if b.Type == "patch_install" && len(b.IDs) > 1 {
		if s.fourEyesGate(w, r, u, "patch_bulk", fmt.Sprintf("Toplu yama kurulumu: %d bilgisayar", len(b.IDs)), b) {
			return
		}
	}
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	n := 0
	var hosts []string
	for _, id := range b.IDs {
		rec := ag.Agents[id]
		if rec == nil {
			continue
		}
		ag.Cmds = append(ag.Cmds, &CmdRec{ID: randHex(8), AgentID: id, Host: rec.Inv.Hostname, Type: b.Type, Params: b.Params, Status: "pending", By: u.Name, Created: nowISO(), Updated: nowISO()})
		hosts = append(hosts, rec.Inv.Hostname)
		n++
	}
	if n == 0 {
		errOut(w, 404, "ajan bulunamadı")
		return
	}
	pj, _ := json.Marshal(b.Params)
	ag.audit(u.Name, "komut: "+b.Type, fmt.Sprintf("%d bilgisayar [%s] %s", n, truncate(strings.Join(hosts, ","), 150), truncate(string(pj), 200)))
	jsonOut(w, 200, map[string]any{"ok": true, "queued": n})
}

func (s *Server) commandsList(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.URL.Query().Get("agent")
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	out := []*CmdRec{}
	for i := len(ag.Cmds) - 1; i >= 0 && len(out) < 300; i-- {
		if id == "" || ag.Cmds[i].AgentID == id {
			out = append(out, ag.Cmds[i])
		}
	}
	jsonOut(w, 200, out)
}

func (s *Server) auditList(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	out := []AuditRec{}
	for i := len(ag.Audit) - 1; i >= 0 && len(out) < 200; i-- {
		out = append(out, ag.Audit[i])
	}
	jsonOut(w, 200, out)
}

func (s *Server) enrollInfo(w http.ResponseWriter, r *http.Request, u *User) {
	regen := r.Method == http.MethodPost
	k := s.enrollKey(regen)
	if regen {
		s.app.ag.mu.Lock()
		s.app.ag.audit(u.Name, "kayıt anahtarı yenilendi", "")
		s.app.ag.mu.Unlock()
	}
	scheme := "http"
	if s.secure {
		scheme = "https"
	}
	host := r.Host
	jsonOut(w, 200, map[string]any{"key": k, "server": scheme + "://" + host, "download": scheme + "://" + host + "/agent/download"})
}

// softwarePCs: bilgisayar bazında düz yazılım listesi (süzme ve dışa aktarma için).
func (s *Server) softwarePCs(w http.ResponseWriter, r *http.Request, _ *User) {
	type row struct {
		ID        string `json:"id"`
		Host      string `json:"host"`
		Online    bool   `json:"online"`
		Name      string `json:"name"`
		Publisher string `json:"publisher"`
		Version   string `json:"version"`
		Date      string `json:"date"`
		Key       string `json:"key"`
		Silent    bool   `json:"silent"`
		Banned    string `json:"banned"`
	}
	banned := s.app.settings().Software.Banned
	ag := s.app.ag
	ag.mu.Lock()
	out := []row{}
	for _, a := range ag.Agents {
		on := s.app.agentOnline(a)
		for _, x := range a.Software {
			out = append(out, row{a.ID, a.Inv.Hostname, on, x.Name, x.Publisher, x.Version, x.InstallDate, x.Key, x.Silent, ""})
		}
	}
	ag.mu.Unlock()
	cache := map[string]string{}
	for i := range out {
		k := out[i].Name
		m, ok := cache[k]
		if !ok {
			m = bannedMatch(banned, k)
			cache[k] = m
		}
		out[i].Banned = m
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := strings.ToLower(out[i].Host), strings.ToLower(out[j].Host); a != b {
			return a < b
		}
		if a, b := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name); a != b {
			return a < b
		}
		return out[i].Key < out[j].Key
	})
	jsonOut(w, 200, out)
}

// cleanUSB: ajandan gelen harici depolama bilgisini doğrular ve sınırlar.
func cleanUSB(u *proto.USBInfo) *proto.USBInfo {
	o := &proto.USBInfo{State: "acik", Src: truncate(u.Src, 160), Hist: u.Hist, At: truncate(u.At, 40)}
	if u.State == "kapali" || u.State == "salt-okunur" {
		o.State = u.State
	}
	if o.Hist < 0 || o.Hist > 100000 {
		o.Hist = 0
	}
	for i, d := range u.Dev {
		if i >= 8 {
			break
		}
		o.Dev = append(o.Dev, proto.USBDev{Name: truncate(d.Name, 80), GB: d.GB})
	}
	return o
}

type usbRow struct {
	ID    string         `json:"id"`
	Host  string         `json:"host"`
	IP    string         `json:"ip"`
	User  string         `json:"user"`
	Model string         `json:"model"`
	Seen  string         `json:"last_seen"`
	Onl   bool           `json:"online"`
	USB   *proto.USBInfo `json:"usb"`
	Man   string         `json:"man"`
	Note  string         `json:"man_note"`
}

func (s *Server) usbList(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	out := []usbRow{}
	for _, x := range ag.Agents {
		out = append(out, usbRow{x.ID, x.Inv.Hostname, x.Inv.IP, x.Inv.User, x.Inv.Model, x.LastSeen, s.app.agentOnline(x), x.USB, x.USBMan, x.USBManNote})
	}
	ag.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Host) < strings.ToLower(out[j].Host) })
	jsonOut(w, 200, out)
}

type backupRow struct {
	ID       string            `json:"id"`
	Host     string            `json:"host"`
	IP       string            `json:"ip"`
	Model    string            `json:"model"`
	Seen     string            `json:"last_seen"`
	Onl      bool              `json:"online"`
	Backup   *proto.BackupInfo `json:"backup"`
	RTAt     string            `json:"restore_test_at,omitempty"`
	RTResult string            `json:"restore_test_result,omitempty"`
	RTNote   string            `json:"restore_test_note,omitempty"`
	RTBy     string            `json:"restore_test_by,omitempty"`
}

func (s *Server) backupList(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	out := []backupRow{}
	for _, x := range ag.Agents {
		out = append(out, backupRow{x.ID, x.Inv.Hostname, x.Inv.IP, x.Inv.Model, x.LastSeen, s.app.agentOnline(x), x.Backup,
			x.RestoreTestAt, x.RestoreTestResult, x.RestoreTestNote, x.RestoreTestBy})
	}
	ag.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Host) < strings.ToLower(out[j].Host) })
	jsonOut(w, 200, out)
}

// restoreTestMark: yöneticinin bir bilgisayar için yedekleme geri yükleme testini elle kaydetmesi
// (ör. ayda bir Acronis'ten örnek bir dosya/VM geri yükleyip denetlemek). Bu kayıt, ajandan gelen
// otomatik Backup sinyalinden bağımsızdır ve her ajan raporunda silinmez.
func (s *Server) restoreTestMark(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct{ ID, Result, Note string }
	if readJSON(r, &b) != nil || b.ID == "" {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if b.Result != "basarili" && b.Result != "basarisiz" {
		errOut(w, 400, "sonuç basarili veya basarisiz olmalı")
		return
	}
	ag := s.app.ag
	ag.mu.Lock()
	x := ag.Agents[b.ID]
	if x == nil {
		ag.mu.Unlock()
		errOut(w, 404, "bilgisayar yok")
		return
	}
	x.RestoreTestAt = nowISO()
	x.RestoreTestResult = b.Result
	x.RestoreTestNote = truncate(strings.TrimSpace(b.Note), 300)
	x.RestoreTestBy = u.Name
	host := firstNonEmpty(x.Inv.Hostname, x.ID)
	ag.dirty = true
	ag.mu.Unlock()
	s.audit(u.Name, "yedekleme geri yükleme testi kaydedildi", fmt.Sprintf("%s: %s", host, b.Result))
	jsonOut(w, 200, map[string]any{"ok": true})
}

// cleanSec: ajandan gelen uç nokta güvenliği bilgisini doğrular ve sınırlar.
func cleanSec(s *proto.SecInfo) *proto.SecInfo {
	o := &proto.SecInfo{At: truncate(s.At, 40), Prods: []proto.SecProd{}}
	for i, p := range s.Prods {
		if i >= 16 {
			break
		}
		k := p.Kind
		if k != "defender" && k != "av" {
			k = "service"
		}
		u := p.Upd
		if u < -1 || u > 1 {
			u = -1
		}
		o.Prods = append(o.Prods, proto.SecProd{Name: truncate(p.Name, 100), Kind: k, On: p.On, RT: p.RT, Ver: truncate(p.Ver, 40), Sig: truncate(p.Sig, 40), SigAt: truncate(p.SigAt, 40), Upd: u})
	}
	return o
}

// cleanBackup: ajandan gelen yedekleme durumu sinyalini doğrular ve sınırlar.
func cleanBackup(b *proto.BackupInfo) *proto.BackupInfo {
	o := &proto.BackupInfo{At: truncate(b.At, 40), Found: b.Found, Source: truncate(b.Source, 80)}
	validT := func(s string) string {
		if _, err := time.Parse("2006-01-02T15:04:05", s); err != nil {
			return ""
		}
		return s
	}
	o.Last, o.LastErr = validT(b.Last), validT(b.LastErr)
	return o
}

var svcNameRe = regexp.MustCompile(`^[A-Za-z0-9_.$@\- ]{1,80}$`)
var patchIDListRe = regexp.MustCompile(`^[0-9a-fA-F,\- ]{1,600}$`)

// Ajan da aynı listeyi uygular (sunucu atlatılsa bile çekirdek hizmetler durdurulamaz).
var svcProtected = map[string]bool{
	"networkyonetimiajan": true, "rpcss": true, "rpceptmapper": true, "dcomlaunch": true, "lsm": true, "samss": true,
	"eventlog": true, "wininit": true, "winlogon": true, "lanmanworkstation": true, "lanmanserver": true, "netlogon": true,
	"ntds": true, "dnscache": true, "dhcp": true, "bfe": true, "mpssvc": true, "cryptsvc": true, "profsvc": true,
	"gpsvc": true, "schedule": true, "termservice": true, "windefend": true, "trustedinstaller": true, "wuauserv": true,
}

func cleanSvc(in []proto.Svc) []proto.Svc {
	if len(in) > 800 {
		in = in[:800]
	}
	out := make([]proto.Svc, 0, len(in))
	for _, s := range in {
		st, m := s.S, s.M
		if st != "running" && st != "stopped" {
			st = "other"
		}
		if m != "auto" && m != "manual" && m != "disabled" {
			m = "other"
		}
		out = append(out, proto.Svc{N: truncate(s.N, 80), D: truncate(s.D, 120), S: st, M: m, A: truncate(s.A, 100), P: truncate(s.P, 300)})
	}
	return out
}

func cleanWifi(w *proto.WifiInfo) *proto.WifiInfo {
	o := &proto.WifiInfo{At: truncate(w.At, 40), HasAdp: w.HasAdp}
	for i, n := range w.Nets {
		if i >= 40 {
			break
		}
		auth := n.Auth
		switch auth {
		case "open", "wep", "wpa", "wpa2", "wpa3", "8021x":
		default:
			auth = "bilinmiyor"
		}
		sig := n.Signal
		if sig < -1 || sig > 100 {
			sig = -1
		}
		o.Nets = append(o.Nets, proto.WifiNet{SSID: truncate(cleanStr(n.SSID, 64), 64), Auth: auth, Cipher: truncate(n.Cipher, 20), Signal: sig, Conn: n.Conn})
	}
	return o
}

var patchSevRx = map[string]bool{"Critical": true, "Important": true, "Moderate": true, "Low": true}

func cleanPatch(p *proto.PatchInfo) *proto.PatchInfo {
	o := &proto.PatchInfo{At: truncate(p.At, 40), Err: truncate(p.Err, 300)}
	for i, it := range p.Items {
		if i >= 300 {
			break
		}
		sev := it.Severity
		if !patchSevRx[sev] {
			sev = "bilinmiyor"
		}
		sz := it.SizeMB
		if sz < 0 || sz > 100000 {
			sz = 0
		}
		o.Items = append(o.Items, proto.PatchItem{
			ID: truncate(cleanStr(it.ID, 64), 64), KB: truncate(it.KB, 60),
			Title: truncate(cleanStr(it.Title, 200), 200), Severity: sev, SizeMB: sz, Reboot: it.Reboot,
		})
	}
	return o
}

func cleanHard(h *proto.HardInfo) *proto.HardInfo {
	o := &proto.HardInfo{At: truncate(h.At, 40), F: map[string]string{}}
	for k, v := range h.F {
		if len(o.F) >= 80 {
			break
		}
		o.F[truncate(k, 40)] = truncate(v, 60)
	}
	return o
}

var swVerRx = regexp.MustCompile(`\d+(\.\d+)+`)

// swNorm: sürüm numaralarını ve boşlukları atar; sürüm yükseltmesi "kaldırma" sayılmasın.
func swNorm(n string) string {
	n = swVerRx.ReplaceAllString(strings.ToLower(n), "")
	return strings.Join(strings.Fields(n), "")
}

// noteRemoved: eski ve yeni yazılım listesini karşılaştırır; kaybolanları günlüğe yazar. ag.mu kilitli çağrılır.
func (a *AgentStore) noteRemoved(rec *AgentRec, now []proto.SW) {
	old := rec.Software
	if len(old) < 5 || len(now) == 0 {
		return // ilk tarama veya boş sonuç
	}
	have := map[string]bool{}
	for _, x := range now {
		have[swNorm(x.Name)] = true
	}
	var gone []proto.SW
	for _, x := range old {
		if k := swNorm(x.Name); k != "" && !have[k] {
			gone = append(gone, x)
		}
	}
	if len(gone) == 0 || len(gone)*10 > len(old)*6 {
		return // değişiklik yok ya da liste büyük olasılıkla eksik okundu (%60'tan fazlası kayıp)
	}
	t, host := nowISO(), rec.Inv.Hostname
	for _, x := range gone {
		a.SWLog = append(a.SWLog, SWRemoved{T: t, ID: rec.ID, Host: host, Name: truncate(x.Name, 120), Version: truncate(x.Version, 40), Pub: truncate(x.Publisher, 80)})
	}
	if n := len(a.SWLog); n > 5000 {
		a.SWLog = append([]SWRemoved{}, a.SWLog[n-5000:]...)
	}
	a.dirty = true
}

func (s *Server) swRemoved(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	out := make([]SWRemoved, len(ag.SWLog))
	for i, x := range ag.SWLog {
		out[len(out)-1-i] = x // en yeni üstte
	}
	ag.mu.Unlock()
	jsonOut(w, 200, out)
}

// usbMark: yöneticinin bilgisayarlar için harici depolama durumunu elle işaretlemesi (ör. Acronis cihaz kontrolü).
func (s *Server) usbMark(w http.ResponseWriter, r *http.Request, u *User) {
	var b struct {
		IDs   []string `json:"ids"`
		State string   `json:"state"` // acik | salt-okunur | kapali | "" (işareti kaldır)
		Note  string   `json:"note"`
	}
	if readJSON(r, &b) != nil || len(b.IDs) == 0 || len(b.IDs) > 2000 {
		errOut(w, 400, "geçersiz istek")
		return
	}
	switch b.State {
	case "", "acik", "salt-okunur", "kapali":
	default:
		errOut(w, 400, "geçersiz durum")
		return
	}
	note := truncate(strings.TrimSpace(b.Note), 120)
	ag := s.app.ag
	ag.mu.Lock()
	n := 0
	for _, id := range b.IDs {
		if x := ag.Agents[id]; x != nil {
			x.USBMan, x.USBManNote = b.State, note
			if b.State == "" {
				x.USBManNote = ""
			}
			n++
		}
	}
	ag.dirty = true
	ag.mu.Unlock()
	s.audit(u.Name, "harici depolama işareti", fmt.Sprintf("%d bilgisayar: %s %s", n, b.State, note))
	jsonOut(w, 200, map[string]any{"n": n})
}

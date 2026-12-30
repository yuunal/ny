package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// ADCfg: Active Directory / LDAP ayarları (bağlantı parolası ayrıca şifreli saklanır: "ad:pass").
type ADCfg struct {
	Enabled      bool   `json:"enabled"`       // AD ile giriş
	SyncEnabled  bool   `json:"sync_enabled"`  // bilgisayar listesini düzenli çek
	Host         string `json:"host"`          // dc01.firma.local
	Port         int    `json:"port"`          // 389 / 636
	TLS          string `json:"tls"`           // ldaps | starttls | none
	InsecureTLS  bool   `json:"insecure_tls"`  // sertifika doğrulamasını atla
	BindDN       string `json:"bind_dn"`       // servis hesabı: svc-ldap@firma.local veya tam DN
	BaseDN       string `json:"base_dn"`       // DC=firma,DC=local
	OU           string `json:"ou"`            // yalnızca bu OU'dan aktar: "Kullanicilar" ya da tam yol "OU=Kullanicilar,DC=firma,DC=local"; boşsa Base DN'in tamamı
	AdminGroup   string `json:"admin_group"`   // bu gruptakiler yönetici
	ViewerGroup  string `json:"viewer_group"`  // bu gruptakiler izleyici
	StaleDays    int    `json:"stale_days"`    // bilgisayar bu kadar gündür oturum açmadıysa "eski"
	DefaultLogin string `json:"default_login"` // (ileride) alan adı öneki
}

type ADComp struct {
	Name      string `json:"name"`
	DNS       string `json:"dns"`
	OS        string `json:"os"`
	OSVer     string `json:"os_ver"`
	OU        string `json:"ou"`
	LastLogon string `json:"last_logon"`
	Created   string `json:"created"`
	Disabled  bool   `json:"disabled"`
	Desc      string `json:"desc"`
}

type ADUser struct {
	Sam      string `json:"sam"`  // sAMAccountName (kullanıcı adı)
	Name     string `json:"name"` // displayName (ad soyad)
	Mail     string `json:"mail"`
	Disabled bool   `json:"disabled"`
}

type ADStore struct {
	mu    sync.Mutex
	path  string
	Comps []ADComp `json:"comps"`
	Users []ADUser `json:"users"`
	At    string   `json:"at"`
	Err   string   `json:"err"`
}

func NewADStore(dir string) *ADStore {
	a := &ADStore{path: filepath.Join(dir, "ad.json")}
	if b, err := os.ReadFile(a.path); err == nil {
		json.Unmarshal(b, a)
	}
	return a
}

func (a *ADStore) save() {
	b, _ := json.Marshal(struct {
		Comps []ADComp `json:"comps"`
		Users []ADUser `json:"users"`
		At    string   `json:"at"`
		Err   string   `json:"err"`
	}{a.Comps, a.Users, a.At, a.Err})
	tmp := a.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, a.path)
	}
}

func (a *App) adCfg() ADCfg {
	a.st.mu.RLock()
	c := a.st.D.Settings.AD
	a.st.mu.RUnlock()
	if c.TLS == "" {
		c.TLS = "ldaps"
	}
	if c.Port == 0 {
		if c.TLS == "ldaps" {
			c.Port = 636
		} else {
			c.Port = 389
		}
	}
	if c.StaleDays <= 0 {
		c.StaleDays = 60
	}
	return c
}

func adDial(c ADCfg) (*ldap.Conn, error) {
	if c.Host == "" {
		return nil, fmt.Errorf("sunucu adresi boş")
	}
	d := &net.Dialer{Timeout: 8 * time.Second}
	tc := &tls.Config{ServerName: c.Host, InsecureSkipVerify: c.InsecureTLS, MinVersion: tls.VersionTLS12}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	var l *ldap.Conn
	var err error
	switch c.TLS {
	case "ldaps":
		l, err = ldap.DialURL("ldaps://"+addr, ldap.DialWithDialer(d), ldap.DialWithTLSConfig(tc))
	default:
		l, err = ldap.DialURL("ldap://"+addr, ldap.DialWithDialer(d))
		if err == nil && c.TLS == "starttls" {
			if err = l.StartTLS(tc); err != nil {
				l.Close()
			}
		}
	}
	if err != nil {
		return nil, err
	}
	l.SetTimeout(20 * time.Second)
	return l, nil
}

func (a *App) adServiceConn(c ADCfg) (*ldap.Conn, error) {
	l, err := adDial(c)
	if err != nil {
		return nil, err
	}
	if c.BindDN == "" {
		l.Close()
		return nil, fmt.Errorf("servis hesabı (bind) boş")
	}
	if err := l.Bind(c.BindDN, a.st.SecretGet("ad:pass")); err != nil {
		l.Close()
		return nil, fmt.Errorf("servis hesabıyla bağlanılamadı: %v", err)
	}
	return l, nil
}

// adGroupDN: ad ya da DN verilebilir; DN'e çevirir. Boş dönerse grup yok / tanımsız.
func adGroupDN(l *ldap.Conn, base, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	if strings.Contains(v, "=") {
		return v, nil
	}
	r, err := l.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		"(&(objectClass=group)(|(cn="+ldap.EscapeFilter(v)+")(sAMAccountName="+ldap.EscapeFilter(v)+")))", []string{"distinguishedName"}, nil))
	if err != nil {
		return "", err
	}
	if len(r.Entries) == 0 {
		return "", fmt.Errorf("grup bulunamadı: %s", v)
	}
	return r.Entries[0].DN, nil
}

func samOf(u string) string {
	u = strings.TrimSpace(u)
	if i := strings.LastIndex(u, `\`); i >= 0 {
		u = u[i+1:]
	}
	if i := strings.Index(u, "@"); i >= 0 {
		u = u[:i]
	}
	return u
}

// adAuth: kullanıcıyı doğrular, grup üyeliğine göre rol döner ("" = yetkisiz).
func (a *App) adAuth(user, pass string) (sam, role string, err error) {
	c := a.adCfg()
	sam = samOf(user)
	if sam == "" || pass == "" || len(sam) > 64 {
		return "", "", fmt.Errorf("geçersiz")
	}
	l, err := a.adServiceConn(c)
	if err != nil {
		return "", "", err
	}
	defer l.Close()
	adm, err := adGroupDN(l, c.BaseDN, c.AdminGroup)
	if err != nil {
		return "", "", err
	}
	vw, err := adGroupDN(l, c.BaseDN, c.ViewerGroup)
	if err != nil {
		return "", "", err
	}
	if adm == "" && vw == "" {
		return "", "", fmt.Errorf("yönetici/izleyici grubu tanımlı değil")
	}
	// zincirleme (iç içe) grup üyeliği: LDAP_MATCHING_RULE_IN_CHAIN
	member := func(g string) string {
		if g == "" {
			return "(!(objectClass=*))"
		}
		return "(memberOf:1.2.840.113556.1.4.1941:=" + ldap.EscapeFilter(g) + ")"
	}
	flt := "(&(objectCategory=person)(objectClass=user)(sAMAccountName=" + ldap.EscapeFilter(sam) + ")(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|" + member(adm) + member(vw) + "))"
	r, err := l.Search(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, flt, []string{"distinguishedName", "sAMAccountName"}, nil))
	if err != nil || len(r.Entries) != 1 {
		return "", "", fmt.Errorf("kullanıcı bulunamadı, devre dışı ya da yetkili grupta değil")
	}
	udn := r.Entries[0].DN
	sam = firstNonEmpty(r.Entries[0].GetAttributeValue("sAMAccountName"), sam)
	// parola doğrulaması: ayrı bağlantıda kullanıcı olarak bağlan
	l2, err := adDial(c)
	if err != nil {
		return "", "", err
	}
	defer l2.Close()
	if err := l2.Bind(udn, pass); err != nil {
		return "", "", fmt.Errorf("parola hatalı")
	}
	role = "viewer"
	if adm != "" {
		ra, err := l.Search(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, 10, false,
			"(&(distinguishedName="+ldap.EscapeFilter(udn)+")"+member(adm)+")", []string{"distinguishedName"}, nil))
		if err == nil && len(ra.Entries) == 1 {
			role = "admin"
		}
	}
	return sam, role, nil
}

// adGroupMembers: verilen AD grubundaki (iç içe gruplar dahil) kullanıcıları döner.
// BT Destek teknisyen listesini AD'den otomatik senkronlamak için kullanılır.
func (a *App) adGroupMembers(group string) ([]ADUser, error) {
	c := a.adCfg()
	if strings.TrimSpace(group) == "" {
		return nil, fmt.Errorf("grup tanımlı değil")
	}
	l, err := a.adServiceConn(c)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	base := adSearchBase(c)
	gdn, err := adGroupDN(l, c.BaseDN, group)
	if err != nil {
		return nil, err
	}
	if gdn == "" {
		return nil, fmt.Errorf("grup bulunamadı: %s", group)
	}
	flt := "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=" + ldap.EscapeFilter(gdn) + "))"
	r, err := l.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 60, false,
		flt, []string{"sAMAccountName", "displayName", "cn", "mail", "userAccountControl"}, nil), 500)
	if err != nil {
		return nil, err
	}
	var users []ADUser
	for _, e := range r.Entries {
		sam := e.GetAttributeValue("sAMAccountName")
		if sam == "" {
			continue
		}
		uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
		if uac&2 != 0 { // devre dışı hesapları atla
			continue
		}
		users = append(users, ADUser{Sam: sam, Name: firstNonEmpty(e.GetAttributeValue("displayName"), e.GetAttributeValue("cn")),
			Mail: e.GetAttributeValue("mail")})
	}
	sort.Slice(users, func(i, j int) bool { return strings.ToLower(users[i].Name) < strings.ToLower(users[j].Name) })
	return users, nil
}

func winTime(s string) string {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return ""
	}
	t := time.Unix(n/10000000-11644473600, 0)
	if t.Year() < 2000 {
		return ""
	}
	return t.Format("2006-01-02T15:04:05")
}

func genTime(s string) string { // 20240131120000.0Z
	if len(s) >= 14 {
		if t, err := time.Parse("20060102150405", s[:14]); err == nil {
			return t.Format("2006-01-02T15:04:05")
		}
	}
	return ""
}

func ouOf(dn string) string {
	parts := strings.Split(dn, ",")
	var ou []string
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(strings.ToUpper(p), "OU=") || strings.HasPrefix(strings.ToUpper(p), "CN=") {
			ou = append([]string{p[3:]}, ou...)
		}
	}
	return strings.Join(ou, "/")
}

// adSearchBase: "Yalnızca bu OU'dan aktar" ayarına göre arama kökünü belirler.
// Boşsa Base DN'in tamamı taranır (alt OU'lar zaten ScopeWholeSubtree ile dahildir).
func adSearchBase(c ADCfg) string {
	ou := strings.TrimSpace(c.OU)
	if ou == "" {
		return c.BaseDN
	}
	if strings.Contains(ou, "=") {
		return ou
	}
	return "OU=" + ou + "," + c.BaseDN
}

func (a *App) adSync() (int, error) {
	c := a.adCfg()
	base := adSearchBase(c)
	l, err := a.adServiceConn(c)
	if err == nil {
		defer l.Close()
	}
	var comps []ADComp
	var users []ADUser
	if err == nil {
		var r *ldap.SearchResult
		r, err = l.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 60, false,
			"(&(objectCategory=computer)(objectClass=computer))",
			[]string{"cn", "dNSHostName", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp", "whenCreated", "userAccountControl", "description", "distinguishedName"}, nil), 500)
		if r != nil {
			for _, e := range r.Entries {
				uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
				comps = append(comps, ADComp{Name: e.GetAttributeValue("cn"), DNS: e.GetAttributeValue("dNSHostName"), OS: e.GetAttributeValue("operatingSystem"),
					OSVer: e.GetAttributeValue("operatingSystemVersion"), OU: ouOf(e.DN), LastLogon: winTime(e.GetAttributeValue("lastLogonTimestamp")),
					Created: genTime(e.GetAttributeValue("whenCreated")), Disabled: uac&2 != 0, Desc: e.GetAttributeValue("description")})
			}
		}
		var ur *ldap.SearchResult
		ur, uerr := l.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 60, false,
			"(&(objectCategory=person)(objectClass=user))",
			[]string{"sAMAccountName", "displayName", "cn", "mail", "userAccountControl"}, nil), 1000)
		if ur != nil {
			for _, e := range ur.Entries {
				sam := e.GetAttributeValue("sAMAccountName")
				if sam == "" {
					continue
				}
				uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
				users = append(users, ADUser{Sam: sam, Name: firstNonEmpty(e.GetAttributeValue("displayName"), e.GetAttributeValue("cn")),
					Mail: e.GetAttributeValue("mail"), Disabled: uac&2 != 0})
			}
		} else if uerr != nil && err == nil {
			err = uerr
		}
	}
	a.ad.mu.Lock()
	defer a.ad.mu.Unlock()
	a.ad.At = time.Now().Format("2006-01-02T15:04:05")
	if err != nil && len(comps) == 0 && len(users) == 0 {
		a.ad.Err = err.Error()
		a.ad.save()
		return 0, err
	}
	a.ad.Err = ""
	if err != nil {
		a.ad.Err = "kısmi sonuç: " + err.Error()
	}
	sort.Slice(comps, func(i, j int) bool { return strings.ToLower(comps[i].Name) < strings.ToLower(comps[j].Name) })
	sort.Slice(users, func(i, j int) bool { return strings.ToLower(users[i].Name) < strings.ToLower(users[j].Name) })
	a.ad.Comps = comps
	a.ad.Users = users
	a.ad.save()
	return len(comps) + len(users), nil
}

func (s *Server) adSettingsGet(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, map[string]any{"cfg": s.app.adCfg(), "pass_set": s.app.st.SecretHas("ad:pass")})
}

func (s *Server) adSettingsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Cfg  ADCfg  `json:"cfg"`
		Pass string `json:"pass"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	c := in.Cfg
	c.Host, c.BindDN, c.BaseDN, c.OU = strings.TrimSpace(c.Host), strings.TrimSpace(c.BindDN), strings.TrimSpace(c.BaseDN), strings.TrimSpace(c.OU)
	if c.TLS != "ldaps" && c.TLS != "starttls" && c.TLS != "none" {
		c.TLS = "ldaps"
	}
	if c.Port < 0 || c.Port > 65535 || c.StaleDays < 0 || c.StaleDays > 3650 {
		errOut(w, 400, "port veya gün değeri geçersiz")
		return
	}
	if len(c.Host) > 253 || len(c.BindDN) > 300 || len(c.BaseDN) > 300 || len(c.OU) > 300 || len(c.AdminGroup) > 300 || len(c.ViewerGroup) > 300 || len(in.Pass) > 256 {
		errOut(w, 400, "alan çok uzun")
		return
	}
	if !noCRLF(c.OU) {
		errOut(w, 400, "OU alanı geçersiz karakter içeriyor")
		return
	}
	if (c.Enabled || c.SyncEnabled) && (c.Host == "" || c.BaseDN == "" || c.BindDN == "") {
		errOut(w, 400, "Sunucu, Base DN ve servis hesabı doldurulmalı")
		return
	}
	if c.Enabled && c.AdminGroup == "" && c.ViewerGroup == "" {
		errOut(w, 400, "AD ile giriş için en az bir yönetici veya izleyici grubu girin")
		return
	}
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.AD = c
	if in.Pass != "" {
		st.SecretSet("ad:pass", in.Pass)
	}
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "AD ayarları değişti", fmt.Sprintf("host=%s giriş=%v eşitleme=%v", c.Host, c.Enabled, c.SyncEnabled))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) adTest(w http.ResponseWriter, r *http.Request, _ *User) {
	c := s.app.adCfg()
	l, err := s.app.adServiceConn(c)
	if err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer l.Close()
	msg := []string{"Bağlantı ve servis hesabı doğrulandı."}
	if c.BaseDN != "" {
		rs, err := l.Search(ldap.NewSearchRequest(c.BaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 10, false, "(objectClass=*)", []string{"distinguishedName"}, nil))
		if err != nil || len(rs.Entries) == 0 {
			jsonOut(w, 200, map[string]any{"ok": false, "error": "Base DN okunamadı: " + fmt.Sprint(err)})
			return
		}
		msg = append(msg, "Base DN okundu.")
	}
	for _, g := range [][2]string{{"Yönetici grubu", c.AdminGroup}, {"İzleyici grubu", c.ViewerGroup}} {
		if g[1] == "" {
			continue
		}
		dn, err := adGroupDN(l, c.BaseDN, g[1])
		if err != nil {
			jsonOut(w, 200, map[string]any{"ok": false, "error": g[0] + ": " + err.Error()})
			return
		}
		msg = append(msg, g[0]+" bulundu: "+dn)
	}
	jsonOut(w, 200, map[string]any{"ok": true, "msg": strings.Join(msg, " ")})
}

func (s *Server) adSyncNow(w http.ResponseWriter, r *http.Request, u *User) {
	n, err := s.app.adSync()
	if err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.audit(u.Name, "AD bilgisayar listesi çekildi", fmt.Sprintf("%d kayıt", n))
	jsonOut(w, 200, map[string]any{"ok": true, "n": n})
}

// adComputers: AD kayıtlarını envanterle eşleştirir (kısa ad üzerinden).
func (s *Server) adComputers(w http.ResponseWriter, r *http.Request, _ *User) {
	c := s.app.adCfg()
	a := s.app.ad
	a.mu.Lock()
	comps := append([]ADComp(nil), a.Comps...)
	at, aerr := a.At, a.Err
	a.mu.Unlock()
	short := func(x string) string {
		x = strings.ToLower(strings.TrimSpace(x))
		if i := strings.Index(x, "."); i > 0 {
			x = x[:i]
		}
		return x
	}
	st := s.app.st
	st.mu.RLock()
	byName := map[string]*Device{}
	for _, d := range st.D.Devices {
		for _, n := range []string{d.DNSName, d.Hostname} {
			if k := short(n); k != "" {
				if o := byName[k]; o == nil || (!o.Online && d.Online) {
					byName[k] = d
				}
			}
		}
	}
	type row struct {
		ADComp
		DevID    string `json:"dev_id"`
		IP       string `json:"ip"`
		Online   bool   `json:"online"`
		Matched  bool   `json:"matched"`
		StaleDay int    `json:"stale_days"`
		Stale    bool   `json:"stale"`
		UserSam  string `json:"user_sam"`
		UserName string `json:"user_name"`
		UserMail string `json:"user_mail"`
	}
	normSam := func(x string) string {
		x = strings.ToLower(strings.TrimSpace(x))
		if i := strings.LastIndex(x, `\`); i >= 0 {
			x = x[i+1:]
		}
		if i := strings.Index(x, "@"); i >= 0 {
			x = x[:i]
		}
		return x
	}
	a.mu.Lock()
	adUsers := map[string]ADUser{}
	for _, u := range a.Users {
		adUsers[normSam(u.Sam)] = u
	}
	a.mu.Unlock()
	ss := s.app.ss
	ss.mu.Lock()
	lastUser := map[string]string{} // kısa bilgisayar adı -> son oturum açan kullanıcı
	for _, h := range ss.Hosts {
		if h.User != "" {
			lastUser[short(h.Name)] = h.User
		}
	}
	ss.mu.Unlock()
	type agInfo struct {
		ip     string
		online bool
	}
	byAgent := map[string]agInfo{}
	ags := s.app.ag
	ags.mu.Lock()
	for _, x := range ags.Agents {
		byAgent[short(x.Inv.Hostname)] = agInfo{firstNonEmpty(x.Inv.IP, x.RemoteIP), s.app.agentOnline(x)}
	}
	ags.mu.Unlock()
	out := make([]row, 0, len(comps))
	adNames := map[string]bool{}
	for _, cp := range comps {
		rw := row{ADComp: cp, StaleDay: -1}
		adNames[short(cp.Name)] = true
		if d := byName[short(cp.Name)]; d != nil {
			rw.DevID, rw.IP, rw.Online, rw.Matched = d.ID, d.IP, d.Online, true
		} else if g, ok := byAgent[short(cp.Name)]; ok {
			rw.IP, rw.Online, rw.Matched = g.ip, g.online, true
		}
		if t, err := time.ParseInLocation("2006-01-02T15:04:05", cp.LastLogon, time.Local); err == nil {
			rw.StaleDay = int(time.Since(t).Hours() / 24)
			rw.Stale = rw.StaleDay >= c.StaleDays
		}
		if un := lastUser[short(cp.Name)]; un != "" {
			rw.UserSam = un
			if au, ok := adUsers[normSam(un)]; ok {
				rw.UserName, rw.UserMail = au.Name, au.Mail
			}
		}
		out = append(out, rw)
	}
	// envanterde olup AD'de olmayan (alan dışı) çevrimiçi Windows cihaz sayısı
	notAD := 0
	for _, d := range st.D.Devices {
		if d.Online && strings.Contains(strings.ToLower(firstNonEmpty(d.Override, d.DType)), "windows") {
			k := short(firstNonEmpty(d.DNSName, d.Hostname))
			if k == "" || !adNames[k] {
				notAD++
			}
		}
	}
	st.mu.RUnlock()
	jsonOut(w, 200, map[string]any{"comps": out, "at": at, "err": aerr, "not_in_ad": notAD, "stale_days": c.StaleDays})
}

// adUsersList: oltalama simülasyonu gibi hedef seçiminde kullanılmak üzere e-postası olan, etkin AD kullanıcıları.
func (s *Server) adUsersList(w http.ResponseWriter, r *http.Request, _ *User) {
	a := s.app.ad
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]ADUser, 0, len(a.Users))
	for _, u := range a.Users {
		if !u.Disabled && u.Mail != "" {
			out = append(out, u)
		}
	}
	jsonOut(w, 200, out)
}

func (a *App) adLoop(stop <-chan struct{}) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			c := a.adCfg()
			if !c.SyncEnabled || c.Host == "" {
				continue
			}
			a.ad.mu.Lock()
			at, _ := time.ParseInLocation("2006-01-02T15:04:05", a.ad.At, time.Local)
			a.ad.mu.Unlock()
			if time.Since(at) > 6*time.Hour {
				if _, err := a.adSync(); err != nil {
					log.Printf("AD eşitleme hatası: %v", err)
				}
			}
		}
	}
}

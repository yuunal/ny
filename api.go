package main

import (
	"context"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var webFS embed.FS

//go:embed agentbin
var agentFS embed.FS

var Version = "1.0.0"

type ctxKey int

const userKey ctxKey = 1

type Server struct {
	app     *App
	cfg     Config
	failM   sync.Mutex
	fails   map[string][]time.Time
	secure  bool
	apiReqM sync.Mutex
	apiReqs map[string][]time.Time // entegrasyon API hız sınırlama: anahtar öneki → son isteklerin zamanı
}

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func errOut(w http.ResponseWriter, code int, msg string) {
	jsonOut(w, code, map[string]any{"ok": false, "error": msg})
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func isLocal(r *http.Request) bool {
	ip := net.ParseIP(clientIP(r))
	return ip != nil && ip.IsLoopback()
}

func (s *Server) userOf(r *http.Request) *User {
	c, err := r.Cookie("agenv")
	if err != nil {
		return nil
	}
	name, ok := s.app.st.verifyCookie(c.Value)
	if !ok {
		return nil
	}
	s.app.st.mu.RLock()
	defer s.app.st.mu.RUnlock()
	if u := s.app.st.findUser(name); u != nil {
		cp := *u
		return &cp
	}
	return nil
}

// totpEnforced: yönetici bu kullanıcı için 2FA'yı zorunlu kılmış ama kullanıcı henüz
// kurmamış/açmamış — /api/me (durumu görmek için) ve /api/2fa/* (kurulum yapabilmek için)
// dışındaki tüm /api/* uçları, kurulum tamamlanana kadar engellenir.
func totpEnforced(u *User, path string) bool {
	if !u.TOTPRequired || u.TOTPOn {
		return false
	}
	return path != "/api/me" && !strings.HasPrefix(path, "/api/2fa/")
}

// passwordExpiryEnforced: parolanın süresi (Ayarlar > Erişim ve yedek'teki politika) dolduysa,
// kullanıcı yeni parola belirleyene kadar /api/me (durumu görmek/değiştirmek için) dışındaki
// tüm /api/* uçları engellenir.
func passwordExpiryEnforced(u *User, expiryDays int, path string) bool {
	if !passwordExpired(u, expiryDays) {
		return false
	}
	return path != "/api/me"
}

func (s *Server) auth(admin bool, h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.userOf(r)
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if u == nil {
			if isAPI {
				errOut(w, 401, "oturum gerekli")
			} else {
				http.Redirect(w, r, "/login?return="+url.QueryEscape(r.URL.Path), http.StatusFound)
			}
			return
		}
		if isAPI && totpEnforced(u, r.URL.Path) {
			errOut(w, 403, "yönetici hesabınız için iki adımlı doğrulamayı zorunlu kıldı; devam etmeden önce kurulumu tamamlayın")
			return
		}
		if isAPI && passwordExpiryEnforced(u, s.app.settings().Auth.PasswordExpiryDays, r.URL.Path) {
			errOut(w, 403, "parolanızın süresi doldu; devam etmeden önce yeni bir parola belirleyin")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Requested-With") != "ag" {
			errOut(w, 403, "geçersiz istek")
			return
		}
		if admin && u.Role != "admin" {
			errOut(w, 403, "bu işlem için yönetici yetkisi gerekir")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !strings.HasPrefix(r.URL.Path, "/api/license") {
			if ls := s.app.licenseStatus(); ls.ReadOnly {
				errOut(w, 402, "Deneme süresi doldu. Devam etmek için Ayarlar › Lisans bölümünden bir lisans anahtarı yükleyin. Mevcut veriler görüntülenmeye devam eder.")
				return
			}
		}
		h(w, r, u)
	}
}

// authRoles: auth()'a benzer, ancak admin yerine belirli rollerden birini ister
// (ör. BT Destek işlemleri için "admin" veya "teknisyen"). Diğer admin-only işlemler
// (Ayarlar, IMAP, vb.) için hâlâ auth(true, ...) kullanılır.
func (s *Server) authRoles(roles []string, h func(http.ResponseWriter, *http.Request, *User)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := s.userOf(r)
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		if u == nil {
			if isAPI {
				errOut(w, 401, "oturum gerekli")
			} else {
				http.Redirect(w, r, "/login?return="+url.QueryEscape(r.URL.Path), http.StatusFound)
			}
			return
		}
		if isAPI && totpEnforced(u, r.URL.Path) {
			errOut(w, 403, "yönetici hesabınız için iki adımlı doğrulamayı zorunlu kıldı; devam etmeden önce kurulumu tamamlayın")
			return
		}
		if isAPI && passwordExpiryEnforced(u, s.app.settings().Auth.PasswordExpiryDays, r.URL.Path) {
			errOut(w, 403, "parolanızın süresi doldu; devam etmeden önce yeni bir parola belirleyin")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Requested-With") != "ag" {
			errOut(w, 403, "geçersiz istek")
			return
		}
		ok := false
		for _, ro := range roles {
			if u.Role == ro {
				ok = true
				break
			}
		}
		if !ok {
			errOut(w, 403, "bu işlem için yetkiniz yok")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !strings.HasPrefix(r.URL.Path, "/api/license") {
			if ls := s.app.licenseStatus(); ls.ReadOnly {
				errOut(w, 402, "Deneme süresi doldu. Devam etmek için Ayarlar › Lisans bölümünden bir lisans anahtarı yükleyin. Mevcut veriler görüntülenmeye devam eder.")
				return
			}
		}
		h(w, r, u)
	}
}

func secHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; worker-src 'self' blob:; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) Routes() http.Handler {
	m := http.NewServeMux()
	page := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, _ := webFS.ReadFile("web/" + name)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Write(b)
		}
	}
	staticFile := func(path, ctype string, cache bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, err := webFS.ReadFile(path)
			if err != nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", ctype)
			if cache {
				w.Header().Set("Cache-Control", "public, max-age=86400")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			w.Write(b)
		}
	}
	m.HandleFunc("GET /favicon.ico", staticFile("web/favicon.ico", "image/x-icon", true))
	m.HandleFunc("GET /manifest.json", staticFile("web/manifest.json", "application/manifest+json; charset=utf-8", false))
	// sw.js kök kapsamda (/) servis edilir ki kayıt kapsamı tüm uygulamayı kapsasın.
	m.HandleFunc("GET /sw.js", staticFile("web/sw.js", "text/javascript; charset=utf-8", false))
	m.HandleFunc("GET /icons/icon-192.png", staticFile("web/icons/icon-192.png", "image/png", true))
	m.HandleFunc("GET /icons/icon-512.png", staticFile("web/icons/icon-512.png", "image/png", true))
	m.HandleFunc("GET /icons/icon-maskable-512.png", staticFile("web/icons/icon-maskable-512.png", "image/png", true))
	m.HandleFunc("GET /icons/apple-touch-icon.png", staticFile("web/icons/apple-touch-icon.png", "image/png", true))
	m.HandleFunc("GET /login", page("login.html"))
	m.HandleFunc("GET /assets/vis-network.min.js", func(w http.ResponseWriter, r *http.Request) {
		b, _ := webFS.ReadFile("web/vis-network.min.js")
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(b)
	})
	m.HandleFunc("GET /{$}", s.auth(false, func(w http.ResponseWriter, r *http.Request, _ *User) { page("index.html")(w, r) }))
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "agenv", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
		jsonOut(w, 200, map[string]any{"ok": true})
	})
	m.HandleFunc("GET /api/setup-status", func(w http.ResponseWriter, r *http.Request) {
		s.app.st.mu.RLock()
		n := len(s.app.st.D.Users)
		s.app.st.mu.RUnlock()
		jsonOut(w, 200, map[string]any{"needs_setup": n == 0, "local": isLocal(r)})
	})
	m.HandleFunc("POST /api/setup", s.setup)
	m.HandleFunc("GET /api/me", s.auth(false, func(w http.ResponseWriter, r *http.Request, u *User) {
		ls := s.app.licenseStatus()
		jsonOut(w, 200, map[string]any{"auth": true, "user": u.Name, "role": u.Role, "version": Version, "totp": u.TOTPOn, "totp_required": u.TOTPRequired, "https": s.secure,
			"display_name": u.DisplayName, "avatar": u.Avatar, "source": u.Source, "license": ls,
			"password_expired": passwordExpired(u, s.app.settings().Auth.PasswordExpiryDays)})
	}))
	m.HandleFunc("GET /api/state", s.auth(false, s.state))
	m.HandleFunc("GET /api/dashboard", s.auth(false, s.dashboard))
	m.HandleFunc("PUT /api/devices", s.auth(true, s.devUpdate))
	m.HandleFunc("DELETE /api/devices", s.auth(true, s.devDelete))
	m.HandleFunc("GET /api/scan", s.auth(false, func(w http.ResponseWriter, r *http.Request, _ *User) {
		jsonOut(w, 200, s.app.scanSnapshot())
	}))
	m.HandleFunc("POST /api/scan", s.auth(true, func(w http.ResponseWriter, r *http.Request, _ *User) {
		if !s.app.StartScan() {
			errOut(w, 409, "Tarama zaten çalışıyor")
			return
		}
		jsonOut(w, 200, map[string]any{"ok": true})
	}))
	m.HandleFunc("GET /api/traffic", s.auth(false, func(w http.ResponseWriter, r *http.Request, _ *User) {
		mins := clampInt(r.URL.Query().Get("minutes"), 15, 1, 1440)
		jsonOut(w, 200, map[string]any{"minutes": mins, "status": s.app.tr.statuses(), "per_ip": s.app.tr.perIP(mins)})
	}))
	m.HandleFunc("GET /api/traffic/series", s.auth(false, func(w http.ResponseWriter, r *http.Request, _ *User) {
		mins := clampInt(r.URL.Query().Get("minutes"), 60, 5, 1440)
		ip := r.URL.Query().Get("ip")
		jsonOut(w, 200, map[string]any{"ip": ip, "points": s.app.tr.series(ip, mins)})
	}))
	m.HandleFunc("GET /api/settings", s.auth(true, s.settingsGet))
	m.HandleFunc("PUT /api/settings", s.auth(true, s.settingsPut))
	m.HandleFunc("POST /api/settings/test-firewall", s.auth(true, s.testFirewall))
	m.HandleFunc("GET /api/users", s.auth(true, s.usersList))
	m.HandleFunc("POST /api/users", s.auth(true, s.userAdd))
	m.HandleFunc("PUT /api/users", s.auth(true, s.userUpdate))
	m.HandleFunc("DELETE /api/users", s.auth(true, s.userDelete))
	m.HandleFunc("GET /api/four-eyes", s.auth(true, s.pendingOpsList))
	m.HandleFunc("POST /api/four-eyes/decide", s.auth(true, s.fourEyesDecide))
	m.HandleFunc("GET /api/settings/four-eyes", s.auth(true, s.fourEyesSettingsGet))
	m.HandleFunc("PUT /api/settings/four-eyes", s.auth(true, s.fourEyesSettingsPut))
	m.HandleFunc("GET /api/export.csv", s.auth(false, s.exportCSV))
	m.HandleFunc("POST /agent/enroll", s.agentEnroll)
	m.HandleFunc("POST /agent/checkin", s.agentCheckin)
	m.HandleFunc("GET /agent/download", s.agentDownload)
	m.HandleFunc("GET /api/agents", s.auth(false, s.agentsList))
	m.HandleFunc("GET /api/agents/software", s.auth(false, s.agentSoftware))
	m.HandleFunc("GET /api/software", s.auth(false, s.softwareAgg))
	m.HandleFunc("GET /api/software/pcs", s.auth(false, s.softwarePCs))
	m.HandleFunc("DELETE /api/agents", s.auth(true, s.agentDelete))
	m.HandleFunc("POST /api/agents/command", s.auth(true, s.agentCommand))
	m.HandleFunc("GET /api/commands", s.auth(false, s.commandsList))
	m.HandleFunc("GET /api/audit", s.auth(true, s.auditList))
	m.HandleFunc("GET /api/agents/enroll-info", s.auth(true, s.enrollInfo))
	m.HandleFunc("POST /api/agents/winrm-install", s.auth(true, s.winrmInstall))
	m.HandleFunc("POST /api/agents/enroll-info", s.auth(true, s.enrollInfo))
	m.HandleFunc("PUT /api/devices/bulk", s.auth(true, s.devBulk))
	m.HandleFunc("GET /api/update", s.auth(true, s.updateGet))
	m.HandleFunc("PUT /api/update", s.auth(true, s.updatePut))
	m.HandleFunc("POST /api/update/check", s.auth(true, s.updateCheck))
	m.HandleFunc("POST /api/update/apply", s.auth(true, s.updateApply))
	m.HandleFunc("GET /api/license", s.auth(false, s.licenseGet))
	m.HandleFunc("PUT /api/license", s.auth(true, s.licensePut))
	m.HandleFunc("PUT /api/me", s.auth(false, s.meUpdate))
	m.HandleFunc("PUT /api/me/avatar", s.auth(false, s.meAvatar))
	m.HandleFunc("GET /avatar/{file}", s.auth(false, s.avatarServe))
	m.HandleFunc("GET /api/server/detail", s.auth(false, s.serverDetail))
	m.HandleFunc("GET /api/patches", s.auth(true, s.patchesList))
	m.HandleFunc("GET /api/security", s.auth(true, s.securityList))
	m.HandleFunc("GET /api/patches/network", s.auth(true, s.patchesNetwork))
	m.HandleFunc("GET /api/patches/window", s.auth(true, s.patchWindowGet))
	m.HandleFunc("PUT /api/patches/window", s.auth(true, s.patchWindowPut))
	m.HandleFunc("GET /api/helpdesk/tickets", s.auth(false, s.hdList))
	m.HandleFunc("GET /api/helpdesk/tickets/{id}", s.auth(false, s.hdGet))
	m.HandleFunc("POST /api/helpdesk/tickets", s.authRoles(hdRoles, s.hdCreate))
	m.HandleFunc("POST /api/helpdesk/tickets/{id}/reply", s.authRoles(hdRoles, s.hdReply))
	m.HandleFunc("POST /api/helpdesk/tickets/{id}/update", s.authRoles(hdRoles, s.hdUpdate))
	m.HandleFunc("POST /api/helpdesk/tickets/{id}/passive", s.auth(true, s.hdSetPassive))
	m.HandleFunc("GET /api/certs", s.auth(true, s.certsList))
	m.HandleFunc("PUT /api/certs", s.auth(true, s.certsPut))
	m.HandleFunc("POST /api/certs/check-now", s.auth(true, s.certsCheckNow))
	m.HandleFunc("GET /api/helpdesk/technicians", s.authRoles(hdRoles, s.hdTechnicians))
	m.HandleFunc("GET /api/helpdesk/templates", s.authRoles(hdRoles, s.hdTemplates))
	m.HandleFunc("GET /api/helpdesk/settings", s.auth(true, s.hdSettingsGet))
	m.HandleFunc("PUT /api/helpdesk/settings", s.auth(true, s.hdSettingsPut))
	m.HandleFunc("POST /api/helpdesk/test-imap", s.auth(true, s.hdTestIMAP))
	m.HandleFunc("POST /api/helpdesk/poll-now", s.auth(true, s.hdPollNow))
	m.HandleFunc("GET /api/wiki", s.auth(false, s.wikiList))
	m.HandleFunc("GET /api/wiki/{slug}", s.auth(false, s.wikiGet))
	m.HandleFunc("PUT /api/wiki/{slug}", s.auth(true, s.wikiPut))
	m.HandleFunc("DELETE /api/wiki/{slug}", s.auth(true, s.wikiDelete))
	m.HandleFunc("GET /api/ad/settings", s.auth(true, s.adSettingsGet))
	m.HandleFunc("PUT /api/ad/settings", s.auth(true, s.adSettingsPut))
	m.HandleFunc("POST /api/ad/test", s.auth(true, s.adTest))
	m.HandleFunc("POST /api/ad/sync", s.auth(true, s.adSyncNow))
	m.HandleFunc("GET /api/ad/computers", s.auth(false, s.adComputers))
	m.HandleFunc("GET /api/ad/users", s.auth(false, s.adUsersList))
	m.HandleFunc("GET /api/alerts", s.auth(false, s.alertsList))
	m.HandleFunc("POST /api/alerts/ack", s.auth(true, s.alertsAck))
	m.HandleFunc("POST /api/alerts/resolve", s.auth(true, s.alertsResolve))
	m.HandleFunc("GET /api/alerts/info", s.auth(false, s.alertInfo))
	m.HandleFunc("POST /api/alerts/closeport", s.auth(true, s.alertClosePort))
	m.HandleFunc("GET /api/assets", s.auth(false, s.assetsList))
	m.HandleFunc("POST /api/assets", s.auth(true, s.assetCreate))
	m.HandleFunc("POST /api/assets/action", s.auth(true, s.assetAction))
	m.HandleFunc("GET /api/assets/template", s.auth(false, s.assetTemplateGet))
	m.HandleFunc("GET /api/assets/logo", s.auth(false, s.assetLogo))
	m.HandleFunc("GET /api/assets/discovered", s.auth(false, s.assetDiscovered))
	m.HandleFunc("POST /api/assets/import-discovered", s.auth(true, s.assetImportDisc))
	m.HandleFunc("POST /api/assets/enrich", s.auth(true, s.assetEnrich))
	m.HandleFunc("POST /api/assets/link", s.auth(true, s.assetLink))
	m.HandleFunc("POST /api/assets/import", s.auth(true, s.assetImportXLSX))
	m.HandleFunc("PUT /api/assets/cfg", s.auth(true, s.assetCfgPut))
	m.HandleFunc("GET /api/assets/docs", s.auth(false, s.assetDocs))
	m.HandleFunc("POST /api/assets/doc", s.auth(true, s.assetDocCreate))
	m.HandleFunc("GET /api/assets/doc/{no}/print", s.auth(false, s.assetDocPrint))
	m.HandleFunc("GET /api/assets/doc/{no}/qr.png", s.auth(false, s.assetDocQR))
	m.HandleFunc("GET /d/{no}", s.auth(false, s.assetDocVerify))
	m.HandleFunc("GET /api/assets/salvage", s.auth(false, s.salvList))
	m.HandleFunc("PUT /api/assets/salvage", s.auth(true, s.salvPut))
	m.HandleFunc("DELETE /api/assets/salvage", s.auth(true, s.salvDelete))
	m.HandleFunc("POST /api/assets/salvage/from-assets", s.auth(true, s.salvFromAssets))
	m.HandleFunc("GET /api/assets/salvage/print", s.auth(false, s.salvPrint))
	m.HandleFunc("GET /api/assets/item/{id}", s.auth(false, s.assetGet))
	m.HandleFunc("PUT /api/assets/item/{id}", s.auth(true, s.assetUpdate))
	m.HandleFunc("DELETE /api/assets/item/{id}", s.auth(true, s.assetDelete))
	m.HandleFunc("GET /api/assets/item/{id}/qr.png", s.auth(false, s.assetQRPng))
	m.HandleFunc("GET /api/assets/item/{id}/label", s.auth(false, s.assetLabelPrint))
	m.HandleFunc("GET /api/assets/labels", s.auth(false, s.assetLabelsBulk))
	m.HandleFunc("GET /a/{id}", s.auth(false, func(w http.ResponseWriter, r *http.Request, _ *User) { page("index.html")(w, r) }))
	m.HandleFunc("GET /api/usb", s.auth(false, s.usbList))
	m.HandleFunc("GET /api/backup-status", s.auth(false, s.backupList))
	m.HandleFunc("POST /api/backup-status/restore-test", s.auth(true, s.restoreTestMark))
	m.HandleFunc("POST /api/usb/mark", s.auth(true, s.usbMark))
	m.HandleFunc("GET /api/software/removed", s.auth(false, s.swRemoved))
	m.HandleFunc("GET /api/agents/update", s.auth(true, s.agentUpdateGet))
	m.HandleFunc("PUT /api/agents/update", s.auth(true, s.agentUpdatePut))
	m.HandleFunc("GET /api/sessions/days", s.auth(false, s.sessDays))
	m.HandleFunc("GET /api/sessions/hosts", s.auth(false, s.sessHosts))
	m.HandleFunc("GET /api/sessions/events", s.auth(false, s.sessEvents))
	m.HandleFunc("GET /api/sessions/cfg", s.auth(false, s.sessCfgGet))
	m.HandleFunc("PUT /api/sessions/cfg", s.auth(true, s.sessCfgPut))
	m.HandleFunc("GET /api/vuln", s.auth(false, s.vulnList))
	m.HandleFunc("GET /api/vuln/status", s.auth(false, s.vulnStatus))
	m.HandleFunc("GET /api/vuln/kb", s.auth(false, s.vulnKB))
	m.HandleFunc("GET /api/vuln/export", s.auth(false, s.vulnExport))
	m.HandleFunc("POST /api/vuln/scan", s.auth(true, s.vulnScan))
	m.HandleFunc("POST /api/vuln/stop", s.auth(true, s.vulnStop))
	m.HandleFunc("POST /api/vuln/closeport", s.auth(true, s.vulnClosePort))
	m.HandleFunc("PUT /api/vuln/finding", s.auth(true, s.vulnFinding))
	m.HandleFunc("PUT /api/vuln/cfg", s.auth(true, s.vulnCfgPut))
	m.HandleFunc("GET /api/vuln/report", s.auth(false, s.vulnReport))
	m.HandleFunc("GET /api/vuln/report.csv", s.auth(false, s.vulnReportCSV))
	m.HandleFunc("GET /api/vuln/sched", s.auth(false, s.vulnSchedGet))
	m.HandleFunc("PUT /api/vuln/sched", s.auth(true, s.vulnSchedPut))
	m.HandleFunc("POST /api/vuln/exempt", s.auth(true, s.vulnExempt))
	m.HandleFunc("GET /api/pentest/cfg", s.auth(false, s.pentestCfgGet))
	m.HandleFunc("PUT /api/pentest/cfg", s.auth(true, s.pentestCfgPut))
	m.HandleFunc("POST /api/pentest/web/scan", s.auth(true, s.pentestWebScan))
	m.HandleFunc("POST /api/pentest/firewall/scan", s.auth(true, s.pentestFWScan))
	m.HandleFunc("GET /api/phish/templates", s.auth(false, s.phishTemplates))
	m.HandleFunc("PUT /api/phish/templates", s.auth(true, s.phishTemplatePut))
	m.HandleFunc("DELETE /api/phish/templates", s.auth(true, s.phishTemplateDelete))
	m.HandleFunc("GET /api/phish/campaigns", s.auth(false, s.phishCampaigns))
	m.HandleFunc("GET /api/phish/campaign", s.auth(false, s.phishCampaignGet))
	m.HandleFunc("POST /api/phish/campaign", s.auth(true, s.phishCampaignCreate))
	m.HandleFunc("PUT /api/phish/campaign", s.auth(true, s.phishCampaignUpdate))
	m.HandleFunc("POST /api/phish/campaign/start", s.auth(true, s.phishCampaignStart))
	m.HandleFunc("POST /api/phish/campaign/aware", s.auth(true, s.phishCampaignAware))
	m.HandleFunc("DELETE /api/phish/campaign", s.auth(true, s.phishCampaignDelete))
	m.HandleFunc("GET /api/phish/campaign/export.csv", s.auth(false, s.phishExport))
	m.HandleFunc("GET /p/o/{tok}", s.phishPixel)
	m.HandleFunc("GET /p/l/{tok}", s.phishLand)
	m.HandleFunc("POST /p/s/{tok}", s.phishSubmit)
	m.HandleFunc("GET /api/svc/all", s.auth(false, s.svcAll))
	m.HandleFunc("GET /api/svc/hosts", s.auth(false, s.svcHosts))
	m.HandleFunc("GET /api/svc/agent", s.auth(false, s.svcAgent))
	m.HandleFunc("POST /api/svc/control", s.auth(true, s.svcControl))
	m.HandleFunc("POST /api/svc/collect", s.auth(true, s.svcCollect))
	m.HandleFunc("GET /api/compliance/agent", s.auth(false, s.complianceAgent))
	m.HandleFunc("GET /api/vpn", s.auth(false, s.vpnList))
	m.HandleFunc("GET /api/ports/catalog", s.auth(false, s.portsCatalog))
	m.HandleFunc("GET /api/alerts/settings", s.auth(true, s.alertSettingsGet))
	m.HandleFunc("PUT /api/alerts/settings", s.auth(true, s.alertSettingsPut))
	m.HandleFunc("POST /api/alerts/test", s.auth(true, s.alertTest))
	m.HandleFunc("GET /api/settings/digest", s.auth(true, s.digestSettingsGet))
	m.HandleFunc("PUT /api/settings/digest", s.auth(true, s.digestSettingsPut))
	m.HandleFunc("POST /api/digest/test", s.auth(true, s.digestTest))
	m.HandleFunc("GET /api/traffic/apps", s.auth(false, s.trafficApps))
	m.HandleFunc("GET /api/shadow-it", s.auth(false, s.shadowITList))
	m.HandleFunc("GET /api/location-health", s.auth(false, s.locationHealthList))
	m.HandleFunc("GET /api/settings/shadow-it", s.auth(true, s.shadowITSettingsGet))
	m.HandleFunc("PUT /api/settings/shadow-it", s.auth(true, s.shadowITSettingsPut))
	m.HandleFunc("GET /api/traffic/blocked", s.auth(false, s.trafficBlocked))
	m.HandleFunc("GET /api/software/policy", s.auth(false, s.swPolicyGet))
	m.HandleFunc("PUT /api/software/policy", s.auth(true, s.swPolicyPut))
	m.HandleFunc("GET /api/software/licenses", s.auth(false, s.swLicensesList))
	m.HandleFunc("PUT /api/software/licenses", s.auth(true, s.swLicensesPut))
	m.HandleFunc("POST /api/2fa/setup", s.auth(false, s.totpSetup))
	m.HandleFunc("POST /api/2fa/enable", s.auth(false, s.totpEnable))
	m.HandleFunc("POST /api/2fa/disable", s.auth(false, s.totpDisable))
	m.HandleFunc("DELETE /api/users/2fa", s.auth(true, s.totpReset))
	m.HandleFunc("GET /api/backup", s.auth(true, s.backup))
	m.HandleFunc("GET /api/admin/access", s.auth(true, s.accessGet))
	m.HandleFunc("PUT /api/admin/access", s.auth(true, s.accessPut))
	m.HandleFunc("POST /api/admin/restart", s.auth(true, s.restart))
	m.HandleFunc("GET /api/settings/integration", s.auth(true, s.integrationGet))
	m.HandleFunc("PUT /api/settings/integration", s.auth(true, s.integrationSettingsPut))
	m.HandleFunc("POST /api/settings/integration-key", s.auth(true, s.integrationKeyCreate))
	m.HandleFunc("DELETE /api/settings/integration-key", s.auth(true, s.integrationKeyRevoke))
	m.HandleFunc("GET /api/ext/status", s.authAPIKey(s.extStatus))
	m.HandleFunc("GET /api/ext/devices", s.authAPIKey(s.extDevices))
	m.HandleFunc("GET /api/ext/alerts", s.authAPIKey(s.extAlerts))
	m.HandleFunc("GET /api/ext/compliance", s.authAPIKey(s.extCompliance))
	return secHeaders(m)
}

func clampInt(v string, def, lo, hi int) int {
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
		n = def
	}
	return min(max(n, lo), hi)
}

// apiRateLimited: entegrasyon API'si için dakikalık kayan pencere hız sınırlaması.
// key: genelde anahtar öneki (tüm istemciler için ortak sınır yerine anahtar başına sınır).
func (s *Server) apiRateLimited(key string, limit int) bool {
	s.apiReqM.Lock()
	defer s.apiReqM.Unlock()
	if s.apiReqs == nil {
		s.apiReqs = map[string][]time.Time{}
	}
	cut := time.Now().Add(-1 * time.Minute)
	var keep []time.Time
	for _, t := range s.apiReqs[key] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= max(1, limit) {
		s.apiReqs[key] = keep
		return true
	}
	s.apiReqs[key] = append(keep, time.Now())
	return false
}

// ---- giriş ----
func (s *Server) tooManyFails(ip string) bool {
	s.failM.Lock()
	defer s.failM.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	var keep []time.Time
	for _, t := range s.fails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	s.fails[ip] = keep
	return len(keep) >= max(1, s.app.settings().Auth.MaxFailures)
}

func (s *Server) setCookie(w http.ResponseWriter, user string) {
	hours := max(1, s.app.settings().Auth.SessionHours)
	exp := time.Now().Add(time.Duration(hours) * time.Hour)
	http.SetCookie(w, &http.Cookie{Name: "agenv", Value: s.app.st.signCookie(user, exp), Path: "/", Expires: exp,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secure})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.tooManyFails(ip) {
		errOut(w, 429, "Çok fazla başarısız deneme. 10 dakika sonra tekrar deneyin.")
		return
	}
	var b struct{ Username, Password, Code string }
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	s.app.st.mu.RLock()
	u := s.app.st.findUser(b.Username)
	var hash, name string
	if u != nil {
		hash, name = u.Hash, u.Name
	}
	s.app.st.mu.RUnlock()
	isAD := u != nil && u.Source == "ad"
	okAuth := u != nil && !isAD && CheckPassword(hash, b.Password)
	if !okAuth && (u == nil || isAD) && s.app.adCfg().Enabled {
		// yerel hesap yoksa (ya da hesap AD kaynaklıysa) Active Directory'de doğrula
		if sam, role, err := s.app.adAuth(b.Username, b.Password); err == nil && role != "" {
			if nm := s.upsertADUser(sam, role); nm != "" {
				okAuth, name = true, nm
			}
		} else if err != nil {
			log.Printf("AD girişi reddedildi (%s): %v", samOf(b.Username), err)
		}
	}
	if !okAuth {
		if u == nil { // zamanlama farkını azalt
			CheckPassword("pbkdf2$1000$00$00", b.Password)
		}
		s.failM.Lock()
		s.fails[ip] = append(s.fails[ip], time.Now())
		s.failM.Unlock()
		s.audit(b.Username, "giriş başarısız", ip)
		errOut(w, 401, "Kullanıcı adı veya parola hatalı")
		return
	}
	s.app.st.mu.RLock()
	need := false
	if uu := s.app.st.findUser(name); uu != nil {
		need = uu.TOTPOn
	}
	s.app.st.mu.RUnlock()
	if need {
		if strings.TrimSpace(b.Code) == "" {
			jsonOut(w, 200, map[string]any{"ok": false, "need_code": true})
			return
		}
		if !s.verifyUserTOTP(name, b.Code) {
			s.failM.Lock()
			s.fails[ip] = append(s.fails[ip], time.Now())
			s.failM.Unlock()
			s.audit(name, "giriş başarısız (2. adım)", ip)
			errOut(w, 401, "Doğrulama kodu yanlış")
			return
		}
	}
	s.audit(name, "giriş", ip)
	s.setCookie(w, name)
	jsonOut(w, 200, map[string]any{"ok": true})
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{2,40}$`)

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	if !isLocal(r) {
		errOut(w, 403, "İlk kurulum yalnızca sunucunun kendisinden (localhost) yapılabilir.")
		return
	}
	var b struct{ Username, Password string }
	if readJSON(r, &b) != nil || !nameRe.MatchString(b.Username) {
		errOut(w, 400, "Kullanıcı adı 2-40 karakter olmalı (harf, rakam, . _ -)")
		return
	}
	if len(b.Password) < 8 {
		errOut(w, 400, "Parola en az 8 karakter olmalı")
		return
	}
	s.app.st.mu.Lock()
	if len(s.app.st.D.Users) > 0 {
		s.app.st.mu.Unlock()
		errOut(w, 409, "Kurulum zaten tamamlanmış")
		return
	}
	s.app.st.D.Users = append(s.app.st.D.Users, User{Name: b.Username, Hash: HashPassword(b.Password), Role: "admin", Created: nowISO()})
	s.app.st.saveLocked()
	s.app.st.mu.Unlock()
	s.setCookie(w, b.Username)
	jsonOut(w, 200, map[string]any{"ok": true})
}

// ---- envanter ----
type devOut struct {
	Device
	Type string `json:"dtype"`
	New  bool   `json:"new"`
}

func ipKey(ip string) uint32 {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return 0
	}
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func (a *App) devices() []devOut {
	a.st.mu.RLock()
	defer a.st.mu.RUnlock()
	after := ""
	if t, err := time.ParseInLocation("2006-01-02T15:04:05", a.st.D.Meta.FirstScan, time.Local); err == nil {
		after = t.Add(time.Hour).Format("2006-01-02T15:04:05")
	}
	week := time.Now().AddDate(0, 0, -7).Format("2006-01-02T15:04:05")
	out := make([]devOut, 0, len(a.st.D.Devices))
	for _, d := range a.st.D.Devices {
		o := devOut{Device: *d, Type: firstNonEmpty(d.Override, d.DType)}
		o.New = after != "" && d.FirstSeen > after && d.FirstSeen > week && !d.Approved
		if o.Sources == nil {
			o.Sources = []string{}
		}
		if o.Ports == nil {
			o.Ports = []int{}
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if ki, kj := ipKey(out[i].IP), ipKey(out[j].IP); ki != kj {
			return ki < kj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Server) state(w http.ResponseWriter, r *http.Request, _ *User) {
	a := s.app
	set := a.settings()
	a.st.mu.RLock()
	meta := a.st.D.Meta
	a.st.mu.RUnlock()
	fws := []map[string]string{}
	for _, f := range set.Firewalls {
		fws = append(fws, map[string]string{"name": f.Name})
	}
	subs := meta.Subnets
	if subs == nil {
		subs = []SubnetInfo{}
	}
	jsonOut(w, 200, map[string]any{"devices": a.devices(), "meta": map[string]any{
		"firewalls": fws, "subnets": subs, "last_scan": meta.LastScan, "dns_server": set.DNSServer}})
}

func (s *Server) devUpdate(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.URL.Query().Get("id")
	var b map[string]any
	if readJSON(r, &b) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	str := func(k string) (string, bool) {
		v, ok := b[k].(string)
		return truncate(v, 500), ok
	}
	s.app.st.mu.Lock()
	defer s.app.st.mu.Unlock()
	d := s.app.st.D.Devices[id]
	if d == nil {
		errOut(w, 404, "cihaz bulunamadı")
		return
	}
	if v, ok := str("owner"); ok {
		d.Owner = v
	}
	if v, ok := str("location"); ok {
		d.Location = v
	}
	if v, ok := str("notes"); ok {
		d.Notes = v
	}
	if v, ok := str("dtype_override"); ok {
		d.Override = v
	}
	if v, ok := b["approved"].(bool); ok {
		d.Approved = v
	}
	s.app.st.saveLocked()
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) devDelete(w http.ResponseWriter, r *http.Request, _ *User) {
	s.app.st.mu.Lock()
	delete(s.app.st.D.Devices, r.URL.Query().Get("id"))
	s.app.st.saveLocked()
	s.app.st.mu.Unlock()
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) exportCSV(w http.ResponseWriter, r *http.Request, _ *User) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=ag-envanteri.csv")
	w.Write([]byte("\ufeff"))
	cw := csv.NewWriter(w)
	cw.Comma = ';'
	cw.Write([]string{"IP", "MAC", "DNS adı", "DHCP adı", "Üretici", "Tür", "Lokasyon", "Alt ağ", "Arayüz", "Zone", "Açık portlar", "Kaynaklar", "Durum", "İlk görülme", "Son görülme", "Sahibi", "Konum", "Not"})
	for _, d := range s.app.devices() {
		ports := make([]string, len(d.Ports))
		for i, p := range d.Ports {
			ports[i] = fmt.Sprint(p)
		}
		st := "Çevrimdışı"
		if d.Online {
			st = "Çevrimiçi"
		}
		cw.Write([]string{d.IP, d.MAC, d.DNSName, d.Hostname, d.Vendor, d.Type, d.Site, d.Subnet, d.Iface, d.Zone,
			strings.Join(ports, ","), strings.Join(d.Sources, ","), st, d.FirstSeen, d.LastSeen, d.Owner, d.Location, d.Notes})
	}
	cw.Flush()
}

// ---- panel özeti ----
func outboundIP() string {
	c, err := net.Dial("udp", "192.0.2.1:9")
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, _ *User) {
	a := s.app
	devs := a.devices()
	set := a.settings()
	on, nw := 0, 0
	byType, bySite := map[string]int{}, map[string]int{}
	recent := []devOut{}
	for _, d := range devs {
		if d.Online {
			on++
		}
		if d.New {
			nw++
			recent = append(recent, d)
		}
		byType[d.Type]++
		bySite[firstNonEmpty(d.Site, "Diğer")]++
	}
	sort.Slice(recent, func(i, j int) bool {
		if recent[i].FirstSeen != recent[j].FirstSeen {
			return recent[i].FirstSeen > recent[j].FirstSeen
		}
		if ki, kj := ipKey(recent[i].IP), ipKey(recent[j].IP); ki != kj {
			return ki < kj
		}
		return recent[i].ID < recent[j].ID
	})
	if len(recent) > 8 {
		recent = recent[:8]
	}
	type kv struct {
		K string `json:"k"`
		V int    `json:"v"`
	}
	toList := func(m map[string]int) []kv {
		l := []kv{}
		for k, v := range m {
			l = append(l, kv{k, v})
		}
		sort.Slice(l, func(i, j int) bool { return l[i].V > l[j].V || (l[i].V == l[j].V && l[i].K < l[j].K) })
		return l
	}
	// en çok trafik yapanlar (son 60 dk)
	per := a.tr.perIP(60)
	names := map[string]string{}
	for _, d := range devs {
		names[d.IP] = firstNonEmpty(strings.Split(firstNonEmpty(d.DNSName, d.Hostname), ".")[0], d.IP)
	}
	type tk struct {
		IP   string `json:"ip"`
		Name string `json:"name"`
		In   int64  `json:"in"`
		Out  int64  `json:"out"`
	}
	top := []tk{}
	for ip, v := range per {
		top = append(top, tk{ip, names[ip], v.In, v.Out})
	}
	sort.Slice(top, func(i, j int) bool {
		if ti, tj := top[i].In+top[i].Out, top[j].In+top[j].Out; ti != tj {
			return ti > tj
		}
		return top[i].IP < top[j].IP
	})
	if len(top) > 8 {
		top = top[:8]
	}
	a.st.mu.RLock()
	meta := a.st.D.Meta
	nusers := len(a.st.D.Users)
	var size int64
	if fi, err := os.Stat(a.st.path); err == nil {
		size = fi.Size()
	}
	a.st.mu.RUnlock()
	fwStatus := []map[string]any{}
	tst := a.tr.statuses()
	for _, f := range set.Firewalls {
		st := tst[f.Name]
		fwStatus = append(fwStatus, map[string]any{"name": f.Name, "host": f.Host, "traffic": f.Traffic, "key": a.st.SecretHas("fw:" + f.ID),
			"last_poll": st.LastPoll, "error": st.Error})
	}
	a.evalAlertsIfStale()
	a.tr.mu.Lock()
	blockedToday := a.tr.Deny[time.Now().Format("2006-01-02")+"|*"]
	a.tr.mu.Unlock()
	live := a.tr.rateSeries(nil, 60)
	var tot24 int64
	for _, v := range a.tr.rateSeries(nil, 24*60) {
		tot24 += v
	}
	fwRates := []map[string]any{}
	for _, f := range set.Firewalls {
		nets := a.fwNets(f.Name)
		ser := a.tr.rateSeries(func(ip string) bool {
			ad, err := netip.ParseAddr(ip)
			if err != nil {
				return false
			}
			for _, n := range nets {
				if n.Contains(ad) {
					return true
				}
			}
			return false
		}, 30)
		fwRates = append(fwRates, map[string]any{"name": f.Name, "series": ser})
	}
	agTotal, agOn := 0, 0
	a.ag.mu.Lock()
	for _, x := range a.ag.Agents {
		agTotal++
		if a.agentOnline(x) {
			agOn++
		}
	}
	a.ag.mu.Unlock()
	scan := a.scanSnapshot()
	jsonOut(w, 200, map[string]any{
		"server":  map[string]any{"ip": outboundIP(), "uptime_sec": int(time.Since(a.start).Seconds()), "version": Version, "store_bytes": size, "users": nusers},
		"counts":  map[string]int{"total": len(devs), "online": on, "offline": len(devs) - on, "new": nw},
		"by_type": toList(byType), "by_site": toList(bySite), "last_scan": meta.LastScan, "scan": scan,
		"traffic_series": a.tr.totalSeries(24*60, 30), "top": top, "recent": recent, "firewalls": fwStatus,
		"subnets": len(meta.Subnets), "dns": set.DNSServer,
		"alerts": a.alertSummary(8), "blocked_today": blockedToday, "sys": sysStat(a.st.dir), "live": live, "fw_rates": fwRates, "traffic24_bytes": tot24, "agents": agTotal, "agents_online": agOn,
	})
}

var _ = context.Background

// upsertADUser: AD'de doğrulanan kullanıcı için yerel kayıt (parolasız) oluşturur/günceller; rol her girişte grup üyeliğinden gelir.
func (s *Server) upsertADUser(sam, role string) string {
	st := s.app.st
	st.mu.Lock()
	defer st.mu.Unlock()
	if u := st.findUser(sam); u != nil {
		if u.Source != "ad" {
			return "" // aynı adlı yerel hesabı ele geçirme
		}
		if u.Role != role {
			u.Role = role
			st.saveLocked()
		}
		return u.Name
	}
	st.D.Users = append(st.D.Users, User{Name: sam, Hash: "!", Role: role, Source: "ad", Created: time.Now().Format("2006-01-02T15:04:05")})
	st.saveLocked()
	return sam
}

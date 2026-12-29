package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- depo

type PhishTemplate struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	FromName string `json:"from_name"`
	Subject  string `json:"subject"`
	Body     string `json:"body"`    // HTML; {{isim}} ve {{link}} yer tutucuları
	Landing  string `json:"landing"` // sahte sayfa HTML; {{isim}} yer tutucusu, form #pf otomatik eklenir
	Builtin  bool   `json:"builtin"`
}

type PhishTarget struct {
	ID          string `json:"id"`
	Token       string `json:"token"`
	Name        string `json:"name"`
	Email       string `json:"email"`
	SentAt      string `json:"sent_at,omitempty"`
	SendErr     string `json:"send_err,omitempty"`
	OpenedAt    string `json:"opened_at,omitempty"`
	OpenIP      string `json:"open_ip,omitempty"`
	ClickedAt   string `json:"clicked_at,omitempty"`
	ClickIP     string `json:"click_ip,omitempty"`
	ClickUA     string `json:"click_ua,omitempty"`
	SubmittedAt string `json:"submitted_at,omitempty"`
	SubmitField string `json:"submit_field,omitempty"` // yalnızca girilen kullanıcı adı/e-posta; parola hiçbir zaman gönderilmez/saklanmaz
	AwareAt     string `json:"aware_at,omitempty"`
	AwareErr    string `json:"aware_err,omitempty"`
}

type PhishCampaign struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	TemplateID string         `json:"template_id"`
	Category   string         `json:"category"`
	FromName   string         `json:"from_name"`
	FromEmail  string         `json:"from_email,omitempty"` // boşsa Ayarlar › Uyarılar SMTP adresi kullanılır; simülasyon amacıyla serbestçe yazılabilir
	Subject    string         `json:"subject"`
	Body       string         `json:"body"`
	Landing    string         `json:"landing"`
	BaseURL    string         `json:"base_url"`
	Created    string         `json:"created"`
	Started    string         `json:"started,omitempty"`
	Finished   string         `json:"finished,omitempty"`
	Status     string         `json:"status"` // taslak | gönderiliyor | tamamlandı
	By         string         `json:"by"`
	Targets    []*PhishTarget `json:"targets"`
	sending    bool
}

type PhishStore struct {
	mu        sync.Mutex
	path      string
	Templates []*PhishTemplate `json:"templates"`
	Campaigns []*PhishCampaign `json:"campaigns"`
	dirty     bool
	tok       map[string]*PhishTarget
	tokCamp   map[string]*PhishCampaign
}

func NewPhishStore(dir string) *PhishStore {
	p := &PhishStore{path: filepath.Join(dir, "phish.json")}
	if b, err := os.ReadFile(p.path); err == nil {
		json.Unmarshal(b, p)
	}
	if len(p.Templates) == 0 {
		p.Templates = defaultPhishTemplates()
		p.dirty = true
	}
	p.reindex()
	return p
}

func (p *PhishStore) reindex() {
	p.tok = map[string]*PhishTarget{}
	p.tokCamp = map[string]*PhishCampaign{}
	for _, c := range p.Campaigns {
		for _, t := range c.Targets {
			p.tok[t.Token] = t
			p.tokCamp[t.Token] = c
		}
	}
}

func (p *PhishStore) persist() {
	p.mu.Lock()
	if !p.dirty {
		p.mu.Unlock()
		return
	}
	b, _ := json.MarshalIndent(p, "", " ")
	p.dirty = false
	p.mu.Unlock()
	tmp := p.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, p.path)
	}
}

func defaultPhishTemplates() []*PhishTemplate {
	tip := `<p style="color:#888;font-size:12px;margin-top:24px">Bu e-posta, Network Yönetimi uygulaması tarafından yürütülen bir oltalama (phishing) farkındalık simülasyonudur.</p>`
	_ = tip
	mk := func(id, name, cat, from, subj, body, landing string) *PhishTemplate {
		return &PhishTemplate{ID: id, Name: name, Category: cat, FromName: from, Subject: subj, Body: body, Landing: landing, Builtin: true}
	}
	loginLanding := func(title, sub string) string {
		return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` + title + `</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;background:#eef1f4;margin:0;display:flex;align-items:center;justify-content:center;min-height:100vh}
.c{background:#fff;border-radius:10px;box-shadow:0 10px 30px #0002;padding:36px;width:340px}
.c h1{font-size:20px;margin:0 0 6px}.c p{color:#666;font-size:13px;margin:0 0 20px}
.c input{width:100%;box-sizing:border-box;padding:10px 12px;margin-bottom:12px;border:1px solid #d6dce2;border-radius:6px;font-size:14px}
.c button{width:100%;padding:10px;background:#2d52b3;color:#fff;border:0;border-radius:6px;font-size:14px;cursor:pointer}</style></head>
<body><div class="c"><h1>` + title + `</h1><p>` + sub + ` — Sayın {{isim}}</p>
<form id="pf"><input name="u" placeholder="Kullanıcı adı / e-posta" autocomplete="username"><input type="password" placeholder="Parola" autocomplete="current-password"><button type="submit">Giriş yap</button></form>
</div></body></html>`
	}
	return []*PhishTemplate{
		mk("t-itpw", "BT: Parola Sıfırlama Uyarısı", "BT", "BT Destek",
			"Parolanızın süresi doluyor — hemen işlem yapın",
			`<p>Sayın {{isim}},</p><p>Şirket hesabınızın parolası <b>24 saat içinde</b> süresi dolacak şekilde işaretlenmiştir. Hesabınızın kilitlenmemesi için lütfen aşağıdaki bağlantıdan parolanızı yenileyin.</p>
<p><a href="{{link}}" style="background:#2d52b3;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none;display:inline-block">Parolamı yenile</a></p>
<p>Bu işlemi 24 saat içinde tamamlamazsanız hesabınıza erişiminiz geçici olarak kısıtlanabilir.</p><p>BT Destek Ekibi</p>`,
			loginLanding("Parola Yenileme", "Devam etmek için giriş yapın")),
		mk("t-hr", "İK: Bordro Bildirimi", "İK", "İnsan Kaynakları",
			"Bu ayki bordronuz yayınlandı",
			`<p>Sayın {{isim}},</p><p>Bu ayki maaş bordronuz portalda yayınlanmıştır. Görüntülemek için aşağıdaki bağlantıyı kullanabilirsiniz.</p>
<p><a href="{{link}}" style="background:#2d52b3;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none;display:inline-block">Bordromu görüntüle</a></p><p>İnsan Kaynakları</p>`,
			loginLanding("Bordro Portalı", "Bordronuzu görüntülemek için giriş yapın")),
		mk("t-kargo", "Kargo: Teslimat Bildirimi", "Kargo",
			"Kargo Takip", "Paketiniz teslim edilemedi — adres onayı gerekiyor",
			`<p>Sayın {{isim}},</p><p>Adresinize gönderilen bir paket, adres bilgisi eksik olduğu için teslim edilemedi. Paketin elde tutulma süresi <b>48 saat</b> ile sınırlıdır.</p>
<p><a href="{{link}}" style="background:#2d52b3;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none;display:inline-block">Teslimat bilgimi güncelle</a></p><p>Kargo Takip Merkezi</p>`,
			loginLanding("Teslimat Takip", "Devam etmek için hesabınıza giriş yapın")),
		mk("t-ceo", "Yönetici: Acil Fatura Talebi", "Finans", "Genel Müdür",
			"ACİL: bugün onaylanması gereken bir ödeme var",
			`<p>{{isim}},</p><p>Şu anda toplantıdayım, bana ulaşamazsın. Ekteki fatura bugün ödenmeli, gecikirse ciddi bir ceza ödeyeceğiz. Fatura ve ödeme talimatı için portaldaki bağlantıya bak, onayını bekliyorum.</p>
<p><a href="{{link}}">Faturayı görüntüle</a></p><p>Teşekkürler.</p>`,
			loginLanding("Belge Görüntüleme", "Faturayı görüntülemek için giriş yapın")),
		mk("t-o365", "BT: Hesap Oturum Uyarısı", "BT", "Hesap Güvenliği",
			"Hesabınızda olağandışı oturum açma denemesi tespit edildi",
			`<p>Sayın {{isim}},</p><p>Hesabınızda bilinmeyen bir cihazdan oturum açma denemesi tespit edildi. Siz değilseniz, hesabınızı hemen güvenceye alın.</p>
<p><a href="{{link}}" style="background:#b3261e;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none;display:inline-block">Hesabımı güvenceye al</a></p><p>Hesap Güvenliği Ekibi</p>`,
			loginLanding("Oturum Açma", "Hesabınızı doğrulamak için giriş yapın")),
	}
}

const phishAwareSubject = "Bu bir oltalama (phishing) simülasyonuydu"

var phishAwareBody = `<p>Sayın {{isim}},</p>
<p>Kısa süre önce tıkladığınız (ya da bilgi girdiğiniz) e-posta, şirketimizin düzenlediği bir <b>oltalama farkındalık simülasyonuydu</b>. Gerçek bir veri çalınmadı veya kaydedilmedi.</p>
<p><b>Dikkat etmeniz gerekenler:</b></p>
<ul>
<li>Gönderenin e-posta adresini her zaman kontrol edin; görünen ad kolayca taklit edilebilir.</li>
<li>Aciliyet, tehdit veya "hemen işlem yapın" ifadeleri içeren e-postalara karşı temkinli olun.</li>
<li>Bağlantıya tıklamadan önce üzerine gelip gerçek adresi kontrol edin.</li>
<li>Şirket parolanızı yalnızca bildiğiniz, resmi giriş sayfalarına girin.</li>
<li>Şüpheli bir e-posta gördüğünüzde BT ekibine bildirin, tıklamayın.</li>
</ul>
<p>Bu farkındalık çalışmasına katıldığınız için teşekkür ederiz.</p><p>BT Destek Ekibi</p>`

func randTok() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

var reEmailLine = regexp.MustCompile(`(?i)^\s*(?:"?([^"<>]*?)"?\s*<\s*)?([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})\s*>?\s*$`)

// parseTargets: "Ad Soyad <e-posta>" ya da yalnızca e-posta, her satır bir hedef. En çok 2000 satır.
func parseTargets(s string) ([]*PhishTarget, error) {
	var out []*PhishTarget
	seen := map[string]bool{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(strings.Trim(line, ",;"))
		if line == "" {
			continue
		}
		m := reEmailLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("geçersiz satır: %s", truncate(line, 60))
		}
		name, email := strings.TrimSpace(m[1]), strings.ToLower(strings.TrimSpace(m[2]))
		if _, err := mail.ParseAddress(email); err != nil {
			return nil, fmt.Errorf("geçersiz e-posta: %s", email)
		}
		if seen[email] {
			continue
		}
		seen[email] = true
		if name == "" {
			name = strings.Split(email, "@")[0]
		}
		out = append(out, &PhishTarget{ID: randHex(6), Token: randTok(), Name: truncate(cleanStr(name, 80), 80), Email: email})
		if len(out) >= 2000 {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("en az bir geçerli hedef girin")
	}
	return out, nil
}

// cleanFromEmail: kampanyanın isteğe bağlı "sahte" gönderen e-postasını doğrular.
// Simülasyon amacıyla gerçek olmayan bir alan adı/adres bilerek kullanılabilir;
// yalnızca söz dizimi (RFC 5322) ve CRLF olmaması kontrol edilir.
func cleanFromEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if !noCRLF(s) || len(s) > 200 {
		return "", errors.New("gönderen e-postası geçersiz")
	}
	if _, err := mail.ParseAddress(s); err != nil {
		return "", errors.New("gönderen e-postası geçersiz")
	}
	return s, nil
}

func phishRender(tpl, isim, link string) string {
	r := strings.NewReplacer("{{isim}}", html.EscapeString(isim), "{{link}}", link)
	return r.Replace(tpl)
}

// sendMailAs: alertCfg'deki SMTP sunucu/kimlik ayarlarını kullanarak, farklı bir
// görünen ad ve tek bir alıcıya HTML e-posta gönderir (oltalama simülasyonu için).
// fromEmail boş değilse (simülasyonun kendi "sahte" gönderen adresi), Ayarlar › Uyarılar'daki
// SMTP adresi yerine o kullanılır — hem zarf (MAIL FROM) hem de From başlığında.
func (a *App) sendMailAs(cfg AlertCfg, fromName, fromEmail, to, subject, htmlBody string) error {
	e := cfg.Email
	if e.Host == "" {
		return errors.New("SMTP sunucusu yapılandırılmamış")
	}
	if !noCRLF(to) || !noCRLF(e.Host) || !noCRLF(subject) || !noCRLF(fromName) || !noCRLF(fromEmail) {
		return errors.New("geçersiz karakter")
	}
	fromRaw := firstNonEmpty(strings.TrimSpace(fromEmail), e.From)
	fromAddr, err := mail.ParseAddress(fromRaw)
	if err != nil {
		return errors.New("gönderen adresi geçersiz")
	}
	toAddr, err := mail.ParseAddress(to)
	if err != nil {
		return errors.New("alıcı adresi geçersiz")
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	tc := &tls.Config{ServerName: e.Host, InsecureSkipVerify: e.InsecureTLS}
	d := net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	if e.TLS == "ssl" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, tc)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(40 * time.Second))
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if e.TLS == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tc); err != nil {
				return err
			}
		} else if e.User != "" {
			return errors.New("sunucu STARTTLS sunmuyor; kimlik bilgisi şifresiz gönderilmez")
		}
	}
	if e.User != "" {
		pass := a.st.SecretGet("smtp:pass")
		if err := c.Auth(smtp.PlainAuth("", e.User, pass, e.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(fromAddr.Address); err != nil {
		return err
	}
	if err := c.Rcpt(toAddr.Address); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	disp := (&mail.Address{Name: fromName, Address: fromAddr.Address}).String()
	msg := "From: " + disp + "\r\nTo: " + toAddr.String() + "\r\nSubject: " + mime.QEncoding.Encode("utf-8", subject) +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
		strings.ReplaceAll(strings.ReplaceAll(htmlBody, "\r\n", "\n"), "\n", "\r\n")
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// ---------------------------------------------------------------- gönderim

func (a *App) phishSend(camp *PhishCampaign) {
	ph := a.ph
	ph.mu.Lock()
	if camp.sending {
		ph.mu.Unlock()
		return
	}
	camp.sending = true
	camp.Status, camp.Started = "gönderiliyor", nowISO()
	ph.dirty = true
	ph.mu.Unlock()
	ph.persist()
	cfg := a.alertCfg()
	fromName := camp.FromName
	ok, fail := 0, 0
	for _, t := range camp.Targets {
		ph.mu.Lock()
		already := t.SentAt != ""
		ph.mu.Unlock()
		if already {
			continue
		}
		link := strings.TrimRight(camp.BaseURL, "/") + "/p/l/" + t.Token
		pixel := strings.TrimRight(camp.BaseURL, "/") + "/p/o/" + t.Token
		body := phishRender(camp.Body, t.Name, link) + `<img src="` + pixel + `" width="1" height="1" alt="" style="display:none">`
		err := a.sendMailAs(cfg, fromName, camp.FromEmail, t.Email, camp.Subject, body)
		ph.mu.Lock()
		if err != nil {
			t.SendErr, fail = truncate(err.Error(), 200), fail+1
		} else {
			t.SentAt, ok = nowISO(), ok+1
		}
		ph.dirty = true
		ph.mu.Unlock()
		ph.persist()
		time.Sleep(400 * time.Millisecond) // SMTP sunucusunu yormamak için
	}
	ph.mu.Lock()
	camp.Status, camp.Finished, camp.sending = "tamamlandı", nowISO(), false
	ph.dirty = true
	ph.mu.Unlock()
	ph.persist()
	a.audit(camp.By, "oltalama simülasyonu gönderildi", fmt.Sprintf("%s: %d gönderildi, %d hata", camp.Name, ok, fail))
}

// phishAware: hedeflere farkındalık e-postası gönderir. which: "all" | "clicked" | "submitted" | "custom".
// "custom" ile targetIDs listesindeki hedefler (yalnızca onlar) seçilir — tekil kullanıcı seçimi.
func (a *App) phishAware(camp *PhishCampaign, which string, targetIDs []string, subj, body, by string) (int, int) {
	ph := a.ph
	cfg := a.alertCfg()
	if subj == "" {
		subj = phishAwareSubject
	}
	if body == "" {
		body = phishAwareBody
	}
	wantIDs := map[string]bool{}
	for _, id := range targetIDs {
		wantIDs[id] = true
	}
	ok, fail := 0, 0
	for _, t := range camp.Targets {
		match := which == "all" || (which == "clicked" && t.ClickedAt != "") || (which == "submitted" && t.SubmittedAt != "") || (which == "custom" && wantIDs[t.ID])
		if !match {
			continue
		}
		ph.mu.Lock()
		already := t.AwareAt != ""
		ph.mu.Unlock()
		if already {
			continue
		}
		err := a.sendMailAs(cfg, "BT Destek Ekibi", "", t.Email, subj, phishRender(body, t.Name, ""))
		ph.mu.Lock()
		if err != nil {
			t.AwareErr, fail = truncate(err.Error(), 200), fail+1
		} else {
			t.AwareAt, ok = nowISO(), ok+1
		}
		ph.dirty = true
		ph.mu.Unlock()
		time.Sleep(300 * time.Millisecond)
	}
	ph.persist()
	a.audit(by, "oltalama farkındalık e-postası gönderildi", fmt.Sprintf("%s (%s): %d gönderildi, %d hata", camp.Name, which, ok, fail))
	return ok, fail
}

// ---------------------------------------------------------------- izleme uç noktaları (herkese açık, oturumsuz)

var onePxGIF = []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b}

func (s *Server) phishPixel(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("tok")
	w.Header().Set("Content-Type", "image/gif")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(onePxGIF)
	ph := s.app.ph
	ph.mu.Lock()
	if t := ph.tok[tok]; t != nil && t.OpenedAt == "" {
		t.OpenedAt, t.OpenIP = nowISO(), clientIP(r)
		ph.dirty = true
	}
	ph.mu.Unlock()
	ph.persist()
}

const phishGoneHTML = `<!doctype html><html lang="tr"><body style="font-family:sans-serif;color:#667;text-align:center;padding:60px">Bağlantının süresi dolmuş veya geçersiz.</body></html>`

func (s *Server) phishLand(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("tok")
	ph := s.app.ph
	ph.mu.Lock()
	t, c := ph.tok[tok], ph.tokCamp[tok]
	if t != nil && t.ClickedAt == "" {
		now := nowISO()
		t.ClickedAt, t.ClickIP, t.ClickUA = now, clientIP(r), truncate(r.UserAgent(), 200)
		if t.OpenedAt == "" { // bağlantıya tıklamak e-postanın açıldığını da kanıtlar (resim engellense bile)
			t.OpenedAt, t.OpenIP = now, t.ClickIP
		}
		ph.dirty = true
	}
	ph.mu.Unlock()
	ph.persist()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if t == nil || c == nil {
		w.Write([]byte(phishGoneHTML))
		return
	}
	page := phishRender(c.Landing, t.Name, "")
	page = strings.Replace(page, `id="pf"`, `id="pf" action="/p/s/`+tok+`" method="POST"`, 1)
	if !strings.Contains(page, "/p/s/"+tok) { // şablon action'ı sabit yazmışsa da çalışsın
		page = strings.Replace(page, "<form", `<form action="/p/s/`+tok+`" method="POST"`, 1)
	}
	w.Write([]byte(page))
}

const phishRevealHTML = `<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>Farkındalık</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;background:#eef1f4;margin:0;display:flex;align-items:center;justify-content:center;min-height:100vh}
.c{background:#fff;border-radius:10px;box-shadow:0 10px 30px #0002;padding:36px;max-width:440px}.c h1{color:#b4560c;font-size:19px}</style></head>
<body><div class="c"><h1>Bu bir oltalama simülasyonuydu</h1><p>Girdiğiniz bilgiler kaydedilmedi. Bu e-posta, şirketinizin düzenlediği bir güvenlik farkındalık çalışmasıydı.</p>
<p><b>Unutmayın:</b> gönderenin adresini kontrol edin, aciliyet içeren e-postalara karşı temkinli olun, bağlantıya tıklamadan önce adresi doğrulayın ve şüpheli e-postaları BT ekibine bildirin.</p></div></body></html>`

func (s *Server) phishSubmit(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("tok")
	r.ParseForm()
	field := truncate(cleanStr(r.FormValue("u"), 120), 120) // yalnızca kullanıcı adı/e-posta alanı; parola hiçbir zaman okunmaz
	ph := s.app.ph
	ph.mu.Lock()
	if t := ph.tok[tok]; t != nil {
		now := nowISO()
		if t.SubmittedAt == "" {
			t.SubmittedAt, t.SubmitField = now, field
		}
		if t.ClickedAt == "" {
			t.ClickedAt, t.ClickIP = now, clientIP(r)
		}
		if t.OpenedAt == "" {
			t.OpenedAt, t.OpenIP = now, clientIP(r)
		}
		ph.dirty = true
	}
	ph.mu.Unlock()
	ph.persist()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(phishRevealHTML))
}

// ---------------------------------------------------------------- yönetim API

func (s *Server) phishTemplates(w http.ResponseWriter, r *http.Request, _ *User) {
	ph := s.app.ph
	ph.mu.Lock()
	defer ph.mu.Unlock()
	jsonOut(w, 200, ph.Templates)
}

func (s *Server) phishTemplatePut(w http.ResponseWriter, r *http.Request, u *User) {
	var in PhishTemplate
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	in.Name, in.Category, in.FromName = cleanStr(in.Name, 80), cleanStr(in.Category, 30), cleanStr(in.FromName, 80)
	if in.Name == "" || len(in.Subject) > 300 || len(in.Body) > 20000 || len(in.Landing) > 40000 {
		errOut(w, 400, "ad gerekli; içerik çok uzun")
		return
	}
	ph := s.app.ph
	ph.mu.Lock()
	if in.ID == "" {
		in.ID = "t-" + randHex(5)
		in.Builtin = false
		ph.Templates = append(ph.Templates, &in)
	} else {
		found := false
		for i, t := range ph.Templates {
			if t.ID == in.ID {
				in.Builtin = t.Builtin
				ph.Templates[i] = &in
				found = true
			}
		}
		if !found {
			ph.mu.Unlock()
			errOut(w, 404, "şablon yok")
			return
		}
	}
	ph.dirty = true
	ph.mu.Unlock()
	ph.persist()
	s.audit(u.Name, "oltalama şablonu kaydedildi", in.Name)
	jsonOut(w, 200, map[string]any{"ok": true, "id": in.ID})
}

func (s *Server) phishTemplateDelete(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.URL.Query().Get("id")
	ph := s.app.ph
	ph.mu.Lock()
	keep := ph.Templates[:0]
	var name string
	for _, t := range ph.Templates {
		if t.ID == id {
			if t.Builtin {
				ph.mu.Unlock()
				errOut(w, 400, "hazır şablonlar silinemez")
				return
			}
			name = t.Name
			continue
		}
		keep = append(keep, t)
	}
	ph.Templates = keep
	ph.dirty = true
	ph.mu.Unlock()
	ph.persist()
	s.audit(u.Name, "oltalama şablonu silindi", name)
	jsonOut(w, 200, map[string]any{"ok": true})
}

type campOut struct {
	*PhishCampaign
	Stats campStats `json:"stats"`
}
type campStats struct {
	Total, Sent, Opened, Clicked, Submitted, Aware int
}

func statsOf(c *PhishCampaign) campStats {
	var s campStats
	s.Total = len(c.Targets)
	for _, t := range c.Targets {
		if t.SentAt != "" {
			s.Sent++
		}
		if t.OpenedAt != "" {
			s.Opened++
		}
		if t.ClickedAt != "" {
			s.Clicked++
		}
		if t.SubmittedAt != "" {
			s.Submitted++
		}
		if t.AwareAt != "" {
			s.Aware++
		}
	}
	return s
}

func (s *Server) phishCampaigns(w http.ResponseWriter, r *http.Request, _ *User) {
	ph := s.app.ph
	ph.mu.Lock()
	out := make([]campOut, 0, len(ph.Campaigns))
	for _, c := range ph.Campaigns {
		out = append(out, campOut{c, statsOf(c)})
	}
	ph.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	jsonOut(w, 200, out)
}

func (s *Server) phishCampaignGet(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.URL.Query().Get("id")
	ph := s.app.ph
	ph.mu.Lock()
	defer ph.mu.Unlock()
	for _, c := range ph.Campaigns {
		if c.ID == id {
			jsonOut(w, 200, campOut{c, statsOf(c)})
			return
		}
	}
	errOut(w, 404, "kampanya yok")
}

func (s *Server) phishCampaignCreate(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Name       string `json:"name"`
		TemplateID string `json:"template_id"`
		Subject    string `json:"subject"`
		Body       string `json:"body"`
		Landing    string `json:"landing"`
		FromName   string `json:"from_name"`
		FromEmail  string `json:"from_email"`
		BaseURL    string `json:"base_url"`
		Targets    string `json:"targets"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	ph := s.app.ph
	ph.mu.Lock()
	var tpl *PhishTemplate
	for _, t := range ph.Templates {
		if t.ID == in.TemplateID {
			tpl = t
		}
	}
	ph.mu.Unlock()
	if tpl == nil {
		errOut(w, 400, "şablon seçin")
		return
	}
	targets, err := parseTargets(in.Targets)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	fromEmail, ferr := cleanFromEmail(in.FromEmail)
	if ferr != nil {
		errOut(w, 400, ferr.Error())
		return
	}
	name := cleanStr(in.Name, 100)
	if name == "" {
		name = tpl.Name + " · " + today()
	}
	pu, err := url.Parse(strings.TrimSpace(in.BaseURL))
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
		errOut(w, 400, "geçerli bir temel adres girin (https://...)")
		return
	}
	subj, body, land, from := cleanStr(in.Subject, 300), in.Body, in.Landing, cleanStr(in.FromName, 80)
	if subj == "" {
		subj = tpl.Subject
	}
	if body == "" {
		body = tpl.Body
	}
	if land == "" {
		land = tpl.Landing
	}
	if from == "" {
		from = tpl.FromName
	}
	c := &PhishCampaign{ID: randHex(6), Name: name, TemplateID: tpl.ID, Category: tpl.Category, FromName: from, FromEmail: fromEmail, Subject: subj, Body: body, Landing: land,
		BaseURL: strings.TrimRight(in.BaseURL, "/"), Created: nowISO(), Status: "taslak", By: u.Name, Targets: targets}
	ph.mu.Lock()
	ph.Campaigns = append(ph.Campaigns, c)
	ph.dirty = true
	ph.reindex()
	ph.mu.Unlock()
	ph.persist()
	s.audit(u.Name, "oltalama kampanyası oluşturuldu", fmt.Sprintf("%s (%d hedef)", name, len(targets)))
	jsonOut(w, 200, map[string]any{"ok": true, "id": c.ID})
}

// phishCampaignUpdate: yalnızca "taslak" (henüz gönderilmemiş) kampanyalar düzenlenebilir —
// gönderim başladıktan sonra hedef/izleme bütünlüğünü bozmamak için içerik sabitlenir.
func (s *Server) phishCampaignUpdate(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Subject   string `json:"subject"`
		Body      string `json:"body"`
		Landing   string `json:"landing"`
		FromName  string `json:"from_name"`
		FromEmail string `json:"from_email"`
		BaseURL   string `json:"base_url"`
		Targets   string `json:"targets"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	ph := s.app.ph
	ph.mu.Lock()
	var c *PhishCampaign
	for _, x := range ph.Campaigns {
		if x.ID == in.ID {
			c = x
		}
	}
	ph.mu.Unlock()
	if c == nil {
		errOut(w, 404, "kampanya yok")
		return
	}
	if c.Status != "taslak" {
		errOut(w, 400, "gönderimi başlamış bir kampanya düzenlenemez")
		return
	}
	targets, err := parseTargets(in.Targets)
	if err != nil {
		errOut(w, 400, err.Error())
		return
	}
	fromEmail, ferr := cleanFromEmail(in.FromEmail)
	if ferr != nil {
		errOut(w, 400, ferr.Error())
		return
	}
	pu, err := url.Parse(strings.TrimSpace(in.BaseURL))
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
		errOut(w, 400, "geçerli bir temel adres girin (https://...)")
		return
	}
	name := cleanStr(in.Name, 100)
	if name == "" {
		name = c.Name
	}
	ph.mu.Lock()
	c.Name, c.FromName, c.FromEmail, c.Subject, c.Body, c.Landing = name, cleanStr(in.FromName, 80), fromEmail, cleanStr(in.Subject, 300), in.Body, in.Landing
	c.BaseURL, c.Targets = strings.TrimRight(in.BaseURL, "/"), targets
	ph.dirty = true
	ph.reindex()
	ph.mu.Unlock()
	ph.persist()
	s.audit(u.Name, "oltalama kampanyası düzenlendi", fmt.Sprintf("%s (%d hedef)", name, len(targets)))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) phishCampaignStart(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct{ ID string }
	readJSON(r, &in)
	ph := s.app.ph
	ph.mu.Lock()
	var c *PhishCampaign
	for _, x := range ph.Campaigns {
		if x.ID == in.ID {
			c = x
		}
	}
	ph.mu.Unlock()
	if c == nil {
		errOut(w, 404, "kampanya yok")
		return
	}
	if c.Status != "taslak" {
		errOut(w, 400, "kampanya zaten gönderilmiş")
		return
	}
	cfg := s.app.alertCfg()
	if cfg.Email.Host == "" {
		errOut(w, 400, "önce Ayarlar › Uyarılar bölümünden SMTP (e-posta) ayarlarını yapılandırın")
		return
	}
	go s.app.phishSend(c)
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) phishCampaignAware(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		ID, Which, Subject, Body string
		TargetIDs                []string
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if in.Which != "clicked" && in.Which != "submitted" && in.Which != "all" && in.Which != "custom" {
		in.Which = "clicked"
	}
	if len(in.TargetIDs) > 2000 {
		errOut(w, 400, "hedef listesi çok uzun")
		return
	}
	if in.Which == "custom" && len(in.TargetIDs) == 0 {
		errOut(w, 400, "en az bir hedef seçin")
		return
	}
	ph := s.app.ph
	ph.mu.Lock()
	var c *PhishCampaign
	for _, x := range ph.Campaigns {
		if x.ID == in.ID {
			c = x
		}
	}
	ph.mu.Unlock()
	if c == nil {
		errOut(w, 404, "kampanya yok")
		return
	}
	ok, fail := s.app.phishAware(c, in.Which, in.TargetIDs, cleanStr(in.Subject, 300), in.Body, u.Name)
	jsonOut(w, 200, map[string]any{"ok": true, "sent": ok, "failed": fail})
}

func (s *Server) phishCampaignDelete(w http.ResponseWriter, r *http.Request, u *User) {
	id := r.URL.Query().Get("id")
	ph := s.app.ph
	ph.mu.Lock()
	keep := ph.Campaigns[:0]
	var name string
	for _, c := range ph.Campaigns {
		if c.ID == id {
			if c.sending {
				ph.mu.Unlock()
				errOut(w, 400, "gönderim sürerken silinemez")
				return
			}
			name = c.Name
			continue
		}
		keep = append(keep, c)
	}
	ph.Campaigns = keep
	ph.dirty = true
	ph.reindex()
	ph.mu.Unlock()
	ph.persist()
	s.audit(u.Name, "oltalama kampanyası silindi", name)
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) phishExport(w http.ResponseWriter, r *http.Request, _ *User) {
	id := r.URL.Query().Get("id")
	ph := s.app.ph
	ph.mu.Lock()
	var c *PhishCampaign
	for _, x := range ph.Campaigns {
		if x.ID == id {
			c = x
		}
	}
	ph.mu.Unlock()
	if c == nil {
		errOut(w, 404, "kampanya yok")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=oltalama-"+id+".csv")
	w.Write([]byte("\xef\xbb\xbf"))
	cw := csv.NewWriter(w)
	cw.Write([]string{"Ad", "E-posta", "Gönderildi", "Açıldı", "Tıklandı", "Veri girdi", "Farkındalık e-postası"})
	for _, t := range c.Targets {
		cw.Write([]string{t.Name, t.Email, t.SentAt, t.OpenedAt, t.ClickedAt, t.SubmittedAt, t.AwareAt})
	}
	cw.Flush()
}

var _ = strconv.Itoa

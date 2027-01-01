package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/encoding/htmlindex"
)

// ---- Veri modeli ----

// Ticket: BT Destek talebi. E-posta ile (destek@... kutusu) veya elle oluşturulabilir.
type Ticket struct {
	ID       string      `json:"id"`
	No       int         `json:"no"` // "TKT-000123" olarak gösterilir
	Subject  string      `json:"subject"`
	FromName string      `json:"from_name"`
	FromMail string      `json:"from_mail"`
	Category string      `json:"category"`
	Priority string      `json:"priority"` // düşük | normal | yüksek | acil
	Status   string      `json:"status"`   // açık | işlemde | beklemede | çözüldü | kapandı
	Assignee string      `json:"assignee,omitempty"`
	Source   string      `json:"source"`              // e-posta | manuel
	AssetTag string      `json:"asset_tag,omitempty"` // Envanter Takibi'ndeki demirbaş no (opsiyonel bağlantı)
	MsgID    string      `json:"msg_id,omitempty"`
	Created  string      `json:"created"`
	Updated  string      `json:"updated"`
	ClosedAt string      `json:"closed_at,omitempty"`
	Passive  bool        `json:"passive,omitempty"` // true: yönetici tarafından pasife alındı (hatalı/geçersiz talep) — listede görünmez
	Messages []TicketMsg `json:"messages"`
}

// TicketMsg: taleple ilgili bir ileti. Dir: gelen (müşteriden) | giden (teknisyenden, e-posta gider) | not (iç not, e-posta gitmez).
type TicketMsg struct {
	ID   string `json:"id"`
	At   string `json:"at"`
	Dir  string `json:"dir"`
	From string `json:"from"`
	Body string `json:"body"`
	By   string `json:"by,omitempty"`
}

type HDCategory struct {
	Name     string   `json:"name"`
	Keywords []string `json:"keywords"`
	Default  string   `json:"default_assignee,omitempty"`
}

type HDTech struct {
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
}

// HDTemplate: talep yanıt ekranında seçilebilen hazır yanıt şablonu. Body içindeki {isim}/{no}
// yer tutucuları arayüzde (talep sahibinin adı / talep numarasıyla) istemci tarafında doldurulur.
type HDTemplate struct {
	Name string `json:"name"`
	Body string `json:"body"`
}

// HDSLA: bir önceliğe (düşük/normal/yüksek/acil) ait hedef süreler (saat). 0: o hedef kapalı.
type HDSLA struct {
	FirstHours   int `json:"first_hours"`   // talep açıldıktan sonra ilk (giden) yanıta kadar hedef süre
	ResolveHours int `json:"resolve_hours"` // talep açıldıktan sonra çözüm/kapanışa kadar hedef süre
}

// hdSLADefaults: yeni kurulumlarda kullanılan öncelik bazlı varsayılan SLA hedefleri.
func hdSLADefaults() map[string]HDSLA {
	return map[string]HDSLA{
		"acil":   {FirstHours: 1, ResolveHours: 4},
		"yüksek": {FirstHours: 4, ResolveHours: 24},
		"normal": {FirstHours: 8, ResolveHours: 72},
		"düşük":  {FirstHours: 24, ResolveHours: 168},
	}
}

// hdSLAResolved: HDCfg.SLA tanımlıysa onu, değilse eski (tek, yalnızca yanıt süresi) SLAHours
// alanını tüm önceliklere uygulayarak geriye dönük uyumluluk sağlar. İkisi de boşsa (SLA hiç
// açılmamış) boş map döner — SLA takibi tamamen kapalı demektir.
func hdSLAResolved(c HDCfg) map[string]HDSLA {
	if len(c.SLA) > 0 {
		return c.SLA
	}
	if c.SLAHours > 0 {
		m := map[string]HDSLA{}
		for _, p := range []string{"düşük", "normal", "yüksek", "acil"} {
			m[p] = HDSLA{FirstHours: c.SLAHours}
		}
		return m
	}
	return map[string]HDSLA{}
}

// hdTicketSLA: bir talep için SLA hedef zamanı, durumu (zamaninda/gecikti) ve hangi hedefin
// aşıldığını (ilk_yanit/cozum) hesaplar. SLA bu öncelik için tanımlı değilse dueISO ve status boş
// döner (arayüzde rozet gösterilmez).
func hdTicketSLA(t *Ticket, sla map[string]HDSLA) (dueISO, status, kind string) {
	s, ok := sla[t.Priority]
	if !ok || (s.FirstHours <= 0 && s.ResolveHours <= 0) {
		return "", "", ""
	}
	created, err := time.ParseInLocation("2006-01-02T15:04:05", t.Created, time.Local)
	if err != nil {
		return "", "", ""
	}
	closed := t.Status == "çözüldü" || t.Status == "kapandı"
	ref := time.Now()
	if closed && t.ClosedAt != "" {
		if ct, err2 := time.ParseInLocation("2006-01-02T15:04:05", t.ClosedAt, time.Local); err2 == nil {
			ref = ct
		}
	}
	var firstAt *time.Time
	for _, m := range t.Messages {
		if m.Dir == "giden" {
			if ft, err2 := time.ParseInLocation("2006-01-02T15:04:05", m.At, time.Local); err2 == nil {
				firstAt = &ft
			}
			break
		}
	}
	overdue, overKind, due := false, "", time.Time{}
	if s.FirstHours > 0 {
		fdue := created.Add(time.Duration(s.FirstHours) * time.Hour)
		if (firstAt == nil && ref.After(fdue)) || (firstAt != nil && firstAt.After(fdue)) {
			overdue, overKind, due = true, "ilk_yanit", fdue
		} else if due.IsZero() {
			due = fdue
		}
	}
	if s.ResolveHours > 0 {
		rdue := created.Add(time.Duration(s.ResolveHours) * time.Hour)
		if ref.After(rdue) {
			overdue, overKind, due = true, "cozum", rdue
		} else if !overdue {
			due = rdue // aşılmadıysa gösterilecek asıl hedef: çözüm tarihi
		}
	}
	status = "zamaninda"
	if overdue {
		status = "gecikti"
	}
	return due.Format("2006-01-02T15:04:05"), status, overKind
}

// HDCfg: Ayarlar > BT Destek bölümünde yönetilen parametrik yapılandırma.
// Giden e-postalar Uyarılar'da tanımlı SMTP sunucusunu kullanır (iki kez kurulum gerekmez);
// yalnızca görünen gönderen adı/adresi burada ayrıca tanımlanır.
type HDCfg struct {
	Enabled       bool             `json:"enabled"`
	IMAPHost      string           `json:"imap_host"`
	IMAPPort      int              `json:"imap_port"`
	IMAPUser      string           `json:"imap_user"`
	IMAPTLS       bool             `json:"imap_tls"` // true: doğrudan TLS (genelde 993), false: düz bağlantı
	IMAPFolder    string           `json:"imap_folder"`
	IMAPAuth      string           `json:"imap_auth"` // "basic" (kullanıcı adı/parola) | "oauth2" (Azure AD uygulama, XOAUTH2 — ör. M365 Basic Auth kapalıyken)
	OAuthTenantID string           `json:"oauth_tenant_id,omitempty"`
	OAuthClientID string           `json:"oauth_client_id,omitempty"`
	PollMinutes   int              `json:"poll_minutes"`
	FromName      string           `json:"from_name"`
	FromAddr      string           `json:"from_addr"`
	AckOnCreate   bool             `json:"ack_on_create"`
	NotifyOnReply bool             `json:"notify_on_reply"`
	SLAHours      int              `json:"sla_hours,omitempty"`     // ESKİ/geriye dönük alan: artık SLA map'i kullanılır (bkz. hdSLAResolved). Yeni kayıtlarda yazılmaz.
	SLA           map[string]HDSLA `json:"sla,omitempty"`           // öncelik (düşük/normal/yüksek/acil) → ilk yanıt/çözüm hedef süreleri (saat)
	ADTechGroup   string           `json:"ad_tech_group,omitempty"` // dolu ise teknisyen listesi bu AD grubundan senkronlanır
	Categories    []HDCategory     `json:"categories"`
	Technicians   []HDTech         `json:"technicians"`
	Templates     []HDTemplate     `json:"templates,omitempty"` // talep yanıt ekranında seçilebilen hazır yanıtlar
	LastPoll      string           `json:"last_poll,omitempty"`
	LastErr       string           `json:"last_err,omitempty"`
	LastNew       int              `json:"last_new,omitempty"`
}

func defaultHDCfg() HDCfg {
	return HDCfg{
		IMAPPort: 993, IMAPTLS: true, IMAPFolder: "INBOX", IMAPAuth: "basic", PollMinutes: 5,
		FromName: "BT Destek", AckOnCreate: true, NotifyOnReply: true, SLA: hdSLADefaults(),
		Categories: []HDCategory{
			{Name: "Donanım", Keywords: []string{"yazıcı", "printer", "monitör", "klavye", "fare", "bilgisayar açılmıyor", "donanım"}},
			{Name: "Yazılım", Keywords: []string{"yazılım", "program", "office", "excel", "hata veriyor", "kurulum", "lisans"}},
			{Name: "Ağ / İnternet", Keywords: []string{"internet", "ağ", "wifi", "vpn", "bağlantı", "network"}},
			{Name: "Hesap / Yetki", Keywords: []string{"şifre", "parola", "hesap", "yetki", "giriş yapamıyorum", "e-posta şifresi"}},
		},
		Technicians: []HDTech{},
		Templates: []HDTemplate{
			{Name: "Ek bilgi rica", Body: "Merhaba {isim},\n\nTalebinizi ({no}) inceleyebilmemiz için sorunu biraz daha detaylandırır mısınız? Mümkünse ekran görüntüsü de ekleyebilirsiniz.\n\nTeşekkürler."},
			{Name: "Şifre sıfırlandı", Body: "Merhaba {isim},\n\nHesabınızın şifresi sıfırlandı; bir sonraki girişte yeni bir şifre belirlemeniz istenecek. Sorun devam ederse bize tekrar ulaşabilirsiniz.\n\nTeşekkürler."},
			{Name: "Çözüldü, kapatılıyor", Body: "Merhaba {isim},\n\nTalebiniz ({no}) çözüldüğü için kapatıyoruz. Sorun tekrar ederse bu talebe yanıt vererek bize ulaşabilirsiniz.\n\nTeşekkürler."},
		},
	}
}

// ---- Depolama (helpdesk.json) ----

type HDStore struct {
	mu      sync.Mutex
	path    string
	Tickets map[string]*Ticket `json:"tickets"`
	NextNo  int                `json:"next_no"`
	dirty   bool
}

func NewHDStore(dir string) *HDStore {
	s := &HDStore{path: filepath.Join(dir, "helpdesk.json"), Tickets: map[string]*Ticket{}, NextNo: 1}
	if b, err := os.ReadFile(s.path); err == nil {
		json.Unmarshal(b, s)
	}
	if s.Tickets == nil {
		s.Tickets = map[string]*Ticket{}
	}
	if s.NextNo == 0 {
		s.NextNo = 1
	}
	return s
}

func (s *HDStore) persist() {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return
	}
	b, _ := json.MarshalIndent(s, "", " ")
	s.dirty = false
	s.mu.Unlock()
	tmp := s.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, s.path)
	}
}

// ---- Yardımcılar ----

func fmtTicketNo(n int) string { return fmt.Sprintf("TKT-%06d", n) }

var ticketTagRe = regexp.MustCompile(`\[Talep #(\d+)\]`)

func hdClassify(cfg HDCfg, subject, body string) (category, assignee string) {
	text := strings.ToLower(subject + " " + body)
	for _, c := range cfg.Categories {
		for _, kw := range c.Keywords {
			kw = strings.ToLower(strings.TrimSpace(kw))
			if kw != "" && strings.Contains(text, kw) {
				return c.Name, c.Default
			}
		}
	}
	return "Genel", ""
}

// ---- IMAP istemcisi (yalnızca standart kütüphane; LOGIN/SELECT/SEARCH/FETCH/STORE desteği) ----

type imapLine struct {
	Text string
	Lit  []byte
}

func imapLiteralLen(line string) (int, bool) {
	if !strings.HasSuffix(line, "}") {
		return 0, false
	}
	i := strings.LastIndexByte(line, '{')
	if i < 0 {
		return 0, false
	}
	n, err := strconv.Atoi(line[i+1 : len(line)-1])
	if err != nil || n < 0 || n > 64<<20 {
		return 0, false
	}
	return n, true
}

func imapReadLine(r *bufio.Reader) (imapLine, error) {
	var text strings.Builder
	var lit []byte
	for {
		raw, err := r.ReadString('\n')
		if err != nil {
			return imapLine{text.String(), lit}, err
		}
		trimmed := strings.TrimRight(raw, "\r\n")
		if n, ok := imapLiteralLen(trimmed); ok {
			if i := strings.LastIndexByte(trimmed, '{'); i >= 0 {
				text.WriteString(trimmed[:i])
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(r, buf); err != nil {
				return imapLine{text.String(), lit}, err
			}
			lit = buf
			continue
		}
		text.WriteString(trimmed)
		return imapLine{text.String(), lit}, nil
	}
}

func imapQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

type imapClient struct {
	conn    net.Conn
	r       *bufio.Reader
	n       int
	timeout time.Duration // her komuttan önce bağlantı zaman aşımını tazelemek için (ör. OAuth2 token isteği soket bütçesini tüketmesin diye)
}

// refreshDeadline: bir sonraki okuma/yazma için zaman aşımını şimdiden itibaren yeniden başlatır.
// OAuth2 akışında IMAP komutundan önce ayrı bir HTTP isteği (token alma) devreye girdiği için,
// bağlantı açılışında konan tek seferlik deadline'a güvenmek "giriş başarısız: i/o timeout" hatasına yol açabilir.
func (c *imapClient) refreshDeadline() {
	d := c.timeout
	if d <= 0 {
		d = 30 * time.Second
	}
	c.conn.SetDeadline(time.Now().Add(d))
}

func imapDial(host string, port int, useTLS bool, timeout time.Duration) (*imapClient, error) {
	d := net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var conn net.Conn
	var err error
	if useTLS {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: host})
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	c := &imapClient{conn: conn, r: bufio.NewReader(conn), timeout: timeout}
	if _, err := imapReadLine(c.r); err != nil { // sunucu karşılama satırı
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *imapClient) cmd(format string, args ...any) ([]imapLine, error) {
	c.refreshDeadline()
	c.n++
	tag := fmt.Sprintf("A%03d", c.n)
	line := tag + " " + fmt.Sprintf(format, args...) + "\r\n"
	if _, err := c.conn.Write([]byte(line)); err != nil {
		return nil, err
	}
	var out []imapLine
	for {
		l, err := imapReadLine(c.r)
		if err != nil {
			return out, err
		}
		if strings.HasPrefix(l.Text, tag+" ") {
			rest := strings.TrimPrefix(l.Text, tag+" ")
			if strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return out, nil
			}
			return out, errors.New(strings.TrimSpace(rest))
		}
		out = append(out, l)
	}
}

func (c *imapClient) close() {
	c.cmd("LOGOUT")
	c.conn.Close()
}

// authXOAuth2: RFC 4954/XOAUTH2 ile IMAP kimlik doğrulama (M365 Basic Auth kapalıyken kullanılır).
// Sunucu hatada "+" ile base64 hata detayı döndürür; istemci RFC gereği boş satırla yanıtlar,
// ardından etiketli (tagged) NO yanıtı gelir.
func (c *imapClient) authXOAuth2(user, token string) error {
	c.refreshDeadline()
	c.n++
	tag := fmt.Sprintf("A%03d", c.n)
	payload := fmt.Sprintf("user=%s\x01auth=Bearer %s\x01\x01", user, token)
	b64 := base64.StdEncoding.EncodeToString([]byte(payload))
	if _, err := c.conn.Write([]byte(tag + " AUTHENTICATE XOAUTH2 " + b64 + "\r\n")); err != nil {
		return err
	}
	for {
		l, err := imapReadLine(c.r)
		if err != nil {
			return err
		}
		if strings.HasPrefix(l.Text, "+") {
			if _, err := c.conn.Write([]byte("\r\n")); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(l.Text, tag+" ") {
			rest := strings.TrimPrefix(l.Text, tag+" ")
			if strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return nil
			}
			return errors.New(strings.TrimSpace(rest))
		}
	}
}

// imapLogin: HDCfg.IMAPAuth'a göre LOGIN (kullanıcı adı/parola) veya AUTHENTICATE XOAUTH2 (OAuth2) ile giriş yapar.
func imapLogin(c *imapClient, auth, user, pass, tenantID, clientID, oauthSecret string) error {
	if auth == "oauth2" {
		if tenantID == "" || clientID == "" || oauthSecret == "" {
			return errors.New("OAuth2 kiracı/istemci/parola bilgisi eksik")
		}
		token, err := msOAuthToken(tenantID, clientID, oauthSecret)
		if err != nil {
			return fmt.Errorf("OAuth2 erişim anahtarı alınamadı: %w", err)
		}
		return c.authXOAuth2(user, token)
	}
	_, err := c.cmd("LOGIN %s %s", imapQuote(user), imapQuote(pass))
	return err
}

// msOAuthToken: Azure AD'den client-credentials akışıyla Exchange Online (IMAP.AccessAsApp) için erişim anahtarı alır.
func msOAuthToken(tenantID, clientID, clientSecret string) (string, error) {
	tokenURL := "https://login.microsoftonline.com/" + url.PathEscape(tenantID) + "/oauth2/v2.0/token"
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"scope":         {"https://outlook.office365.com/.default"},
	}
	req, err := http.NewRequest("POST", tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error    string `json:"error"`
			ErrorDes string `json:"error_description"`
		}
		json.Unmarshal(body, &e)
		if e.ErrorDes != "" {
			return "", fmt.Errorf("%s: %s", e.Error, firstLine(e.ErrorDes))
		}
		return "", fmt.Errorf("token isteği başarısız (HTTP %d)", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" {
		return "", errors.New("token yanıtı ayrıştırılamadı")
	}
	return tok.AccessToken, nil
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// ---- E-posta gövdesi ayrıştırma ----

// mailCharsetReader: başlıklardaki (=?iso-8859-9?Q?...?= gibi) kodlanmış kelimelerde
// Türkçe/eski e-posta istemcilerinin sıkça kullandığı karakter setlerini (iso-8859-9,
// windows-1254 vb.) çözer. Go'nun net/mail ve mime paketleri varsayılan olarak yalnızca
// utf-8/us-ascii/iso-8859-1 bilir; tanımadığı bir set "From" adresini ayrıştıramayıp
// talebin sessizce atlanmasına yol açabiliyordu. Bilinmeyen bir karakter setinde hataya
// düşmek yerine veriyi olduğu gibi geçiririz (en azından e-posta adresi kaybolmaz).
func mailCharsetReader(charset string, input io.Reader) (io.Reader, error) {
	if enc, err := htmlindex.Get(charset); err == nil {
		return enc.NewDecoder().Reader(input), nil
	}
	return input, nil
}

func newWordDecoder() *mime.WordDecoder {
	return &mime.WordDecoder{CharsetReader: mailCharsetReader}
}

func decodeHeaderWord(s string) string {
	if out, err := newWordDecoder().DecodeHeader(s); err == nil {
		return out
	}
	return s
}

// parseFromAddress: "From" başlığını (RFC 2047 kodlu gösterim adı dahil, iso-8859-9 gibi
// karakter setleriyle) ayrıştırır. net/mail.Header.AddressList'in aksine özel karakter
// setlerini de çözebilir.
func parseFromAddress(h mail.Header) (name, addr string) {
	ap := mail.AddressParser{WordDecoder: newWordDecoder()}
	if addrs, err := ap.ParseList(h.Get("From")); err == nil && len(addrs) > 0 {
		return addrs[0].Name, addrs[0].Address
	}
	return "", ""
}

func stripHTMLTags(s string) string {
	s = regexp.MustCompile(`(?is)<script[^>]*>.*?</script\s*>`).ReplaceAllString(s, "")
	s = regexp.MustCompile(`(?is)<style[^>]*>.*?</style\s*>`).ReplaceAllString(s, "")
	s = regexp.MustCompile(`(?i)<br\s*/?>`).ReplaceAllString(s, "\n")
	s = regexp.MustCompile(`(?i)</p>|</div>|</tr>`).ReplaceAllString(s, "\n")
	s = regexp.MustCompile(`<[^>]+>`).ReplaceAllString(s, "")
	return strings.TrimSpace(html.UnescapeString(s))
}

func decodeBody(enc string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, r)
	default:
		return r
	}
}

// decodeBytesCharset: bir gövde parçasının baytlarını, Content-Type'ta belirtilen karakter
// setinden (ör. iso-8859-9, windows-1254) UTF-8'e çevirir. Bilinmeyen/boş/utf-8 ise olduğu
// gibi döner; bu olmadan Türkçe karakterli eski e-postalar "�" olarak görünüyordu.
func decodeBytesCharset(b []byte, charset string) string {
	charset = strings.ToLower(strings.TrimSpace(charset))
	if charset == "" || charset == "utf-8" || charset == "us-ascii" || charset == "ascii" {
		return string(b)
	}
	if enc, err := htmlindex.Get(charset); err == nil {
		if out, err := enc.NewDecoder().Bytes(b); err == nil {
			return string(out)
		}
	}
	return string(b)
}

// extractPlainBody: bir RFC822 iletisinden düz metin gövdeyi çıkarır (multipart/alternative'de
// text/plain tercih edilir, yoksa text/html etiketleri temizlenerek kullanılır).
func extractPlainBody(header mail.Header, body io.Reader) string {
	ct := header.Get("Content-Type")
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = "text/plain"
	}
	if strings.HasPrefix(mt, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(body, params["boundary"])
		var plain, htmlPart string
		for i := 0; i < 64; i++ {
			p, err := mr.NextPart()
			if err == io.EOF || err != nil {
				break
			}
			pct, pparams, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
			if strings.HasPrefix(pct, "multipart/") {
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(decodeBody(p.Header.Get("Content-Transfer-Encoding"), p), 300<<10))
			s := decodeBytesCharset(b, pparams["charset"])
			if strings.HasPrefix(pct, "text/plain") && plain == "" {
				plain = s
			} else if strings.HasPrefix(pct, "text/html") && htmlPart == "" {
				htmlPart = s
			}
		}
		if strings.TrimSpace(plain) != "" {
			return strings.TrimSpace(plain)
		}
		return stripHTMLTags(htmlPart)
	}
	b, _ := io.ReadAll(io.LimitReader(decodeBody(header.Get("Content-Transfer-Encoding"), body), 300<<10))
	s := decodeBytesCharset(b, params["charset"])
	if strings.HasPrefix(mt, "text/html") {
		return stripHTMLTags(s)
	}
	return strings.TrimSpace(s)
}

// ---- Gelen e-postadan talep oluşturma / güncelleme ----

func (a *App) hdIngest(raw []byte) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return
	}
	subjectRaw := decodeHeaderWord(m.Header.Get("Subject"))
	fromName, fromMail := parseFromAddress(m.Header)
	fromMail = strings.ToLower(fromMail)
	if fromMail == "" {
		return
	}
	body := extractPlainBody(m.Header, m.Body)
	body = truncate(body, 20000)
	msgID := strings.TrimSpace(m.Header.Get("Message-Id"))

	st := a.hd
	st.mu.Lock()
	var t *Ticket
	if mm := ticketTagRe.FindStringSubmatch(subjectRaw); mm != nil {
		if n, _ := strconv.Atoi(mm[1]); n > 0 {
			for _, c := range st.Tickets {
				if c.No == n {
					t = c
					break
				}
			}
		}
	}
	isNew := t == nil
	cfg := a.st.D.Settings.Helpdesk
	if isNew {
		cat, assignee := hdClassify(cfg, subjectRaw, body)
		t = &Ticket{
			ID: randHex(8), No: st.NextNo, Subject: cleanStr(subjectRaw, 200), FromName: cleanStr(fromName, 120), FromMail: fromMail,
			Category: cat, Priority: "normal", Status: "açık", Assignee: assignee, Source: "e-posta", MsgID: msgID,
			Created: nowISO(), Updated: nowISO(),
		}
		st.NextNo++
		st.Tickets[t.ID] = t
	} else if t.Status == "çözüldü" || t.Status == "kapandı" {
		t.Status = "açık" // müşteri yanıt verdi, talep yeniden açılır
	}
	t.Messages = append(t.Messages, TicketMsg{ID: randHex(6), At: nowISO(), Dir: "gelen", From: firstNonEmpty(fromName, fromMail), Body: body})
	t.Updated = nowISO()
	st.dirty = true
	tCopy := *t
	st.mu.Unlock()
	st.persist()

	if isNew {
		a.audit("sistem", "helpdesk: yeni talep (e-posta)", fmt.Sprintf("%s — %s (%s)", fmtTicketNo(tCopy.No), tCopy.Subject, tCopy.FromMail))
		if cfg.AckOnCreate {
			a.hdNotify(tCopy, fmt.Sprintf("Merhaba %s,\n\nTalebiniz alınmıştır: %s\nTalep no: %s\nKategori: %s\n\nEkibimiz en kısa sürede dönüş yapacaktır.", firstNonEmpty(tCopy.FromName, "değerli kullanıcımız"), tCopy.Subject, fmtTicketNo(tCopy.No), tCopy.Category))
		}
	}
}

// hdNotify: talep sahibine bilgilendirme e-postası gönderir (Uyarılar'daki SMTP sunucusu üzerinden).
func (a *App) hdNotify(t Ticket, body string) {
	cfg := a.st.D.Settings.Helpdesk
	ac := a.alertCfg()
	if !ac.Email.Enabled || ac.Email.Host == "" {
		return
	}
	from := firstNonEmpty(cfg.FromAddr, ac.Email.From)
	if from == "" {
		return
	}
	subj := fmt.Sprintf("[Talep #%d] %s", t.No, t.Subject)
	htmlBody := "<pre style=\"white-space:pre-wrap;font-family:inherit;font-size:14px\">" + html.EscapeString(body) + "</pre>"
	if err := a.sendMailAs(ac, firstNonEmpty(cfg.FromName, "BT Destek"), from, t.FromMail, subj, htmlBody); err != nil {
		st := a.hd
		st.mu.Lock()
		st.dirty = true
		st.mu.Unlock()
		a.audit("sistem", "helpdesk: bildirim e-postası gönderilemedi", fmt.Sprintf("%s: %v", fmtTicketNo(t.No), err))
	}
}

// ---- IMAP kontrol döngüsü ----

func (a *App) helpdeskLoop(stop <-chan struct{}) {
	tk := time.NewTicker(time.Minute)
	defer tk.Stop()
	last := time.Time{}
	for {
		select {
		case <-stop:
			return
		case <-tk.C:
			cfg := a.st.D.Settings.Helpdesk
			if !cfg.Enabled || cfg.IMAPHost == "" {
				continue
			}
			mins := cfg.PollMinutes
			if mins < 1 {
				mins = 5
			}
			if time.Since(last) < time.Duration(mins)*time.Minute {
				continue
			}
			last = time.Now()
			a.hdPollOnce()
		}
	}
}

// hdPollOnce: IMAP kutusundaki okunmamış iletileri alır, talep oluşturur/günceller ve okundu işaretler.
func (a *App) hdPollOnce() error {
	cfg := a.st.D.Settings.Helpdesk
	if cfg.IMAPHost == "" {
		return errors.New("IMAP sunucusu tanımlı değil")
	}
	pass := a.st.SecretGet("imap:pass")
	oauthSecret := a.st.SecretGet("imap:oauth_secret")
	if cfg.IMAPAuth == "oauth2" {
		if oauthSecret == "" {
			return errors.New("OAuth2 istemci parolası tanımlı değil")
		}
	} else if pass == "" {
		return errors.New("IMAP parolası tanımlı değil")
	}
	c, err := imapDial(cfg.IMAPHost, cfg.IMAPPort, cfg.IMAPTLS, 25*time.Second)
	n := 0
	setErr := func(e error) error {
		a.st.mu.Lock()
		a.st.D.Settings.Helpdesk.LastPoll = nowISO()
		if e != nil {
			a.st.D.Settings.Helpdesk.LastErr = e.Error()
		} else {
			a.st.D.Settings.Helpdesk.LastErr = ""
			a.st.D.Settings.Helpdesk.LastNew = n
		}
		a.st.saveLocked()
		a.st.mu.Unlock()
		return e
	}
	if err != nil {
		return setErr(fmt.Errorf("bağlantı kurulamadı: %w", err))
	}
	defer c.close()
	if err := imapLogin(c, cfg.IMAPAuth, cfg.IMAPUser, pass, cfg.OAuthTenantID, cfg.OAuthClientID, oauthSecret); err != nil {
		return setErr(fmt.Errorf("giriş başarısız: %w", err))
	}
	folder := firstNonEmpty(cfg.IMAPFolder, "INBOX")
	if _, err := c.cmd("SELECT %s", imapQuote(folder)); err != nil {
		return setErr(fmt.Errorf("klasör açılamadı: %w", err))
	}
	searchLines, err := c.cmd("UID SEARCH UNSEEN")
	if err != nil {
		return setErr(fmt.Errorf("arama başarısız: %w", err))
	}
	var uids []string
	for _, l := range searchLines {
		if strings.HasPrefix(strings.ToUpper(l.Text), "* SEARCH") {
			uids = append(uids, strings.Fields(l.Text[len("* SEARCH"):])...)
		}
	}
	if len(uids) > 200 {
		uids = uids[:200] // tek seferde en çok 200 ileti işlenir
	}
	for _, uid := range uids {
		fl, err := c.cmd("UID FETCH %s (RFC822)", uid)
		if err != nil {
			continue
		}
		var raw []byte
		for _, l := range fl {
			if l.Lit != nil {
				raw = l.Lit
				break
			}
		}
		if raw == nil {
			continue
		}
		a.hdIngest(raw)
		n++
		c.cmd("UID STORE %s +FLAGS.SILENT (\\Seen)", uid)
	}
	return setErr(nil)
}

// ---- HTTP uçları ----

type ticketOut struct {
	*Ticket
	NoStr     string `json:"no_str"`
	SLADue    string `json:"sla_due,omitempty"`
	SLAStatus string `json:"sla_status,omitempty"` // "zamaninda" | "gecikti" (SLA bu öncelik için tanımlıysa dolu)
	SLAKind   string `json:"sla_kind,omitempty"`   // yalnızca gecikti: "ilk_yanit" | "cozum"
}

// toTicketOut: talebi JSON çıktısına çevirir. slaCfg genelde s.app.st.D.Settings.Helpdesk'ten
// hdSLAResolved ile elde edilir; nil geçilirse SLA alanları boş kalır.
func toTicketOut(t *Ticket, slaCfg map[string]HDSLA) ticketOut {
	due, st, kind := hdTicketSLA(t, slaCfg)
	return ticketOut{t, fmtTicketNo(t.No), due, st, kind}
}

func (s *Server) hdList(w http.ResponseWriter, r *http.Request, u *User) {
	tag := r.URL.Query().Get("asset_tag")
	// Pasife alınmış (hatalı/geçersiz) talepler varsayılan listede görünmez.
	// Yalnızca yöneticiler ?passive=1 ile bunları görebilir.
	showPassive := u.Role == "admin" && r.URL.Query().Get("passive") == "1"
	st := s.app.hd
	st.mu.Lock()
	list := make([]*Ticket, 0, len(st.Tickets))
	for _, t := range st.Tickets {
		if tag != "" && t.AssetTag != tag {
			continue
		}
		if t.Passive != showPassive {
			continue
		}
		list = append(list, t)
	}
	st.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].No > list[j].No })
	sla := hdSLAResolved(s.app.st.D.Settings.Helpdesk)
	out := make([]ticketOut, 0, len(list))
	for _, t := range list {
		out = append(out, toTicketOut(t, sla))
	}
	jsonOut(w, 200, out)
}

func (s *Server) hdGet(w http.ResponseWriter, r *http.Request, _ *User) {
	st := s.app.hd
	st.mu.Lock()
	t, ok := st.Tickets[r.PathValue("id")]
	var cp Ticket
	if ok {
		cp = *t
	}
	st.mu.Unlock()
	if !ok {
		errOut(w, 404, "talep bulunamadı")
		return
	}
	jsonOut(w, 200, toTicketOut(&cp, hdSLAResolved(s.app.st.D.Settings.Helpdesk)))
}

func (s *Server) hdCreate(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Subject  string `json:"subject"`
		FromName string `json:"from_name"`
		FromMail string `json:"from_mail"`
		Body     string `json:"body"`
		Category string `json:"category"`
		Priority string `json:"priority"`
		AssetTag string `json:"asset_tag"`
	}
	if readJSON(r, &in) != nil || strings.TrimSpace(in.Subject) == "" || strings.TrimSpace(in.Body) == "" {
		errOut(w, 400, "konu ve açıklama gerekli")
		return
	}
	if in.FromMail != "" {
		if _, err := mail.ParseAddress(in.FromMail); err != nil {
			errOut(w, 400, "e-posta adresi geçersiz")
			return
		}
	}
	cfg := s.app.st.D.Settings.Helpdesk
	cat, assignee := in.Category, ""
	if cat == "" {
		cat, assignee = hdClassify(cfg, in.Subject, in.Body)
	}
	if in.Priority == "" {
		in.Priority = "normal"
	}
	st := s.app.hd
	st.mu.Lock()
	t := &Ticket{
		ID: randHex(8), No: st.NextNo, Subject: cleanStr(in.Subject, 200), FromName: cleanStr(in.FromName, 120), FromMail: strings.ToLower(in.FromMail),
		Category: cat, Priority: in.Priority, Status: "açık", Assignee: assignee, Source: "manuel", AssetTag: cleanStr(in.AssetTag, 60), Created: nowISO(), Updated: nowISO(),
		Messages: []TicketMsg{{ID: randHex(6), At: nowISO(), Dir: "not", From: u.Name, Body: in.Body, By: u.Name}},
	}
	st.NextNo++
	st.Tickets[t.ID] = t
	st.dirty = true
	tCopy := *t
	st.mu.Unlock()
	st.persist()
	s.audit(u.Name, "helpdesk: elle talep oluşturuldu", fmt.Sprintf("%s — %s", fmtTicketNo(t.No), t.Subject))
	jsonOut(w, 200, toTicketOut(&tCopy, hdSLAResolved(s.app.st.D.Settings.Helpdesk)))
}

func (s *Server) hdReply(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Body string `json:"body"`
		Note bool   `json:"note"` // true: iç not (e-posta gitmez)
	}
	if readJSON(r, &in) != nil || strings.TrimSpace(in.Body) == "" {
		errOut(w, 400, "mesaj gerekli")
		return
	}
	if len(in.Body) > 20000 {
		errOut(w, 400, "mesaj çok uzun")
		return
	}
	st := s.app.hd
	st.mu.Lock()
	t, ok := st.Tickets[r.PathValue("id")]
	if !ok {
		st.mu.Unlock()
		errOut(w, 404, "talep bulunamadı")
		return
	}
	dir := "giden"
	if in.Note {
		dir = "not"
	}
	t.Messages = append(t.Messages, TicketMsg{ID: randHex(6), At: nowISO(), Dir: dir, From: u.Name, Body: in.Body, By: u.Name})
	if !in.Note && t.Status == "açık" {
		t.Status = "işlemde"
	}
	t.Updated = nowISO()
	st.dirty = true
	tCopy := *t
	cfg := s.app.st.D.Settings.Helpdesk
	st.mu.Unlock()
	st.persist()
	s.audit(u.Name, "helpdesk: yanıt", fmt.Sprintf("%s (%s)", fmtTicketNo(t.No), dir))
	if dir == "giden" && cfg.NotifyOnReply && tCopy.FromMail != "" {
		go s.app.hdNotify(tCopy, in.Body)
	}
	jsonOut(w, 200, toTicketOut(&tCopy, hdSLAResolved(cfg)))
}

func (s *Server) hdUpdate(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Status, Category, Priority, Assignee *string
		AssetTag                             *string `json:"asset_tag"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	validStatus := map[string]bool{"açık": true, "işlemde": true, "beklemede": true, "çözüldü": true, "kapandı": true}
	st := s.app.hd
	st.mu.Lock()
	t, ok := st.Tickets[r.PathValue("id")]
	if !ok {
		st.mu.Unlock()
		errOut(w, 404, "talep bulunamadı")
		return
	}
	var changes []string
	if in.Status != nil {
		if !validStatus[*in.Status] {
			st.mu.Unlock()
			errOut(w, 400, "geçersiz durum")
			return
		}
		if t.Status != *in.Status {
			changes = append(changes, "durum: "+t.Status+" → "+*in.Status)
			t.Status = *in.Status
			if *in.Status == "çözüldü" || *in.Status == "kapandı" {
				t.ClosedAt = nowISO()
			} else {
				t.ClosedAt = ""
			}
		}
	}
	if in.Category != nil && *in.Category != "" {
		t.Category = cleanStr(*in.Category, 60)
	}
	if in.Priority != nil && *in.Priority != "" {
		t.Priority = *in.Priority
	}
	if in.Assignee != nil {
		t.Assignee = cleanStr(*in.Assignee, 120)
	}
	if in.AssetTag != nil {
		t.AssetTag = cleanStr(*in.AssetTag, 60)
	}
	t.Updated = nowISO()
	st.dirty = true
	tCopy := *t
	st.mu.Unlock()
	st.persist()
	if len(changes) > 0 {
		s.audit(u.Name, "helpdesk: durum değişti", fmt.Sprintf("%s — %s", fmtTicketNo(t.No), strings.Join(changes, ", ")))
	} else {
		s.audit(u.Name, "helpdesk: talep güncellendi", fmtTicketNo(t.No))
	}
	jsonOut(w, 200, toTicketOut(&tCopy, hdSLAResolved(s.app.st.D.Settings.Helpdesk)))
}

// hdSetPassive: POST /api/helpdesk/tickets/{id}/passive — yalnızca yönetici.
// Hatalı/geçersiz gelen talepleri listeden kaldırmak (pasife almak) veya geri almak için.
func (s *Server) hdSetPassive(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Passive bool `json:"passive"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	st := s.app.hd
	st.mu.Lock()
	t, ok := st.Tickets[r.PathValue("id")]
	if !ok {
		st.mu.Unlock()
		errOut(w, 404, "talep bulunamadı")
		return
	}
	t.Passive = in.Passive
	t.Updated = nowISO()
	st.dirty = true
	tCopy := *t
	st.mu.Unlock()
	st.persist()
	if in.Passive {
		s.audit(u.Name, "helpdesk: talep pasife alındı", fmtTicketNo(t.No))
	} else {
		s.audit(u.Name, "helpdesk: talep tekrar aktif edildi", fmtTicketNo(t.No))
	}
	jsonOut(w, 200, toTicketOut(&tCopy, hdSLAResolved(s.app.st.D.Settings.Helpdesk)))
}

func (s *Server) hdSettingsGet(w http.ResponseWriter, r *http.Request, _ *User) {
	cfg := s.app.st.D.Settings.Helpdesk
	jsonOut(w, 200, map[string]any{
		"cfg": cfg, "has_pass": s.app.st.SecretHas("imap:pass"),
		"has_oauth_secret": s.app.st.SecretHas("imap:oauth_secret"),
	})
}

// hdTechnicians: GET /api/helpdesk/technicians — teknisyen ataması için isim listesi.
// ?group= verilirse (Ayarlar'daki önizleme/senkronla için) o AD grubu sorgulanır; aksi halde
// kayıtlı HDCfg.ADTechGroup kullanılır. İkisi de boşsa mevcut taleplerde daha önce kullanılmış
// teknisyen adları döner.
func (s *Server) hdTechnicians(w http.ResponseWriter, r *http.Request, _ *User) {
	cfg := s.app.st.D.Settings.Helpdesk
	g := strings.TrimSpace(r.URL.Query().Get("group"))
	if g == "" {
		g = strings.TrimSpace(cfg.ADTechGroup)
	}
	if g != "" {
		users, err := s.app.adGroupMembers(g)
		if err != nil {
			jsonOut(w, 200, map[string]any{"technicians": []map[string]string{}, "source": "ad", "error": err.Error()})
			return
		}
		out := make([]map[string]string, 0, len(users))
		for _, u := range users {
			out = append(out, map[string]string{"name": firstNonEmpty(u.Name, u.Sam), "email": u.Mail})
		}
		jsonOut(w, 200, map[string]any{"technicians": out, "source": "ad"})
		return
	}
	st := s.app.hd
	st.mu.Lock()
	seen := map[string]bool{}
	var names []string
	for _, t := range st.Tickets {
		if t.Assignee != "" && !seen[t.Assignee] {
			seen[t.Assignee] = true
			names = append(names, t.Assignee)
		}
	}
	st.mu.Unlock()
	sort.Strings(names)
	out := make([]map[string]string, 0, len(names))
	for _, n := range names {
		out = append(out, map[string]string{"name": n, "email": ""})
	}
	jsonOut(w, 200, map[string]any{"technicians": out, "source": "manual"})
}

// hdTemplates: GET /api/helpdesk/templates — yanıt ekranındaki hazır şablon seçimi için
// (teknisyen rolü de erişebilir; tam ayarlar yalnızca yöneticiye açıktır).
func (s *Server) hdTemplates(w http.ResponseWriter, r *http.Request, _ *User) {
	jsonOut(w, 200, map[string]any{"templates": s.app.st.D.Settings.Helpdesk.Templates})
}

func (s *Server) hdSettingsPut(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Cfg         HDCfg  `json:"cfg"`
		Pass        string `json:"imap_pass"`
		OAuthSecret string `json:"oauth_secret"`
	}
	if readJSON(r, &in) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	c := in.Cfg
	var errs []string
	c.IMAPHost, c.IMAPUser, c.IMAPFolder = strings.TrimSpace(c.IMAPHost), strings.TrimSpace(c.IMAPUser), strings.TrimSpace(c.IMAPFolder)
	c.FromName, c.FromAddr = strings.TrimSpace(c.FromName), strings.TrimSpace(c.FromAddr)
	if c.PollMinutes < 1 || c.PollMinutes > 120 {
		errs = append(errs, "kontrol aralığı 1-120 dakika olmalı")
	}
	if c.IMAPPort < 1 || c.IMAPPort > 65535 {
		errs = append(errs, "IMAP portu geçersiz")
	}
	c.SLAHours = 0 // artık yalnızca SLA map'i kullanılır; eski alan yeni kayıtlara yazılmaz
	if len(c.SLA) > 4 {
		errs = append(errs, "SLA en çok 4 öncelik için tanımlanabilir")
	}
	for p, v := range c.SLA {
		if p != "düşük" && p != "normal" && p != "yüksek" && p != "acil" {
			errs = append(errs, "geçersiz SLA önceliği: "+p)
			continue
		}
		if v.FirstHours < 0 || v.FirstHours > 720 || v.ResolveHours < 0 || v.ResolveHours > 2160 {
			errs = append(errs, p+" için SLA süresi geçerli aralıkta değil")
		}
	}
	c.ADTechGroup = cleanStr(c.ADTechGroup, 200)
	c.IMAPAuth = strings.TrimSpace(c.IMAPAuth)
	if c.IMAPAuth == "" {
		c.IMAPAuth = "basic"
	}
	if c.IMAPAuth != "basic" && c.IMAPAuth != "oauth2" {
		errs = append(errs, "kimlik doğrulama türü geçersiz")
	}
	c.OAuthTenantID = cleanStr(c.OAuthTenantID, 120)
	c.OAuthClientID = cleanStr(c.OAuthClientID, 120)
	if c.Enabled {
		if c.IMAPHost == "" || !noCRLF(c.IMAPHost) {
			errs = append(errs, "IMAP sunucusu geçersiz")
		}
		if c.IMAPUser == "" {
			errs = append(errs, "IMAP kullanıcı adı gerekli")
		}
		if c.IMAPAuth == "oauth2" {
			if c.OAuthTenantID == "" || c.OAuthClientID == "" {
				errs = append(errs, "OAuth2 kiracı ve istemci kimliği gerekli")
			}
			if in.OAuthSecret == "" && !s.app.st.SecretHas("imap:oauth_secret") {
				errs = append(errs, "OAuth2 istemci parolası gerekli")
			}
		}
		if c.FromAddr == "" {
			errs = append(errs, "gönderen adresi gerekli")
		} else if _, err := mail.ParseAddress(c.FromAddr); err != nil {
			errs = append(errs, "gönderen adresi geçersiz")
		}
	}
	if len(c.Categories) > 60 {
		errs = append(errs, "en çok 60 kategori olabilir")
	}
	for i := range c.Categories {
		c.Categories[i].Name = cleanStr(c.Categories[i].Name, 60)
		c.Categories[i].Default = cleanStr(c.Categories[i].Default, 120)
		kw := make([]string, 0, len(c.Categories[i].Keywords))
		for _, k := range c.Categories[i].Keywords {
			if k = strings.TrimSpace(k); k != "" {
				kw = append(kw, cleanStr(k, 40))
			}
		}
		c.Categories[i].Keywords = kw
	}
	if len(c.Technicians) > 100 {
		errs = append(errs, "en çok 100 teknisyen olabilir")
	}
	for i := range c.Technicians {
		c.Technicians[i].Name = cleanStr(c.Technicians[i].Name, 120)
		c.Technicians[i].Email = cleanStr(c.Technicians[i].Email, 160)
	}
	if len(c.Templates) > 60 {
		errs = append(errs, "en çok 60 şablon olabilir")
	}
	for i := range c.Templates {
		c.Templates[i].Name = cleanStr(c.Templates[i].Name, 80)
		c.Templates[i].Body = cleanStr(c.Templates[i].Body, 4000)
	}
	{
		kept := make([]HDTemplate, 0, len(c.Templates))
		for _, t := range c.Templates {
			if t.Name != "" && t.Body != "" {
				kept = append(kept, t)
			}
		}
		c.Templates = kept
	}
	if len(in.Pass) > 400 {
		errs = append(errs, "IMAP parolası çok uzun")
	}
	if len(errs) > 0 {
		jsonOut(w, 400, map[string]any{"ok": false, "errors": errs})
		return
	}
	c.LastPoll, c.LastErr, c.LastNew = s.app.st.D.Settings.Helpdesk.LastPoll, s.app.st.D.Settings.Helpdesk.LastErr, s.app.st.D.Settings.Helpdesk.LastNew
	st := s.app.st
	st.mu.Lock()
	st.D.Settings.Helpdesk = c
	if in.Pass != "" {
		st.SecretSet("imap:pass", in.Pass)
	}
	if in.OAuthSecret != "" {
		st.SecretSet("imap:oauth_secret", in.OAuthSecret)
	}
	st.saveLocked()
	st.mu.Unlock()
	s.audit(u.Name, "helpdesk: ayarlar güncellendi", fmt.Sprintf("IMAP %s etkin=%v", c.IMAPHost, c.Enabled))
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) hdTestIMAP(w http.ResponseWriter, r *http.Request, u *User) {
	var in struct {
		Host          string `json:"host"`
		Port          int    `json:"port"`
		User          string `json:"user"`
		Pass          string `json:"pass"`
		TLS           bool   `json:"tls"`
		Auth          string `json:"auth"`
		OAuthTenantID string `json:"oauth_tenant_id"`
		OAuthClientID string `json:"oauth_client_id"`
		OAuthSecret   string `json:"oauth_secret"`
	}
	if readJSON(r, &in) != nil || in.Host == "" || in.User == "" {
		errOut(w, 400, "sunucu ve kullanıcı adı gerekli")
		return
	}
	pass := in.Pass
	if pass == "" && in.Auth != "oauth2" {
		pass = s.app.st.SecretGet("imap:pass")
	}
	oauthSecret := in.OAuthSecret
	if oauthSecret == "" && in.Auth == "oauth2" {
		oauthSecret = s.app.st.SecretGet("imap:oauth_secret")
	}
	if in.Auth == "oauth2" {
		if in.OAuthTenantID == "" || in.OAuthClientID == "" || oauthSecret == "" {
			errOut(w, 400, "OAuth2 kiracı/istemci/parola bilgisi gerekli")
			return
		}
	} else if pass == "" {
		errOut(w, 400, "parola gerekli")
		return
	}
	if in.Port == 0 {
		in.Port = 993
	}
	c, err := imapDial(in.Host, in.Port, in.TLS, 15*time.Second)
	if err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": "bağlantı kurulamadı: " + err.Error()})
		return
	}
	defer c.close()
	if err := imapLogin(c, in.Auth, in.User, pass, in.OAuthTenantID, in.OAuthClientID, oauthSecret); err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": "giriş başarısız: " + err.Error()})
		return
	}
	s.audit(u.Name, "helpdesk: IMAP bağlantı testi başarılı", in.Host)
	jsonOut(w, 200, map[string]any{"ok": true})
}

func (s *Server) hdPollNow(w http.ResponseWriter, r *http.Request, u *User) {
	if err := s.app.hdPollOnce(); err != nil {
		jsonOut(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.audit(u.Name, "helpdesk: elle e-posta kontrolü", "")
	jsonOut(w, 200, map[string]any{"ok": true})
}

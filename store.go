package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type User struct {
	Name            string `json:"name"`
	Hash            string `json:"hash"`
	Role            string `json:"role"` // admin | viewer
	Created         string `json:"created"`
	Source          string `json:"source,omitempty"`           // "" yerel | "ad" Active Directory
	PasswordChanged string `json:"password_changed,omitempty"` // son parola değişikliği (süre sonu hesabı için); boşsa Created kullanılır
	// iki adımlı doğrulama (TOTP); gizli anahtarlar secret.key ile şifrelenir
	TOTP         string `json:"totp,omitempty"`
	TOTPPending  string `json:"totp_pending,omitempty"`
	TOTPOn       bool   `json:"totp_on,omitempty"`
	TOTPUsed     int64  `json:"totp_used,omitempty"`
	TOTPRequired bool   `json:"totp_required,omitempty"` // yönetici tarafından zorunlu kılındı; TOTPOn olana kadar hesap kısıtlı kullanılır
	// profil
	DisplayName string `json:"display_name,omitempty"` // boşsa kullanıcı adı gösterilir
	Avatar      string `json:"avatar,omitempty"`       // data/avatars altındaki dosya adı
}

type FW struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Host       string   `json:"host"`
	VerifySSL  bool     `json:"verify_ssl"`
	SkipZones  []string `json:"skip_zones"`
	ActiveScan bool     `json:"active_scan"`
	Traffic    bool     `json:"traffic"`
}

type Settings struct {
	Firewalls []FW     `json:"firewalls"`
	DNSServer string   `json:"dns_server"`
	Networks  []string `json:"networks"`
	Exclude   []string `json:"exclude"`
	Scan      struct {
		Ports    []int   `json:"ports,omitempty"` // eski sürümlerden okunur; yeni kayıtlarda PortSpec kullanılır
		PortSpec string  `json:"ports_spec"`
		Threads  int     `json:"threads"`
		Timeout  float64 `json:"timeout"`
		MaxHosts int     `json:"max_hosts_per_subnet"`
	} `json:"scan"`
	Schedule struct {
		Enabled     bool `json:"enabled"`
		ScanMinutes int  `json:"scan_minutes"`
	} `json:"schedule"`
	Traffic struct {
		Enabled       bool `json:"enabled"`
		PollSeconds   int  `json:"poll_seconds"`
		RetentionDays int  `json:"retention_days"`
	} `json:"traffic"`
	Auth     AuthCfg     `json:"auth"`
	Alerts   AlertCfg    `json:"alerts"`
	ShadowIT ShadowITCfg `json:"shadow_it"`
	AD       ADCfg       `json:"ad"`
	Update   UpdateCfg   `json:"update"`
	License  struct {
		File string `json:"file,omitempty"` // yüklenen lisans dosyasının ham içeriği (imzalı JSON)
	} `json:"license"`
	Software struct {
		Banned   []string    `json:"banned"`
		Licenses []SWLicense `json:"licenses"`
	} `json:"software"`
	Helpdesk    HDCfg          `json:"helpdesk"`
	Certs       CertCfg        `json:"certs"`
	Integration IntegrationCfg `json:"integration"`
	Patch       PatchCfg       `json:"patch"`
	FourEyes    FourEyesCfg    `json:"four_eyes"`
	Digest      DigestCfg      `json:"digest"`
}

// DigestCfg: haftalık/aylık yönetici özet e-postası — uyarılar, gölge BT, bekleyen
// ikinci onaylar ve yama durumunun kısa bir özetini zamanı gelince gönderir.
// SMTP ayarları Alerts.Email'den kullanılır; To boşsa Alerts.Email.To'ya gider.
type DigestCfg struct {
	Enabled    bool   `json:"enabled"`
	Freq       string `json:"freq"`         // weekly | monthly
	Weekday    int    `json:"weekday"`      // 0=Pazar .. 6=Cumartesi (weekly için)
	DayOfMonth int    `json:"day_of_month"` // 1-28 (monthly için)
	Hour       int    `json:"hour"`         // 0-23, sunucu saatiyle
	To         string `json:"to,omitempty"`
	LastSent   string `json:"last_sent,omitempty"` // "2006-01-02", aynı gün tekrar göndermemek için
}

// FourEyesCfg: riskli işlemler için ikinci bir yöneticinin onayını zorunlu kılar (işlemi
// isteyen kişi kendi işlemini onaylayamaz). Her kategori ayrı açılıp kapatılabilir.
type FourEyesCfg struct {
	UserDelete bool `json:"user_delete"` // kullanıcı silme
	PatchBulk  bool `json:"patch_bulk"`  // birden çok bilgisayara aynı anda yama kurulumu
	FWRules    bool `json:"fw_rules"`    // güvenlik duvarı tanımları (Ayarlar > Güvenlik duvarları) değişiklikleri
}

// PendingOp: ikinci onay bekleyen bir işlem. Payload, orijinal isteğin JSON gövdesidir
// (veya userDelete gibi gövdesiz uçlar için eşdeğer alanlardır); onaylanınca ilgili
// işleyiciye (handler) aynen yeniden geçirilir (bkz. fourEyesApprove).
type PendingOp struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"` // user_delete | patch_bulk | fw_rules
	Summary   string          `json:"summary"`
	Payload   json.RawMessage `json:"payload"`
	By        string          `json:"by"`
	Created   string          `json:"created"`
	Status    string          `json:"status"` // bekliyor | reddedildi | uygulandi
	DecidedBy string          `json:"decided_by,omitempty"`
	DecidedAt string          `json:"decided_at,omitempty"`
	Note      string          `json:"note,omitempty"`
	Result    string          `json:"result,omitempty"` // uygulama sırasında hata olduysa
}

// PatchCfg: yama kurulumu için bakım penceresi. Tarama (patch_scan) her zaman olduğu gibi
// otomatik çalışmaya devam eder; bu yalnızca KURULUM komutlarının (yönetici ekrandan elle
// başlattıktan sonra) ajana ne zaman gönderileceğini sınırlar — kurulumu asla kendiliğinden
// başlatmaz. Pencere kapalıyken (varsayılan) kurulum komutları hemen gönderilir (eski davranış).
type PatchCfg struct {
	WindowEnabled bool   `json:"window_enabled"`
	WindowStart   string `json:"window_start"` // "HH:MM", sunucu yerel saati
	WindowEnd     string `json:"window_end"`   // "HH:MM"; Start > End ise gece yarısını geçen pencere (ör. 22:00-06:00)
}

type UpdateCfg struct {
	URL       string        `json:"url"`
	LastCheck string        `json:"last_check,omitempty"`
	LastOK    bool          `json:"last_ok,omitempty"`
	LastErr   string        `json:"last_err,omitempty"`
	Latest    string        `json:"latest,omitempty"`
	Notes     string        `json:"notes,omitempty"`
	History   []UpdateEvent `json:"history,omitempty"`
}

type UpdateEvent struct {
	T      string `json:"t"`
	From   string `json:"from"`
	To     string `json:"to"`
	By     string `json:"by"`
	Result string `json:"result"` // "Tamamlandı" | "Başarısız: ..."
}

// EmailCfg: SMTP sunucu yapılandırması. Uyarılar ve BT Destek bildirimleri aynı sunucuyu
// (Uyarılar'da tanımlı) kullanır; BT Destek yalnızca kendi "Gönderen" adresini üzerine yazar.
type EmailCfg struct {
	Enabled     bool   `json:"enabled"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	TLS         string `json:"tls"` // starttls | ssl | none
	InsecureTLS bool   `json:"insecure_tls"`
	User        string `json:"user"`
	From        string `json:"from"`
	To          string `json:"to"`
}

type AlertCfg struct {
	AgentOfflineDays    int      `json:"agent_offline_days"`
	DiskWarnPct         int      `json:"disk_warn_pct"`
	BackupWarnDays      int      `json:"backup_warn_days"`       // tespit edilen son başarılı yedeklemeden bu gün geçince uyarı
	RestoreTestWarnDays int      `json:"restore_test_warn_days"` // son geri yükleme testinden bu gün geçince uyarı; 0 = kapalı
	AssetDeprWarn       bool     `json:"asset_depr_warn"`        // amortismanı tamamlanmış (defter değeri 0) demirbaşlar için "yenileme zamanı" uyarısı
	AssetTicketDays     int      `json:"asset_ticket_days"`      // demirbaş-talep çaprazı: bu kaç gün içindeki talepler sayılır; 0 = kapalı
	AssetTicketCount    int      `json:"asset_ticket_count"`     // bu sayı/üzeri talep + amortismanı dolmuş/yaklaşmış demirbaş → "değiştirmeyi düşünün"
	MinNotify           string   `json:"min_notify"`             // yüksek | orta | bilgi
	Email               EmailCfg `json:"email"`
	Webhook             string   `json:"webhook"`
}

func defaultSettings() Settings {
	var s Settings
	s.Firewalls = []FW{}
	s.Networks, s.Exclude = []string{}, []string{}
	s.Scan.PortSpec = portSpecFull
	s.Scan.Threads, s.Scan.Timeout, s.Scan.MaxHosts = 96, 0.6, 1024
	s.Schedule.Enabled, s.Schedule.ScanMinutes = true, 30
	s.Traffic.Enabled, s.Traffic.PollSeconds, s.Traffic.RetentionDays = true, 30, 7
	s.Auth.SessionHours, s.Auth.MaxFailures = 12, 5
	s.Alerts.AgentOfflineDays, s.Alerts.DiskWarnPct, s.Alerts.BackupWarnDays, s.Alerts.MinNotify = 3, 15, 2, "orta"
	s.Alerts.AssetDeprWarn, s.Alerts.AssetTicketDays, s.Alerts.AssetTicketCount = true, 90, 3
	s.Alerts.Email.Port, s.Alerts.Email.TLS = 587, "starttls"
	s.Software.Banned = []string{}
	s.ShadowIT.Enabled = true
	s.Helpdesk = defaultHDCfg()
	s.Patch.WindowStart, s.Patch.WindowEnd = "02:00", "05:00"
	s.Digest.Freq, s.Digest.Weekday, s.Digest.DayOfMonth, s.Digest.Hour = "weekly", 1, 1, 8
	return s
}

type Device struct {
	ID        string   `json:"id"`
	IP        string   `json:"ip"`
	MAC       string   `json:"mac"`
	Hostname  string   `json:"hostname"`
	DNSName   string   `json:"dns_name"`
	Vendor    string   `json:"vendor"`
	Iface     string   `json:"iface"`
	Zone      string   `json:"zone"`
	Subnet    string   `json:"subnet"`
	Sources   []string `json:"sources"`
	Ports     []int    `json:"ports"`
	DType     string   `json:"auto_type"`
	Override  string   `json:"dtype_override"`
	Online    bool     `json:"online"`
	FirstSeen string   `json:"first_seen"`
	LastSeen  string   `json:"last_seen"`
	Site      string   `json:"site"`
	Owner     string   `json:"owner"`
	Location  string   `json:"location"`
	Notes     string   `json:"notes"`
	Approved  bool     `json:"approved"`
}

type SubnetInfo struct {
	Subnet string `json:"subnet"`
	Iface  string `json:"iface"`
	Zone   string `json:"zone"`
	Site   string `json:"site"`
}

type Meta struct {
	FirstScan   string       `json:"first_scan"`
	LastScan    string       `json:"last_scan"`
	Subnets     []SubnetInfo `json:"subnets"`
	Firewalls   []string     `json:"firewalls"`
	InstallDate string       `json:"install_date,omitempty"` // deneme süresi bu tarihten itibaren hesaplanır
}

type Data struct {
	Users      []User             `json:"users"`
	Settings   Settings           `json:"settings"`
	Devices    map[string]*Device `json:"devices"`
	Meta       Meta               `json:"meta"`
	Secrets    map[string]string  `json:"secrets"`
	PendingOps []*PendingOp       `json:"pending_ops,omitempty"` // ikinci onay (four-eyes) bekleyen işlemler
}

type Store struct {
	mu   sync.RWMutex
	dir  string
	path string
	D    Data
	key  []byte
}

func nowISO() string { return time.Now().Format("2006-01-02T15:04:05") }

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, path: filepath.Join(dir, "store.json")}
	kp := filepath.Join(dir, "secret.key")
	if b, err := os.ReadFile(kp); err == nil && len(b) == 32 {
		s.key = b
	} else {
		s.key = make([]byte, 32)
		if _, err := rand.Read(s.key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(kp, s.key, 0o600); err != nil {
			return nil, err
		}
	}
	s.D = Data{Settings: defaultSettings(), Devices: map[string]*Device{}, Secrets: map[string]string{}}
	s.D.Settings.Scan.PortSpec = ""
	if b, err := os.ReadFile(s.path); err == nil {
		if err := json.Unmarshal(b, &s.D); err != nil {
			return nil, errors.New("store.json okunamadı: " + err.Error())
		}
		if s.D.Devices == nil {
			s.D.Devices = map[string]*Device{}
		}
		if s.D.Secrets == nil {
			s.D.Secrets = map[string]string{}
		}
	}
	if s.D.Meta.InstallDate == "" {
		s.D.Meta.InstallDate = nowISO()
	}
	// port listesi taşıma: eski varsayılan (13 port) kapsamlı listeye yükselir, özel liste korunur
	if sc := &s.D.Settings.Scan; sc.PortSpec == "" {
		if len(sc.Ports) == 0 || compactPorts(sc.Ports) == compactPorts(mustPorts(portSpecFast)) {
			sc.PortSpec = portSpecFull
		} else {
			sc.PortSpec = compactPorts(sc.Ports)
		}
		sc.Ports = nil
	}
	return s, nil
}

// saveLocked: çağıran kilidi tutmalı (yazma kilidi).
func (s *Store) saveLocked() error {
	b, err := json.Marshal(&s.D)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

// ---- gizli değerler (AES-GCM) ----
func (s *Store) seal(plain string) string {
	blk, _ := aes.NewCipher(s.key)
	g, _ := cipher.NewGCM(blk)
	n := make([]byte, g.NonceSize())
	rand.Read(n)
	return base64.StdEncoding.EncodeToString(g.Seal(n, n, []byte(plain), nil))
}

func (s *Store) open(enc string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	blk, _ := aes.NewCipher(s.key)
	g, _ := cipher.NewGCM(blk)
	if len(raw) < g.NonceSize() {
		return "", errors.New("bozuk kayıt")
	}
	p, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
	return string(p), err
}

func (s *Store) SecretSet(k, v string) { s.D.Secrets[k] = s.seal(v) } // kilitli çağrılmalı
func (s *Store) SecretGet(k string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	enc, ok := s.D.Secrets[k]
	if !ok {
		return ""
	}
	v, _ := s.open(enc)
	return v
}
func (s *Store) SecretHas(k string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.D.Secrets[k]
	return ok
}

// ---- parola ----
const pbkIter = 210000

func HashPassword(pw string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	dk, _ := pbkdf2.Key(sha256.New, pw, salt, pbkIter, 32)
	return "pbkdf2$" + strconv.Itoa(pbkIter) + "$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(dk)
}

func CheckPassword(hash, pw string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 4 || p[0] != "pbkdf2" {
		return false
	}
	it, err := strconv.Atoi(p[1])
	if err != nil || it < 1000 || it > 5000000 {
		return false
	}
	salt, e1 := hex.DecodeString(p[2])
	want, e2 := hex.DecodeString(p[3])
	if e1 != nil || e2 != nil {
		return false
	}
	dk, err := pbkdf2.Key(sha256.New, pw, salt, it, len(want))
	return err == nil && subtle.ConstantTimeCompare(dk, want) == 1
}

// ---- oturum çerezi (imzalı) ----
func (s *Store) signCookie(user string, exp time.Time) string {
	body := base64.RawURLEncoding.EncodeToString([]byte(user + "|" + strconv.FormatInt(exp.Unix(), 10)))
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Store) verifyCookie(c string) (string, bool) {
	i := strings.LastIndex(c, ".")
	if i < 0 {
		return "", false
	}
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(c[:i]))
	sig, err := base64.RawURLEncoding.DecodeString(c[i+1:])
	if err != nil || !hmac.Equal(sig, m.Sum(nil)) {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c[:i])
	if err != nil {
		return "", false
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 {
		return "", false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	return parts[0], true
}

func (s *Store) findUser(name string) *User {
	for i := range s.D.Users {
		if strings.EqualFold(s.D.Users[i].Name, name) {
			return &s.D.Users[i]
		}
	}
	return nil
}

func mustPorts(spec string) []int {
	p, _ := parsePortSpec(spec)
	return p
}

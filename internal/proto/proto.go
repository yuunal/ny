// Package proto: sunucu ile ajan arasındaki JSON sözleşmesi.
package proto

type Inventory struct {
	Hostname     string  `json:"hostname"`
	Domain       string  `json:"domain"`
	OS           string  `json:"os"`
	OSVersion    string  `json:"os_version"`
	User         string  `json:"user"`
	IP           string  `json:"ip"`
	MAC          string  `json:"mac"`
	Serial       string  `json:"serial"`
	Model        string  `json:"model"`
	CPU          string  `json:"cpu"`
	Cores        int     `json:"cores"`
	RAMGB        float64 `json:"ram_gb"`
	DiskTotalGB  float64 `json:"disk_total_gb"`
	DiskFreeGB   float64 `json:"disk_free_gb"`
	AgentVersion string  `json:"agent_version"`
	BootTime     string  `json:"boot_time"`
}

type SW struct {
	Key         string `json:"key"` // kayıt defteri anahtar adı (MSI ürün kodu olabilir)
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstallDate string `json:"install_date"`
	Silent      bool   `json:"silent"` // sessiz kaldırma biliniyor
}

type Command struct {
	ID     string            `json:"id"`
	Type   string            `json:"type"` // uninstall | install | scan | refresh
	Params map[string]string `json:"params"`
}

type Result struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

// SessEvent: Windows olay günlüğünden okunan açılış/kapanış/oturum olayı.
// K: boot | shutdown | crash | reason | logon | logoff
type SessEvent struct {
	T  string `json:"t"`            // UTC, RFC3339
	K  string `json:"k"`            // olay türü
	U  string `json:"u,omitempty"`  // kullanıcı (ALAN\ad)
	ID string `json:"id,omitempty"` // oturum kimliği (LogonId)
	LT int    `json:"lt,omitempty"` // logon türü: 2 yerel, 10 RDP, 11 önbellekli
	IP string `json:"ip,omitempty"` // RDP kaynak adresi
	X  string `json:"x,omitempty"`  // ek bilgi (yeniden başlatma/kapatma nedeni)
}

type CheckIn struct {
	Inv       Inventory   `json:"inv"`
	SWHash    string      `json:"sw_hash"`
	Software  []SW        `json:"software,omitempty"`
	Results   []Result    `json:"results,omitempty"`
	Sess      []SessEvent `json:"sess,omitempty"`
	CanUpdate bool        `json:"can_update,omitempty"` // ajan kendini güncelleyebilir
	UpdErr    string      `json:"upd_err,omitempty"`    // son güncelleme denemesinin hatası
	USB       *USBInfo    `json:"usb,omitempty"`        // harici depolama durumu
	Sec       *SecInfo    `json:"sec,omitempty"`        // uç nokta güvenliği (antivirüs / EDR) durumu
	Svc       []Svc       `json:"svc,omitempty"`        // Windows hizmetleri (yalnızca değişince / istenince gönderilir)
	SvcAt     string      `json:"svc_at,omitempty"`
	Hard      *HardInfo   `json:"hard,omitempty"`   // yerel sertleştirme (güvenlik yapılandırması) ham verileri
	Wifi      *WifiInfo   `json:"wifi,omitempty"`   // kablosuz ağ durumu
	Patch     *PatchInfo  `json:"patch,omitempty"`  // eksik Windows güvenlik güncellemeleri (son tarama)
	Backup    *BackupInfo `json:"backup,omitempty"` // tespit edilen yedekleme durumu
}

// USBInfo: bilgisayarın harici (USB) depolama durumu. State: acik | salt-okunur | kapali.
type USBInfo struct {
	State string   `json:"state"`
	Src   string   `json:"src"`  // durumu belirleyen ayar (ör. "Grup ilkesi: Deny_Write")
	Dev   []USBDev `json:"dev"`  // şu an takılı harici diskler
	Hist  int      `json:"hist"` // geçmişte takılmış USB depolama aygıtı sayısı
	At    string   `json:"at"`
}

type USBDev struct {
	Name string  `json:"name"`
	GB   float64 `json:"gb"`
}

// UpdateOffer: sunucunun ajana önerdiği sürüm. Ajan dosyayı /agent/download'dan alır ve SHA-256'yı doğrular.
type UpdateOffer struct {
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	AllowHTTP bool   `json:"allow_http,omitempty"` // yönetici http üzerinden güncellemeye açıkça izin verdi
}

type CheckInResp struct {
	Commands     []Command    `json:"commands"`
	NeedSoftware bool         `json:"need_software"`
	IntervalSec  int          `json:"interval_sec"`
	Update       *UpdateOffer `json:"update,omitempty"`
	SessDays     int          `json:"sess_days,omitempty"` // ilk toplamada geriye kaç gün okunsun; -1 = toplama kapalı
}

type EnrollReq struct {
	Key      string `json:"key"`
	Hostname string `json:"hostname"`
}

type EnrollResp struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

// SecInfo: bilgisayardaki uç nokta güvenliği ürünleri.
type SecInfo struct {
	At    string    `json:"at"`
	Prods []SecProd `json:"prods"`
}

// SecProd: Kind = defender | av (Windows Güvenlik Merkezi'ne kayıtlı) | service (bilinen EDR/AV hizmeti).
type SecProd struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	On    bool   `json:"on"`     // etkin / hizmet çalışıyor
	RT    bool   `json:"rt"`     // gerçek zamanlı koruma
	Ver   string `json:"ver"`    // ürün sürümü
	Sig   string `json:"sig"`    // imza / tanım sürümü
	SigAt string `json:"sig_at"` // imza son güncelleme (UTC, RFC3339)
	Upd   int    `json:"upd"`    // 1 güncel, 0 eski, -1 bilinmiyor
}

// Svc: bir Windows hizmeti. S: running | stopped | other. M: auto | manual | disabled | other.
type Svc struct {
	N string `json:"n"` // hizmet adı
	D string `json:"d"` // görünen ad
	S string `json:"s"`
	M string `json:"m"`
	A string `json:"a"` // çalıştığı hesap
	P string `json:"p"` // çalıştırılan dosya yolu
}

// HardInfo: yerel sertleştirme kontrolleri için ham değerler (karar sunucuda verilir, böylece kurallar ajan güncellemeden değişebilir).
type HardInfo struct {
	At string            `json:"at"`
	F  map[string]string `json:"f"`
}

// WifiNet: görülen veya bağlı olunan bir kablosuz ağ. Auth: open | wep | wpa | wpa2 | wpa3 | 8021x | bilinmiyor.
type WifiNet struct {
	SSID   string `json:"ssid"`
	Auth   string `json:"auth"`
	Cipher string `json:"cipher,omitempty"`
	Signal int    `json:"signal"` // 0-100, bilinmiyorsa -1
	Conn   bool   `json:"conn"`   // şu an bu ağa bağlı
}

// WifiInfo: bir bilgisayarın kablosuz arayüzünden görünen durum (salt okunur).
type WifiInfo struct {
	At     string    `json:"at"`
	HasAdp bool      `json:"has_adp"` // kablosuz bağdaştırıcı var mı
	Nets   []WifiNet `json:"nets"`
}

// PatchItem: Windows Update üzerinden eksik (yüklü olmayan) bir güvenlik güncellemesi.
// ID, Windows Update Agent'ın verdiği benzersiz güncelleme kimliğidir (GUID); patch_install
// komutunda seçim için bu alan kullanılır (KB alanı yalnızca görüntü amaçlıdır — her güncellemede
// olmayabilir veya birden fazla KB içerebilir).
type PatchItem struct {
	ID       string  `json:"id"`
	KB       string  `json:"kb"`
	Title    string  `json:"title"`
	Severity string  `json:"severity"` // Critical | Important | Moderate | Low | (bilinmiyor)
	SizeMB   float64 `json:"size_mb"`
	Reboot   bool    `json:"reboot"` // yüklendiğinde yeniden başlatma gerektirebilir
}

// PatchInfo: bir bilgisayarda son taramada bulunan eksik güvenlik güncellemeleri.
type PatchInfo struct {
	At    string      `json:"at"`
	Items []PatchItem `json:"items"`
	Err   string      `json:"err,omitempty"` // tarama başarısız olduysa neden
}

// BackupInfo: bilgisayarda tespit edilen yedekleme durumu (basit, salt okunur sinyal).
// Windows Server Backup varsa doğrudan ondan, yoksa Uygulama olay günlüğünde bilinen
// yedekleme yazılımlarının (Acronis, Veeam, vb.) olaylarından okunur. Hangi ürünün fiilen
// çalıştığını/başarılı olduğunu kesin biçimde doğrulamaz — yalnızca bir sinyaldir.
type BackupInfo struct {
	At      string `json:"at"`                 // bu bilginin okunduğu zaman
	Found   bool   `json:"found"`              // bilinen bir yedekleme kaynağı/ürünü tespit edildi mi
	Source  string `json:"source,omitempty"`   // eşleşen kaynak (ör. "Windows Server Backup", "Acronis Agent")
	Last    string `json:"last,omitempty"`     // son başarılı yedeklemenin zamanı
	LastErr string `json:"last_err,omitempty"` // son başarısız yedekleme denemesinin zamanı (varsa)
}

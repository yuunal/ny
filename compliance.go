package main

// Yerel sertleştirme (uyumluluk) kontrolleri ve hizmet risk kuralları.
// Eşlemeler (CIS Controls v8, NIST SP 800-53, ISO/IEC 27001:2022 Ek A, KVKK m.12, MITRE ATT&CK) kontrolün hangi standart
// başlığına karşılık geldiğini gösterir; birebir "benchmark sertifikasyonu" değildir.

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"agenv/internal/proto"
)

type Ctl struct {
	ID    string                                        `json:"id"`
	Title string                                        `json:"title"`
	Cat   string                                        `json:"cat"`
	Sev   int                                           `json:"sev"`
	Std   []string                                      `json:"std"`
	Tac   string                                        `json:"tac,omitempty"`
	Why   string                                        `json:"why"`
	Fix   string                                        `json:"fix"`
	eval  func(r *AgentRec, f map[string]string) string // ok | fail | "" (bilinmiyor)
}

const (
	cOK   = "ok"
	cFail = "fail"
)

var (
	sCIS48    = "CIS v8 4.8 Gereksiz hizmetleri kapat"
	sCIS41    = "CIS v8 4.1 Güvenli yapılandırma süreci"
	sCIS45    = "CIS v8 4.5 Uç nokta güvenlik duvarı"
	sCIS43    = "CIS v8 4.3 Otomatik oturum kilidi"
	sCIS73    = "CIS v8 7.3 İşletim sistemi yama yönetimi"
	sCIS101   = "CIS v8 10.1 Kötücül yazılım koruması"
	sCIS103   = "CIS v8 10.3 Otomatik çalıştırmayı kapat"
	sCIS36    = "CIS v8 3.6 Uç nokta veri şifreleme"
	sCIS52    = "CIS v8 5.2 Güçlü parola"
	sCIS54    = "CIS v8 5.4 Yönetici yetkisini kısıtla"
	sCIS82    = "CIS v8 8.2 Denetim günlükleri"
	sCIS22    = "CIS v8 2.2 Desteklenen yazılım"
	sNISTcm6  = "NIST 800-53 CM-6 Yapılandırma ayarları"
	sNISTcm7  = "NIST 800-53 CM-7 En az işlevsellik"
	sNISTsc7  = "NIST 800-53 SC-7 Sınır koruması"
	sNISTsc8  = "NIST 800-53 SC-8 İletim gizliliği"
	sNISTsc28 = "NIST 800-53 SC-28 Bekleyen veri koruması"
	sNISTia5  = "NIST 800-53 IA-5 Kimlik doğrulayıcı yönetimi"
	sNISTac7  = "NIST 800-53 AC-7 Başarısız oturum açma"
	sNISTac11 = "NIST 800-53 AC-11 Oturum kilidi"
	sNISTac6  = "NIST 800-53 AC-6 En az yetki"
	sNISTsi2  = "NIST 800-53 SI-2 Kusur giderme"
	sNISTsi3  = "NIST 800-53 SI-3 Kötücül kod koruması"
	sNISTau2  = "NIST 800-53 AU-12 Denetim kaydı üretimi"
	sNISTsa22 = "NIST 800-53 SA-22 Desteklenmeyen bileşenler"
	sISO88    = "ISO 27001 A.8.8 Teknik zafiyet yönetimi"
	sISO89    = "ISO 27001 A.8.9 Yapılandırma yönetimi"
	sISO87    = "ISO 27001 A.8.7 Kötücül yazılımdan korunma"
	sISO85    = "ISO 27001 A.8.5 Güvenli kimlik doğrulama"
	sISO824   = "ISO 27001 A.8.24 Kriptografi kullanımı"
	sISO820   = "ISO 27001 A.8.20 Ağ güvenliği"
	sISO81    = "ISO 27001 A.8.1 Kullanıcı uç noktaları"
	sISO815   = "ISO 27001 A.8.15 Günlük kaydı"
	sISO82    = "ISO 27001 A.8.2 Ayrıcalıklı erişim hakları"
	sISO77    = "ISO 27001 A.7.7 Temiz masa ve ekran"
	sKVKK     = "KVKK m.12 Veri güvenliği"
)

func fTrue(v string) bool { return strings.EqualFold(v, "true") || v == "1" }
func fInt(v string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	return n, err == nil
}

func isServerOS(os string) bool { return strings.Contains(strings.ToLower(os), "server") }

// osSupport: işletim sistemi desteğini değerlendirir: ok | fail | "".
func osSupport(os string) (string, string) {
	o := strings.ToLower(os)
	switch {
	case o == "":
		return "", ""
	case regexp.MustCompile(`windows (xp|vista|7|8)\b|windows 8\.1|server 2003|server 2008|server 2012`).MatchString(o):
		return cFail, "Üretici desteği sona ermiş (güvenlik yaması alınmıyor)."
	case strings.Contains(o, "windows 10") && !strings.Contains(o, "ltsc") && !strings.Contains(o, "ltsb"):
		return cFail, "Windows 10 desteği 14 Ekim 2025'te sona erdi; yalnızca ücretli ESU ile yama alınır."
	}
	return cOK, ""
}

var ctlList = []*Ctl{
	{ID: "H-OS", Title: "İşletim sistemi üretici desteğinde", Cat: "Yama ve destek", Sev: sevHigh, Std: []string{sCIS22, sNISTsa22, sISO88}, Tac: "T1190 İlk erişim: bilinen açığın sömürülmesi",
		Why:  "Desteği biten sistemler yeni güvenlik açıklarına yama almaz; bilinen açıklar kalıcı olur.",
		Fix:  "Windows 11 / desteklenen Server sürümüne geçin; geçiş sürecinde ESU alın ve cihazı ağda yalıtın.",
		eval: func(r *AgentRec, f map[string]string) string { s, _ := osSupport(r.Inv.OS); return s }},
	{ID: "H-PATCH", Title: "Son güvenlik yamasının üzerinden 60 günden az geçti", Cat: "Yama ve destek", Sev: sevMed, Std: []string{sCIS73, sNISTsi2, sISO88}, Tac: "T1190 İlk erişim: bilinen açığın sömürülmesi",
		Why: "Düzenli yama alınmayan bilgisayar bilinen açıklara karşı savunmasızdır.",
		Fix: "Windows Update / WSUS / Intune üzerinden aylık kümülatif güncellemeyi uygulayın; Ayarlar › Windows Update ile elle kontrol edin.",
		eval: func(r *AgentRec, f map[string]string) string {
			t, err := time.Parse("2006-01-02", f["hotfix_last"])
			if err != nil {
				return ""
			}
			if time.Since(t) > 60*24*time.Hour {
				return cFail
			}
			return cOK
		}},
	{ID: "H-SMB1", Title: "SMBv1 protokolü kapalı", Cat: "Eski protokol", Sev: sevHigh, Std: []string{sCIS48, sNISTcm7, sISO89}, Tac: "T1210 Yanal hareket: uzak hizmet sömürüsü (EternalBlue/WannaCry)",
		Why: "SMBv1, EternalBlue gibi kritik açıklara sahip eski bir protokoldür ve fidye yazılımlarının yayılma yoludur.",
		Fix: "PowerShell (yönetici): Set-SmbServerConfiguration -EnableSMB1Protocol $false; Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
		eval: func(r *AgentRec, f map[string]string) string {
			if v, ok := f["smb1"]; ok {
				if fTrue(v) {
					return cFail
				}
				return cOK
			}
			return ""
		}},
	{ID: "H-SMBSIGN", Title: "SMB imzalama zorunlu (sunucu)", Cat: "Ağ yapılandırması", Sev: sevMed, Std: []string{sCIS41, sNISTsc8, sISO820}, Tac: "T1557 Kimlik bilgisi erişimi: araya girme / NTLM aktarma",
		Why: "SMB imzası zorunlu değilse saldırgan NTLM kimlik doğrulamasını başka sunuculara aktarıp (relay) yetki kazanabilir.",
		Fix: "Grup ilkesi: Bilgisayar Yapılandırması › Windows Ayarları › Güvenlik Ayarları › Yerel İlkeler › Güvenlik Seçenekleri › 'Microsoft ağ sunucusu: iletişimi dijital olarak imzala (her zaman)' = Etkin.",
		eval: func(r *AgentRec, f map[string]string) string {
			if v, ok := f["smbsign_srv"]; ok {
				if fTrue(v) {
					return cOK
				}
				return cFail
			}
			return ""
		}},
	{ID: "H-RDPNLA", Title: "RDP açıksa ağ düzeyinde kimlik doğrulama (NLA) zorunlu", Cat: "Uzaktan erişim", Sev: sevHigh, Std: []string{sCIS41, sNISTia5, sISO85}, Tac: "T1021.001 Yanal hareket: Uzak Masaüstü",
		Why: "NLA olmadan oturum açma ekranı kimlik doğrulamadan önce sunulur; kaba kuvvet ve RDP açıklarına (BlueKeep) kapı açar.",
		Fix: "Sistem Özellikleri › Uzak › 'Ağ Düzeyinde Kimlik Doğrulaması ile Uzak Masaüstü çalıştıran bilgisayarlara izin ver' kutusunu işaretleyin ya da RDP'yi kapatın.",
		eval: func(r *AgentRec, f map[string]string) string {
			d, ok := f["rdp_deny"]
			if !ok {
				return ""
			}
			if d != "0" {
				return cOK // RDP kapalı
			}
			if f["rdp_nla"] == "1" {
				return cOK
			}
			if _, has := f["rdp_nla"]; !has {
				return ""
			}
			return cFail
		}},
	{ID: "H-FW", Title: "Windows Güvenlik Duvarı tüm profillerde açık", Cat: "Ağ yapılandırması", Sev: sevHigh, Std: []string{sCIS45, sNISTsc7, sISO820}, Tac: "T1562.004 Savunmadan kaçış: güvenlik duvarını devre dışı bırakma",
		Why: "Kapalı bir ana makine güvenlik duvarı, gelen bağlantıların tamamını açık bırakır.",
		Fix: "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True (kurumsal güvenlik duvarı ürünü yönetiyorsa o ürünün durumunu doğrulayın).",
		eval: func(r *AgentRec, f map[string]string) string {
			n, off := 0, 0
			for _, k := range []string{"fw_domain", "fw_private", "fw_public"} {
				if v, ok := f[k]; ok {
					n++
					if !fTrue(v) {
						off++
					}
				}
			}
			if n == 0 {
				return ""
			}
			if off > 0 {
				return cFail
			}
			return cOK
		}},
	{ID: "H-UAC", Title: "Kullanıcı Hesabı Denetimi (UAC) açık", Cat: "Yetki", Sev: sevMed, Std: []string{sCIS41, sNISTac6, sISO82}, Tac: "T1548.002 Yetki yükseltme: UAC atlatma",
		Why: "UAC kapalıyken her program yönetici yetkisiyle çalışabilir.",
		Fix: "Grup ilkesi: 'Kullanıcı Hesabı Denetimi: Tüm yöneticileri Yönetici Onay Modunda çalıştır' = Etkin.",
		eval: func(r *AgentRec, f map[string]string) string {
			if v, ok := f["uac"]; ok {
				if v == "0" {
					return cFail
				}
				return cOK
			}
			return ""
		}},
	{ID: "H-LLMNR", Title: "LLMNR kapalı", Cat: "Ağ yapılandırması", Sev: sevMed, Std: []string{sCIS41, sNISTcm7, sISO820}, Tac: "T1557.001 Kimlik bilgisi erişimi: LLMNR/NBT-NS zehirleme",
		Why: "LLMNR açıkken saldırıcı ağdaki ad çözümleme isteklerini yanıtlayıp NTLM özetlerini yakalar (Responder).",
		Fix: "Grup ilkesi: Bilgisayar Yapılandırması › Yönetim Şablonları › Ağ › DNS İstemcisi › 'Çoklu yayın ad çözümlemeyi kapat' = Etkin.",
		eval: func(r *AgentRec, f map[string]string) string {
			if len(f) == 0 {
				return ""
			}
			if f["llmnr"] == "0" {
				return cOK
			}
			return cFail
		}},
	{ID: "H-NBT", Title: "NetBIOS over TCP/IP kapalı", Cat: "Ağ yapılandırması", Sev: sevLow, Std: []string{sCIS41, sNISTcm7}, Tac: "T1557.001 Kimlik bilgisi erişimi: LLMNR/NBT-NS zehirleme",
		Why: "NetBIOS ad hizmeti zehirleme saldırılarına açıktır ve çoğu ortamda gerekmez.",
		Fix: "Ağ bağdaştırıcısı › IPv4 › Gelişmiş › WINS › 'NetBIOS'u devre dışı bırak' ya da DHCP seçeneği 001 (değer 2).",
		eval: func(r *AgentRec, f map[string]string) string {
			n, ok := fInt(f["netbios"])
			if !ok {
				return ""
			}
			if n == 0 {
				return cOK
			}
			return cFail
		}},
	{ID: "H-NTLM", Title: "LAN Manager kimlik doğrulama düzeyi en az 3 (yalnızca NTLMv2)", Cat: "Kimlik doğrulama", Sev: sevHigh, Std: []string{sCIS41, sNISTia5, sISO85}, Tac: "T1110 Kimlik bilgisi erişimi: kaba kuvvet / özet kırma",
		Why: "LM ve NTLMv1 yanıtları dakikalar içinde kırılabilir.",
		Fix: "Grup ilkesi: 'Ağ güvenliği: LAN Manager kimlik doğrulama düzeyi' = 'Yalnızca NTLMv2 yanıtı gönder; LM ve NTLM'yi reddet' (5).",
		eval: func(r *AgentRec, f map[string]string) string {
			n, ok := fInt(f["lmlevel"])
			if !ok {
				return ""
			}
			if n < 3 {
				return cFail
			}
			return cOK
		}},
	{ID: "H-WDIGEST", Title: "WDigest açık metin parola saklaması kapalı", Cat: "Kimlik doğrulama", Sev: sevHigh, Std: []string{sCIS41, sNISTia5, sISO85}, Tac: "T1003.001 Kimlik bilgisi dökümü: LSASS belleği",
		Why: "UseLogonCredential=1 iken parolalar bellekte düz metin tutulur; Mimikatz tek komutla alır.",
		Fix: "reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f",
		eval: func(r *AgentRec, f map[string]string) string {
			if len(f) == 0 {
				return ""
			}
			if f["wdigest"] == "1" {
				return cFail
			}
			return cOK
		}},
	{ID: "H-LSAPPL", Title: "LSA koruması (RunAsPPL) açık", Cat: "Kimlik doğrulama", Sev: sevLow, Std: []string{sCIS41, sNISTia5}, Tac: "T1003.001 Kimlik bilgisi dökümü: LSASS belleği",
		Why: "LSASS'ı korumalı süreç yapar; bellekten kimlik bilgisi çalmayı zorlaştırır.",
		Fix: "reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f (yeniden başlatma gerekir; önce uyumluluğu deneyin).",
		eval: func(r *AgentRec, f map[string]string) string {
			if len(f) == 0 {
				return ""
			}
			if f["lsa_ppl"] == "1" || f["lsa_ppl"] == "2" {
				return cOK
			}
			return cFail
		}},
	{ID: "H-AUTOLOGON", Title: "Otomatik oturum açma kapalı", Cat: "Kimlik doğrulama", Sev: sevHigh, Std: []string{sCIS52, sNISTia5, sISO85, sKVKK},
		Why: "Otomatik oturum açmada parola kayıt defterinde açık metin durur.",
		Fix: "Winlogon altındaki AutoAdminLogon değerini 0 yapın, DefaultPassword değerini silin (netplwiz).",
		eval: func(r *AgentRec, f map[string]string) string {
			if len(f) == 0 {
				return ""
			}
			if f["autologon"] == "1" {
				return cFail
			}
			return cOK
		}},
	{ID: "H-GUEST", Title: "Guest hesabı devre dışı", Cat: "Kimlik doğrulama", Sev: sevMed, Std: []string{sCIS41, sNISTac6, sISO85},
		Why: "Etkin Guest hesabı kimlik doğrulamadan erişim sağlayabilir.",
		Fix: "net user Guest /active:no",
		eval: func(r *AgentRec, f map[string]string) string {
			if v, ok := f["guest"]; ok {
				if fTrue(v) {
					return cFail
				}
				return cOK
			}
			return ""
		}},
	{ID: "H-PWLEN", Title: "Parola en az uzunluğu 8 veya daha fazla", Cat: "Parola ilkesi", Sev: sevMed, Std: []string{sCIS52, sNISTia5, sISO85, sKVKK},
		Why: "Kısa parolalar kaba kuvvetle kısa sürede bulunur.",
		Fix: "Grup ilkesi: Hesap İlkeleri › Parola İlkesi › Parola en az uzunluğu = 12 (NIST ve CIS en az 8, tercihen 12+ önerir).",
		eval: func(r *AgentRec, f map[string]string) string {
			n, ok := fInt(f["pw_minimumpasswordlength"])
			if !ok {
				return ""
			}
			if n < 8 {
				return cFail
			}
			return cOK
		}},
	{ID: "H-PWCPLX", Title: "Parola karmaşıklığı zorunlu", Cat: "Parola ilkesi", Sev: sevLow, Std: []string{sCIS52, sNISTia5, sISO85},
		Why: "Karmaşıklık kuralı tahmin edilebilir parolaları azaltır (uzunluk daha önemlidir).",
		Fix: "Grup ilkesi: 'Parola karmaşıklık gereksinimlerini karşılamalıdır' = Etkin.",
		eval: func(r *AgentRec, f map[string]string) string {
			if v, ok := f["pw_passwordcomplexity"]; ok {
				if v == "1" {
					return cOK
				}
				return cFail
			}
			return ""
		}},
	{ID: "H-LOCKOUT", Title: "Hesap kilitleme eşiği tanımlı (1–10 deneme)", Cat: "Parola ilkesi", Sev: sevMed, Std: []string{sCIS52, sNISTac7, sISO85}, Tac: "T1110 Kimlik bilgisi erişimi: kaba kuvvet",
		Why: "Eşik yoksa saldırgan sınırsız parola deneyebilir.",
		Fix: "Grup ilkesi: Hesap Kilitleme İlkesi › Hesap kilitleme eşiği = 5–10, süre 15 dk.",
		eval: func(r *AgentRec, f map[string]string) string {
			n, ok := fInt(f["pw_lockoutbadcount"])
			if !ok {
				return ""
			}
			if n >= 1 && n <= 10 {
				return cOK
			}
			return cFail
		}},
	{ID: "H-BITLOCKER", Title: "Sistem diski şifreli (BitLocker)", Cat: "Veri koruma", Sev: sevMed, Std: []string{sCIS36, sNISTsc28, sISO824, sKVKK},
		Why: "Şifresiz diskteki veriler cihaz çalındığında/kaybolduğunda okunabilir (KVKK veri güvenliği yükümlülüğü).",
		Fix: "Manage-BDE veya Denetim Masası › BitLocker; kurtarma anahtarlarını AD'de saklayın.",
		eval: func(r *AgentRec, f map[string]string) string {
			v, ok := f["bitlocker"]
			if !ok {
				return ""
			}
			if v == "1" || strings.EqualFold(v, "on") {
				return cOK
			}
			return cFail
		}},
	{ID: "H-AV", Title: "Uç nokta koruması (antivirüs/EDR) etkin", Cat: "Kötücül yazılım", Sev: sevHigh, Std: []string{sCIS101, sNISTsi3, sISO87}, Tac: "T1562.001 Savunmadan kaçış: güvenlik araçlarını devre dışı bırakma",
		Why: "Etkin antivirüs/EDR olmayan bilgisayar kötücül yazılımı tespit edemez.",
		Fix: "Microsoft Defender gerçek zamanlı korumayı açın veya kurumsal AV/EDR ürününü kurun (Uç nokta güvenliği sekmesine bakın).",
		eval: func(r *AgentRec, f map[string]string) string {
			if r.Sec != nil {
				for _, p := range r.Sec.Prods {
					if p.On && (p.Kind != "defender" || p.RT) {
						return cOK
					}
				}
				return cFail
			}
			if v, ok := f["defender_rt"]; ok {
				if fTrue(v) {
					return cOK
				}
				return cFail
			}
			return ""
		}},
	{ID: "H-AVSIG", Title: "Antivirüs imzaları güncel", Cat: "Kötücül yazılım", Sev: sevMed, Std: []string{sCIS101, sNISTsi3, sISO87},
		Why: "Eski imzalarla yeni zararlılar yakalanamaz.",
		Fix: "Defender: Update-MpSignature; kurumsal ürünlerde güncelleme sunucusu erişimini kontrol edin.",
		eval: func(r *AgentRec, f map[string]string) string {
			if r.Sec == nil {
				return ""
			}
			old, cur := false, false
			for _, p := range r.Sec.Prods {
				if !p.On {
					continue
				}
				if p.Upd == 1 {
					cur = true
				} else if p.Upd == 0 {
					old = true
				}
			}
			if cur {
				return cOK
			}
			if old {
				return cFail
			}
			return ""
		}},
	{ID: "H-PSLOG", Title: "PowerShell betik bloğu günlüğü açık", Cat: "Günlükleme", Sev: sevLow, Std: []string{sCIS82, sNISTau2, sISO815}, Tac: "T1059.001 Yürütme: PowerShell",
		Why: "Betik bloğu günlüğü olmadan PowerShell tabanlı saldırılar iz bırakmaz.",
		Fix: "Grup ilkesi: Yönetim Şablonları › Windows Bileşenleri › Windows PowerShell › 'PowerShell Betik Bloğu Günlüğünü Aç'.",
		eval: func(r *AgentRec, f map[string]string) string {
			if len(f) == 0 {
				return ""
			}
			if f["psblock"] == "1" {
				return cOK
			}
			return cFail
		}},
	{ID: "H-AUTORUN", Title: "Çıkarılabilir ortamlarda otomatik çalıştırma kapalı", Cat: "Çevre birimleri", Sev: sevLow, Std: []string{sCIS103, sNISTcm7, sISO81}, Tac: "T1091 İlk erişim: çıkarılabilir ortamla bulaşma",
		Why: "USB bellekteki zararlılar takıldığı anda çalıştırılabilir.",
		Fix: "Grup ilkesi: 'Otomatik çalıştırmayı kapat' = Etkin, Tüm sürücüler (değer 255).",
		eval: func(r *AgentRec, f map[string]string) string {
			if len(f) == 0 {
				return ""
			}
			if n, ok := fInt(f["autorun"]); ok && n == 255 {
				return cOK
			}
			return cFail
		}},
	{ID: "H-LOCK", Title: "Ekran kilidi: en çok 15 dk hareketsizlikte kilitlenir", Cat: "Oturum", Sev: sevLow, Std: []string{sCIS43, sNISTac11, sISO77},
		Why: "Başında kimse yokken açık kalan oturum yetkisiz erişime yol açar.",
		Fix: "Grup ilkesi: 'Etkileşimli oturum açma: makine hareketsizlik sınırı' = 900 sn.",
		eval: func(r *AgentRec, f map[string]string) string {
			if len(f) == 0 {
				return ""
			}
			n, ok := fInt(f["inactivity"])
			if ok && n > 0 && n <= 900 {
				return cOK
			}
			return cFail
		}},
	{ID: "H-TLS", Title: "Eski SSL 3.0 / TLS 1.0 sunucu protokolleri kapalı", Cat: "Şifreleme", Sev: sevMed, Std: []string{sCIS41, sNISTsc8, sISO824}, Tac: "T1040 Keşif: ağ dinleme (POODLE/BEAST)",
		Why: "Eski protokollerde bilinen şifreleme zayıflıkları vardır.",
		Fix: "SCHANNEL\\Protocols altında SSL 3.0 ve TLS 1.0 için Server\\Enabled=0 (IISCrypto ile).",
		eval: func(r *AgentRec, f map[string]string) string {
			if f["ssl3"] == "1" || f["tls10"] == "1" {
				return cFail
			}
			if f["ssl3"] == "0" || f["tls10"] == "0" {
				return cOK
			}
			return ""
		}},
	{ID: "H-SECBOOT", Title: "Güvenli önyükleme (Secure Boot) açık", Cat: "Donanım", Sev: sevLow, Std: []string{sCIS41, sNISTcm6, sISO89}, Tac: "T1542 Kalıcılık: önyükleme öncesi yazılım",
		Why: "Secure Boot, imzasız önyükleyicileri (bootkit) engeller.",
		Fix: "UEFI ayarlarından Secure Boot'u açın (BIOS/CSM uyumluluk modundan UEFI'ye geçiş gerekebilir).",
		eval: func(r *AgentRec, f map[string]string) string {
			if v, ok := f["secureboot"]; ok {
				if fTrue(v) {
					return cOK
				}
				return cFail
			}
			return ""
		}},
	{ID: "H-WIFICONN", Title: "Bağlı kablosuz ağ güvenli şifreleme kullanıyor (WPA2/WPA3)", Cat: "Kablosuz ağ", Sev: sevHigh, Std: []string{sCIS41, sNISTsc8, sISO820}, Tac: "T1040 Ağ dinleme / sahte erişim noktası",
		Why: "Açık veya WEP şifreli bir kablosuz ağa bağlı bilgisayarın trafiği dinlenebilir ve kimlik bilgileri çalınabilir.",
		Fix: "Bu ağdan ayrılın; kurumsal WPA2/WPA3 (tercihen 802.1X) ağına bağlanın; BT'ye bildirin.",
		eval: func(r *AgentRec, f map[string]string) string {
			if r.Wifi == nil {
				return ""
			}
			for _, n := range r.Wifi.Nets {
				if n.Conn {
					if n.Auth == "open" || n.Auth == "wep" {
						return cFail
					}
					if n.Auth == "wpa2" || n.Auth == "wpa3" || n.Auth == "8021x" || n.Auth == "wpa" {
						return cOK
					}
					return ""
				}
			}
			return ""
		}},
	{ID: "H-ADMINS", Title: "Yerel Administrators grubunda en çok 3 üye", Cat: "Yetki", Sev: sevMed, Std: []string{sCIS54, sNISTac6, sISO82}, Tac: "T1078.003 Yetki yükseltme: yerel hesaplar",
		Why: "Gereğinden fazla yerel yönetici saldırı yüzeyini ve yanal hareketi artırır.",
		Fix: "Administrators grubunu gözden geçirin; kullanıcıları standart yetkiye alın; yerel yönetici parolaları için LAPS kullanın.",
		eval: func(r *AgentRec, f map[string]string) string {
			n, ok := fInt(f["local_admins"])
			if !ok {
				return ""
			}
			if n > 3 {
				return cFail
			}
			return cOK
		}},
}

var ctlMap = func() map[string]*Ctl {
	m := map[string]*Ctl{}
	for _, c := range ctlList {
		m[c.ID] = c
	}
	return m
}()

// ctlStatus: bir ajan için tüm kontrollerin durumu. Ham veri hiç gelmediyse yalnızca ajan kaydından türetilebilen kontroller değerlendirilir.
func ctlStatus(r *AgentRec) map[string]string {
	out := make(map[string]string, len(ctlList))
	var f map[string]string
	if r.Hard != nil {
		f = r.Hard.F
	}
	if f == nil {
		f = map[string]string{}
	}
	for _, c := range ctlList {
		if st := c.eval(r, f); st != "" {
			out[c.ID] = st
		}
	}
	return out
}

// ---------------------------------------------------------------- hizmet risk kuralları

type SvcRule struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Sev      int      `json:"sev"`
	ServerSv int      `json:"-"` // Server işletim sisteminde farklı önem (0 = aynı)
	Why      string   `json:"why"`
	Fix      string   `json:"fix"`
	Std      []string `json:"std"`
	Tac      string   `json:"tac,omitempty"`
	names    []string // tam ad (küçük harf)
	contains []string // ad parçası
	match    func(s proto.Svc) bool
}

var svcRules = []*SvcRule{
	{ID: "S-TELNET", Title: "Telnet sunucusu hizmeti", Sev: sevHigh, names: []string{"tlntsvr"}, Std: []string{sCIS48, sNISTcm7, sNISTsc8, sISO820}, Tac: "T1040 Ağ dinleme",
		Why: "Telnet tüm oturumu (parola dahil) açık metin iletir.", Fix: "Hizmeti durdurup başlangıç türünü 'Devre dışı' yapın; SSH kullanın."},
	{ID: "S-SIMPLE", Title: "Basit TCP/IP hizmetleri (echo, chargen…)", Sev: sevMed, names: []string{"simptcp"}, Std: []string{sCIS48, sNISTcm7},
		Why: "Eski, gereksiz ve DoS yükseltmesinde kullanılabilen hizmetler.", Fix: "Devre dışı bırakın."},
	{ID: "S-REMREG", Title: "Uzak Kayıt Defteri (RemoteRegistry)", Sev: sevMed, names: []string{"remoteregistry"}, Std: []string{sCIS48, sNISTcm7, sISO89}, Tac: "T1112 Kayıt defterini değiştirme / uzaktan keşif",
		Why: "Uzaktan kayıt defteri okuma/yazma, keşif ve yanal harekette kullanılır.", Fix: "Gerekmiyorsa durdurun ve 'Devre dışı' yapın."},
	{ID: "S-SNMP", Title: "SNMP hizmeti", Sev: sevMed, names: []string{"snmp"}, Std: []string{sCIS48, sNISTcm7}, Tac: "T1046 Ağ hizmeti keşfi",
		Why: "SNMP v1/v2c topluluk dizesi düz metindir; sistem bilgisi sızdırır.", Fix: "Kullanılmıyorsa kapatın; gerekiyorsa SNMPv3 ve kaynak IP kısıtı."},
	{ID: "S-FTPSVC", Title: "FTP sunucusu (IIS FTP)", Sev: sevMed, names: []string{"ftpsvc", "msftpsvc"}, Std: []string{sCIS48, sNISTsc8, sISO820}, Tac: "T1040 Ağ dinleme",
		Why: "FTP kimlik bilgilerini şifrelemeden iletir.", Fix: "SFTP/FTPS'e geçin veya hizmeti kapatın."},
	{ID: "S-SPOOLER", Title: "Yazdırma Biriktiricisi (Print Spooler)", Sev: sevMed, ServerSv: sevHigh, names: []string{"spooler"}, Std: []string{sCIS48, sNISTcm7, sNISTsi2}, Tac: "T1068 Yetki yükseltme (PrintNightmare CVE-2021-34527)",
		Why: "Spooler'daki açıklar (PrintNightmare vb.) uzaktan kod çalıştırmaya ve yetki yükseltmeye yol açmıştır; sunucularda ve etki alanı denetleyicilerinde gereksizdir.",
		Fix: "Yazıcı sunucusu değilse durdurup 'Devre dışı' yapın."},
	{ID: "S-WEBCLIENT", Title: "WebClient (WebDAV istemcisi)", Sev: sevMed, names: []string{"webclient"}, Std: []string{sCIS48, sNISTcm7}, Tac: "T1187 Zorunlu kimlik doğrulama (NTLM aktarma)",
		Why: "WebClient, HTTP üzerinden NTLM kimlik doğrulamasını zorlayarak aktarma saldırılarını kolaylaştırır.", Fix: "WebDAV kullanılmıyorsa devre dışı bırakın."},
	{ID: "S-UPNP", Title: "UPnP / SSDP bulma hizmetleri", Sev: sevLow, names: []string{"ssdpsrv", "upnphost"}, Std: []string{sCIS48, sNISTcm7},
		Why: "UPnP ağ üzerinden cihaz/port yönlendirme duyurusu yapar; saldırı yüzeyini artırır.", Fix: "Gerekmiyorsa devre dışı bırakın."},
	{ID: "S-RRAS", Title: "Yönlendirme ve Uzaktan Erişim (RRAS)", Sev: sevMed, names: []string{"remoteaccess", "rasman", "rasauto"}, Std: []string{sCIS48, sNISTsc7},
		Why: "VPN/yönlendirme rolü gereksizse saldırı yüzeyidir.", Fix: "Kullanılmıyorsa devre dışı bırakın."},
	{ID: "S-ICS", Title: "İnternet Bağlantısı Paylaşımı (SharedAccess)", Sev: sevMed, names: []string{"sharedaccess"}, Std: []string{sCIS48, sNISTsc7},
		Why: "İş istasyonunun ağ geçidi gibi davranmasına izin verir; ağ segmentasyonunu aşar.", Fix: "Devre dışı bırakın."},
	{ID: "S-PSEXEC", Title: "Uzaktan komut çalıştırma aracı kalıntısı (PsExec/PAExec/WinExe)", Sev: sevHigh, names: []string{"psexesvc", "paexec", "winexesvc", "remcom"}, Std: []string{sNISTcm7, sISO88}, Tac: "T1569.002 Yürütme: hizmet çalıştırma (yanal hareket)",
		Why: "Bu hizmetler genellikle yanal hareket sırasında oluşur; çalışıyor ya da kalıntı varsa inceleme gerekir.", Fix: "Meşru yönetim çalışması değilse bilgisayarı inceleyin; hizmeti silin (sc delete)."},
	{ID: "S-REMOTE", Title: "Uzaktan erişim yazılımı hizmeti", Sev: sevMed, contains: []string{"teamviewer", "anydesk", "uvnc", "tvnserver", "winvnc", "tightvnc", "r_server", "rustdesk", "splashtop", "logmein", "ammyy", "supremo", "dwservice", "meshagent", "screenconnect", "connectwisecontrol", "ultraviewer"}, Std: []string{sCIS48, sNISTsc7, sISO820}, Tac: "T1219 Uzaktan erişim yazılımı",
		Why: "Onaysız uzaktan erişim araçları güvenlik duvarını aşan arka kapı olarak kullanılır (gölge BT).", Fix: "Kurumsal olarak onaylı değilse kaldırın; onaylıysa 'istisna' tanımlayın."},
	{ID: "S-DIAGTRACK", Title: "Bağlı Kullanıcı Deneyimleri ve Telemetri (DiagTrack)", Sev: sevLow, names: []string{"diagtrack", "dmwappushservice"}, Std: []string{sKVKK, sNISTcm7},
		Why: "Kullanım verilerini üreticiye gönderir; kişisel veri politikası bakımından gözden geçirilmelidir.", Fix: "Grup ilkesiyle telemetri düzeyini 'Güvenlik/Gerekli' yapın veya hizmeti kapatın."},
	{ID: "S-GAME", Title: "Oyun ve çoklu ortam hizmetleri (Xbox)", Sev: sevLow, contains: []string{"xblgamesave", "xboxnetapisvc", "xblauthmanager", "xboxgipsvc"}, Std: []string{sCIS48},
		Why: "Kurumsal bilgisayarda gereksiz hizmet.", Fix: "Devre dışı bırakın."},
	{ID: "S-BT", Title: "Bluetooth destek hizmeti", Sev: sevLow, names: []string{"bthserv"}, Std: []string{sCIS48, sISO81},
		Why: "Kullanılmayan kablosuz arayüz saldırı yüzeyidir.", Fix: "Gerekmiyorsa devre dışı bırakın."},
	{ID: "S-WINRM", Title: "Windows Uzaktan Yönetimi (WinRM) çalışıyor", Sev: sevLow, names: []string{"winrm"}, Std: []string{sNISTcm7, sISO820}, Tac: "T1021.006 Yanal hareket: Windows Uzaktan Yönetimi",
		Why: "WinRM uzaktan komut çalıştırmaya izin verir; yalnızca yönetim ağından erişilebilmelidir.", Fix: "Kullanılmıyorsa: Disable-PSRemoting; kullanılıyorsa güvenlik duvarında kaynak IP'yi kısıtlayın."},
	{ID: "S-FAX", Title: "Faks hizmeti", Sev: sevLow, names: []string{"fax"}, Std: []string{sCIS48}, Why: "Gereksiz hizmet.", Fix: "Devre dışı bırakın."},
}

var (
	reExe       = regexp.MustCompile(`(?i)^(.*?\.(exe|com|bat|cmd))(\s|$)`)
	reWritable  = regexp.MustCompile(`(?i)(\\users\\|\\temp\\|\\tmp\\|\\appdata\\|\\programdata\\|\\windows\\temp\\|\\downloads\\|\\public\\)`)
	reSysAcct   = regexp.MustCompile(`(?i)^(localsystem|nt authority\\system|nt authority\\localservice|nt authority\\networkservice|localservice|networkservice|nt service\\.*)$`)
	reWinOwnDir = regexp.MustCompile(`(?i)^\\??\??\\?[a-z]:\\windows\\`)
)

// SvcRisk: bir hizmet için bulunan risk.
type SvcRisk struct {
	Rule  string   `json:"rule"`
	Title string   `json:"title"`
	Sev   int      `json:"sev"`
	Svc   string   `json:"svc"`
	Disp  string   `json:"disp"`
	Why   string   `json:"why"`
	Fix   string   `json:"fix"`
	Std   []string `json:"std,omitempty"`
	Tac   string   `json:"tac,omitempty"`
	Note  string   `json:"note,omitempty"`
}

var svcRuleMap = func() map[string]*SvcRule {
	m := map[string]*SvcRule{
		"S-UNQUOTED": {ID: "S-UNQUOTED", Title: "Tırnaksız hizmet yolu (Unquoted Service Path)", Std: []string{sCIS41, sNISTcm6, sISO89}, Tac: "T1574.009 Kalıcılık/yetki yükseltme: hizmet yolu kesişimi",
			Why: "Yolda boşluk olup tırnak yoksa Windows, boşluktan önceki kısmı da çalıştırılabilir dosya olarak dener; yazılabilir bir dizin varsa saldırgan SYSTEM yetkisiyle kod çalıştırır.",
			Fix: "Kayıt defterinde HKLM\\SYSTEM\\CurrentControlSet\\Services\\<hizmet>\\ImagePath değerini tırnak içine alın."},
		"S-WRITABLE": {ID: "S-WRITABLE", Title: "Hizmet dosyası kullanıcı tarafından yazılabilen konumda", Std: []string{sCIS41, sNISTac6, sISO82}, Tac: "T1543.003 Kalıcılık: Windows hizmeti",
			Why: "Kullanıcı profili/Temp/ProgramData altındaki bir dosyayı yetkili hesapla çalıştıran hizmet, yetki yükseltme ve kalıcılık için kullanılır; zararlılar da bu yolu kullanır.",
			Fix: "Dosyanın meşruluğunu doğrulayın; meşruysa Program Files altına taşıyın ve ACL'i kısıtlayın, değilse hizmeti silin ve bilgisayarı inceleyin."},
		"S-USERACCT": {ID: "S-USERACCT", Title: "Hizmet bir kullanıcı hesabıyla çalışıyor", Std: []string{sCIS52, sNISTac6, sISO82}, Tac: "T1003 Kimlik bilgisi dökümü (LSA sırları)",
			Why: "Hizmet hesabının parolası LSA sırlarında saklanır; yönetici ele geçirirse hesabın yetkileri çalınır. Yönetilen hizmet hesabı (gMSA) önerilir.",
			Fix: "Mümkünse gMSA veya NT SERVICE hesabı kullanın; hesabı en az yetkiyle sınırlayın."},
	}
	for _, r := range svcRules {
		m[r.ID] = r
	}
	return m
}()

// svcRisks: bir ajanın hizmet listesindeki riskleri döner.
func svcRisks(r *AgentRec) []SvcRisk {
	var out []SvcRisk
	server := isServerOS(r.Inv.OS)
	for _, s := range r.Svc {
		ln := strings.ToLower(s.N)
		if s.M == "disabled" {
			continue
		}
		active := s.S == "running" || s.M == "auto"
		for _, ru := range svcRules {
			hit := false
			for _, n := range ru.names {
				if ln == n {
					hit = true
				}
			}
			for _, c := range ru.contains {
				if strings.Contains(ln, c) {
					hit = true
				}
			}
			if !hit || !active {
				continue
			}
			sev := ru.Sev
			if server && ru.ServerSv > 0 {
				sev = ru.ServerSv
			}
			note := ""
			if s.S != "running" {
				note = "şu an çalışmıyor ama otomatik başlıyor"
			}
			out = append(out, SvcRisk{Rule: ru.ID, Title: ru.Title, Sev: sev, Svc: s.N, Disp: s.D, Why: ru.Why, Fix: ru.Fix, Std: ru.Std, Tac: ru.Tac, Note: note})
		}
		path := strings.TrimSpace(s.P)
		if path == "" {
			continue
		}
		sys := reSysAcct.MatchString(strings.TrimSpace(s.A)) || s.A == ""
		if !strings.HasPrefix(path, `"`) {
			if m := reExe.FindStringSubmatch(path); m != nil && strings.Contains(m[1], " ") && !strings.EqualFold(m[1][:min(len(m[1]), 2)], `\\`) {
				ru := svcRuleMap["S-UNQUOTED"]
				sev := sevMed
				if strings.EqualFold(strings.TrimSpace(s.A), "localsystem") {
					sev = sevHigh
				}
				out = append(out, SvcRisk{Rule: ru.ID, Title: ru.Title, Sev: sev, Svc: s.N, Disp: s.D, Why: ru.Why, Fix: ru.Fix, Std: ru.Std, Tac: ru.Tac, Note: truncate(path, 160)})
			}
		}
		if reWritable.MatchString(path) && !reWinOwnDir.MatchString(path) && !strings.Contains(strings.ToLower(path), `\programdata\microsoft\`) && !strings.Contains(strings.ToLower(path), `\program files`) {
			ru := svcRuleMap["S-WRITABLE"]
			sev := sevMed
			if sys {
				sev = sevHigh
			}
			out = append(out, SvcRisk{Rule: ru.ID, Title: ru.Title, Sev: sev, Svc: s.N, Disp: s.D, Why: ru.Why, Fix: ru.Fix, Std: ru.Std, Tac: ru.Tac, Note: truncate(path, 160)})
		}
		if !sys && s.S == "running" {
			ru := svcRuleMap["S-USERACCT"]
			out = append(out, SvcRisk{Rule: ru.ID, Title: ru.Title, Sev: sevLow, Svc: s.N, Disp: s.D, Why: ru.Why, Fix: ru.Fix, Std: ru.Std, Tac: ru.Tac, Note: s.A})
		}
	}
	return out
}

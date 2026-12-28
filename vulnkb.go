package main

// Açık tarama bilgi tabanı: her kontrolün nedeni, etkisi, kapatma adımları ve referansları.

const (
	sevInfo = iota
	sevLow
	sevMed
	sevHigh
	sevCrit
)

var sevNames = []string{"bilgi", "düşük", "orta", "yüksek", "kritik"}

type Ref struct {
	T string `json:"t"`
	U string `json:"u"`
}

type KB struct {
	ID     string   `json:"id"`
	Title  string   `json:"title"`
	Sev    int      `json:"sev"`
	Cat    string   `json:"cat"`
	Why    string   `json:"why"`
	Impact string   `json:"impact"`
	Fix    []string `json:"fix"`
	Refs   []Ref    `json:"refs"`
}

func cwe(n, t string) Ref {
	return Ref{"CWE-" + n + " " + t, "https://cwe.mitre.org/data/definitions/" + n + ".html"}
}
func cve(id string) Ref { return Ref{id, "https://nvd.nist.gov/vuln/detail/" + id} }
func attack(path, name string) Ref {
	return Ref{"MITRE ATT&CK " + name, "https://attack.mitre.org/techniques/" + path + "/"}
}

var (
	refOWASPcfg  = Ref{"OWASP Top 10: A05 Hatalı Güvenlik Yapılandırması", "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"}
	refOWASPcry  = Ref{"OWASP Top 10: A02 Kriptografik Hatalar", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"}
	refOWASPold  = Ref{"OWASP Top 10: A06 Eski Bileşenler", "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"}
	refTLSsheet  = Ref{"OWASP Transport Layer Security Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"}
	refNIST52    = Ref{"NIST SP 800-52 Rev.2 (TLS rehberi)", "https://csrc.nist.gov/pubs/sp/800/52/r2/final"}
	refRFC8996   = Ref{"RFC 8996: TLS 1.0 ve 1.1 kullanımdan kaldırıldı", "https://www.rfc-editor.org/rfc/rfc8996"}
	refCISctl    = Ref{"CIS Controls v8", "https://www.cisecurity.org/controls/v8"}
	refSMBdoc    = Ref{"Microsoft: SMBv1 durumunu denetleme ve kapatma", "https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"}
	refWinRM     = Ref{"Microsoft: WinRM kurulum ve yapılandırma", "https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management"}
	refSecHdr    = Ref{"OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/"}
	refMSLife    = Ref{"Microsoft yaşam döngüsü politikası", "https://learn.microsoft.com/en-us/lifecycle/"}
	refEOL       = Ref{"endoflife.date (destek bitiş tarihleri)", "https://endoflife.date/"}
	refOpenSSHsc = Ref{"OpenSSH güvenlik duyuruları", "https://www.openssh.com/security.html"}
)

var kbList = []*KB{
	// ---- şifresiz / eski protokoller
	{ID: "NY-TELNET", Title: "Telnet hizmeti açık", Sev: sevHigh, Cat: "Şifresiz protokol",
		Why:    "Telnet, kullanıcı adı, parola ve tüm oturumu düz metin olarak taşır. Aynı ağdaki biri trafiği dinleyerek kimlik bilgilerini doğrudan okuyabilir.",
		Impact: "Parolaların ele geçirilmesi, cihazın uzaktan yönetiminin devralınması, ağ içinde yanal harekete zemin.",
		Fix: []string{"Cihazın yönetim arayüzünden Telnet'i kapatın ve SSH'yi (veya HTTPS yönetimi) açın.",
			"Linux: `systemctl disable --now telnet.socket` (veya `inetd`/`xinetd` içinden telnet satırını kaldırın) ve `apt remove telnetd`.",
			"Ağ cihazı (switch, router, kamera): `no ip telnet` / `transport input ssh` benzeri komutla yalnızca SSH'ye izin verin.",
			"Kapatamıyorsanız yönetim VLAN'ı dışından 23/TCP erişimini güvenlik duvarında engelleyin.",
			"Cihazın varsayılan parolasını değiştirin."},
		Refs: []Ref{cwe("319", "Hassas verinin açık metin iletimi"), attack("T1040", "T1040 Ağ dinleme"), refCISctl}},
	{ID: "NY-FTP-CLEAR", Title: "FTP hizmeti açık (şifresiz)", Sev: sevMed, Cat: "Şifresiz protokol",
		Why:    "FTP, parolaları ve dosyaları şifrelemeden iletir. Yazıcı, tarayıcı ve eski sistemlerde sık kullanılır ve çoğunlukla zayıf parola ile gelir.",
		Impact: "Kimlik bilgilerinin dinlenmesi, taranmış belgelerin ve dosyaların ele geçirilmesi.",
		Fix: []string{"Cihazın yönetim sayfasından FTP sunucusunu kapatın (yazıcı/MFP: Ağ › Protokoller › FTP).",
			"Dosya aktarımı gerekiyorsa SFTP veya FTPS kullanın.",
			"Windows IIS FTP: Hizmetler konsolunda `Microsoft FTP Service`'i durdurup başlatma türünü `Devre dışı` yapın.",
			"Linux: `systemctl disable --now vsftpd` (veya proftpd/pure-ftpd).",
			"Kapatılamıyorsa 21/TCP'yi güvenlik duvarında yalnızca gereken kaynaklara açın."},
		Refs: []Ref{cwe("319", "Hassas verinin açık metin iletimi"), refOWASPcry}},
	{ID: "NY-FTP-ANON", Title: "FTP anonim giriş açık", Sev: sevHigh, Cat: "Kimlik doğrulama",
		Why:    "FTP sunucusu `anonymous` kullanıcısıyla parolasız giriş kabul ediyor. Dosyalar kimlik doğrulaması olmadan okunabilir, bazen yazılabilir.",
		Impact: "Dosyaların sızdırılması, yazma izni varsa zararlı dosya yerleştirme.",
		Fix: []string{"FTP sunucu ayarlarında anonim erişimi kapatın (vsftpd: `anonymous_enable=NO`; ProFTPD: `<Anonymous>` bloğunu kaldırın; IIS: Kimlik doğrulama › Anonim kimlik doğrulamayı devre dışı bırakın).",
			"Yazıcı/MFP cihazlarında FTP'yi tamamen kapatın.",
			"Daha önce anonim erişimle paylaşılan dosyaları gözden geçirin."},
		Refs: []Ref{cwe("552", "Dosyalara yetkisiz erişim"), cwe("306", "Kritik işlevde kimlik doğrulama yok")}},
	{ID: "NY-FTP-VSFTPD234", Title: "vsftpd 2.3.4 (arka kapılı sürüm)", Sev: sevCrit, Cat: "Bilinen zafiyet",
		Why:    "Banner vsftpd 2.3.4 bildiriyor. Bu sürümün 2011'de dağıtılan paketine arka kapı yerleştirilmişti; `:)` içeren kullanıcı adı 6200/TCP'de kök kabuk açar.",
		Impact: "Uzaktan, kimlik doğrulaması olmadan tam sistem ele geçirme.",
		Fix:    []string{"vsftpd'yi dağıtımınızın güncel paketiyle değiştirin (`apt install --reinstall vsftpd` / `yum update vsftpd`).", "Sistemin güvenilirliğini koruyamazsınız: ele geçirilmiş olabileceği varsayımıyla inceleyip gerekirse yeniden kurun.", "Gerekmiyorsa FTP'yi kaldırın."},
		Refs:   []Ref{cve("CVE-2011-2523")}},
	{ID: "NY-RSH", Title: "r-komutları (rexec/rlogin) açık", Sev: sevHigh, Cat: "Şifresiz protokol",
		Why:    "512/513 portlarındaki rexec/rlogin hizmetleri 1980'lerden kalma, şifresiz ve adres tabanlı güvene dayanan protokollerdir.",
		Impact: "Kimlik bilgisi ele geçirme, IP sahteciliği ile yetkisiz komut çalıştırma.",
		Fix:    []string{"`rsh-server`/`rlogin` paketlerini kaldırın (`apt remove rsh-server`) veya `inetd`'den ilgili satırları silin.", "Uzaktan yönetim için SSH kullanın.", "`/etc/hosts.equiv` ve `~/.rhosts` dosyalarını silin."},
		Refs:   []Ref{cwe("319", "Hassas verinin açık metin iletimi"), refCISctl}},
	{ID: "NY-VNC-NOAUTH", Title: "VNC kimlik doğrulaması yok", Sev: sevCrit, Cat: "Kimlik doğrulama",
		Why:    "VNC sunucusu `None` güvenlik türünü sunuyor: bağlanan herkes parola sormadan ekranı görüp fare/klavyeyi kullanabilir.",
		Impact: "Cihazın tamamen uzaktan devralınması.",
		Fix:    []string{"VNC sunucusu ayarlarında kimlik doğrulamayı zorunlu yapın ve güçlü parola belirleyin.", "VNC'yi doğrudan ağa açmak yerine SSH tüneli/VPN arkasında çalıştırın.", "Kullanılmıyorsa hizmeti kapatıp kaldırın."},
		Refs:   []Ref{cwe("306", "Kritik işlevde kimlik doğrulama yok"), attack("T1021/005", "T1021.005 VNC")}},
	{ID: "NY-VNC", Title: "VNC hizmeti açık", Sev: sevMed, Cat: "Uzaktan erişim",
		Why:    "VNC çoğu kurulumda yalnızca 8 karakterlik parola ile korunur ve trafiği şifrelemez; kaba kuvvet ve dinleme saldırılarına açıktır.",
		Impact: "Parolanın kırılması halinde uzaktan masaüstü ele geçirilir.",
		Fix:    []string{"VNC'yi şifreli bir alternatifle (RDP+NLA, SSH tüneli, kurumsal uzaktan destek aracı) değiştirin.", "Gerekiyorsa 5900-5902/TCP'yi yalnızca yönetim istasyonlarına açın.", "Uzun, benzersiz parola kullanın."},
		Refs:   []Ref{attack("T1021/005", "T1021.005 VNC"), cwe("319", "Hassas verinin açık metin iletimi")}},
	// ---- SMB / RDP / WinRM
	{ID: "NY-SMB1", Title: "SMBv1 etkin", Sev: sevHigh, Cat: "Eski protokol",
		Why:    "Sunucu SMB 1.0 protokolünü kabul ediyor. SMBv1, EternalBlue/WannaCry (MS17-010) gibi uzaktan kod çalıştırma saldırılarının hedefiydi ve artık desteklenmiyor.",
		Impact: "Yamasız sistemlerde kimlik doğrulamasız uzaktan kod çalıştırma ve ağ içinde solucan yayılımı.",
		Fix: []string{"Windows Server/İstemci (PowerShell, yönetici): `Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force`.",
			"İstemci tarafı: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` ve yeniden başlatın.",
			"Önce hangi cihazların SMBv1'e bağımlı olduğunu görmek için `Set-SmbServerConfiguration -AuditSmb1Access $true` ile denetim açın.",
			"Linux/Samba: `smb.conf` içinde `server min protocol = SMB2`.",
			"NAS ve yazıcı/tarayıcılarda yönetim sayfasından SMB1'i kapatın veya yazılımı güncelleyin.",
			"MS17-010 yamasının kurulu olduğunu doğrulayın."},
		Refs: []Ref{cve("CVE-2017-0144"), Ref{"Microsoft MS17-010 bülteni", "https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010"}, refSMBdoc}},
	{ID: "NY-SMB-SIGN", Title: "SMB imzalama zorunlu değil", Sev: sevMed, Cat: "Yapılandırma",
		Why:    "Sunucu SMB imzalamayı zorunlu tutmuyor. Saldırgan, ağ içinde kimlik doğrulama isteklerini başka bir sunucuya aktararak (NTLM relay) o kullanıcı gibi işlem yapabilir.",
		Impact: "Kimlik bilgisi bilmeden yetki yükseltme ve dosya paylaşımlarına/sunuculara yetkisiz erişim.",
		Fix: []string{"GPO: Bilgisayar Yapılandırması › Windows Ayarları › Güvenlik Ayarları › Yerel İlkeler › Güvenlik Seçenekleri › `Microsoft ağ sunucusu: İletişimi dijital olarak imzala (her zaman)` = Etkin.",
			"PowerShell: `Set-SmbServerConfiguration -RequireSecuritySignature $true -Force`.",
			"Aynı ilkeyi istemci için de uygulayın (`Microsoft ağ istemcisi: ... her zaman`).",
			"Eski cihazlar (NAS, tarayıcı) imzalamayı desteklemiyorsa önce onları güncelleyin veya istisna olarak ayırın.",
			"LDAP imzalama ve kanal bağlama ile birlikte uygulayın; LLMNR/NBT-NS'i kapatın."},
		Refs: []Ref{attack("T1557/001", "T1557.001 SMB Relay"), Ref{"Microsoft: SMB imzalama", "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing"}}},
	{ID: "NY-RDP-LEGACY", Title: "RDP standart (zayıf) güvenlik katmanını kabul ediyor", Sev: sevHigh, Cat: "Uzaktan erişim",
		Why:    "RDP sunucusu TLS/NLA olmadan, eski RDP güvenlik katmanıyla bağlantı kabul ediyor. Bu mod ortadaki adam saldırılarına ve BlueKeep gibi kimlik doğrulama öncesi zafiyetlere açıktır.",
		Impact: "Trafiğin dinlenmesi/değiştirilmesi; yamasız sistemlerde kimlik doğrulamasız kod çalıştırma.",
		Fix:    []string{"Sistem Özellikleri › Uzak › `Ağ Düzeyinde Kimlik Doğrulama ile bağlanan bilgisayarlara izin ver` kutusunu işaretleyin.", "GPO: `Uzak Masaüstü Oturum Ana Bilgisayarı › Güvenlik › Uzak bağlantılar için belirli bir güvenlik katmanı gerektir` = SSL, `NLA gerektir` = Etkin.", "Windows güncellemelerinin (CVE-2019-0708) kurulu olduğunu doğrulayın.", "RDP'yi internete asla doğrudan açmayın; VPN veya RD Gateway kullanın."},
		Refs:   []Ref{cve("CVE-2019-0708"), attack("T1021/001", "T1021.001 Uzak Masaüstü")}},
	{ID: "NY-RDP-NONLA", Title: "RDP için NLA zorunlu değil", Sev: sevMed, Cat: "Uzaktan erişim",
		Why:    "RDP, ağ düzeyinde kimlik doğrulama (NLA) istemeden oturum açma ekranını sunuyor. Kimlik doğrulanmadan sunucu kaynakları kullanılır ve kaba kuvvet saldırıları kolaylaşır.",
		Impact: "Oturum açma ekranının kimlik doğrulaması öncesi saldırı yüzeyi, kaynak tüketimi ve parola denemeleri.",
		Fix:    []string{"Sistem Özellikleri › Uzak › NLA kutusunu işaretleyin.", "GPO ile `NLA gerektir` ilkesini tüm sunuculara uygulayın.", "Hesap kilitleme ilkesi ve güçlü parola/MFA uygulayın."},
		Refs:   []Ref{attack("T1021/001", "T1021.001 Uzak Masaüstü"), cve("CVE-2019-0708")}},
	{ID: "NY-RDP-OPEN", Title: "RDP (uzak masaüstü) erişilebilir", Sev: sevLow, Cat: "Uzaktan erişim",
		Why:    "3389/TCP ağdan erişilebilir. LAN içinde yaygın ve çoğu zaman meşrudur; ancak fidye yazılımı saldırılarında en sık kullanılan giriş noktalarından biridir.",
		Impact: "Parola tahmini veya çalınmış kimlik bilgileriyle uzaktan oturum açılabilir.",
		Fix:    []string{"Gerekmeyen cihazlarda uzak masaüstünü kapatın.", "Yalnızca yönetim ağından/VPN'den erişime izin verin (Windows Güvenlik Duvarı kapsam ayarı).", "NLA, MFA ve hesap kilitleme kullanın."},
		Refs:   []Ref{attack("T1021/001", "T1021.001 Uzak Masaüstü"), refCISctl}},
	{ID: "NY-WINRM-HTTP", Title: "WinRM şifresiz HTTP üzerinden açık", Sev: sevMed, Cat: "Uzaktan yönetim",
		Why:    "5985/TCP WinRM HTTP dinleyicisi etkin. Oturum NTLM/Kerberos ile korunsa da Basic/CredSSP ayarlarına bağlı olarak kimlik bilgisi veya içerik zayıf korunabilir.",
		Impact: "Uzaktan komut çalıştırma yüzeyi; yanlış yapılandırmada kimlik bilgisi sızması.",
		Fix:    []string{"Gerekmiyorsa `Disable-PSRemoting -Force` ve `Stop-Service WinRM`.", "Gerekiyorsa HTTPS dinleyicisi (5986) kurup HTTP dinleyicisini kaldırın: `winrm delete winrm/config/Listener?Address=*+Transport=HTTP`.", "`AllowUnencrypted` ve `Basic` kimlik doğrulamasının kapalı olduğunu doğrulayın.", "Erişimi yönetim istasyonlarıyla sınırlayın."},
		Refs:   []Ref{refWinRM, attack("T1021/006", "T1021.006 Windows Uzaktan Yönetimi")}},
	// ---- SSH
	{ID: "NY-SSH1", Title: "SSH protokol 1 destekleniyor", Sev: sevCrit, Cat: "Eski protokol",
		Why:    "Banner SSH-1.x bildiriyor. Protokol 1 kriptografik olarak kırılmıştır (oturum ele geçirme ve veri ekleme saldırıları).",
		Impact: "Oturumun dinlenmesi ve değiştirilmesi, kimlik bilgilerinin açığa çıkması.",
		Fix:    []string{"`/etc/ssh/sshd_config` içinde `Protocol 2` ayarlayın ve `systemctl restart sshd`.", "Cihaz yazılımını güncelleyin; protokol 2 desteklemiyorsa cihazı değiştirin."},
		Refs:   []Ref{cwe("327", "Bozuk veya riskli kriptografik algoritma"), refOpenSSHsc}},
	{ID: "NY-SSH-REGRESSHION", Title: "OpenSSH sürümü regreSSHion (CVE-2024-6387) aralığında olabilir", Sev: sevMed, Cat: "Bilinen zafiyet",
		Why:    "Banner'daki OpenSSH sürümü (8.5p1 ile 9.7p1 arası, veya 4.4p1 öncesi) glibc tabanlı Linux'ta kimlik doğrulama öncesi sinyal yarışı zafiyetine açık aralıktadır. Dağıtımlar yamayı sürüm numarasını değiştirmeden geri taşıyabilir, bu yüzden bulgu doğrulanmış değildir.",
		Impact: "Başarılı istismarda uzaktan, kimlik doğrulamasız kök yetkisiyle kod çalıştırma (sömürmesi zordur).",
		Fix:    []string{"Paket sürümünü kontrol edin: `dpkg -l openssh-server` / `rpm -q openssh-server` ve dağıtımın güvenlik duyurusuyla karşılaştırın.", "Güncelleyin: `apt update && apt install --only-upgrade openssh-server` (veya `dnf update openssh-server`); OpenSSH 9.8p1 ve sonrası düzeltilmiştir.", "Geçici önlem: `LoginGraceTime 0` (hizmet reddi riski var) ve SSH erişimini güvenlik duvarıyla kısıtlayın."},
		Refs:   []Ref{cve("CVE-2024-6387"), refOpenSSHsc}},
	{ID: "NY-SSH-OLD", Title: "Çok eski OpenSSH sürümü", Sev: sevMed, Cat: "Eski yazılım",
		Why:    "OpenSSH 7.0'dan eski bir sürüm çalışıyor. Bu sürümlerde kullanıcı numaralandırma, zayıf şifre takımları ve çeşitli bellek hataları gibi birçok bilinen zafiyet bulunur.",
		Impact: "Kimlik doğrulama saldırılarının kolaylaşması, bilinen zafiyetlerin istismarı.",
		Fix:    []string{"İşletim sistemini veya cihaz yazılımını güncelleyin.", "`sshd_config` içinde zayıf algoritmaları kapatın (`KexAlgorithms`, `Ciphers`, `MACs`).", "Parola yerine anahtar tabanlı kimlik doğrulama kullanın ve kök girişini kapatın (`PermitRootLogin no`)."},
		Refs:   []Ref{refOpenSSHsc, refOWASPold}},
	// ---- TLS / sertifika
	{ID: "NY-TLS-OLD", Title: "Eski TLS sürümleri (1.0/1.1) destekleniyor", Sev: sevMed, Cat: "TLS",
		Why:    "Hizmet TLS 1.0 ve/veya 1.1 ile el sıkışmayı kabul ediyor. Bu sürümler zayıf yapılar içerir (BEAST, POODLE-TLS benzeri saldırılar) ve 2021'de resmen kullanımdan kaldırıldı.",
		Impact: "Şifreli trafiğin çözülmesi veya düşürme saldırıları; uyumluluk (PCI DSS vb.) ihlali.",
		Fix: []string{"Hizmette en düşük sürümü TLS 1.2 yapın.",
			"Windows/IIS (SCHANNEL): `HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server` altında `Enabled=0`, `DisabledByDefault=1` (TLS 1.1 için aynısı). Yeniden başlatın.",
			"Nginx: `ssl_protocols TLSv1.2 TLSv1.3;` Apache: `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
			"Yazıcı/kamera/ağ cihazlarında yönetim sayfasından minimum TLS sürümünü yükseltin; desteklemiyorsa yazılım güncelleyin.",
			"Değişiklikten sonra eski istemcilerin (Windows 7, eski Java) erişimini test edin."},
		Refs: []Ref{refRFC8996, refNIST52, refTLSsheet}},
	{ID: "NY-TLS-WEAKCIPHER", Title: "Zayıf şifre takımları (RC4/3DES) kabul ediliyor", Sev: sevMed, Cat: "TLS",
		Why:    "Sunucu RC4 veya 3DES içeren şifre takımlarını kabul ediyor. RC4 istatistiksel olarak kırılmıştır, 3DES ise 64 bit blok boyutu nedeniyle Sweet32 saldırısına açıktır.",
		Impact: "Uzun süren oturumlarda gizli verinin (çerez, parola) çözülebilmesi.",
		Fix:    []string{"Sunucuda RC4 ve 3DES şifre takımlarını devre dışı bırakın; yalnızca AEAD (AES-GCM/ChaCha20) takımlarını bırakın.", "Nginx: `ssl_ciphers 'ECDHE+AESGCM:ECDHE+CHACHA20';` Apache: `SSLCipherSuite HIGH:!aNULL:!RC4:!3DES`.", "Windows: GPO `SSL Şifre Takımı Sırası` ile güvenli listeyi tanımlayın."},
		Refs:   []Ref{cve("CVE-2016-2183"), Ref{"RFC 7465: RC4 kullanımının yasaklanması", "https://www.rfc-editor.org/rfc/rfc7465"}, refTLSsheet}},
	{ID: "NY-CERT-EXPIRED", Title: "Sertifika süresi dolmuş", Sev: sevHigh, Cat: "Sertifika",
		Why:    "Hizmetin TLS sertifikasının geçerlilik süresi bitmiş. İstemciler uyarı verir; kullanıcılar uyarıyı geçmeye alışır ve gerçek bir ortadaki adam saldırısını fark edemez.",
		Impact: "Hizmet kesintisi (güvenen istemcilerde), kullanıcıların güvenlik uyarılarını yok saymaya alışması.",
		Fix:    []string{"Sertifikayı yenileyin (iç CA, Let's Encrypt veya ticari CA) ve hizmete bağlayın.", "Cihazlarda yönetim sayfasından yeni sertifika yükleyin (CSR oluşturun veya yeni kendinden imzalı üretin).", "Süre takibi için bu aracın sertifika uyarılarını kullanın veya otomatik yenilemeyi (ACME) açın."},
		Refs:   []Ref{cwe("298", "Sertifika geçerlilik süresinin doğrulanmaması"), cwe("295", "Hatalı sertifika doğrulama")}},
	{ID: "NY-CERT-EXPIRING", Title: "Sertifika 30 gün içinde sona erecek", Sev: sevLow, Cat: "Sertifika",
		Why:    "TLS sertifikasının bitişine 30 günden az kaldı. Yenilenmezse istemciler bağlantıyı reddedecek veya uyarı verecek.",
		Impact: "Planlanmamış hizmet kesintisi.",
		Fix:    []string{"Sertifikayı şimdi yenileyin; yeni sertifikayı hizmete bağladıktan sonra tarihi doğrulayın.", "Mümkünse ACME ile otomatik yenilemeyi kurun."},
		Refs:   []Ref{cwe("298", "Sertifika geçerlilik süresinin doğrulanmaması")}},
	{ID: "NY-CERT-SELF", Title: "Kendinden imzalı sertifika", Sev: sevLow, Cat: "Sertifika",
		Why:    "Sertifikayı kendisi imzalamış; güvenilir bir CA zinciri yok. İç ağ cihazlarında yaygındır, ancak kullanıcıları uyarıları geçmeye alıştırır ve gerçek sahteciliği gizler.",
		Impact: "Ortadaki adam saldırısının fark edilememesi.",
		Fix:    []string{"Kurumsal bir iç CA (ör. AD CS) ile imzalanmış sertifika kullanın ve CA kökünü GPO ile istemcilere dağıtın.", "Cihazın desteklediği durumda yönetim sayfasından CSR üretip imzalı sertifikayı yükleyin."},
		Refs:   []Ref{cwe("295", "Hatalı sertifika doğrulama"), refTLSsheet}},
	{ID: "NY-CERT-WEAKKEY", Title: "Sertifikada zayıf anahtar (RSA < 2048 bit)", Sev: sevHigh, Cat: "Sertifika",
		Why:    "Sertifikanın RSA anahtarı 2048 bitten kısa. Bu boyutlar günümüz kaynaklarıyla çarpanlara ayrılabilir kabul edilir.",
		Impact: "Özel anahtarın türetilmesi, trafiğin çözülmesi veya sunucunun taklit edilmesi.",
		Fix:    []string{"En az RSA 2048 (tercihen 3072) veya ECDSA P-256 ile yeni anahtar/sertifika üretin.", "Eski anahtarı iptal edin ve kaldırın."},
		Refs:   []Ref{cwe("326", "Yetersiz şifreleme gücü"), refNIST52}},
	{ID: "NY-CERT-WEAKSIG", Title: "Sertifika zayıf imza algoritmasıyla imzalı (SHA-1/MD5)", Sev: sevMed, Cat: "Sertifika",
		Why:    "Sertifika SHA-1 veya MD5 özetiyle imzalanmış; çakışma saldırıları pratikte gösterilmiştir ve tarayıcılar bu sertifikaları kabul etmez.",
		Impact: "Sahte sertifika üretimi riski, istemci uyarıları.",
		Fix:    []string{"Sertifikayı SHA-256 veya üzeri imza algoritmasıyla yeniden oluşturun/imzalatın."},
		Refs:   []Ref{cwe("328", "Zayıf özet fonksiyonu kullanımı"), refNIST52}},
	// ---- Web
	{ID: "NY-HTTP-BASIC", Title: "HTTP Basic kimlik doğrulama şifresiz bağlantıda", Sev: sevMed, Cat: "Web",
		Why:    "Sayfa `WWW-Authenticate: Basic` ile parola istiyor ve bunu şifrelenmemiş HTTP üzerinden yapıyor. Kullanıcı adı ve parola Base64 kodlu (şifresiz) gider.",
		Impact: "Parolaların ağ dinlemesiyle ele geçirilmesi.",
		Fix:    []string{"Yönetim arayüzünü yalnızca HTTPS üzerinden sunun ve HTTP'yi HTTPS'e yönlendirin ya da kapatın.", "Cihazlarda yönetim sayfasında `HTTPS only/Force HTTPS` seçeneğini açın.", "Parolaları değiştirin (açıkta dolaşmış sayılır)."},
		Refs:   []Ref{cwe("319", "Hassas verinin açık metin iletimi"), Ref{"RFC 7617: HTTP Basic kimlik doğrulama", "https://www.rfc-editor.org/rfc/rfc7617"}}},
	{ID: "NY-HTTP-LISTING", Title: "Dizin listeleme açık", Sev: sevMed, Cat: "Web",
		Why:    "Web sunucusu klasör içeriğini listeliyor (`Index of /`). Yedekler, yapılandırma ve kaynak dosyaları keşfedilip indirilebilir.",
		Impact: "Hassas dosyaların (yedek, günlük, parola dosyası) sızdırılması.",
		Fix:    []string{"Apache: `Options -Indexes`. Nginx: `autoindex off;`. IIS: `Dizin Taraması` özelliğini devre dışı bırakın.", "Listelenen klasörlerde hassas dosya olup olmadığını inceleyip kaldırın."},
		Refs:   []Ref{cwe("548", "Dizin listeleme yoluyla bilgi sızması"), refOWASPcfg}},
	{ID: "NY-HTTP-EOL", Title: "Desteği sona ermiş web yazılımı", Sev: sevHigh, Cat: "Eski yazılım",
		Why:    "HTTP başlığı, güvenlik güncellemesi almayan bir sürümü açığa vuruyor (örn. Apache 2.2, IIS 6.0-7.5, PHP 7 ve altı).",
		Impact: "Yamalanmayacak bilinen zafiyetlerin istismarı.",
		Fix:    []string{"Yazılımı desteklenen bir sürüme yükseltin (Apache 2.4, güncel IIS/Windows Server, desteklenen PHP).", "Hemen yükseltilemiyorsa arkasına güncel bir ters vekil sunucu/WAF koyun ve erişimi kısıtlayın.", "Sürüm bilgisini başlıklardan gizleyin."},
		Refs:   []Ref{refOWASPold, refMSLife, Ref{"PHP desteklenen sürümler", "https://www.php.net/supported-versions.php"}, refEOL}},
	{ID: "NY-HTTP-HEADERS", Title: "Güvenlik başlıkları eksik", Sev: sevLow, Cat: "Web",
		Why:    "Yanıtta HSTS (HTTPS ise), X-Content-Type-Options, X-Frame-Options veya Content-Security-Policy gibi tarayıcıya koruma talimatı veren başlıklar yok.",
		Impact: "Tıklama hırsızlığı (clickjacking), içerik türü sahtekarlığı, HTTPS düşürme saldırıları kolaylaşır.",
		Fix:    []string{"Nginx: `add_header X-Content-Type-Options nosniff; add_header X-Frame-Options SAMEORIGIN; add_header Strict-Transport-Security \"max-age=31536000\" always;`", "IIS: `web.config` içinde `<customHeaders>` bölümüne ekleyin.", "İçerik politikasını uygulamaya göre tanımlayın (CSP)."},
		Refs:   []Ref{refSecHdr, Ref{"MDN: Strict-Transport-Security", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"}, Ref{"MDN: Content-Security-Policy", "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"}}},
	{ID: "NY-HTTP-VERSION", Title: "Sunucu sürüm bilgisi ifşa ediliyor", Sev: sevInfo, Cat: "Web",
		Why:    "`Server`/`X-Powered-By` başlıkları tam yazılım ve sürüm bilgisini veriyor. Saldırganlar bunu hedefli zafiyet aramak için kullanır.",
		Impact: "Keşif aşamasını kolaylaştırır; kendi başına zafiyet değildir.",
		Fix:    []string{"Apache: `ServerTokens Prod`, `ServerSignature Off`. Nginx: `server_tokens off;`. IIS: URL Rewrite ile `Server` başlığını kaldırın. PHP: `expose_php = Off`."},
		Refs:   []Ref{cwe("200", "Hassas bilginin yetkisiz kişiye ifşası"), refOWASPcfg}},
	{ID: "NY-WEB-GIT", Title: ".git deposu web üzerinden erişilebilir", Sev: sevHigh, Cat: "Web",
		Why:    "`/.git/HEAD` herkese açık. Saldırgan tüm kaynak kodunu, geçmişi ve içindeki parola/anahtarları indirebilir.",
		Impact: "Kaynak kodu ve gizli bilgilerin (veritabanı parolası, API anahtarı) sızması.",
		Fix:    []string{"Web kökünden `.git` klasörünü kaldırın veya sunucuda erişimi engelleyin (Nginx: `location ~ /\\.git { deny all; }`).", "Dağıtımı `git clone` yerine derlenmiş çıktıyla yapın.", "Depodaki tüm parola/anahtarları değiştirin (sızmış sayılır)."},
		Refs:   []Ref{cwe("527", "Sürüm kontrol deposunun yetkisiz erişime açılması"), refOWASPcfg}},
	{ID: "NY-WEB-ENV", Title: ".env yapılandırma dosyası erişilebilir", Sev: sevHigh, Cat: "Web",
		Why:    "`/.env` dosyası web üzerinden indirilebiliyor. Bu dosyalar çoğunlukla veritabanı parolalarını ve API anahtarlarını içerir.",
		Impact: "Kimlik bilgilerinin doğrudan sızması ve arka uç sistemlerin ele geçirilmesi.",
		Fix:    []string{"Dosyayı web kökünün dışına taşıyın veya erişimi engelleyin (Nginx: `location ~ /\\. { deny all; }`).", "İçindeki tüm parola ve anahtarları değiştirin."},
		Refs:   []Ref{cwe("538", "Dışarıdan erişilebilir dosyada hassas bilgi"), refOWASPcfg}},
	{ID: "NY-WEB-PHPINFO", Title: "phpinfo() sayfası açık", Sev: sevMed, Cat: "Web",
		Why:    "`phpinfo.php` sunucu yapılandırmasını, dizin yollarını, modülleri ve ortam değişkenlerini gösteriyor.",
		Impact: "Hedefli saldırı için ayrıntılı keşif bilgisi; ortam değişkenlerinde gizli bilgi sızabilir.",
		Fix:    []string{"Dosyayı sunucudan silin.", "Üretimde `expose_php=Off` ve gereksiz tanı sayfalarını kapatın."},
		Refs:   []Ref{cwe("200", "Hassas bilginin yetkisiz kişiye ifşası")}},
	{ID: "NY-WEB-STATUS", Title: "Apache server-status sayfası açık", Sev: sevMed, Cat: "Web",
		Why:    "`/server-status` yetkisiz erişime açık. Anlık istekleri, istemci IP'lerini ve istenen adresleri gösterir.",
		Impact: "Dahili URL'lerin ve kullanıcı etkinliğinin sızması.",
		Fix:    []string{"`mod_status` yapılandırmasında `Require local` veya yönetim IP'si ile sınırlayın: `<Location /server-status> SetHandler server-status; Require ip 192.168.0.10 </Location>`.", "Gerekmiyorsa modülü kapatın: `a2dismod status`."},
		Refs:   []Ref{Ref{"Apache mod_status", "https://httpd.apache.org/docs/2.4/mod/mod_status.html"}, cwe("200", "Hassas bilginin yetkisiz kişiye ifşası")}},
	{ID: "NY-WEB-ACTUATOR", Title: "Spring Boot Actuator uç noktası açık", Sev: sevHigh, Cat: "Web",
		Why:    "`/actuator/env` kimlik doğrulaması olmadan yapılandırma özelliklerini döndürüyor; bu çoğu zaman bağlantı dizelerini ve gizli anahtarları içerir.",
		Impact: "Gizli bilgilerin sızması, bazı yapılandırmalarda uzaktan kod çalıştırmaya kadar gidebilen yönetim işlevleri.",
		Fix:    []string{"`management.endpoints.web.exposure.include=health` ile yalnızca gerekli uç noktaları açın.", "Actuator'ı ayrı bir yönetim portuna alın ve Spring Security ile koruyun.", "İfşa olmuş gizli bilgileri değiştirin."},
		Refs:   []Ref{Ref{"Spring Boot Actuator uç noktaları", "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html"}, cwe("200", "Hassas bilginin yetkisiz kişiye ifşası")}},
	{ID: "NY-WEB-TOMCAT", Title: "Tomcat yönetici arayüzü erişilebilir", Sev: sevLow, Cat: "Web",
		Why:    "`/manager/html` ağdan erişilebilir. Zayıf veya varsayılan parola ile yönetici hesabı ele geçirilirse uygulamalar yüklenebilir.",
		Impact: "Parola tahminiyle uzaktan kod çalıştırma (zararlı WAR dağıtımı).",
		Fix:    []string{"`webapps/manager` ve `host-manager` klasörlerini silin veya `RemoteAddrValve` ile yalnızca yönetim IP'sine açın.", "`tomcat-users.xml` içindeki varsayılan/zayıf hesapları kaldırın."},
		Refs:   []Ref{Ref{"Apache Tomcat Manager", "https://tomcat.apache.org/tomcat-9.0-doc/manager-howto.html"}, attack("T1190", "T1190 Dışa açık uygulamanın istismarı")}},
	// ---- Kimlik doğrulamasız veri hizmetleri
	{ID: "NY-REDIS-NOAUTH", Title: "Redis kimlik doğrulaması olmadan erişilebilir", Sev: sevCrit, Cat: "Kimlik doğrulama",
		Why:    "Redis `PING` komutuna parola istemeden `PONG` döndü. Redis'e erişen herkes tüm veriyi okuyup yazabilir, `CONFIG SET` ile dosya yazarak sunucuyu ele geçirebilir.",
		Impact: "Veri sızması/silinmesi ve sunucuda uzaktan kod çalıştırma.",
		Fix:    []string{"`redis.conf`: `requirepass <uzun parola>` veya ACL kullanıcıları tanımlayın; `bind 127.0.0.1` ile yalnızca yerel erişime alın; `protected-mode yes`.", "Tehlikeli komutları kapatın (`rename-command CONFIG \"\"`).", "6379/TCP'yi güvenlik duvarında yalnızca uygulama sunucularına açın.", "Açıkta kaldığı sürede ele geçirildiğini varsayıp `authorized_keys`, cron ve anahtarları kontrol edin."},
		Refs:   []Ref{Ref{"Redis güvenlik rehberi", "https://redis.io/docs/latest/operate/oss_and_stack/management/security/"}, cwe("306", "Kritik işlevde kimlik doğrulama yok")}},
	{ID: "NY-MEMCACHED", Title: "Memcached kimlik doğrulaması olmadan erişilebilir", Sev: sevHigh, Cat: "Kimlik doğrulama",
		Why:    "Memcached `version` komutuna yanıt verdi. Önbellekteki tüm veriler (oturumlar, kullanıcı bilgisi) okunabilir/değiştirilebilir; ayrıca DDoS yansıtma için kötüye kullanılabilir.",
		Impact: "Veri sızması, oturum ele geçirme, hizmet reddi saldırılarında araç olarak kullanılma.",
		Fix:    []string{"`-l 127.0.0.1` ile yalnızca yerel arayüzü dinletin; UDP'yi kapatın (`-U 0`).", "11211 portunu güvenlik duvarında engelleyin veya yalnızca uygulama sunucularına açın.", "SASL kimlik doğrulamasını etkinleştirin."},
		Refs:   []Ref{cve("CVE-2018-1000115"), cwe("306", "Kritik işlevde kimlik doğrulama yok")}},
	{ID: "NY-ES-NOAUTH", Title: "Elasticsearch kimlik doğrulaması olmadan erişilebilir", Sev: sevHigh, Cat: "Kimlik doğrulama",
		Why:    "9200 portu kümenin bilgisini parola istemeden döndürüyor. Tüm indeksler okunabilir, silinebilir veya fidye amaçlı değiştirilebilir.",
		Impact: "Büyük çaplı veri sızıntısı veya silinmesi.",
		Fix:    []string{"`xpack.security.enabled: true` ile güvenliği etkinleştirin ve kullanıcı/rol tanımlayın.", "`network.host` ayarını iç arayüze sınırlayın; 9200/9300'ü güvenlik duvarında kapatın.", "TLS'i etkinleştirin."},
		Refs:   []Ref{Ref{"Elasticsearch güvenliği", "https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html"}, cwe("306", "Kritik işlevde kimlik doğrulama yok")}},
	{ID: "NY-DOCKER-API", Title: "Docker API kimlik doğrulaması olmadan erişilebilir", Sev: sevCrit, Cat: "Kimlik doğrulama",
		Why:    "2375/TCP'deki Docker uzaktan API'si yanıt verdi. Bu API ile istenen konteyner kök yetkisiyle başlatılıp ana makine dosya sistemi bağlanabilir.",
		Impact: "Ana makinenin tamamen ele geçirilmesi (kök erişim), kripto madenciliği ve yanal hareket.",
		Fix:    []string{"`dockerd` yapılandırmasından `tcp://0.0.0.0:2375` dinleyicisini kaldırın (`/etc/docker/daemon.json` ve systemd `ExecStart`).", "Uzaktan erişim gerekiyorsa TLS istemci sertifikasıyla korunan 2376'yı veya SSH (`DOCKER_HOST=ssh://`) kullanın.", "Makineyi ele geçirilmiş sayıp çalışan konteynerleri ve imajları inceleyin."},
		Refs:   []Ref{Ref{"Docker: Daemon erişimini koruma", "https://docs.docker.com/engine/security/protect-access/"}, cwe("306", "Kritik işlevde kimlik doğrulama yok")}},
	{ID: "NY-ETCD", Title: "etcd kimlik doğrulaması olmadan erişilebilir", Sev: sevHigh, Cat: "Kimlik doğrulama",
		Why:    "2379/TCP üzerindeki etcd API'si yanıt verdi. Kubernetes gibi sistemlerin tüm gizli bilgileri ve yapılandırması burada tutulur.",
		Impact: "Küme sırlarının (token, parola) ele geçirilmesi ve kümenin devralınması.",
		Fix:    []string{"İstemci sertifikası zorunlu TLS (`--client-cert-auth`) etkinleştirin.", "Dinleme adresini yalnızca gereken düğümlere sınırlayın ve 2379/2380'i güvenlik duvarıyla kapatın."},
		Refs:   []Ref{Ref{"etcd güvenlik rehberi", "https://etcd.io/docs/latest/op-guide/security/"}, cwe("306", "Kritik işlevde kimlik doğrulama yok")}},
	{ID: "NY-KUBELET", Title: "Kubelet API'si kimlik doğrulaması olmadan erişilebilir", Sev: sevCrit, Cat: "Kimlik doğrulama",
		Why:    "10250/TCP Kubelet API'si `/pods` isteğine yetkisiz yanıt verdi. Anonim erişimle konteynerlerde komut çalıştırılabilir.",
		Impact: "Düğümde ve konteynerlerde uzaktan kod çalıştırma, küme ele geçirme.",
		Fix:    []string{"Kubelet yapılandırmasında `authentication.anonymous.enabled: false` ve `authorization.mode: Webhook` ayarlayın.", "10250'yi yalnızca kontrol düzlemine açın."},
		Refs:   []Ref{Ref{"Kubelet kimlik doğrulama ve yetkilendirme", "https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/"}, cwe("306", "Kritik işlevde kimlik doğrulama yok")}},
	{ID: "NY-ZK", Title: "ZooKeeper yönetim komutları açık", Sev: sevMed, Cat: "Kimlik doğrulama",
		Why:    "2181/TCP `ruok` komutuna `imok` döndü. Kimlik doğrulaması olmayan ZooKeeper, kümenin yapılandırmasını ve verisini ifşa eder.",
		Impact: "Dağıtık sistemin (Kafka, Hadoop vb.) yapılandırmasının okunması veya bozulması.",
		Fix:    []string{"`zoo.cfg` içinde `4lw.commands.whitelist=` değerini sınırlayın ve SASL/Kerberos kimlik doğrulamasını açın.", "2181'i güvenlik duvarında yalnızca küme düğümlerine açın."},
		Refs:   []Ref{Ref{"ZooKeeper yönetici rehberi", "https://zookeeper.apache.org/doc/current/zookeeperAdmin.html"}, cwe("306", "Kritik işlevde kimlik doğrulama yok")}},
	{ID: "NY-SNMP-PUBLIC", Title: "SNMP varsayılan 'public' topluluk adı", Sev: sevHigh, Cat: "Varsayılan kimlik bilgisi",
		Why:    "Cihaz SNMP isteğine `public` topluluk adıyla yanıt verdi. Bu, cihaz bilgilerinin (arayüzler, ARP, yönlendirme, kimi zaman yapılandırma) parolasız okunmasını sağlar.",
		Impact: "Ağ topolojisinin ve cihaz bilgilerinin sızması; v1/v2c şifresizdir.",
		Fix:    []string{"SNMP kullanmıyorsanız kapatın.", "Kullanıyorsanız SNMPv3'e (kimlik doğrulama + şifreleme) geçin veya topluluk adını uzun/rastgele bir değerle değiştirin.", "Cihazda SNMP erişimini yalnızca izleme sunucusunun IP'sine kısıtlayın (ACL).", "Windows: Hizmetler › `SNMP Service` durdurun/kaldırın; Linux: `snmpd.conf` içinde `rocommunity` satırlarını güncelleyin."},
		Refs:   []Ref{cwe("1392", "Varsayılan kimlik bilgisi kullanımı"), attack("T1602/001", "T1602.001 SNMP (MIB dökümü)")}},
	{ID: "NY-SNMP-PRIVATE", Title: "SNMP varsayılan 'private' topluluk adı", Sev: sevCrit, Cat: "Varsayılan kimlik bilgisi",
		Why:    "Cihaz `private` topluluk adını kabul ediyor. Bu ad geleneksel olarak okuma-yazma yetkisi taşır (yazma yetkisi bu tarayıcıyla doğrulanmaz, güvenli test yalnızca okuma yapar).",
		Impact: "Yazma yetkisi varsa cihaz yapılandırmasının değiştirilmesi, cihazın devralınması.",
		Fix:    []string{"Topluluk adını hemen değiştirin ve yazma erişimini kapatın.", "SNMPv3 kullanın; erişimi izleme sunucusuyla sınırlayın."},
		Refs:   []Ref{cwe("1392", "Varsayılan kimlik bilgisi kullanımı"), attack("T1602/001", "T1602.001 SNMP (MIB dökümü)")}},
	{ID: "NY-MYSQL-EXPOSED", Title: "MySQL/MariaDB ağa açık", Sev: sevLow, Cat: "Veritabanı",
		Why:    "Veritabanı sunucusu ağdan erişilebilir. Veritabanları yalnızca uygulama sunucularından erişilebilir olmalıdır.",
		Impact: "Parola tahmini ve bilinen zafiyetlerin istismarı ile veri sızıntısı.",
		Fix:    []string{"`bind-address = 127.0.0.1` (veya yalnızca uygulama IP'si) ayarlayın.", "3306/TCP'yi güvenlik duvarında yalnızca uygulama sunucularına açın.", "Kullanıcı bazında `host` kısıtı kullanın ve `root` uzaktan erişimini kapatın."},
		Refs:   []Ref{Ref{"MySQL güvenlik yönergeleri", "https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html"}, refCISctl}},
	{ID: "NY-MYSQL-EOL", Title: "Desteği biten MySQL sürümü", Sev: sevMed, Cat: "Eski yazılım",
		Why:    "Banner MySQL 5.x veya daha eski bir sürüm bildiriyor; bunlar genel destek dışındadır ve güvenlik yaması almaz.",
		Impact: "Bilinen zafiyetlerin kalıcı olarak açık kalması.",
		Fix:    []string{"Desteklenen bir sürüme (MySQL 8.x LTS / MariaDB güncel) yükseltin; önce yedek alıp uyumluluğu test edin."},
		Refs:   []Ref{Ref{"MySQL destek sonu duyuruları", "https://www.mysql.com/support/eol-notice.html"}, refEOL, refOWASPold}},
	// ---- genel
	{ID: "NY-EXPOSED-HIGH", Title: "Yüksek riskli servis portu açık (doğrulanmadı)", Sev: sevHigh, Cat: "Açık servis",
		Why:    "Bu port genellikle kimlik doğrulaması olmayan veya sık istismar edilen bir servise aittir. Tarayıcı portun açık olduğunu doğruladı; servisin güvensiz yapılandırıldığı ayrıca kontrol edilmedi.",
		Impact: "Servisin türüne göre yetkisiz erişim veya uzaktan kod çalıştırma.",
		Fix:    []string{"Portun hangi hizmete ait olduğunu belirleyin (Windows: `Get-NetTCPConnection -LocalPort <port> | Select OwningProcess`; Linux: `ss -ltnp | grep :<port>`).", "Hizmet gerekli değilse durdurup devre dışı bırakın.", "Gerekliyse kimlik doğrulama/şifrelemeyi etkinleştirin ve erişimi güvenlik duvarıyla sınırlayın.", "Bu ağ cihazında ajan varsa Bulgular panelinden `Portu kapat` ile Windows Güvenlik Duvarı kuralı ekleyebilirsiniz."},
		Refs:   []Ref{refOWASPcfg, refCISctl}},
	{ID: "NY-EXPOSED-LOW", Title: "Yönetim/veri servisi portu ağdan açık", Sev: sevLow, Cat: "Açık servis",
		Why:    "Port, yönetim veya veri hizmetleriyle ilişkili. LAN içinde çoğu zaman meşrudur ama saldırı yüzeyini artırır; erişimin ihtiyaç duyanlarla sınırlı olması gerekir.",
		Impact: "Hizmetin güvenlik açıklarına veya zayıf parolalara karşı keşfedilmesi.",
		Fix:    []string{"Servise gerçekten ihtiyaç olup olmadığını doğrulayın ve gereksizse kapatın.", "Erişimi yalnızca gereken kaynak IP'lerle sınırlayın (host firewall veya ağ güvenlik duvarı).", "Güncel sürümde olduğunu ve güçlü kimlik doğrulamanın açık olduğunu kontrol edin."},
		Refs:   []Ref{refOWASPcfg, refCISctl}},
	{ID: "NY-BANNER", Title: "Hizmet sürümü tespit edildi", Sev: sevInfo, Cat: "Bilgi",
		Why:    "Servisin banner'ı sürüm/ürün bilgisi veriyor. Bu bir zafiyet değil, envanter bilgisidir; sürümün güncel olup olmadığını kontrol etmek için kullanın.",
		Impact: "Saldırganlar da aynı bilgiyi hedefli zafiyet aramak için kullanabilir.",
		Fix:    []string{"Sürümün üreticinin güncel sürümüyle eşleştiğini doğrulayın; eskiyse güncelleyin.", "Mümkünse banner'dan ürün/sürüm bilgisini gizleyin."},
		Refs:   []Ref{cwe("200", "Hassas bilginin yetkisiz kişiye ifşası"), refOWASPold}},
}

var kbMap = func() map[string]*KB {
	m := map[string]*KB{}
	for _, k := range kbList {
		m[k.ID] = k
	}
	return m
}()

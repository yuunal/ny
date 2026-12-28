package main

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// Ön ayarlar. "kapsamli": 1-1024 ve sık görülen servis/yönetim/veritabanı portları
// (nmap ve sızma testlerinde ilk bakılan portlar).
const (
	portSpecFast = "22,23,80,135,139,161,443,445,515,631,3389,8080,9100"
	portSpecFull = "1-1024,1080,1099,1194,1337,1433-1434,1494,1521,1604,1666,1701,1720,1723,1755,1812-1813,1883,1900,2000,2049,2082-2083,2121,2181,2222,2375-2376,2379-2380,2483-2484,2598,3000,3128,3260,3268-3269,3306,3333,3389,3632,3690,4000,4369,4443-4445,4505-4506,4567,4786,4848,4899,5000-5001,5004-5005,5038,5060-5061,5222,5269,5353,5357,5432,5555,5601,5631,5666,5672,5800-5802,5900-5903,5938,5984-5986,6000-6003,6379,6443,6660-6669,7000-7002,7070,7077,7474,7547,7680,7777,8000-8010,8060,8069,8080-8099,8161,8180,8200,8222,8291,8333,8443-8444,8500,8530-8531,8545,8600,8728-8729,8834,8880-8890,9000-9003,9042,9060,9080,9090-9092,9100,9200,9300,9389,9418,9443,9600,9800,9999-10001,10050-10051,10250,10443,11211,15672,16992-16993,17000,18080,20000,27017-27019,28017,32400,32764,37777,44818,47808,49152-49157,50000,50070,51413,55553,60000"
)

type portInfoT struct {
	Name string
	Risk string // "yüksek" | "orta" | ""
	Note string
}

// portInfo: ad, risk düzeyi ve not. "yüksek" olanlar için açıkken uyarı üretilir.
var portInfo = map[int]portInfoT{
	20: {"FTP veri", "", ""}, 21: {"FTP", "yüksek", "şifresiz dosya aktarımı"}, 22: {"SSH", "", ""},
	23: {"Telnet", "yüksek", "şifresiz uzaktan erişim"}, 25: {"SMTP", "", ""}, 37: {"Time", "", ""},
	43: {"WHOIS", "", ""}, 53: {"DNS", "", ""}, 67: {"DHCP", "", ""}, 69: {"TFTP", "yüksek", "kimlik doğrulaması yok"},
	79: {"Finger", "yüksek", "kullanıcı bilgisi sızdırır"}, 80: {"HTTP", "", ""}, 88: {"Kerberos", "", ""},
	110: {"POP3", "orta", "şifresiz e-posta"}, 111: {"RPC portmapper", "orta", "RPC servis listesi"},
	113: {"Ident", "", ""}, 119: {"NNTP", "", ""}, 123: {"NTP", "", ""}, 135: {"MS RPC", "orta", "Windows RPC"},
	137: {"NetBIOS ad", "orta", "eski NetBIOS"}, 138: {"NetBIOS datagram", "orta", "eski NetBIOS"},
	139: {"NetBIOS oturum", "orta", "eski NetBIOS"}, 143: {"IMAP", "orta", "şifresiz e-posta"},
	161: {"SNMP", "orta", "topluluk adı kontrol edilmeli"}, 179: {"BGP", "", ""}, 389: {"LDAP", "orta", "şifresiz dizin erişimi"},
	443: {"HTTPS", "", ""}, 445: {"SMB", "orta", "dosya paylaşımı"}, 464: {"Kerberos parola", "", ""},
	465: {"SMTPS", "", ""}, 500: {"IKE (VPN)", "", ""}, 512: {"rexec", "yüksek", "şifresiz uzaktan komut"},
	513: {"rlogin", "yüksek", "şifresiz uzaktan oturum"}, 514: {"rsh/Syslog", "yüksek", "şifresiz uzaktan komut"},
	515: {"LPD (yazıcı)", "", ""}, 520: {"RIP", "", ""}, 543: {"Kerberos klogin", "", ""}, 548: {"AFP", "orta", "Apple dosya paylaşımı"},
	554: {"RTSP (kamera)", "", ""}, 587: {"SMTP gönderim", "", ""}, 593: {"RPC over HTTP", "orta", ""},
	623: {"IPMI", "yüksek", "sunucu yönetim kartı, bilinen zafiyetler"}, 631: {"IPP (yazıcı)", "", ""},
	636: {"LDAPS", "", ""}, 873: {"rsync", "orta", "kimlik doğrulamasız olabilir"}, 902: {"VMware", "", ""},
	989: {"FTPS veri", "", ""}, 990: {"FTPS", "", ""}, 993: {"IMAPS", "", ""}, 995: {"POP3S", "", ""},
	1080: {"SOCKS proxy", "orta", "açık proxy olabilir"}, 1099: {"Java RMI", "yüksek", "uzaktan kod çalıştırma riski"},
	1194: {"OpenVPN", "", ""}, 1433: {"MS SQL", "orta", "veritabanı"}, 1434: {"MS SQL Browser", "orta", ""},
	1521: {"Oracle", "orta", "veritabanı"}, 1604: {"Citrix ICA", "", ""}, 1701: {"L2TP", "", ""},
	1720: {"H.323", "", ""}, 1723: {"PPTP", "orta", "eski VPN"}, 1883: {"MQTT", "orta", "kimlik doğrulamasız olabilir"},
	1900: {"UPnP", "orta", ""}, 2049: {"NFS", "orta", "dosya paylaşımı"}, 2082: {"cPanel", "", ""}, 2083: {"cPanel SSL", "", ""},
	2181: {"ZooKeeper", "yüksek", "kimlik doğrulamasız"}, 2375: {"Docker API", "yüksek", "kimlik doğrulamasız, tam denetim"},
	2376: {"Docker API TLS", "", ""}, 2379: {"etcd", "yüksek", "kimlik doğrulamasız olabilir"}, 3000: {"Web (3000)", "", ""},
	3128: {"Squid proxy", "orta", ""}, 3260: {"iSCSI", "orta", ""}, 3268: {"AD Global Catalog", "", ""},
	3269: {"AD Global Catalog SSL", "", ""}, 3306: {"MySQL", "orta", "veritabanı"}, 3389: {"RDP", "orta", "uzak masaüstü"},
	3632: {"distcc", "yüksek", "uzaktan kod çalıştırma"}, 3690: {"SVN", "", ""}, 4369: {"Erlang EPMD", "orta", ""},
	4444: {"Metasploit/arka kapı", "yüksek", "sık kullanılan arka kapı portu"}, 4505: {"Salt master", "yüksek", ""},
	4506: {"Salt master", "yüksek", ""}, 4786: {"Cisco Smart Install", "yüksek", "kimlik doğrulamasız"},
	4848: {"GlassFish yönetim", "orta", ""}, 5000: {"Web (5000)", "", ""}, 5060: {"SIP", "", ""}, 5061: {"SIP TLS", "", ""},
	5222: {"XMPP", "", ""}, 5432: {"PostgreSQL", "orta", "veritabanı"}, 5555: {"Android ADB", "yüksek", "kimlik doğrulamasız"},
	5601: {"Kibana", "orta", ""}, 5631: {"pcAnywhere", "yüksek", ""}, 5666: {"Nagios NRPE", "orta", ""},
	5672: {"RabbitMQ", "orta", ""}, 5800: {"VNC web", "orta", ""}, 5900: {"VNC", "yüksek", "uzaktan ekran, çoğu zaman zayıf koruma"},
	5901: {"VNC", "yüksek", "uzaktan ekran, çoğu zaman zayıf koruma"}, 5902: {"VNC", "yüksek", "uzaktan ekran"},
	5938: {"TeamViewer", "orta", ""}, 5984: {"CouchDB", "yüksek", "kimlik doğrulamasız olabilir"},
	5985: {"WinRM", "orta", "uzaktan yönetim"}, 5986: {"WinRM (HTTPS)", "", ""}, 6000: {"X11", "yüksek", "kimlik doğrulamasız ekran erişimi"},
	6379: {"Redis", "yüksek", "çoğu kurulumda kimlik doğrulamasız"}, 6443: {"Kubernetes API", "orta", ""},
	6667: {"IRC", "orta", ""}, 7001: {"WebLogic", "orta", ""}, 7077: {"Spark master", "orta", ""},
	7474: {"Neo4j", "orta", ""}, 7547: {"TR-069", "orta", "modem yönetimi"}, 8000: {"Web (8000)", "", ""},
	8008: {"HTTP alternatif", "", ""}, 8080: {"HTTP alternatif", "", ""}, 8081: {"HTTP alternatif", "", ""},
	8161: {"ActiveMQ yönetim", "orta", ""}, 8291: {"MikroTik Winbox", "orta", ""}, 8443: {"HTTPS alternatif", "", ""},
	8500: {"Consul", "orta", ""}, 8728: {"MikroTik API", "orta", ""}, 8729: {"MikroTik API SSL", "", ""},
	8834: {"Nessus", "", ""}, 8888: {"Web (8888)", "", ""}, 9000: {"Web (9000)", "", ""}, 9042: {"Cassandra", "orta", ""},
	9090: {"Web (9090)", "", ""}, 9100: {"JetDirect (yazıcı)", "", ""}, 9200: {"Elasticsearch", "yüksek", "kimlik doğrulamasız olabilir"},
	9300: {"Elasticsearch küme", "orta", ""}, 9389: {"AD Web Services", "", ""}, 9418: {"git", "orta", ""},
	10000: {"Webmin", "orta", ""}, 10050: {"Zabbix ajan", "", ""}, 10051: {"Zabbix sunucu", "", ""},
	10250: {"Kubelet", "yüksek", "kimlik doğrulamasız olabilir"}, 11211: {"Memcached", "yüksek", "kimlik doğrulamasız"},
	15672: {"RabbitMQ yönetim", "orta", ""}, 16992: {"Intel AMT", "orta", ""}, 16993: {"Intel AMT SSL", "orta", ""},
	27017: {"MongoDB", "yüksek", "çoğu kurulumda kimlik doğrulamasız"}, 27018: {"MongoDB", "yüksek", ""},
	28017: {"MongoDB web", "yüksek", ""}, 32764: {"Router arka kapısı", "yüksek", ""}, 37777: {"Dahua kamera", "orta", ""},
	47808: {"BACnet", "orta", ""}, 50070: {"Hadoop NameNode", "orta", ""},
}

func portName(p int) string {
	if i, ok := portInfo[p]; ok {
		return i.Name
	}
	return ""
}

func portRisk(p int) (string, string, bool) {
	i, ok := portInfo[p]
	if !ok || i.Risk == "" {
		return "", "", false
	}
	return i.Name, i.Note, true
}

// parsePortSpec: "22, 80, 8000-8100" biçimini açar; sıralı ve tekrarsız döner.
func parsePortSpec(spec string) ([]int, error) {
	seen := map[int]bool{}
	for _, f := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' || r == '\t' || r == '\r' }) {
		lo, hi := 0, 0
		var err error
		if i := strings.IndexByte(f, '-'); i > 0 {
			if lo, err = strconv.Atoi(f[:i]); err == nil {
				hi, err = strconv.Atoi(f[i+1:])
			}
		} else {
			if lo, err = strconv.Atoi(f); err == nil {
				hi = lo
			}
		}
		if err != nil || lo < 1 || hi > 65535 || lo > hi {
			return nil, fmt.Errorf("geçersiz port ifadesi: %q (örnek: 22, 80, 8000-8100)", f)
		}
		for p := lo; p <= hi; p++ {
			seen[p] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// compactPorts: [22 23 24 80] -> "22-24,80"
func compactPorts(ps []int) string {
	ps = append([]int(nil), ps...)
	sort.Ints(ps)
	var b []string
	for i := 0; i < len(ps); {
		j := i
		for j+1 < len(ps) && ps[j+1] == ps[j]+1 {
			j++
		}
		if j > i {
			b = append(b, fmt.Sprintf("%d-%d", ps[i], ps[j]))
		} else {
			b = append(b, strconv.Itoa(ps[i]))
		}
		i = j + 1
	}
	return strings.Join(b, ",")
}

// portsCatalog: arayüz için port adları, risk düzeyleri ve ön ayarlar.
func (s *Server) portsCatalog(w http.ResponseWriter, r *http.Request, _ *User) {
	m := map[string]map[string]string{}
	for p, i := range portInfo {
		m[strconv.Itoa(p)] = map[string]string{"n": i.Name, "r": i.Risk, "t": i.Note}
	}
	fast, _ := parsePortSpec(portSpecFast)
	full, _ := parsePortSpec(portSpecFull)
	jsonOut(w, 200, map[string]any{
		"ports": m,
		"presets": []map[string]any{
			{"id": "hizli", "name": "Hızlı", "spec": portSpecFast, "count": len(fast)},
			{"id": "kapsamli", "name": "Kapsamlı (sızma testi)", "spec": portSpecFull, "count": len(full)},
			{"id": "1-1024", "name": "İlk 1024", "spec": "1-1024", "count": 1024},
			{"id": "tum", "name": "Tüm portlar (çok yavaş)", "spec": "1-65535", "count": 65535},
		},
	})
}

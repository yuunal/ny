//go:build windows

package main

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agenv/internal/proto"
)

var (
	reWifiSSID   = regexp.MustCompile(`(?im)^\s*SSID[^:]*:\s*(.+?)\s*$`)
	reWifiState  = regexp.MustCompile(`(?im)^\s*[^:\n]*State[^:\n]*:\s*(.+?)\s*$`)
	reWifiSignal = regexp.MustCompile(`(?im)^\s*[^:\n]*Signal[^:\n]*:\s*(\d+)\s*%`)
	reWifiAuth   = regexp.MustCompile(`(?im)^\s*[^:\n]*Authentication[^:\n]*:\s*(.+?)\s*$`)
	reWifiCipher = regexp.MustCompile(`(?im)^\s*[^:\n]*Cipher[^:\n]*:\s*(.+?)\s*$`)
	reWifiNetHdr = regexp.MustCompile(`(?im)^\s*SSID\s+\d+\s*:\s*(.*?)\s*$`)
)

func normAuth(s string) string {
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "open") || strings.Contains(l, "açık"):
		return "open"
	case strings.Contains(l, "wep"):
		return "wep"
	case strings.Contains(l, "wpa3"):
		return "wpa3"
	case strings.Contains(l, "wpa2"):
		return "wpa2"
	case strings.Contains(l, "802.1x") || strings.Contains(l, "enterprise"):
		return "8021x"
	case strings.Contains(l, "wpa"):
		return "wpa"
	case l == "":
		return "bilinmiyor"
	}
	return "bilinmiyor"
}

// collectWifi: netsh wlan çıktısını ayrıştırır (yerel ayara göre etiketler değişebilir; bu nedenle
// anahtar sözcükler esnek eşlenir — SSID/BSSID/Signal/Cipher gibi teknik terimler genelde çevrilmez).
// Salt okunurdur; hiçbir ağa bağlanmaya veya parola denemeye çalışmaz.
func collectWifi(ctx context.Context) *proto.WifiInfo {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	ifOut, ifErr := hiddenPS(cctx, "netsh", "wlan", "show", "interfaces")
	cancel()
	w := &proto.WifiInfo{At: time.Now().UTC().Format(time.RFC3339)}
	if ifErr != nil {
		// Komut hata verirse ya kablosuz bağdaştırıcı yok ya da hizmet kapalı; ikisi de bilgi vericidir.
		return w
	}
	w.HasAdp = true
	s := string(ifOut)
	connected := strings.Contains(strings.ToLower(s), "connected") || strings.Contains(s, "bağlı")
	if connected {
		n := proto.WifiNet{Conn: true, Signal: -1}
		if m := reWifiSSID.FindStringSubmatch(s); len(m) > 1 {
			n.SSID = strings.TrimSpace(m[1])
		}
		if m := reWifiAuth.FindStringSubmatch(s); len(m) > 1 {
			n.Auth = normAuth(m[1])
		}
		if m := reWifiCipher.FindStringSubmatch(s); len(m) > 1 {
			n.Cipher = strings.TrimSpace(m[1])
		}
		if m := reWifiSignal.FindStringSubmatch(s); len(m) > 1 {
			if v, err := strconv.Atoi(m[1]); err == nil {
				n.Signal = v
			}
		}
		if n.SSID != "" {
			w.Nets = append(w.Nets, n)
		}
	}
	// Yakındaki (görülebilir) ağlar: en fazla 40, güvenlik türü bilgisiyle.
	cctx2, cancel2 := context.WithTimeout(ctx, 25*time.Second)
	nOut, nErr := hiddenPS(cctx2, "netsh", "wlan", "show", "networks", "mode=bssid")
	cancel2()
	if nErr == nil {
		blocks := reWifiNetHdr.Split(string(nOut), -1)
		names := reWifiNetHdr.FindAllStringSubmatch(string(nOut), -1)
		for i, nm := range names {
			if i+1 >= len(blocks) || len(w.Nets) >= 40 {
				break
			}
			ssid := strings.TrimSpace(nm[1])
			if ssid == "" {
				continue
			}
			blk := blocks[i+1]
			auth := "bilinmiyor"
			if m := reWifiAuth.FindStringSubmatch(blk); len(m) > 1 {
				auth = normAuth(m[1])
			}
			cipher := ""
			if m := reWifiCipher.FindStringSubmatch(blk); len(m) > 1 {
				cipher = strings.TrimSpace(m[1])
			}
			dup := false
			for _, ex := range w.Nets {
				if ex.SSID == ssid && !ex.Conn {
					dup = true
				}
			}
			if !dup {
				w.Nets = append(w.Nets, proto.WifiNet{SSID: ssid, Auth: auth, Cipher: cipher, Signal: -1})
			}
		}
	}
	return w
}

func hiddenPS(ctx context.Context, name string, args ...string) ([]byte, error) {
	c := hidden(exec.CommandContext(ctx, name, args...))
	return c.Output()
}

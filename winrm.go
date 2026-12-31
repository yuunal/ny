package main

// WinRM ile uzaktan ajan kurulumu: AD/envanterde görünen ama ajanı olmayan
// Windows bilgisayarlarına, yönetici kimlik bilgileriyle (WinRM/NTLM üzerinden)
// ajan paketini gönderip kurar. Parola hiçbir zaman diske yazılmaz, günlüğe
// veya denetim kaydına geçmez; yalnızca bu istek süresince bellekte tutulur.
// Kerberos/CredSSP desteklenmez (yalnızca NTLM) — ilk sürümde kapsam dışı.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/masterzen/winrm"
)

type WinRMTarget struct {
	ID   string `json:"id"` // isteğe bağlı: çağıranın sonucu eşlemesi için
	Host string `json:"host"`
}

type WinRMInstallReq struct {
	Targets  []WinRMTarget `json:"targets"`
	Port     int           `json:"port"`     // 0 -> https'e göre 5985/5986
	HTTPS    bool          `json:"https"`    // hedefin WinRM dinleyicisi https mi
	Insecure bool          `json:"insecure"` // hedefin WinRM sertifikasını doğrulama (yalnızca https)
	Domain   string        `json:"domain"`   // boşsa yerel hesap kullanılır
	Username string        `json:"username"`
	Password string        `json:"password"`
}

type WinRMInstallResult struct {
	ID      string `json:"id"`
	Host    string `json:"host"`
	OK      bool   `json:"ok"`
	Already bool   `json:"already"`
	Msg     string `json:"msg"`
}

var winrmHostRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$`)

// encodePS: PowerShell -EncodedCommand için UTF-16LE + base64 (agent tarafındaki
// aynı teknik, bkz. cmd/agent/platform_windows.go).
func encodePS(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, r := range u {
		b[i*2] = byte(r)
		b[i*2+1] = byte(r >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func winrmInstallScript(serverURL, key, sha string) string {
	return fmt.Sprintf(`$ErrorActionPreference = "Stop"
try {
  $svc = Get-Service -Name "NetworkYonetimiAjan" -ErrorAction SilentlyContinue
  if ($svc) { Write-Output "NY_RESULT:ALREADY:ajan zaten kurulu ($($svc.Status))"; exit 0 }
  $tmp = Join-Path $env:TEMP "NetworkYonetimiAjan-kurulum.exe"
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.ServicePointManager]::SecurityProtocol
  Invoke-WebRequest -Uri "%s/agent/download" -OutFile $tmp -UseBasicParsing -TimeoutSec 120
  $h = (Get-FileHash -Path $tmp -Algorithm SHA256).Hash.ToLower()
  if ($h -ne "%s") { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; Write-Output "NY_RESULT:FAIL:indirilen dosyanin SHA-256 degeri uyusmuyor"; exit 1 }
  $p = Start-Process -FilePath $tmp -ArgumentList @("/S","/SERVER=%s","/KEY=%s") -Wait -PassThru
  if ($p.ExitCode -ne 0) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; Write-Output "NY_RESULT:FAIL:kurulum programi hata kodu $($p.ExitCode) ile cikti"; exit 1 }
  Remove-Item $tmp -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 3
  $svc2 = Get-Service -Name "NetworkYonetimiAjan" -ErrorAction SilentlyContinue
  if ($svc2 -and $svc2.Status -eq "Running") { Write-Output "NY_RESULT:OK:kuruldu ve calisiyor" } else { Write-Output "NY_RESULT:FAIL:kurulum tamamlandi ama hizmet calismiyor" }
} catch {
  Write-Output ("NY_RESULT:FAIL:" + $_.Exception.Message)
  exit 1
}
`, strings.TrimRight(serverURL, "/"), sha, strings.TrimRight(serverURL, "/"), key)
}

func parseWinrmResult(out string) (ok, already bool, msg string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "NY_RESULT:") {
			continue
		}
		rest := strings.TrimPrefix(line, "NY_RESULT:")
		parts := strings.SplitN(rest, ":", 2)
		status := parts[0]
		if len(parts) > 1 {
			msg = parts[1]
		}
		switch status {
		case "OK":
			return true, false, msg
		case "ALREADY":
			return true, true, msg
		default:
			return false, false, msg
		}
	}
	return false, false, truncate(strings.TrimSpace(out), 300)
}

func winrmInstallOne(ctx context.Context, t WinRMTarget, req WinRMInstallReq, serverURL, key, sha string) WinRMInstallResult {
	res := WinRMInstallResult{ID: t.ID, Host: t.Host}
	if !winrmHostRe.MatchString(t.Host) {
		res.Msg = "geçersiz bilgisayar adı/IP"
		return res
	}
	port := req.Port
	if port == 0 {
		if req.HTTPS {
			port = 5986
		} else {
			port = 5985
		}
	}
	ep := winrm.NewEndpoint(t.Host, port, req.HTTPS, req.Insecure, nil, nil, nil, 45*time.Second)
	params := *winrm.DefaultParameters
	params.TransportDecorator = func() winrm.Transporter { return &winrm.ClientNTLM{} }
	params.Timeout = "PT90S"
	user := req.Username
	if req.Domain != "" {
		user = req.Domain + `\` + req.Username
	}
	client, err := winrm.NewClientWithParameters(ep, user, req.Password, &params)
	if err != nil {
		res.Msg = "bağlantı hazırlanamadı: " + err.Error()
		return res
	}
	var stdout, stderr bytes.Buffer
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + encodePS(winrmInstallScript(serverURL, key, sha))
	if _, err := client.RunWithContext(cctx, cmd, &stdout, &stderr); err != nil {
		msg := err.Error()
		if stderr.Len() > 0 {
			msg += ": " + truncate(stderr.String(), 300)
		}
		res.Msg = msg
		return res
	}
	res.OK, res.Already, res.Msg = parseWinrmResult(stdout.String())
	return res
}

// winrmInstall: seçilen bilgisayarlara WinRM üzerinden (NTLM) bağlanıp ajanı kurar.
// Yalnızca yönetici çağırabilir. Kullanıcı adı/parola hiçbir yerde saklanmaz;
// denetim kaydına yalnızca hedef listesi ve sonuç özeti yazılır.
func (s *Server) winrmInstall(w http.ResponseWriter, r *http.Request, u *User) {
	var req WinRMInstallReq
	if readJSON(r, &req) != nil {
		errOut(w, 400, "geçersiz istek")
		return
	}
	if len(req.Targets) == 0 || len(req.Targets) > 64 {
		errOut(w, 400, "1-64 arası bilgisayar seçilmeli")
		return
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		errOut(w, 400, "kullanıcı adı ve parola gerekli")
		return
	}
	b, err := agentFS.ReadFile("agentbin/NetworkYonetimiAjan.exe")
	if err != nil {
		errOut(w, 500, "ajan paketi bu sürümde yok")
		return
	}
	hsum := sha256.Sum256(b)
	sha := hex.EncodeToString(hsum[:])
	scheme := "http"
	if s.secure {
		scheme = "https"
	}
	serverURL := scheme + "://" + r.Host
	key := s.enrollKey(false)

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	results := make([]WinRMInstallResult, len(req.Targets))
	for i, t := range req.Targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t WinRMTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = winrmInstallOne(r.Context(), t, req, serverURL, key, sha)
		}(i, t)
	}
	wg.Wait()

	ok, fail := 0, 0
	hosts := make([]string, 0, len(results))
	for _, rr := range results {
		if rr.OK {
			ok++
		} else {
			fail++
		}
		hosts = append(hosts, rr.Host)
	}
	s.app.ag.mu.Lock()
	s.app.ag.audit(u.Name, "WinRM ile uzaktan ajan kurulumu", fmt.Sprintf("%d bilgisayar (%s): %d başarılı, %d başarısız", len(req.Targets), strings.Join(hosts, ", "), ok, fail))
	s.app.ag.mu.Unlock()
	jsonOut(w, 200, map[string]any{"results": results})
}

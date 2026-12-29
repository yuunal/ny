//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agenv/internal/proto"
)

// Yama tarama/kurulumu, Windows'un kendi Windows Update Agent (WUA) COM arayüzünü
// PowerShell üzerinden kullanır — ek bir modül (ör. PSWindowsUpdate) kurulumu gerekmez,
// her Windows 10/Server 2016+ makinede hazır bulunur. Kapsam, kullanıcıyla netleştirildiği
// gibi yalnızca MsrcSeverity'si dolu (yani bir güvenlik bülteniyle ilişkilendirilmiş)
// güncellemelerle sınırlıdır; sürücü/özellik güncellemeleri dahil edilmez.
//
// DİKKAT: Bu, gerçek Windows donanımında henüz denenmemiş yeni bir alandır (CLAUDE.md'deki
// "gerçek Windows'ta denenmemiş alanlar" kuralı gereği) — geniş ölçekte kullanmadan önce
// küçük/test bir makinede denenmelidir. Yükleme asla otomatik yeniden başlatma yapmaz;
// RebootRequired yalnızca bilgi olarak raporlanır.

type wuaItem struct {
	ID       string  `json:"id"`
	KB       string  `json:"kb"`
	Title    string  `json:"title"`
	Severity string  `json:"severity"`
	SizeMB   float64 `json:"size_mb"`
	Reboot   bool    `json:"reboot"`
}

const wuaSearchScript = `
$ErrorActionPreference = 'Stop'
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
  $items = foreach ($u in $result.Updates) {
    if ([string]::IsNullOrEmpty($u.MsrcSeverity)) { continue }
    $kbs = @($u.KBArticleIDs) | ForEach-Object { "KB$_" }
    [PSCustomObject]@{
      id       = $u.Identity.UpdateID
      kb       = ($kbs -join ", ")
      title    = $u.Title
      severity = $u.MsrcSeverity
      size_mb  = [math]::Round($u.MaxDownloadSize/1MB,1)
      reboot   = [bool]$u.InstallationBehavior.RebootBehavior
    }
  }
  ConvertTo-Json -InputObject @($items) -Compress
} catch {
  Write-Output ("HATA: " + $_.Exception.Message)
}
`

// scanPatches: eksik güvenlik güncellemelerini listeler. Arama, WU kataloğunun durumuna göre
// birkaç dakika sürebilir; bu nedenle cömert bir zaman aşımı kullanılır.
func scanPatches(ctx context.Context) *proto.PatchInfo {
	info := &proto.PatchInfo{At: time.Now().UTC().Format(time.RFC3339)}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	out, err := hiddenPS(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", wuaSearchScript)
	s := strings.TrimSpace(string(out))
	if err != nil {
		info.Err = "tarama başarısız: " + firstLine(s, err)
		return info
	}
	if strings.HasPrefix(s, "HATA:") {
		info.Err = strings.TrimSpace(strings.TrimPrefix(s, "HATA:"))
		return info
	}
	if s == "" {
		return info // eksik güncelleme yok
	}
	var items []wuaItem
	if jerr := json.Unmarshal([]byte(s), &items); jerr != nil {
		info.Err = "tarama sonucu ayrıştırılamadı: " + jerr.Error()
		return info
	}
	for _, it := range items {
		info.Items = append(info.Items, proto.PatchItem{
			ID: it.ID, KB: it.KB, Title: it.Title, Severity: it.Severity,
			SizeMB: it.SizeMB, Reboot: it.Reboot,
		})
	}
	return info
}

// installPatches: ids = virgülle ayrılmış WUA güncelleme kimlikleri (GUID) veya "all".
// Hiçbir koşulda otomatik yeniden başlatma yapmaz; RebootRequired yalnızca sonuçta bildirilir.
func installPatches(ctx context.Context, ids string) (string, error) {
	ids = strings.TrimSpace(ids)
	if ids == "" {
		return "", errors.New("yüklenecek güncelleme belirtilmedi")
	}
	all := ids == "all"
	if !all && !isSafeIDList(ids) {
		return "", errors.New("geçersiz güncelleme kimliği")
	}
	script := buildInstallScript(ids, all)
	cctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	out, err := hiddenPS(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	s := strings.TrimSpace(string(out))
	if err != nil {
		return s, fmt.Errorf("kurulum başarısız: %v", err)
	}
	if strings.HasPrefix(s, "HATA:") {
		return "", errors.New(strings.TrimSpace(strings.TrimPrefix(s, "HATA:")))
	}
	return s, nil
}

// isSafeIDList: yalnızca GUID, virgül ve boşluk karakterlerine izin verir (PowerShell'e
// gömülecek dizede komut enjeksiyonunu engellemek için).
func isSafeIDList(s string) bool {
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') ||
			r == '-' || r == ',' || r == ' ' {
			continue
		}
		return false
	}
	return true
}

func buildInstallScript(ids string, all bool) string {
	wantAll := "$false"
	wanted := "@()"
	if all {
		wantAll = "$true"
	} else {
		parts := strings.Split(ids, ",")
		quoted := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				quoted = append(quoted, "'"+p+"'")
			}
		}
		wanted = "@(" + strings.Join(quoted, ",") + ")"
	}
	return `
$ErrorActionPreference = 'Stop'
try {
  $wantAll = ` + wantAll + `
  $wanted = ` + wanted + `
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
  $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $result.Updates) {
    if ([string]::IsNullOrEmpty($u.MsrcSeverity)) { continue }
    if ($wantAll -or ($wanted -contains $u.Identity.UpdateID)) {
      if (-not $u.EulaAccepted) { $u.AcceptEula() | Out-Null }
      $toInstall.Add($u) | Out-Null
    }
  }
  if ($toInstall.Count -eq 0) {
    Write-Output "Seçilen güncelleme(ler) bulunamadı (zaten yüklenmiş veya listeden kaldırılmış olabilir)."
    exit 0
  }
  $downloader = $session.CreateUpdateDownloader()
  $downloader.Updates = $toInstall
  $downloader.Download() | Out-Null
  $installer = $session.CreateUpdateInstaller()
  $installer.Updates = $toInstall
  $instResult = $installer.Install()
  $reboot = [bool]$instResult.RebootRequired
  $lines = foreach ($i in 0..($toInstall.Count-1)) {
    $u = $toInstall.Item($i)
    $r = $instResult.GetUpdateResult($i)
    $ok = if ($r.ResultCode -eq 2) { "OK" } else { "HATA($($r.ResultCode))" }
    "$ok - $($u.Title)"
  }
  $nl = [Environment]::NewLine
  $summary = $lines -join $nl
  if ($reboot) { $summary = $summary + $nl + "[Yeniden baslatma gerekiyor - otomatik yeniden baslatilmadi]" }
  Write-Output $summary
} catch {
  Write-Output ("HATA: " + $_.Exception.Message)
}
`
}

func firstLine(s string, err error) string {
	if s != "" {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[:i]
		}
		return s
	}
	return err.Error()
}

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

const sampleXML = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='EventLog'/><EventID Qualifiers='32768'>6005</EventID><TimeCreated SystemTime='2026-12-26T05:41:12.123456700Z'/></System><EventData></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>6006</EventID><TimeCreated SystemTime='2026-12-25T15:02:00.000000000Z'/></System></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>1074</EventID><TimeCreated SystemTime='2026-12-25T15:01:50.000000000Z'/></System><EventData><Data>C:\Windows\System32\shutdown.exe (PC1)</Data><Data>PC1</Data><Data>No title for this reason could be found</Data><Data>0x800000ff</Data><Data>power off</Data><Data></Data><Data>LEVENT\ayse</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-26T05:42:00.000000000Z'/></System><EventData><Data Name='TargetUserName'>ayse</Data><Data Name='TargetDomainName'>LEVENT</Data><Data Name='TargetLogonId'>0x1a2b3c</Data><Data Name='LogonType'>2</Data><Data Name='IpAddress'>-</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-26T05:43:00.000000000Z'/></System><EventData><Data Name='TargetUserName'>DWM-1</Data><Data Name='TargetDomainName'>Window Manager</Data><Data Name='TargetLogonId'>0x9</Data><Data Name='LogonType'>2</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-26T05:44:00.000000000Z'/></System><EventData><Data Name='TargetUserName'>mehmet</Data><Data Name='TargetDomainName'>LEVENT</Data><Data Name='TargetLogonId'>0x77</Data><Data Name='LogonType'>3</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-26T05:45:00.000000000Z'/></System><EventData><Data Name='TargetUserName'>uzak</Data><Data Name='TargetDomainName'>LEVENT</Data><Data Name='TargetLogonId'>0x88</Data><Data Name='LogonType'>10</Data><Data Name='IpAddress'>10.1.2.3</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4647</EventID><TimeCreated SystemTime='2026-12-26T14:59:00.000000000Z'/></System><EventData><Data Name='TargetUserName'>ayse</Data><Data Name='TargetDomainName'>LEVENT</Data><Data Name='TargetLogonId'>0x1a2b3c</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>41</EventID><TimeCreated SystemTime='2026-12-24T06:00:00.000000000Z'/></System></Event>`

func TestParseSessXML(t *testing.T) {
	ev, err := parseSessXML(strings.NewReader(sampleXML))
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range ev {
		kinds = append(kinds, e.K)
	}
	// DWM-1 ve LogonType 3 elenir
	want := "boot,shutdown,reason,logon,logon,logoff,crash"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("türler %v, beklenen %s", kinds, want)
	}
	if ev[0].T != "2026-12-26T05:41:12Z" {
		t.Fatalf("zaman %q", ev[0].T)
	}
	if ev[2].X == "" || !strings.Contains(ev[2].X, "power off") {
		t.Fatalf("neden %q", ev[2].X)
	}
	if ev[3].U != `LEVENT\ayse` || ev[3].ID != "0x1a2b3c" || ev[3].LT != 2 {
		t.Fatalf("logon %+v", ev[3])
	}
	if ev[4].IP != "10.1.2.3" || ev[4].LT != 10 {
		t.Fatalf("rdp %+v", ev[4])
	}
	if ev[5].U != `LEVENT\ayse` || ev[5].ID != "0x1a2b3c" {
		t.Fatalf("logoff %+v", ev[5])
	}
}

func TestCheckNewExe(t *testing.T) {
	good := append([]byte("MZ"), make([]byte, 2<<20)...)
	h := sha256.Sum256(good)
	sum := hex.EncodeToString(h[:])
	if err := checkNewExe(good, sum); err != nil {
		t.Fatal(err)
	}
	if checkNewExe(good, strings.Repeat("0", 64)) == nil {
		t.Fatal("yanlış özet kabul edildi")
	}
	if checkNewExe(append([]byte("PK"), make([]byte, 2<<20)...), sum) == nil {
		t.Fatal("MZ olmayan dosya kabul edildi")
	}
	if checkNewExe([]byte("MZ"), sum) == nil {
		t.Fatal("küçük dosya kabul edildi")
	}
}

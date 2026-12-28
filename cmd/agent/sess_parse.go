package main

import (
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"agenv/internal/proto"
)

type xData struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

type xEvent struct {
	System struct {
		EventID     int `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []xData `xml:"Data"`
	} `xml:"EventData"`
}

func (e *xEvent) get(name string) string {
	for _, d := range e.EventData.Data {
		if d.Name == name {
			return strings.TrimSpace(d.Value)
		}
	}
	return ""
}

func (e *xEvent) pos(i int) string {
	if i < len(e.EventData.Data) {
		return strings.TrimSpace(e.EventData.Data[i].Value)
	}
	return ""
}

// parseSessXML: wevtutil /f:xml çıktısını (kök öğesiz, art arda <Event>) olaylara çevirir.
func parseSessXML(r io.Reader) ([]proto.SessEvent, error) {
	dec := xml.NewDecoder(r)
	var out []proto.SessEvent
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Event" {
			continue
		}
		var e xEvent
		if err := dec.DecodeElement(&e, &se); err != nil {
			return out, err
		}
		if ev, ok := convSess(&e); ok {
			out = append(out, ev)
		}
	}
}

func skipUser(name string) bool {
	n := strings.ToUpper(name)
	return n == "" || n == "-" || strings.HasSuffix(n, "$") || strings.HasPrefix(n, "DWM-") || strings.HasPrefix(n, "UMFD-") ||
		n == "SYSTEM" || n == "ANONYMOUS LOGON" || n == "LOCAL SERVICE" || n == "NETWORK SERVICE"
}

func convSess(e *xEvent) (proto.SessEvent, bool) {
	t := e.System.TimeCreated.SystemTime
	if tt, err := time.Parse(time.RFC3339Nano, t); err == nil {
		t = tt.UTC().Format(time.RFC3339)
	} else {
		return proto.SessEvent{}, false
	}
	ev := proto.SessEvent{T: t}
	switch e.System.EventID {
	case 6005:
		ev.K = "boot"
	case 6006:
		ev.K = "shutdown"
	case 6008, 41:
		ev.K = "crash"
		ev.X = strconv.Itoa(e.System.EventID)
	case 1074:
		// konumsal: 0 süreç, 1 bilgisayar, 2 neden, 3 neden kodu, 4 işlem (restart / power off), 5 açıklama, 6 kullanıcı
		ev.K = "reason"
		ev.X = strings.TrimSpace(e.pos(4) + " · " + e.pos(0) + " · " + e.pos(6))
		ev.U = e.pos(6)
	case 4624, 4634:
		lt, _ := strconv.Atoi(e.get("LogonType"))
		if lt != 2 && lt != 10 && lt != 11 {
			return ev, false
		}
		user := e.get("TargetUserName")
		if skipUser(user) {
			return ev, false
		}
		if d := e.get("TargetDomainName"); d != "" && d != "-" {
			user = d + `\` + user
		}
		ev.U, ev.ID, ev.LT = user, e.get("TargetLogonId"), lt
		if e.System.EventID == 4624 {
			ev.K = "logon"
			if ip := e.get("IpAddress"); lt == 10 && ip != "" && ip != "-" {
				ev.IP = ip
			}
		} else {
			ev.K = "logoff"
		}
	case 4647:
		user := e.get("TargetUserName")
		if skipUser(user) {
			return ev, false
		}
		if d := e.get("TargetDomainName"); d != "" && d != "-" {
			user = d + `\` + user
		}
		ev.K, ev.U, ev.ID = "logoff", user, e.get("TargetLogonId")
	default:
		return ev, false
	}
	return ev, true
}

const lt3 = "(Data[@Name='LogonType']='2' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11')"

// sessQueries: wevtutil sorguları. Önce dar (olay kimliği + logon türü), olmazsa yalnızca olay kimliği.
func sessQueries(since time.Time) (sys string, sec string, secWide string) {
	ts := since.UTC().Format("2006-01-02T15:04:05.000Z")
	tc := fmt.Sprintf("TimeCreated[@SystemTime>='%s']", ts)
	sys = fmt.Sprintf("*[System[(EventID=6005 or EventID=6006 or EventID=6008 or EventID=41 or EventID=1074) and %s]]", tc)
	sec = fmt.Sprintf("*[System[(EventID=4624 or EventID=4634) and %s] and EventData[%s]] or *[System[EventID=4647 and %s]]", tc, lt3, tc)
	secWide = fmt.Sprintf("*[System[(EventID=4624 or EventID=4634 or EventID=4647) and %s]]", tc)
	return
}

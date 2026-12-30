package main

import (
	"net/http"

	"agenv/internal/proto"
)

// secAgentOut: Yazılım Yönetimi > Güvenlik sekmesindeki bilgisayar bazlı satır.
// Birincil uç nokta güvenliği ürünü (Defender varsa o, yoksa Güvenlik Merkezi'ne kayıtlı ilk ürün,
// o da yoksa bilinen ilk hizmet) özetlenir; tüm ürünlerin dökümü hâlâ AD bilgisayarları panelindeki
// "Uç nokta güvenliği" sekmesinden görülebilir.
type secAgentOut struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Online    bool   `json:"online"`
	At        string `json:"at,omitempty"`
	AVName    string `json:"av_name,omitempty"`
	AVKind    string `json:"av_kind,omitempty"`
	AVVer     string `json:"av_ver,omitempty"`
	AVOn      bool   `json:"av_on"`
	AVRT      bool   `json:"av_rt"`
	AVUpd     int    `json:"av_upd"` // 1 güncel, 0 eski, -1 bilinmiyor
	AVProds   int    `json:"av_prods"`
	FwDomain  string `json:"fw_domain,omitempty"` // "true" | "false" | "" (bilinmiyor)
	FwPrivate string `json:"fw_private,omitempty"`
	FwPublic  string `json:"fw_public,omitempty"`
	FwAt      string `json:"fw_at,omitempty"`
	AVCmdStat string `json:"av_cmd_status,omitempty"` // son av_update komutunun durumu
	AVCmdAt   string `json:"av_cmd_at,omitempty"`
	AVCmdOut  string `json:"av_cmd_out,omitempty"`
	FwCmdStat string `json:"fw_cmd_status,omitempty"` // son fw_enable komutunun durumu
	FwCmdAt   string `json:"fw_cmd_at,omitempty"`
	FwCmdOut  string `json:"fw_cmd_out,omitempty"`
}

func primarySecProd(prods []proto.SecProd) *proto.SecProd {
	if len(prods) == 0 {
		return nil
	}
	for i := range prods {
		if prods[i].Kind == "defender" {
			return &prods[i]
		}
	}
	for i := range prods {
		if prods[i].Kind == "av" {
			return &prods[i]
		}
	}
	return &prods[0]
}

// securityList: GET /api/security — her bilgisayarın uç nokta güvenliği (antivirüs/EDR) ve
// Windows Güvenlik Duvarı profil durumu, ürün adı/sürümü ile online/offline bilgisiyle birlikte.
func (s *Server) securityList(w http.ResponseWriter, r *http.Request, _ *User) {
	ag := s.app.ag
	ag.mu.Lock()
	defer ag.mu.Unlock()
	lastAV := lastCmdByAgent(ag.Cmds, "av_update")
	lastFw := lastCmdByAgent(ag.Cmds, "fw_enable")
	out := []secAgentOut{}
	for id, rec := range ag.Agents {
		o := secAgentOut{ID: id, Host: rec.Inv.Hostname, Online: s.app.agentOnline(rec)}
		if rec.Sec != nil {
			o.At = rec.Sec.At
			o.AVProds = len(rec.Sec.Prods)
			if p := primarySecProd(rec.Sec.Prods); p != nil {
				o.AVName, o.AVKind, o.AVVer, o.AVOn, o.AVRT, o.AVUpd = p.Name, p.Kind, p.Ver, p.On, p.RT, p.Upd
			}
		}
		if rec.Hard != nil {
			o.FwAt = rec.Hard.At
			norm := func(k string) string {
				v, ok := rec.Hard.F[k]
				if !ok {
					return ""
				}
				if fTrue(v) {
					return "true"
				}
				return "false"
			}
			o.FwDomain, o.FwPrivate, o.FwPublic = norm("fw_domain"), norm("fw_private"), norm("fw_public")
		}
		if c, ok := lastAV[id]; ok {
			o.AVCmdStat, o.AVCmdAt, o.AVCmdOut = c.Status, c.Created, c.Output
		}
		if c, ok := lastFw[id]; ok {
			o.FwCmdStat, o.FwCmdAt, o.FwCmdOut = c.Status, c.Created, c.Output
		}
		out = append(out, o)
	}
	jsonOut(w, 200, out)
}

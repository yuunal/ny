package main

import "time"

// seedDemoAssets: yalnızca -demo; örnek envanter, tutanak ve kurtarma kalemleri.
func seedDemoAssets(a *App) {
	st := a.as
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.Assets) > 0 {
		return
	}
	type row struct {
		loc, user, cat, typ, model, cpu, ram, status string
		unit                                         float64
		qty                                          int
	}
	rows := []row{
		{"İstanbul Ofis", "Ayşe Yılmaz", "Bilgisayar", "Laptop", "HP ProBook 450 G9", "i5", "16 GB", "Kullanımda", 780, 1},
		{"İstanbul Ofis", "Mehmet Kaya", "Bilgisayar", "Desktop", "Dell OptiPlex 7090", "i7", "16 GB", "Kullanımda", 850, 1},
		{"Antalya Fabrika", "Zeynep Demir", "Bilgisayar", "AIO", "Lenovo ThinkCentre M70a", "i5", "8 GB", "Kullanımda", 700, 1},
		{"Antalya Fabrika", "", "Bilgisayar", "Laptop", "Lenovo ThinkPad E14", "i5", "16 GB", "Stokta", 820, 1},
		{"Antalya Fabrika", "Can Öztürk", "Printer", "Printer", "HP LaserJet Pro M404", "", "", "Kullanımda", 300, 1},
		{"Sistem odası", "", "Network", "Firewall", "Palo Alto PA-540", "", "", "Kullanımda", 9000, 1},
		{"Sistem odası", "", "Network", "Switch", "Aruba 2930F 48G", "", "", "Kullanımda", 2500, 2},
		{"Sistem odası", "", "Network", "Server", "Dell PowerEdge R650", "", "128 GB", "Kullanımda", 11000, 1},
		{"Sistem odası", "", "Ups", "UPS", "Eaton 9SX 6000", "", "", "Kullanımda", 4200, 1},
		{"İstanbul Ofis", "Elif Aksoy", "Telefon", "IP Phone Sabit", "Yealink T54W", "", "", "Kullanımda", 120, 1},
		{"İstanbul Ofis", "", "Monitör", "Monitör", "Dell P2422H", "", "", "Arızalı", 180, 3},
		{"Depo", "", "Diğer", "El Terminali", "Zebra TC21", "", "", "Kullanımda", 650, 4},
	}
	for _, r := range rows {
		x := st.newAsset("demo", "demo")
		x.Loc, x.User, x.Cat, x.Type, x.Model, x.CPU, x.RAM, x.Status, x.Unit, x.Qty = r.loc, r.user, r.cat, r.typ, r.model, r.cpu, r.ram, r.status, r.unit, r.qty
		if r.user != "" {
			x.Assigns = []Assign{{User: r.user, From: time.Now().AddDate(0, -3, 0).Format("2006-01-02"), By: "demo"}}
		}
		st.Assets[x.ID] = x
	}
	old := st.newAsset("demo", "demo")
	old.Loc, old.Cat, old.Type, old.Model, old.Qty, old.Unit = "Depo", "Bilgisayar", "Desktop", "HP Compaq 6200", 1, 400
	old.State, old.Status = "hurda", "Arızalı"
	old.Scrap = &Scrap{Date: time.Now().AddDate(0, -1, 0).Format("2006-01-02"), Reason: "Arızalı / tamir edilemez", Note: "Anakart arızalı", By: "demo"}
	st.Assets[old.ID] = old
	arc := st.newAsset("demo", "demo")
	arc.Loc, arc.Cat, arc.Type, arc.Model, arc.Qty, arc.Unit, arc.User = "Eski ofis", "Telefon", "Cep Telefonu", "Samsung A52", 1, 250, "Ayrılan Personel"
	arc.State, arc.ArchAt, arc.ArchWhy = "arsiv", nowISO(), "Devredildi"
	st.Assets[arc.ID] = arc
	st.Salv = append(st.Salv,
		&SItem{ID: randHex(4), Pri: 1, Loc: "Sistem odası", Cat: "Network", Type: "Server", Model: "Dell PowerEdge R650", Qty: 1, Note: "Yedek diskleri ile birlikte", Updated: nowISO()},
		&SItem{ID: randHex(4), Pri: 1, Loc: "Sistem odası", Cat: "Network", Type: "Firewall", Model: "Palo Alto PA-540", Qty: 1, Updated: nowISO()},
		&SItem{ID: randHex(4), Pri: 3, Loc: "İstanbul Ofis", Cat: "Bilgisayar", Type: "Laptop", Model: "Yönetim dizüstüleri", Qty: 5, Updated: nowISO()})
	st.save()
}

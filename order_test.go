package main

import (
	"fmt"
	"reflect"
	"testing"
)

func TestAlertOrderStable(t *testing.T) {
	a := &App{al: NewAlertStore(t.TempDir())}
	for i := 0; i < 60; i++ {
		k := fmt.Sprintf("k%02d", i)
		lvl := []string{"yüksek", "orta", "bilgi"}[i%3]
		a.al.Alerts[k] = &Alert{Key: k, Level: lvl, Status: "open", First: "2026-12-26T10:00:00", Last: "2026-12-26T20:00:00"}
	}
	keys := func() []string {
		var out []string
		for _, x := range a.alertSummary(60)["items"].([]*Alert) {
			out = append(out, x.Key)
		}
		return out
	}
	first := keys()
	for i := 0; i < 50; i++ {
		if !reflect.DeepEqual(first, keys()) {
			t.Fatal("uyarı sırası değişiyor")
		}
	}
}

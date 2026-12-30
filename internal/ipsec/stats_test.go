package ipsec

import (
	"strconv"
	"testing"

	"github.com/strongswan/govici/vici"
)

func TestSessionStatsAcrossRekey(t *testing.T) {
	b, err := New(options())
	if err != nil {
		t.Fatal(err)
	}
	s := &connection{backend: b, name: "test"}
	read := func(samples map[string]int, want uint64) {
		t.Helper()
		m := state(s.name)
		sa := m.Get(s.name).(*vici.Message)
		children := vici.NewMessage()
		for key, n := range samples {
			child := state(s.name).Get(s.name).(*vici.Message).Get("child-sas").(*vici.Message).Get("child-1").(*vici.Message)
			for field, value := range map[string]int{"bytes-in": 10 * n, "bytes-out": 20 * n, "packets-in": n, "packets-out": 2 * n} {
				if err := child.Set(field, strconv.Itoa(value)); err != nil {
					t.Fatal(err)
				}
			}
			if err := children.Set(key, child); err != nil {
				t.Fatal(err)
			}
		}
		if err := sa.Set("child-sas", children); err != nil {
			t.Fatal(err)
		}
		if _, err := s.readState([]*vici.Message{m}); err != nil {
			t.Fatal(err)
		}
		got := s.Stats()
		if got.RXBytes != want*10 || got.TXBytes != want*20 || got.RXPackets != want || got.TXPackets != want*2 || got.SampledAt.IsZero() {
			t.Fatalf("samples %v: got %+v, want %d received packets", samples, got, want)
		}
	}
	if _, err = s.readState([]*vici.Message{state(s.name)}); err != nil || !s.Stats().SampledAt.IsZero() {
		t.Fatal("missing counters must not fail the session or fabricate traffic")
	}
	read(map[string]int{"old": 10}, 10)
	read(map[string]int{"old": 12, "new": 3}, 15)
	read(map[string]int{"old": -1, "new": 5}, 15)
	read(map[string]int{"old": 13, "new": 6}, 19)
	read(map[string]int{"new": 7}, 20)
	read(map[string]int{"new": 0}, 20)
	read(map[string]int{"new": 9}, 22)
}

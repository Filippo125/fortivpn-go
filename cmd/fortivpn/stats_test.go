package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"strings"
	"testing"
	"time"

	"github.com/Filippo125/fortivpn-go/internal/session"
)

func TestStatusLine(t *testing.T) {
	start := time.Now()
	line := statusLine{start: start}
	if got := line.render(start, session.Stats{}, 80, false); !strings.Contains(got, "Waiting") {
		t.Fatal(got)
	}
	first := session.Stats{SampledAt: start, RXBytes: 1024}
	line.render(start, first, 80, false)
	now := start.Add(2 * time.Second)
	next := session.Stats{SampledAt: now, RXBytes: 5120, TXBytes: 1024, RXPackets: 5, TXPackets: 1}
	want := "UP 00:00:02 | RX 5.0 KiB  2.0 KiB/s | TX 1.0 KiB  512 B/s"
	if got := line.render(now, next, 80, false); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if got := line.render(now, next, 120, false); got != want+" | Packets 5 in / 1 out" {
		t.Fatal(got)
	}
	if got := line.render(now, next, 42, false); got != "UP 00:00:02 | RX 5.0 KiB | TX 1.0 KiB" {
		t.Fatal(got)
	}
	if got := line.render(now.Add(4*time.Second), next, 80, false); !strings.Contains(got, "Waiting") {
		t.Fatal(got)
	}
	if got := line.render(start.Add(25*time.Hour), next, 80, true); !strings.HasPrefix(got, "Session 25:00:00 | RX 5.0 KiB (5 packets)") {
		t.Fatal(got)
	}
}

type statsSession struct {
	session.Session
	err error
}

func (s statsSession) Stats() session.Stats {
	return session.Stats{SampledAt: time.Now(), RXBytes: 42, TXBytes: 21}
}
func (s statsSession) Run(context.Context) error { return s.err }

func TestStatsRedirected(t *testing.T) {
	for _, tc := range []struct {
		arg   string
		lines int
	}{{"", 1}, {"--stats", 2}, {"--stats=false", 0}} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		enabled := fs.Bool("stats", true, "")
		if err := fs.Parse(strings.Fields(tc.arg)); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		stop := errors.New("tunnel stopped")
		if err := runWithStats(t.Context(), statsSession{err: stop}, &out, fs, *enabled); !errors.Is(err, stop) {
			t.Fatalf("lost connection error: %v", err)
		}
		got := out.String()
		if strings.Count(got, "\n") != tc.lines || strings.ContainsAny(got, "\r\x1b") || tc.lines > 0 && !strings.Contains(got, "Session 00:00:") {
			t.Fatalf("%q: %q", tc.arg, got)
		}
	}
}

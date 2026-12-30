package ipsec

import (
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Filippo125/fortivpn-go/internal/session"
	"github.com/strongswan/govici/vici"
)

// Only the VICI monitor updates previous. Readers see immutable snapshots.
type trafficTracker struct {
	previous map[string]session.Stats
	latest   atomic.Pointer[session.Stats]
}

func (s *connection) Stats() session.Stats {
	if latest := s.traffic.latest.Load(); latest != nil {
		return *latest
	}
	return session.Stats{}
}

func childStats(child *vici.Message) (session.Stats, bool) {
	rx, errRX := strconv.ParseUint(text(child, "bytes-in"), 10, 64)
	tx, errTX := strconv.ParseUint(text(child, "bytes-out"), 10, 64)
	rin, errIn := strconv.ParseUint(text(child, "packets-in"), 10, 64)
	tout, errOut := strconv.ParseUint(text(child, "packets-out"), 10, 64)
	if errRX != nil || errTX != nil || errIn != nil || errOut != nil {
		return session.Stats{}, false
	}
	return session.Stats{RXBytes: rx, TXBytes: tx, RXPackets: rin, TXPackets: tout}, true
}

// VICI keys include the CHILD_SA unique ID. During rekey old and new SAs
// overlap. Keep the retired totals and add each active SA's increments once.
func (t *trafficTracker) observe(samples map[string]session.Stats) {
	if len(samples) == 0 {
		return
	}
	var total session.Stats
	if last := t.latest.Load(); last != nil {
		total = *last
	}
	for key, cur := range samples {
		prev := t.previous[key]
		// A temporary query failure may return zero for an installed SA.
		cur.RXBytes = max(cur.RXBytes, prev.RXBytes)
		cur.TXBytes = max(cur.TXBytes, prev.TXBytes)
		cur.RXPackets = max(cur.RXPackets, prev.RXPackets)
		cur.TXPackets = max(cur.TXPackets, prev.TXPackets)
		total.RXBytes += cur.RXBytes - prev.RXBytes
		total.TXBytes += cur.TXBytes - prev.TXBytes
		total.RXPackets += cur.RXPackets - prev.RXPackets
		total.TXPackets += cur.TXPackets - prev.TXPackets
		samples[key] = cur
	}
	t.previous = samples
	total.SampledAt = time.Now()
	t.latest.Store(&total)
}

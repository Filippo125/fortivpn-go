package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Filippo125/fortivpn-go/internal/session"
	"golang.org/x/term"
)

const statsHelp = "  --stats[=BOOL]       Live traffic and duration (terminal by default, false to disable)\n"

type statusLine struct {
	start          time.Time
	last           session.Stats
	rxRate, txRate string
}

func trafficSize(n float64) string {
	units := [...]string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}
	i := 0
	for n >= 1024 && i < len(units)-1 {
		n /= 1024
		i++
	}
	if i == 0 || n >= 100 {
		return fmt.Sprintf("%.0f %s", n, units[i])
	}
	return fmt.Sprintf("%.1f %s", n, units[i])
}

func elapsed(d time.Duration) string {
	seconds := int64(d / time.Second)
	return fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60)
}

func (l *statusLine) render(now time.Time, stats session.Stats, width int, final bool) string {
	duration := elapsed(now.Sub(l.start))
	if final {
		if stats.SampledAt.IsZero() {
			return "Session " + duration + " | Traffic unavailable"
		}
		return fmt.Sprintf("Session %s | RX %s (%d packets) | TX %s (%d packets)", duration,
			trafficSize(float64(stats.RXBytes)), stats.RXPackets, trafficSize(float64(stats.TXBytes)), stats.TXPackets)
	}
	if stats.SampledAt.IsZero() || now.Sub(stats.SampledAt) > 3*time.Second {
		return "UP " + duration + " | Waiting for traffic counters"
	}
	// VICI samples independently of the display timer. Reusing the last rate
	// between polls avoids alternating artificial zeroes and spikes.
	if stats.SampledAt.After(l.last.SampledAt) {
		l.rxRate, l.txRate = "--", "--"
		if !l.last.SampledAt.IsZero() && stats.RXBytes >= l.last.RXBytes && stats.TXBytes >= l.last.TXBytes {
			seconds := stats.SampledAt.Sub(l.last.SampledAt).Seconds()
			l.rxRate = trafficSize(float64(stats.RXBytes-l.last.RXBytes)/seconds) + "/s"
			l.txRate = trafficSize(float64(stats.TXBytes-l.last.TXBytes)/seconds) + "/s"
		}
		l.last = stats
	}
	rx, tx := trafficSize(float64(stats.RXBytes)), trafficSize(float64(stats.TXBytes))
	line := fmt.Sprintf("UP %s | RX %s  %s | TX %s  %s", duration, rx, l.rxRate, tx, l.txRate)
	packets := fmt.Sprintf(" | Packets %d in / %d out", stats.RXPackets, stats.TXPackets)
	if width >= 100 && len(line)+len(packets) < width {
		return line + packets
	}
	if len(line) < width {
		return line
	}
	return fmt.Sprintf("UP %s | RX %s | TX %s", duration, rx, tx)
}

// runWithStats keeps the display timer independent of the transport, including
// the existing IPsec liveness poll. Only the CLI writes to the terminal.
func runWithStats(ctx context.Context, active session.Session, out io.Writer, fs *flag.FlagSet, enabled bool) error {
	if !enabled {
		return active.Run(ctx)
	}
	file, ok := out.(*os.File)
	tty := ok && term.IsTerminal(int(file.Fd()))
	line := statusLine{start: time.Now()}
	if !tty && !flagWasSet(fs, "stats") {
		err := active.Run(ctx)
		fmt.Fprintln(out, line.render(time.Now(), active.Stats(), 0, true))
		return err
	}
	printLine := func(final bool) {
		width := 120
		if tty {
			if w, _, err := term.GetSize(int(file.Fd())); err == nil && w > 1 {
				width = w
			}
		}
		status := line.render(time.Now(), active.Stats(), width, final)
		if tty {
			if !final {
				fmt.Fprintf(out, "\r\033[K%s", status[:min(len(status), width-1)])
				return
			}
			fmt.Fprint(out, "\r\033[K")
		}
		fmt.Fprintln(out, status)
	}
	printLine(false)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	done := make(chan error, 1)
	go func() { done <- active.Run(ctx) }()
	for {
		select {
		case err := <-done:
			printLine(true)
			return err
		case <-ticker.C:
			if ctx.Err() == nil {
				printLine(false)
			}
		}
	}
}

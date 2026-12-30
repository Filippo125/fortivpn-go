// Package ipsec implements an experimental IKEv2 PSK/EAP backend using a
// dedicated strongSwan daemon. Charon owns the data plane, addresses and routes.
// The daemon must disable DNS-writing plugins (resolve/osx-attr) and updown.
package ipsec

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Filippo125/fortivpn-go/internal/ipsec/lifetime"
	"github.com/Filippo125/fortivpn-go/internal/ipsec/tcptransport"
	"github.com/Filippo125/fortivpn-go/internal/ipsecproposal"
	"github.com/Filippo125/fortivpn-go/internal/network"
	"github.com/Filippo125/fortivpn-go/internal/session"
	"github.com/strongswan/govici/vici"
)

type Secret string

func (Secret) String() string   { return "<redacted>" }
func (Secret) GoString() string { return "<redacted>" }

type Options struct {
	ConfigureDNS session.ConfigureDNS
	IKEProposals []string
	ESPProposals []string
	IKELifetime  int // seconds, zero retains the legacy IKE rekey schedule
	ESPLifetime  int // seconds, zero retains the legacy CHILD_SA schedule
	Transport    string
	TCPPort      uint16
	SocketPath   string
	Gateway      netip.Addr
	RemoteID     string
	Username     string
	SAMLUID      Secret // per-login EAP identity, empty for password authentication
	Password     Secret
	PSK          Secret
	IPMode       network.IPMode
}

func (o Options) eapIdentity() string {
	if o.SAMLUID != "" {
		return string(o.SAMLUID)
	}
	return o.Username
}

// Validate restricts this prototype to the verified profile. The backend
// proposes broad traffic selectors and uses the selectors negotiated by the
// gateway as routes, including default selectors for full-tunnel profiles.
func (o Options) Validate() error {
	if o.SAMLUID != "" {
		if _, err := hex.DecodeString(string(o.SAMLUID)); len(o.SAMLUID) != 32 || err != nil {
			return errors.New("invalid IPsec SAML session UID")
		}
	}
	for name, seconds := range map[string]int{"IKE": o.IKELifetime, "ESP": o.ESPLifetime} {
		if seconds != 0 {
			if err := lifetime.Validate(seconds); err != nil {
				return fmt.Errorf("IPsec %s lifetime %w", name, err)
			}
		}
	}
	for name, proposals := range map[string][]string{"IKE": o.IKEProposals, "ESP": o.ESPProposals} {
		if err := ipsecproposal.Validate(proposals); err != nil {
			return fmt.Errorf("IPsec %s proposals: %w", name, err)
		}
	}
	if o.Transport != "" && o.Transport != "udp" && o.Transport != "tcp" {
		return errors.New("IPsec transport must be udp or tcp")
	}
	if o.Transport != "tcp" && o.TCPPort != 0 {
		return errors.New("TCP port requires TCP transport")
	}
	if !o.Gateway.IsValid() || !o.Gateway.Is4() || o.Gateway.IsUnspecified() || o.Gateway.IsMulticast() {
		return errors.New("IPsec requires an IPv4 gateway address")
	}
	if o.SocketPath != "" && !filepath.IsAbs(o.SocketPath) {
		return errors.New("VICI socket path must be absolute")
	}
	for name, value := range map[string]string{"remote identity": o.RemoteID, "username": o.Username, "password": string(o.Password), "PSK": string(o.PSK)} {
		if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("IPsec %s is missing or invalid", name)
		}
	}
	// %any and wildcard identities would disable the intended peer identity check.
	if strings.ContainsAny(o.RemoteID, "%*") {
		return errors.New("IPsec remote identity must be explicit")
	}
	if o.IPMode != network.IPModeIPv4 && o.IPMode != network.IPModeDualStack {
		return errors.New("IPsec prototype supports ip-mode ipv4 or dual")
	}
	return nil
}

type control interface {
	call(context.Context, string, map[string]any) (*vici.Message, error)
	list(context.Context, string) ([]*vici.Message, error)
}

type socketControl struct{ path string }

func (c socketControl) dial(ctx context.Context) (*vici.Session, error) {
	return vici.NewSession(vici.WithSocketPath(c.path), vici.WithDialContext(func(_ context.Context, n, a string) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, n, a) }))
}
func (c socketControl) call(ctx context.Context, cmd string, args map[string]any) (*vici.Message, error) {
	m, err := vici.MarshalMessage(args)
	if err != nil {
		return nil, err
	}
	s, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	if cmd == "initiate" {
		return nil, initiationResult(s.CallStreaming(ctx, cmd, "control-log", m))
	}
	return s.Call(ctx, cmd, m)
}
func (c socketControl) list(ctx context.Context, name string) ([]*vici.Message, error) {
	s, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	m, _ := vici.MarshalMessage(map[string]any{"ike": name})
	var out []*vici.Message
	for event, err := range s.CallStreaming(ctx, "list-sas", "list-sa", m) {
		if err != nil {
			return nil, err
		}
		out = append(out, event)
	}
	return out, nil
}

type Backend struct {
	options Options
	control control
	relay   *tcptransport.Relay
}

var _ session.Backend = (*Backend)(nil)

func New(o Options) (*Backend, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	if o.Transport == "" {
		o.Transport = "udp"
	}
	if o.Transport == "tcp" && o.TCPPort == 0 {
		o.TCPPort = 4500
	}
	if o.SocketPath == "" {
		o.SocketPath = "/var/run/charon.vici"
	}
	return &Backend{options: o, control: socketControl{path: o.SocketPath}}, nil
}

func (b *Backend) Connect(ctx context.Context) (_ session.Session, err error) {
	if err := b.preflight(ctx); err != nil {
		return nil, b.safe(err)
	}
	if b.options.Transport == "tcp" {
		relay, e := tcptransport.Dial(ctx, netip.AddrPortFrom(b.options.Gateway, b.options.TCPPort), 4500)
		if e != nil {
			return nil, e
		}
		copyBackend := *b
		copyBackend.relay = relay
		b = &copyBackend
		defer func() {
			if err != nil {
				relay.Close()
			}
		}()
	}
	var token [12]byte
	if _, err = rand.Read(token[:]); err != nil {
		return nil, err
	}
	name := "fortivpn-" + hex.EncodeToString(token[:])
	s := &connection{backend: b, name: name, done: make(chan struct{})}
	defer func() {
		if err != nil {
			err = errors.Join(b.safe(err), s.Close())
		}
	}()
	// Record attempted writes as well, so uncertain command outcomes are cleaned.
	for _, key := range []struct{ suffix, kind, owner, data string }{
		{"-ike", "IKE", b.options.RemoteID, string(b.options.PSK)},
		{"-eap", "EAP", b.options.eapIdentity(), string(b.options.Password)},
	} {
		id := name + key.suffix
		s.keys = append(s.keys, id)
		if _, err = b.control.call(ctx, "load-shared", map[string]any{"id": id, "type": key.kind, "owners": []string{key.owner}, "data": key.data}); err != nil {
			return nil, fmt.Errorf("load IPsec credential: %w", err)
		}
	}
	s.loaded = true
	if _, err = b.control.call(ctx, "load-conn", b.config(name)); err != nil {
		return nil, fmt.Errorf("load IPsec connection: %w", err)
	}
	for i := range b.childSelectors() {
		s.initiated = true
		if _, err = b.control.call(ctx, "initiate", map[string]any{
			"ike": name, "child": childName(name, i), "timeout": "30000", "loglevel": "1",
		}); err != nil {
			return nil, fmt.Errorf("negotiate IPsec child %d: %w", i, err)
		}
	}
	var messages []*vici.Message
	messages, err = b.control.list(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("read negotiated IPsec state: %w", err)
	}
	s.info, err = s.readState(messages)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if b.options.ConfigureDNS != nil {
		s.restoreDNS, err = b.options.ConfigureDNS(s.info.Config)
		if err != nil {
			return nil, err
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// CheckDaemon verifies VICI before interactive authentication. Connect checks
// again before loading credentials because the daemon may have changed.
func CheckDaemon(ctx context.Context, socket, transport string) error {
	if !filepath.IsAbs(socket) {
		return errors.New("VICI socket path must be absolute")
	}
	b := Backend{options: Options{Transport: transport}, control: socketControl{path: socket}}
	return b.preflight(ctx)
}

// preflight keeps the prototype on a dedicated daemon and rejects plugins
// that could change DNS or execute external network scripts during setup.
func (b *Backend) preflight(ctx context.Context) error {
	stats, err := b.control.call(ctx, "stats", nil)
	if err != nil {
		return fmt.Errorf("inspect strongSwan daemon: %w", err)
	}
	plugins := list(stats, "plugins")
	if len(plugins) == 0 {
		return errors.New("strongSwan did not report its loaded plugins")
	}
	found := map[string]bool{}
	for _, plugin := range plugins {
		found[plugin] = true
		switch plugin {
		case "resolve", "osx-attr", "updown":
			return fmt.Errorf("dedicated IPsec daemon must disable plugin %s", plugin)
		}
	}
	if b.options.Transport == "tcp" && (!found["kernel-libipsec"] || found["kernel-pfkey"]) {
		return errors.New("TCP requires dedicated strongSwan kernel-libipsec userspace ESP (kernel-pfkey disabled)")
	}
	if !found["eap-mschapv2"] || !found["eap-identity"] {
		return errors.New("strongSwan requires eap-mschapv2 and eap-identity plugins")
	}
	for _, pair := range [][2]string{{"get-conns", "conns"}, {"get-shared", "keys"}} {
		m, err := b.control.call(ctx, pair[0], nil)
		if err != nil {
			return fmt.Errorf("inspect dedicated IPsec daemon: %w", err)
		}
		if len(list(m, pair[1])) != 0 {
			return errors.New("IPsec prototype requires a dedicated daemon with no loaded connections or shared credentials")
		}
	}
	return nil
}

func childName(name string, i int) string { return fmt.Sprintf("%s-%d", name, i) }

func (b *Backend) childSelectors() []string {
	selectors := []string{"0.0.0.0/0"}
	if b.options.IPMode == network.IPModeDualStack {
		selectors = append(selectors, "::/0")
	}
	return selectors
}

func (b *Backend) config(name string) map[string]any {
	espRekey, espLife := 3000, 3600
	if seconds := b.options.ESPLifetime; seconds != 0 {
		espRekey, espLife = lifetime.Rekey(seconds), seconds
	}
	children := map[string]any{}
	for i, selector := range b.childSelectors() {
		children[childName(name, i)] = map[string]any{
			"local_ts": []string{"dynamic"}, "remote_ts": []string{selector},
			"esp_proposals": ipsecproposal.Effective(b.options.ESPProposals),
			"start_action":  "none", "dpd_action": "clear", "close_action": "none",
			"rekey_time": fmt.Sprintf("%ds", espRekey),
			"life_time":  fmt.Sprintf("%ds", espLife),
		}
	}
	vips := []string{"0.0.0.0"}
	if b.options.IPMode == network.IPModeDualStack {
		vips = append(vips, "::")
	}
	cfg := map[string]any{
		"version": "2", "remote_addrs": []string{b.options.Gateway.String()}, "proposals": ipsecproposal.Effective(b.options.IKEProposals), "vips": vips, "encap": "yes", "mobike": "no", "dpd_delay": "10s", "rekey_time": "14400s", "reauth_time": "0s",
		"local":  map[string]any{"auth": "eap-mschapv2", "id": b.options.Username, "eap_id": b.options.eapIdentity()},
		"remote": map[string]any{"auth": "psk", "id": b.options.RemoteID}, "children": children,
	}
	if seconds := b.options.IKELifetime; seconds != 0 {
		// Charon adds over_time to the actual IKE rekey time. Jitter
		// would shorten the requested hard lifetime as well.
		rekey := lifetime.Rekey(seconds)
		cfg["rekey_time"] = fmt.Sprintf("%ds", rekey)
		cfg["over_time"] = fmt.Sprintf("%ds", seconds-rekey)
		cfg["rand_time"] = "0s"
	}
	if b.relay != nil {
		cfg["remote_addrs"] = []string{"127.0.0.1"}
		cfg["local_addrs"] = []string{"127.0.0.1"}
		cfg["local_port"] = "4500"
		cfg["remote_port"] = fmt.Sprint(b.relay.LocalAddr().Port())
	}
	return map[string]any{name: cfg}
}

type connection struct {
	backend           *Backend
	name              string
	keys              []string
	loaded, initiated bool
	info              session.Info
	traffic           trafficTracker
	restoreDNS        func()
	once              sync.Once
	done              chan struct{}
	closeErr          error
}

func (s *connection) Info() session.Info { return s.info }
func (s *connection) Run(ctx context.Context) (err error) {
	defer func() { err = errors.Join(err, s.Close()) }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var transportDone <-chan struct{}
	if s.backend.relay != nil {
		transportDone = s.backend.relay.Done()
	}
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-transportDone:
			select {
			case <-s.done:
				return nil
			default:
			}
			if ctx.Err() != nil {
				return nil
			}
			if err := s.backend.relay.Err(); err != nil {
				return fmt.Errorf("IPsec TCP transport closed: %w", err)
			}
			return errors.New("IPsec TCP transport closed")
		case <-s.done:
			return nil
		case <-ticker.C:
			poll, cancel := context.WithTimeout(ctx, 3*time.Second)
			messages, e := s.backend.control.list(poll, s.name)
			cancel()
			if ctx.Err() != nil {
				return nil
			}
			// Socket deadlines can fire before the context timer publishes Err.
			// An elapsed caller deadline still means normal disconnection.
			if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
				return nil
			}
			select {
			case <-s.done:
				return nil
			default:
			}
			if e != nil {
				return s.backend.safe(fmt.Errorf("monitor IPsec: %w", e))
			}
			if _, e = s.readState(messages); e != nil {
				failures++
				if failures >= 3 {
					return fmt.Errorf("IPsec session lost: %w", e)
				}
			} else {
				failures = 0
			}
		}
	}
}
func (s *connection) Close() error {
	s.once.Do(func() {
		if s.backend.relay != nil {
			defer s.backend.relay.Close()
		}
		if s.restoreDNS != nil {
			s.restoreDNS()
		}
		close(s.done)
		// Cleanup has its own deadline, even if setup/Run was canceled. A fresh VICI
		// connection per command avoids reusing a stream interrupted mid-response.
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var errs []error
		if s.initiated {
			r, e := s.backend.control.call(ctx, "terminate", map[string]any{"ike": s.name, "force": "yes", "timeout": "5000"})
			// strongSwan reports no matches as a command failure after auth rejection.
			if e != nil && (r == nil || r.Get("matches") != "0") {
				errs = append(errs, fmt.Errorf("terminate IPsec: %w", e))
			}
		}
		if s.loaded {
			if _, e := s.backend.control.call(ctx, "unload-conn", map[string]any{"name": s.name}); e != nil {
				errs = append(errs, fmt.Errorf("unload IPsec connection: %w", e))
			}
		}
		for i := len(s.keys) - 1; i >= 0; i-- {
			if _, e := s.backend.control.call(ctx, "unload-shared", map[string]any{"id": s.keys[i]}); e != nil {
				errs = append(errs, fmt.Errorf("unload IPsec credential: %w", e))
			}
		}
		s.closeErr = s.backend.safe(errors.Join(errs...))
	})
	return s.closeErr
}

type redactedError struct {
	cause error
	text  string
}

func (e redactedError) Error() string { return e.text }
func (e redactedError) Unwrap() error { return e.cause }
func (b *Backend) safe(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	for _, v := range []string{string(b.options.Password), string(b.options.PSK), string(b.options.SAMLUID)} {
		if v != "" {
			text = strings.ReplaceAll(text, v, "<redacted>")
		}
	}
	return redactedError{cause: err, text: text}
}

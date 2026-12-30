package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	appconfig "github.com/Filippo125/fortivpn-go/internal/config"
	"github.com/Filippo125/fortivpn-go/internal/ipsec"
	"github.com/Filippo125/fortivpn-go/internal/ipsec/embedded"
	"github.com/Filippo125/fortivpn-go/internal/ipsec/lifetime"
	"github.com/Filippo125/fortivpn-go/internal/network"
)

const ipsecUsage = `Experimental IKEv2 PSK/EAP client.
Usage: fortivpn ipsec connect [gateway] --remote-id ID [options]
  --config PATH        JSON or YAML configuration file
  --instance SELECTOR  Instance in group/instance form
  --username USER      EAP username or optional SAML login hint (defaults to config)
  --password PASSWORD  EAP password (defaults to config; visible in process arguments)
  --password-stdin     Read the EAP password from standard input
  --psk PSK            Pre-shared key (defaults to config; visible in process arguments)
  --ike-lifetime SEC   Phase 1 (IKE) lifetime in seconds
  --esp-lifetime SEC   Phase 2 (ESP) lifetime in seconds
  --credentials FILE   Legacy mode-0600 IPsec credentials JSON
  --remote-id ID       Expected IKE identity, or %gateway for the gateway IPv4 address
  --transport MODE     udp or experimental tcp (default udp)
  --tcp-port PORT      Remote TCP port (default 4500 with TCP)
  --saml[=BOOL]        Authenticate with SAML through the browser
  --saml-port PORT     SAML HTTPS port (default TCP port with TCP, otherwise 1001)
  --saml-insecure      Skip SAML gateway certificate verification (testing only)
  --browser BROWSER    SAML browser (system browser in bundled macOS builds)
  --socket PATH        Use an existing dedicated strongSwan VICI socket
                       --socket= clears a configured path and restores automatic mode
  --ip-mode MODE       ipv4 or dual (default ipv4)
  --timeout DURATION   Setup deadline (default 30s, or 5m with SAML)
  --duration DURATION  Disconnect after this interval (default until Ctrl-C)
` + statsHelp + `The selected configuration supplies gateway, credentials and IPsec connection defaults.
With no socket, bundled macOS builds manage charon automatically (sudo required).
Other builds use /var/run/charon.vici.
Routes are obtained from the traffic selectors negotiated with the gateway.
The daemon owns routes and addresses. Disable resolve, osx-attr and updown plugins.
The SSL-VPN port, realm and insecure settings do not apply to IPsec.
`

type legacyRouteFlags []string

func (r *legacyRouteFlags) String() string         { return strings.Join(*r, ",") }
func (r *legacyRouteFlags) Set(value string) error { *r = append(*r, value); return nil }

func lifetimeFlag(fs *flag.FlagSet, name string, seconds int) *int {
	fs.Func(name, "", func(value string) error {
		n, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("expected an integer number of seconds")
		}
		if err := lifetime.Validate(n); err != nil {
			return err
		}
		seconds = n
		return nil
	})
	return &seconds
}

func runIPsec(args []string, out io.Writer) (err error) {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		io.WriteString(out, ipsecUsage)
		return nil
	}
	if len(args) == 0 || args[0] != "connect" {
		return errors.New(ipsecUsage)
	}
	connectArgs := args[1:]
	if len(connectArgs) == 1 && isHelpFlag(connectArgs[0]) {
		io.WriteString(out, ipsecUsage)
		return nil
	}
	fileConfig, configPath, err := loadConfig(connectArgs)
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("ipsec connect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("config", configPath, "")
	instance := fs.String("instance", "", "")
	credentials := fs.String("credentials", "", "")
	username := fs.String("username", fileConfig.Username, "")
	password := fs.String("password", fileConfig.Password, "")
	passwordStdin := fs.Bool("password-stdin", false, "")
	psk := fs.String("psk", fileConfig.PSK, "")
	ikeProposals := fs.String("ike-proposals", strings.Join(fileConfig.IKEProposals, ","), "")
	espProposals := fs.String("esp-proposals", strings.Join(fileConfig.ESPProposals, ","), "")
	ikeLifetime := lifetimeFlag(fs, "ike-lifetime", fileConfig.IKELifetime)
	espLifetime := lifetimeFlag(fs, "esp-lifetime", fileConfig.ESPLifetime)
	remoteID := fs.String("remote-id", fileConfig.RemoteID, "")
	socket := fs.String("socket", fileConfig.Socket, "")
	transport := fs.String("transport", defaultString(fileConfig.Transport, "udp"), "")
	tcpPort := fs.Uint("tcp-port", uint(fileConfig.TCPPort), "")
	saml := fs.Bool("saml", fileConfig.SAML, "")
	samlPort := fs.Uint("saml-port", uint(fileConfig.SAMLPort), "")
	samlInsecure := fs.Bool("saml-insecure", false, "")
	defaultBrowser := "chrome"
	if embedded.Available() {
		defaultBrowser = "default"
	}
	browser := fs.String("browser", defaultString(fileConfig.Browser, defaultBrowser), "")
	mode := fs.String("ip-mode", defaultString(fileConfig.IPMode, "ipv4"), "")
	timeout := fs.Duration("timeout", defaultDuration(fileConfig.Timeout, 30*time.Second), "")
	duration := fs.Duration("duration", 0, "")
	stats := fs.Bool("stats", true, "")
	var legacyRoutes legacyRouteFlags
	fs.Var(&legacyRoutes, "route", "")
	var gateway string
	if len(connectArgs) > 0 && !strings.HasPrefix(connectArgs[0], "-") {
		gateway = connectArgs[0]
		connectArgs = connectArgs[1:]
	}
	if err := fs.Parse(connectArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			io.WriteString(out, ipsecUsage)
			return nil
		}
		return err
	}
	if gateway == "" && fs.NArg() == 1 {
		gateway = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return errors.New(ipsecUsage)
	}
	if configPath == "" && *instance != "" {
		return errors.New("--instance requires --config")
	}
	if configPath != "" && *credentials != "" {
		return errors.New("choose either --config or --credentials")
	}
	if *timeout <= 0 || *duration < 0 {
		return errors.New("IPsec timeout must be positive and duration non-negative")
	}
	if *samlInsecure && !*saml {
		return errors.New("--saml-insecure requires --saml")
	}
	if *saml && !flagWasSet(fs, "timeout") && fileConfig.Timeout == 0 {
		*timeout = 5 * time.Minute
	}
	if *credentials != "" {
		if *saml {
			return errors.New("--credentials cannot be combined with IPsec SAML")
		}
		credentialsConfig, loadErr := appconfig.LoadIPsecCredentials(*credentials)
		if loadErr != nil {
			return loadErr
		}
		if gateway == "" {
			gateway = credentialsConfig.Gateway.String()
		}
		if !flagWasSet(fs, "username") {
			*username = credentialsConfig.Username
		}
		if !flagWasSet(fs, "password") {
			*password = string(credentialsConfig.Password)
		}
		if !flagWasSet(fs, "psk") {
			*psk = string(credentialsConfig.PSK)
		}
	}
	if gateway == "" {
		gateway = fileConfig.Gateway
	}
	if gateway == "" {
		return errors.New("IPsec requires a gateway argument or gateway in --config")
	}
	if *passwordStdin && !flagWasSet(fs, "password") {
		*password = ""
	}
	if !*saml && *username == "" {
		return errors.New("IPsec requires a username in --config or --username")
	}
	passwordValue, err := passwordForAuthentication(*saml, *username, *password, *passwordStdin, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}
	if *psk == "" {
		return errors.New("IPsec requires a PSK in --config or --psk")
	}
	ipMode, err := parseIPsecMode(*mode)
	if err != nil {
		return err
	}
	if *tcpPort > 65535 {
		return errors.New("invalid IPsec TCP port")
	}
	if *samlPort > 65535 {
		return errors.New("invalid IPsec SAML port")
	}
	transportValue := strings.ToLower(strings.TrimSpace(*transport))
	if transportValue != "udp" && transportValue != "tcp" {
		return errors.New("IPsec transport must be udp or tcp")
	}
	*transport = transportValue

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	setup, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	bundled := *socket == "" && embedded.Available()
	if bundled {
		fmt.Fprintln(out, "Starting embedded strongSwan...")
		daemon, startErr := embedded.Start(setup)
		if startErr != nil {
			return fmt.Errorf("start embedded strongSwan: %w", startErr)
		}
		// Registered before active.Close so the session can still use VICI
		// during teardown. The setup deadline does not own the daemon.
		defer func() { err = errors.Join(err, daemon.Close()) }()
		*socket = daemon.Socket
		go func() {
			select {
			case <-daemon.Done():
				stop()
			case <-ctx.Done():
			}
		}()
	} else if *socket == "" {
		*socket = "/var/run/charon.vici"
	}
	var samlUID ipsec.Secret
	if *saml {
		if err := ipsec.CheckDaemon(setup, *socket, *transport); err != nil {
			if !bundled && embedded.Available() && errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w (omit socket or pass --socket= to use embedded strongSwan)", err)
			}
			return err
		}
		port := ipsecSAMLPort(*transport, uint16(*tcpPort), uint16(*samlPort))
		authenticator := &ipsec.SAMLAuthenticator{
			Gateway:            gateway,
			Port:               port,
			LoginHint:          *username,
			InsecureSkipVerify: *samlInsecure,
			OpenURL:            samlBrowser(*browser, out),
			OnCallbackListener: samlCallbackListener(out),
		}
		credentials, authErr := authenticator.Authenticate(setup)
		if authErr != nil {
			return authErr
		}
		*username = credentials.Username
		samlUID = credentials.UID
		passwordValue = string(credentials.Token)
	}
	gatewayAddress, err := resolveIPsecGateway(setup, gateway)
	if err != nil {
		return err
	}
	opts := ipsec.Options{
		ConfigureDNS: fileConfig.DNS.Configure(out),
		IKEProposals: splitProposals(*ikeProposals),
		ESPProposals: splitProposals(*espProposals),
		IKELifetime:  *ikeLifetime,
		ESPLifetime:  *espLifetime,
		Gateway:      gatewayAddress,
		Username:     *username,
		SAMLUID:      samlUID,
		Password:     ipsec.Secret(passwordValue),
		PSK:          ipsec.Secret(*psk),
		Transport:    *transport,
		TCPPort:      uint16(*tcpPort),
		RemoteID:     ipsecRemoteID(*remoteID, gatewayAddress),
		SocketPath:   *socket,
		IPMode:       ipMode,
	}
	backend, err := ipsec.New(opts)
	if err != nil {
		return err
	}
	active, err := backend.Connect(setup)
	cancel()
	if err != nil {
		return err
	}
	defer active.Close()
	info := active.Info()
	fmt.Fprintf(out, "Gateway: %s\nProtocol: IKEv2 / strongSwan (experimental)\n", info.Gateway)
	if opts.Transport == "tcp" {
		port := opts.TCPPort
		if port == 0 {
			port = 4500
		}
		fmt.Fprintf(out, "Transport: TCP/%d (experimental, userspace ESP)\n", port)
	} else {
		fmt.Fprintln(out, "Transport: UDP / NAT-T")
	}
	printConfig(out, info.Config)
	fmt.Fprintln(out, "IPsec active. Charon owns addresses and negotiated routes.")
	runCtx := ctx
	if *duration > 0 {
		var done context.CancelFunc
		runCtx, done = context.WithTimeout(ctx, *duration)
		defer done()
	}
	return runWithStats(runCtx, active, out, fs, *stats)
}

// Expand only the explicit placeholder using the same address chosen for
// the tunnel. Keep the original hostname for HTTPS certificate validation.
func ipsecRemoteID(configured string, gateway netip.Addr) string {
	if configured == "%gateway" {
		return gateway.String()
	}
	return configured
}

func ipsecSAMLPort(transport string, tcpPort, samlPort uint16) uint16 {
	if samlPort != 0 {
		return samlPort
	}
	if transport == "tcp" {
		if tcpPort != 0 {
			return tcpPort
		}
		return 4500
	}
	return 1001
}

func parseIPsecMode(value string) (network.IPMode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto", "ipv4":
		return network.IPModeIPv4, nil
	case "dual", "dual-stack", "dualstack":
		return network.IPModeDualStack, nil
	default:
		return "", fmt.Errorf("IPsec ip-mode %q must be ipv4 or dual", value)
	}
}

func resolveIPsecGateway(ctx context.Context, value string) (netip.Addr, error) {
	if address, err := netip.ParseAddr(value); err == nil {
		return address, nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", value)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve IPsec gateway %q: %w", value, err)
	}
	for _, address := range addresses {
		if address.Is4() {
			return address, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("IPsec gateway %q has no IPv4 address", value)
}

func splitProposals(value string) []string {
	if value == "" {
		return []string{}
	}
	parts := strings.Split(value, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

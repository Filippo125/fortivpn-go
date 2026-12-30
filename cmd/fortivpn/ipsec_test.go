package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Filippo125/fortivpn-go/internal/ipsec/embedded"
	"github.com/Filippo125/fortivpn-go/internal/network"
)

func TestIPsecDoesNotAcceptSSLVPNOptions(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"ipsec", "connect", "--insecure"}, &out)
	if err == nil {
		t.Fatal("accepted SSL-VPN certificate bypass")
	}
}

func TestIPsecSAMLInsecureRequiresSAML(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"ipsec", "connect", "192.0.2.10", "--saml-insecure"}, &out)
	if err == nil || !strings.Contains(err.Error(), "requires --saml") {
		t.Fatalf("error = %v", err)
	}
}

func TestIPsecReadsCredentialsFromSelectedConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fortivpn.yaml")
	config := `
globals:
  username: global-user
  password: global-password
  psk: global-psk
  timeout: 1ms
groups:
  employees:
    username: alice
instances:
  - name: office
    group: employees
    gateway: 192.0.2.10
    saml: false
`
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run([]string{"ipsec", "connect", "--config", path, "--instance", "employees/office", "--remote-id", "192.0.2.10", "--route", "198.51.100.0/24", "--socket", filepath.Join(t.TempDir(), "missing.vici")}, &out)
	if err == nil {
		t.Fatal("connection unexpectedly succeeded")
	}
	for _, unexpected := range []string{"requires a gateway", "provide --saml", "requires a PSK", "missing or invalid", "Usage:"} {
		if strings.Contains(err.Error(), unexpected) {
			t.Fatalf("configuration was not applied: %v", err)
		}
	}
}

func TestIPsecAcceptsSAMLConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fortivpn.yaml")
	config := "globals:\n  username: alice@example.test\ninstances:\n  - name: office\n    gateway: 192.0.2.10\n    saml: true\n"
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run([]string{"ipsec", "connect", "--config", path}, &out)
	if err == nil || !strings.Contains(err.Error(), "requires a PSK") {
		t.Fatalf("error = %v", err)
	}
}

func TestIPsecLifetimeFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "instances:\n  - name: office\n    protocol: ipsec\n    gateway: 192.0.2.10\n    saml: true\n    ike_lifetime: 3600\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORTIVPN_CONFIG", path)
	for _, command := range [][]string{{"connect", "office"}, {"ipsec", "connect"}} {
		for _, tt := range []struct{ ike, esp, want string }{
			{"86400", "43200", "requires a PSK"},
			{"0", "43200", "ike-lifetime"},
			{"86400", "-1", "esp-lifetime"},
			{"invalid", "43200", "ike-lifetime"},
		} {
			args := append(command, "--ike-lifetime", tt.ike, "--esp-lifetime="+tt.esp)
			err := run(args, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("%v: got %v, want %q", args, err, tt.want)
			}
		}
	}
}

func TestIPsecChecksSocketBeforeSAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := `instances:
  - name: office
    gateway: 192.0.2.10
    protocol: ipsec
    remote_id: 192.0.2.10
    saml: true
    psk: test
    socket: /tmp/fortivpn-missing/charon.vici
`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	args := []string{"connect", "office", "--config", path}
	err := run(args, &out)
	if err == nil || !strings.Contains(err.Error(), "inspect strongSwan daemon") || out.Len() != 0 {
		t.Fatalf("external socket: %v, output: %q", err, out.String())
	}
	if embedded.Available() && os.Geteuid() != 0 {
		err = run(append(args, "--socket="), &out)
		if err == nil || !strings.Contains(err.Error(), "sudo") || strings.Contains(out.String(), "SAML") {
			t.Fatalf("automatic mode: %v, output: %q", err, out.String())
		}
	}
}

func TestIPsecSAMLPortDefaults(t *testing.T) {
	for _, test := range []struct {
		name      string
		transport string
		tcpPort   uint16
		samlPort  uint16
		want      uint16
	}{
		{name: "udp", transport: "udp", want: 1001},
		{name: "tcp", transport: "tcp", want: 4500},
		{name: "custom tcp", transport: "tcp", tcpPort: 20443, want: 20443},
		{name: "separate saml", transport: "tcp", tcpPort: 4500, samlPort: 1001, want: 1001},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ipsecSAMLPort(test.transport, test.tcpPort, test.samlPort); got != test.want {
				t.Fatalf("ipsecSAMLPort() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestParseIPsecModeMapsAutoToIPv4(t *testing.T) {
	mode, err := parseIPsecMode("auto")
	if err != nil || mode != network.IPModeIPv4 {
		t.Fatalf("parseIPsecMode(auto) = %q, %v", mode, err)
	}
	if _, err := parseIPsecMode("ipv6"); err == nil {
		t.Fatal("accepted unsupported IPv6-only IPsec mode")
	}
}

func TestResolveIPsecGatewayAcceptsLiteral(t *testing.T) {
	address, err := resolveIPsecGateway(context.Background(), "192.0.2.10")
	if err != nil || address.String() != "192.0.2.10" {
		t.Fatalf("resolveIPsecGateway() = %s, %v", address, err)
	}
}

func TestIPsecRemoteID(t *testing.T) {
	addr, err := resolveIPsecGateway(t.Context(), "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if id := ipsecRemoteID("%gateway", addr); id != "192.0.2.10" {
		t.Fatalf("unexpected gateway identity: %q", id)
	}
	for _, configured := range []string{"vpn.example.test", "192.0.2.1", "", "%any", "*"} {
		if id := ipsecRemoteID(configured, addr); id != configured {
			t.Errorf("unexpected replacement: %q -> %q", configured, id)
		}
	}
}

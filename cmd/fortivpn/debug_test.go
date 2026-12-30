package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestSubcommandHelp(t *testing.T) {
	for _, command := range []string{
		"debug", "debug sslvpn", "debug sslvpn inspect", "debug sslvpn probe",
		"debug tun", "debug tun create", "sslvpn", "sslvpn connect", "ipsec connect",
	} {
		t.Run(command, func(t *testing.T) {
			var out bytes.Buffer
			if err := run(append(strings.Fields(command), "--help"), &out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), "fortivpn "+command) {
				t.Fatalf("help for %q: %s", command, &out)
			}
		})
	}
}

func TestDebugAndSSLVPNConnectDispatch(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("FORTIVPN_CONFIG", "")
	for _, tc := range []struct {
		command string
		want    string
	}{
		{"debug sslvpn probe 127.0.0.1 --saml --debug --timeout 0s", "--timeout must be greater than zero"},
		{"debug tun create --ipv4 invalid", "invalid IPv4 prefix"},
		{"sslvpn connect 127.0.0.1 --saml --debug --timeout 0s", "--timeout must be greater than zero"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			err := run(strings.Fields(tc.command), io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRejectsRemovedAndUnknownCommands(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("FORTIVPN_CONFIG", "")
	for _, command := range []string{
		"inspect 127.0.0.1 --saml --timeout 0s",
		"tunnel probe 127.0.0.1 --saml --timeout 0s",
		"tunnel connect 127.0.0.1 --saml --timeout 0s",
		"tun create --ipv4 invalid",
		"debug ipsec inspect", "debug sslvpn connect", "debug tun probe",
	} {
		t.Run(command, func(t *testing.T) {
			err := run(strings.Fields(command), io.Discard)
			if err == nil {
				t.Fatal("expected unsupported command")
			}
			message := strings.ToLower(err.Error())
			if !strings.Contains(message, "usage:") && !strings.Contains(message, "unknown") {
				t.Fatalf("expected unsupported command, got %v", err)
			}
		})
	}
}

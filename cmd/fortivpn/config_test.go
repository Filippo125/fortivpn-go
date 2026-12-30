package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appconfig "github.com/Filippo125/fortivpn-go/internal/config"
)

func TestConfigAddInstanceWritesAllExplicitOptions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fortivpn.yaml")
	body := "groups:\n  company: {}\ninstances:\n  - name: existing\n    group: company\n    gateway: old.example.test\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := run([]string{
		"config", "add-instance",
		"--config", path,
		"--instance", "company/production",
		"--gateway", "vpn.example.test",
		"--protocol", "ipsec",
		"--port", "8443",
		"--realm", "employees",
		"--username", "alice",
		"--psk", "shared-key",
		"--remote-id", "gateway.example.test",
		"--transport", "tcp",
		"--tcp-port", "4500",
		"--saml-port", "20443",
		"--ike-proposals", "aes256-sha256-prfsha256-modp2048,aes128-sha256-modp2048",
		"--esp-proposals", "aes256-sha256-modp2048",
		"--ike-lifetime", "86400",
		"--esp-lifetime", "43200",
		"--socket", "/private/runtime/charon.vici",
		"--saml=false",
		"--ip-mode", "dual",
		"--browser", "default",
		"--timeout", "3m",
		"--insecure",
	}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "company/production") {
		t.Fatalf("output = %q", output.String())
	}
	cfg, err := appconfig.Load(path, "company/production")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IKELifetime != 86400 || cfg.ESPLifetime != 43200 {
		t.Fatalf("lifetimes = %d, %d", cfg.IKELifetime, cfg.ESPLifetime)
	}
	if len(cfg.IKEProposals) != 2 || cfg.IKEProposals[0] != "aes256-sha256-prfsha256-modp2048" || len(cfg.ESPProposals) != 1 || cfg.ESPProposals[0] != "aes256-sha256-modp2048" {
		t.Fatalf("proposals not persisted: %#v", cfg)
	}
	if cfg.Gateway != "vpn.example.test" || cfg.Protocol != "ipsec" || cfg.Port != 8443 || cfg.Realm != "employees" || cfg.Username != "alice" || cfg.PSK != "shared-key" || cfg.RemoteID != "gateway.example.test" || cfg.Transport != "tcp" || cfg.TCPPort != 4500 || cfg.SAMLPort != 20443 || cfg.Socket != "/private/runtime/charon.vici" || cfg.SAML || cfg.IPMode != "dual" || cfg.Browser != "default" || !cfg.Insecure {
		t.Fatalf("config = %#v", cfg)
	}
}

func TestDefaultConfigLoading(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("FORTIVPN_CONFIG", "")
	path, err := defaultConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := loadConfig(nil); err != nil || got != "" {
		t.Fatalf("missing default: path=%q err=%v", got, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("instances:\n  - name: office\n    gateway: vpn.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, got, err := loadConfig(nil)
	if err != nil || got != path || cfg.Gateway != "vpn.example.test" {
		t.Fatalf("default: cfg=%#v path=%q err=%v", cfg, got, err)
	}
	var output bytes.Buffer
	if err := runAddInstance([]string{"--instance", "backup", "--gateway", "backup.example.test"}, &output); err != nil {
		t.Fatal(err)
	}
	if _, err := appconfig.Load(path, "backup"); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(t.TempDir(), "missing.yaml")
	t.Setenv("FORTIVPN_CONFIG", envPath)
	if got, err := configPath(nil); err != nil || got != envPath {
		t.Fatalf("environment: path=%q err=%v", got, err)
	}
	if _, _, err := loadConfig(nil); err == nil {
		t.Fatal("missing environment config must fail")
	}
	if _, _, err := loadConfig([]string{"--config", envPath}); err == nil {
		t.Fatal("missing explicit config must fail")
	}
	if _, got, err := loadConfig([]string{"--config", path, "--instance", "office"}); err != nil || got != path {
		t.Fatalf("CLI override: path=%q err=%v", got, err)
	}
}

func TestAddInstanceCreatesDefaultConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("FORTIVPN_CONFIG", "")
	var output bytes.Buffer
	if err := runAddInstance([]string{"--instance", "dev/roma", "--gateway", "vpn.example.test", "--saml=true", "--insecure=true"}, &output); err != nil {
		t.Fatal(err)
	}
	path, err := defaultConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := appconfig.Load(path, "dev/roma")
	if err != nil || cfg.Gateway != "vpn.example.test" || !cfg.SAML || !cfg.Insecure {
		t.Fatalf("config=%#v err=%v", cfg, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions=%o", info.Mode().Perm())
	}
}

func TestLoadConfigSelectsExplicitGateway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("instances:\n  - name: roma\n    gateway: roma.example.test\n    saml: true\n  - name: other\n    gateway: other.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FORTIVPN_CONFIG", path)
	cfg, _, err := loadConfig([]string{"roma.example.test", "--saml", "--insecure"})
	if err != nil || cfg.Gateway != "roma.example.test" || !cfg.SAML {
		t.Fatalf("config=%#v err=%v", cfg, err)
	}
	cfg, _, err = loadConfig([]string{"roma.example.test", "--instance", "other"})
	if err != nil || cfg.Gateway != "other.example.test" {
		t.Fatalf("explicit instance=%#v err=%v", cfg, err)
	}
}

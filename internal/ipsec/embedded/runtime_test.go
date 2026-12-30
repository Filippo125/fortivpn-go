//go:build darwin || linux

package embedded

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The copied test executable acts as a disposable daemon. No router,
// privileges, installed strongSwan or external scripting language is required.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "charon" && os.Getenv("STRONGSWAN_CONF") != "" {
		if os.Getenv("OPENSSL_CONF") != "/dev/null" || os.Getenv("DYLD_LIBRARY_PATH") != "" {
			os.Exit(2)
		}
		listener, err := net.Listen("unix", "charon.vici")
		if err != nil {
			os.Exit(3)
		}
		for {
			conn, err := listener.Accept()
			if err != nil {
				os.Exit(4)
			}
			conn.Close()
		}
	}
	os.Exit(m.Run())
}

func TestPrivateDaemonLifecycle(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	d, err := launch(ctx, data, "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	cancel()
	dir := filepath.Dir(d.Socket)
	for path, mode := range map[string]os.FileMode{
		dir: 0700, d.Socket: 0600, filepath.Join(dir, "charon"): 0700, filepath.Join(dir, "strongswan.conf"): 0600,
	} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != mode {
			t.Fatalf("private permissions for %s: %v, %v", path, st, err)
		}
	}
	conn, err := net.DialTimeout("unix", d.Socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	for range 2 {
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-d.Done():
	default:
		t.Fatal("daemon not reaped")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime directory still exists: %v", err)
	}
}

func TestStartupFailureRemovesDirectory(t *testing.T) {
	parent := t.TempDir()
	for _, script := range []string{"not an executable", "#!/bin/sh\nexit 1\n", "#!/bin/sh\nexec /bin/sleep 15\n"} {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		d, err := launch(ctx, []byte(script), parent)
		cancel()
		if err == nil {
			d.Close()
			t.Fatal("unexpected daemon startup")
		}
		if strings.Contains(script, "sleep") && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("startup error = %v", err)
		}
		if files, err := os.ReadDir(parent); err != nil || len(files) != 0 {
			t.Fatalf("leaked files %v: %v", files, err)
		}
	}
}

func TestEmbeddedVersion(t *testing.T) {
	if !Available() {
		t.Skip("requires native embedded build")
	}
	cmd, _, err := prepare(t.TempDir(), image)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Args = append(cmd.Args, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "strongSwan 5.9.14") {
		t.Fatalf("embedded charon --version: %v, %s", err, out)
	}
}

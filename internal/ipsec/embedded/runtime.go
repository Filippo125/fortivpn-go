// Package embedded manages the private strongSwan process bundled on macOS.
package embedded

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

func Available() bool { return len(image) != 0 }

// Daemon owns exactly one process and its private working directory.
type Daemon struct {
	Socket    string
	cmd       *exec.Cmd
	done      chan struct{}
	waitErr   error // read only after done is closed
	closeOnce sync.Once
	closeErr  error
}

func (d *Daemon) Done() <-chan struct{} { return d.done }

// Start uses ctx only for startup. The caller must Close after releasing
// the VPN session, even when its setup context has already expired.
func Start(ctx context.Context) (*Daemon, error) {
	if !Available() {
		return nil, errors.New("this build does not include strongSwan")
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("embedded strongSwan requires sudo to create macOS tunnel interfaces and routes")
	}
	return launch(ctx, image, "/private/tmp")
}

// No inherited plugin directories, OpenSSL providers, or system config.
// charon is built with --with-piddir=. and runs inside its own directory.
const settings = `charon {
  port = 15000
  port_nat_t = 4500
  keep_alive = 0
  plugins {
    kernel-libipsec { load = 100 }
    socket-default { use_ipv6 = no }
    openssl { load_legacy = no }
    vici { socket = unix://%s }
  }
  filelog {
    stderr {
      default = -1
    }
  }
}
`

func prepare(dir string, executable []byte) (*exec.Cmd, string, error) {
	binary := filepath.Join(dir, "charon")
	socket := filepath.Join(dir, "charon.vici")
	conf := filepath.Join(dir, "strongswan.conf")
	if err := os.WriteFile(binary, executable, 0700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(conf, []byte(fmt.Sprintf(settings, socket)), 0600); err != nil {
		return nil, "", err
	}
	cmd := exec.Command(binary)
	cmd.Dir = dir
	cmd.Env = []string{"STRONGSWAN_CONF=" + conf, "OPENSSL_CONF=/dev/null", "OPENSSL_MODULES=/var/empty"}
	isolateSignals(cmd)
	return cmd, socket, nil
}

func launch(ctx context.Context, executable []byte, parent string) (*Daemon, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(parent, "fortivpn-")
	if err != nil {
		return nil, err
	}
	cmd, socket, err := prepare(dir, executable)
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		return nil, errors.Join(err, os.RemoveAll(dir))
	}
	d := &Daemon{Socket: socket, cmd: cmd, done: make(chan struct{})}
	go func() {
		d.waitErr = cmd.Wait()
		close(d.done)
	}()
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := d.ready(startup); err != nil {
		return nil, errors.Join(err, d.Close())
	}
	return d, nil
}

func (d *Daemon) ready(ctx context.Context) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for private VICI socket: %w", ctx.Err())
		case <-d.done:
			return errors.New("charon stopped before opening VICI (check tunnel permissions and UDP ports 15000/4500)")
		case <-tick.C:
			info, err := os.Lstat(d.Socket)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSocket == 0 {
				return errors.New("unexpected file at private VICI socket path")
			}
			if err := os.Chmod(d.Socket, 0600); err != nil {
				return err
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", d.Socket)
			if err == nil {
				return conn.Close()
			}
			if !errors.Is(err, syscall.ECONNREFUSED) {
				return err
			}
		}
	}
}

// Close never reads a PID file or signals a daemon supplied by the user.
func (d *Daemon) Close() error {
	d.closeOnce.Do(func() {
		select {
		case <-d.done:
			d.closeErr = errors.Join(errors.New("embedded charon exited unexpectedly"), d.waitErr)
		default:
			err := d.cmd.Process.Signal(syscall.SIGTERM)
			if err != nil && !errors.Is(err, os.ErrProcessDone) {
				d.closeErr = err
			}
			select {
			case <-d.done:
			case <-time.After(5 * time.Second):
				d.closeErr = errors.Join(d.closeErr, errors.New("charon shutdown timed out"), d.cmd.Process.Kill())
				<-d.done
			}
		}
		d.closeErr = errors.Join(d.closeErr, os.RemoveAll(d.cmd.Dir))
	})
	return d.closeErr
}

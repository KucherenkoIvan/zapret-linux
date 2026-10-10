package runner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/KucherenkoIvan/zapret-linux/internal/config"
)

// Lock is held by whoever owns the firewall table: a running `zapret run`
// (foreground or service) or `zapret firewall down`. Without it a second
// run that fails to bind the queue would delete the first one's table.
type Lock struct{ f *os.File }

// LockPath is the lock file under root.
func LockPath(p config.Paths) string {
	root := p.Root
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, "run", "zapret-linux.lock")
}

// Acquire takes the lock without waiting.
func Acquire(p config.Paths) (*Lock, error) {
	path := LockPath(p)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("zapret is already running (service or another `zapret run`); stop it first")
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return &Lock{f}, nil
}

// Release drops the lock.
func (l *Lock) Release() { _ = l.f.Close() }

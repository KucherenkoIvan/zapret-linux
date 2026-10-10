// Package service installs zapret-linux as a systemd unit.
package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/KucherenkoIvan/zapret-linux/internal/config"
)

// Name is the systemd unit name.
const Name = "zapret-linux.service"

// UnitPath is where the unit lives under root.
func UnitPath(p config.Paths) string {
	root := p.Root
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, "etc/systemd/system", Name)
}

// Unit renders the unit for the given binary.
func Unit(binary string, p config.Paths) string {
	return fmt.Sprintf(`[Unit]
Description=zapret-linux: Flowseal DPI bypass strategies on nfqws
Documentation=https://github.com/KucherenkoIvan/zapret-linux
Wants=network-online.target
After=network-online.target nftables.service

[Service]
Type=simple
ExecStart=%[1]s run
# Runs even after a crash or SIGKILL: no queue rules outlive the service.
ExecStopPost=%[1]s firewall down
Restart=on-failure
RestartSec=5
KillMode=mixed

ProtectSystem=full
# "-": a missing dir (settings reset) must not fail the namespace setup.
ReadWritePaths=-%[2]s -%[3]s
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
`, binary, filepath.Dir(p.ConfigFile()), p.State())
}

// Install writes the unit and enables it. now also starts it.
func Install(p config.Paths, binary string) error {
	if strings.ContainsAny(binary, " \t\n\"'\\") {
		return fmt.Errorf("binary path %q needs quoting; install it somewhere plain like /usr/local/bin", binary)
	}
	// ProtectHome hides these from the service; `go install` lands here.
	for _, hidden := range []string{"/home/", "/root/", "/run/user/"} {
		if strings.HasPrefix(binary, hidden) {
			return fmt.Errorf("binary %s is invisible to the service (ProtectHome); install it to /usr/local/bin first", binary)
		}
	}
	if err := config.WriteFileAtomic(UnitPath(p), []byte(Unit(binary, p)), 0o644); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	return systemctl("enable", "--now", Name)
}

// Remove stops, disables and deletes the unit.
func Remove(p config.Paths) error {
	if _, err := os.Stat(UnitPath(p)); os.IsNotExist(err) {
		return nil
	}
	if err := systemctl("disable", "--now", Name); err != nil {
		return err
	}
	if err := os.Remove(UnitPath(p)); err != nil {
		return err
	}
	return systemctl("daemon-reload")
}

// Restart restarts a running unit so config changes apply.
func Restart() error { return systemctl("try-restart", Name) }

// Status returns systemd's view: "active", "inactive", "failed", or
// "not installed".
func Status(p config.Paths) string {
	if _, err := os.Stat(UnitPath(p)); err != nil {
		return "not installed"
	}
	out, _ := exec.Command("systemctl", "is-active", Name).Output()
	return strings.TrimSpace(string(out))
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

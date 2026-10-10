package runner

import "syscall"

// childAttrs keeps terminal signals away from nfqws so the runner stops it
// in order. No Pdeathsig: the kernel clears it when nfqws drops root, so it
// would never fire; the lock plus `firewall down` cover a killed runner.
func childAttrs() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

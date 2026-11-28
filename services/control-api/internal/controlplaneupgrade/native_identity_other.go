//go:build !linux && !darwin && !windows

package controlplaneupgrade

import "syscall"

// Without a known change time no digest is ever reused.
func nativeChangeTime(*syscall.Stat_t) (int64, bool) { return 0, false }

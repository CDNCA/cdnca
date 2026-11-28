//go:build darwin

package controlplaneupgrade

import "syscall"

func nativeChangeTime(stat *syscall.Stat_t) (int64, bool) { return stat.Ctimespec.Nano(), true }

//go:build linux

package controlplaneupgrade

import "syscall"

func nativeChangeTime(stat *syscall.Stat_t) (int64, bool) { return stat.Ctim.Nano(), true }

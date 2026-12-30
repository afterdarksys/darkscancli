package native

import (
	"fmt"
	"golang.org/x/sys/unix"
)

func limitMemory(mib uint64) error {
	if mib == 0 {
		return nil
	}
	if mib > 1<<30 {
		return fmt.Errorf("invalid native address space limit")
	}
	n := mib << 20
	var current unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_AS, &current); err != nil {
		return err
	}
	n = min(n, current.Cur)
	return unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: n, Max: n})
}

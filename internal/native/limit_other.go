//go:build !linux

package native

import "fmt"

func limitMemory(mib uint64) error {
	if mib != 0 {
		return fmt.Errorf("native address space limit requires Linux")
	}
	return nil
}

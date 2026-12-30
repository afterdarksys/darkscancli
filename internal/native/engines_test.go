//go:build cgo

package native

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestAdditionalNativeEngines(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "test.yar")
	path := filepath.Join(dir, "input")
	if err := os.WriteFile(rules, []byte(`rule DarkScanTest { strings: $a = "ordinary fixture" condition: $a }`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("ordinary fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"YARA", "UnicornSandbox"} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			e, err := New(ctx, name, rules, true, 30, 0)
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.Scan(ctx, path)
			if err != nil || r.ScanEngine != name || name == "YARA" && !r.Infected {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
}

//go:build cgo && !noclamav && !windows

package native

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestIsolatedScan(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "local.ndb"), []byte("DarkScan.Test:0:*:757064617465642073616d706c65206d61726b6572\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte("updated sample marker"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	e, err := New(ctx, "ClamAV", dir, true, 30, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Scan(ctx, path)
	if err != nil || !r.Infected {
		t.Fatalf("%+v %v", r, err)
	}
}

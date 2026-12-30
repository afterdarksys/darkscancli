//go:build !windows

package clamav

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestFreshClamCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	var out bytes.Buffer
	if err := runFreshClam(context.Background(), dir, &out); err == nil {
		t.Fatal("missing executable accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "freshclam"), []byte("#!/bin/sh\n[ \"$#\" = 1 ] && echo \"$1\" || exit 1\nexit 7\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := runFreshClam(context.Background(), "a b", &out); err == nil || out.String() != "--datadir=a b\n" {
		t.Fatalf("output %q error %v", out.String(), err)
	}
}

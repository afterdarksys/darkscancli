//go:build !noclamav && !windows && cgo

package clamav

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestReloadLocalDefinitions(t *testing.T) {
	dir := t.TempDir()
	writeRule := func(marker string) {
		t.Helper()
		rule := fmt.Sprintf("DarkScan.Test:0:*:%x\n", marker)
		if err := os.WriteFile(filepath.Join(dir, "local.ndb"), []byte(rule), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeRule("original sample marker")
	e, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	sample := filepath.Join(t.TempDir(), "sample.txt")
	if err := os.WriteFile(sample, []byte("updated sample marker"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	check := func(want bool) {
		t.Helper()
		r, err := e.Scan(ctx, sample)
		if err != nil || r.Infected != want {
			t.Fatalf("want infected=%v, result=%+v err=%v", want, r, err)
		}
	}
	check(false)
	writeRule("updated sample marker")
	if err := e.Update(ctx); err != nil {
		t.Fatal(err)
	}
	check(true)
}

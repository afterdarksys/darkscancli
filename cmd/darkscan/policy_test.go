//go:build !windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/afterdarksys/darkscan/pkg/capa"
	"github.com/afterdarksys/darkscan/pkg/config"
	"github.com/afterdarksys/darkscan/pkg/scanner"
	"github.com/afterdarksys/darkscan/pkg/viper"
	"github.com/spf13/cobra"
)

func TestLocalOptions(t *testing.T) {
	cfg := config.DefaultConfig()
	for _, f := range []string{"builtin", "clamav", "yara", "capa", "viper", "document", "heuristics", "sandbox", "quarantine", "profile", "progress", "config", "recursive", "fail-on"} {
		cmd := new(cobra.Command)
		cmd.Flags().String(f, "", "")
		if err := cmd.Flags().Set(f, "false"); err != nil {
			t.Fatal(err)
		}
		if needsLocalScan(cmd, cfg) != (f != "recursive" && f != "fail-on") {
			t.Errorf("unexpected routing for %s", f)
		}
	}
	cfg.Scan.ExcludeExtensions = []string{"txt"}
	if !needsLocalScan(new(cobra.Command), cfg) {
		t.Fatal("filters ignored")
	}
}
func TestAdvisoriesCannotTriggerQuarantine(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	script := func(name, json string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\necho '"+json+"'\n"), 0700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	file := script("sha256sum", "abc")
	c, err := capa.New(script("capa", `{"rules":{"rule":{"meta":{"name":"network"}}}}`), "")
	if err != nil {
		t.Fatal(err)
	}
	v, err := viper.New(script("viper", `[{"title":"known software"}]`))
	if err != nil {
		t.Fatal(err)
	}
	var results []*scanner.ScanResult
	for _, e := range []scanner.Engine{c, v} {
		r, err := e.Scan(context.Background(), file)
		if err != nil || r.Infected || len(r.Threats) != 1 {
			t.Fatalf("%s: %+v %v", e.Name(), r, err)
		}
		results = append(results, r)
	}
	for _, r := range aggregateResults(results) {
		if r.Infected || len(r.Threats) != 2 {
			t.Fatalf("unexpected aggregate %+v", r)
		}
	}
}

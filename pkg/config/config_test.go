package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveUsesOwnerOnlyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.json")
	if err := DefaultConfig().Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("config permissions = %04o, want 0600", got)
	}
}

func TestMissingConfigAppliesEnvironmentWithoutPersistingSecrets(t *testing.T) {
	t.Setenv("DARKAPI_API_KEY", "test-env-key")
	path := filepath.Join(t.TempDir(), "config.json")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DarkAPI.APIKey != "test-env-key" {
		t.Fatal("environment ignored on first run")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "test-env-key") {
		t.Fatal("environment key persisted")
	}
}
func TestPartialConfigRetainsDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(path, []byte(`{"clamav":{"enabled":false}}`), 0600)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClamAV.Enabled || cfg.Scan.Threads != 4 || cfg.Scan.MaxFileSize == 0 {
		t.Fatalf("defaults lost: %+v", cfg)
	}
}

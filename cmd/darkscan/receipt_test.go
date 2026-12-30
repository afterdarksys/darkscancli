package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/afterdarksys/darkscan/internal/signed"
)

func TestReceiptTrust(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "test")
	path := filepath.Join(dir, "receipt")
	if err := signed.Generate(prefix); err != nil {
		t.Fatal(err)
	}
	if err := signed.Generate(prefix + "2"); err != nil {
		t.Fatal(err)
	}
	if err := writeReceipt(path, prefix+".key", receipt{Version: "test"}); err != nil {
		t.Fatal(err)
	}
	if doc, err := readReceipt(path, prefix+".pub"); err != nil || doc.Version != "test" {
		t.Fatal(doc, err)
	}
	if _, err := readReceipt(path, prefix+"2.pub"); err == nil {
		t.Fatal("wrong key accepted")
	}
	data, _ := os.ReadFile(path)
	var e map[string]any
	if err := json.Unmarshal(data, &e); err != nil {
		t.Fatal(err)
	}
	e["payload"] = "e30="
	data, _ = json.Marshal(e)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readReceipt(path, prefix+".pub"); err == nil {
		t.Fatal("tampered document accepted")
	}
}

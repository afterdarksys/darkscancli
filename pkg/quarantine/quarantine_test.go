package quarantine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRejectsTraversalIDs(t *testing.T) {
	manager, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"../outside", "valid/../../outside", "/tmp/outside", ""} {
		if err := manager.Delete(id); err == nil {
			t.Fatalf("Delete(%q) accepted an invalid ID", id)
		}
		if _, err := manager.GetEntry(id); err == nil {
			t.Fatalf("GetEntry(%q) accepted an invalid ID", id)
		}
	}
}

func TestValidEntryCanBeDeleted(t *testing.T) {
	root := t.TempDir()
	manager, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	id := "20260725_120000_abcdef12"
	if err := os.Mkdir(filepath.Join(root, id), 0700); err != nil {
		t.Fatal(err)
	}
	if err := manager.Delete(id); err != nil {
		t.Fatal(err)
	}
}

func TestIdenticalFilesKeepSeparateEntries(t *testing.T) {
	root := t.TempDir()
	m, err := New(filepath.Join(root, "quarantine"))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, name := range []string{"first", "second"} {
		path := filepath.Join(root, name)
		os.WriteFile(path, []byte("same content"), 0600)
		entry, err := m.Quarantine(path, []string{"test"}, "test")
		if err != nil {
			t.Fatal(err)
		}
		if ids[entry.ID] {
			t.Fatal("quarantine entries collided")
		}
		ids[entry.ID] = true
	}
	entries, err := m.List()
	if err != nil || len(entries) != 2 {
		t.Fatalf("lost entry: %v %v", entries, err)
	}
	for _, entry := range entries {
		if err := m.Restore(entry.ID, ""); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(entry.OriginalPath)
		if err != nil || string(data) != "same content" {
			t.Fatal("restore lost contents")
		}
	}
}
func TestCopyRefusesOverwrite(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "src")
	dst := filepath.Join(root, "dst")
	os.WriteFile(src, []byte("new"), 0600)
	os.WriteFile(dst, []byte("original"), 0600)
	if err := copyFile(src, dst); err == nil {
		t.Fatal("overwrote existing file")
	}
	data, _ := os.ReadFile(dst)
	if string(data) != "original" {
		t.Fatal("existing data changed")
	}
}

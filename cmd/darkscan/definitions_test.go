package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/afterdarksys/darkscan/internal/signed"
)

func TestDefinitionTrust(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	prefix := filepath.Join(dir, "publisher")
	if err := signed.Generate(prefix); err != nil {
		t.Fatal(err)
	}
	if err := signed.Generate(prefix); err == nil {
		t.Fatal("key overwritten")
	}
	pub := prefix + ".pub"
	sign := func(n uint64, d time.Duration) []byte {
		data, err := signed.Sign(prefix+".key", signed.Definitions, bundle{n, time.Now().Add(d), []byte("[]")})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if err := installBundle(pub, sign(2, time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{sign(1, time.Hour), sign(2, time.Hour), sign(3, -time.Hour), []byte("broken")} {
		if err := installBundle(pub, bad); err == nil {
			t.Fatal("bad update accepted")
		}
	}
	b, _, err := installedDefinitions(pub)
	if err != nil || b.Version != 2 {
		t.Fatalf("version %d: %v", b.Version, err)
	}
	k, _ := signed.Public(pub)
	path, _ := bundleDir(k)
	if err := os.WriteFile(filepath.Join(path, "3.bundle"), sign(2, time.Hour), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := installedDefinitions(pub); err == nil {
		t.Fatal("mismatched installed bundle accepted")
	}
}

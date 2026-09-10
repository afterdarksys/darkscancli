package forensics

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestFullFileHashBeyondAnalysisLimit(t *testing.T) {
	data := append(bytes.Repeat([]byte("x"), 1<<20), []byte("tail")...)
	path := filepath.Join(t.TempDir(), "large.bin")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := NewAnalyzer(1).Analyze(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if f.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("hash covers only analysis prefix")
	}
}

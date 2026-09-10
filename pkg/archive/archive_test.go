package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestExpansionLimitsNeverTruncate(t *testing.T) {
	for _, kind := range []string{"zip", "tar"} {
		t.Run(kind, func(t *testing.T) {
			var b bytes.Buffer
			data := bytes.Repeat([]byte("x"), (1<<20)+1)
			if kind == "zip" {
				w := zip.NewWriter(&b)
				f, _ := w.Create("large")
				f.Write(data)
				w.Close()
			} else {
				w := tar.NewWriter(&b)
				w.WriteHeader(&tar.Header{Name: "large", Size: int64(len(data)), Mode: 0600})
				w.Write(data)
				w.Close()
			}
			path := filepath.Join(t.TempDir(), "archive."+kind)
			os.WriteFile(path, b.Bytes(), 0600)
			m := NewManager()
			m.Register(&ZipExtractor{})
			m.Register(&TarExtractor{})
			files, err := m.Extract(context.Background(), path, ExtractOptions{MaxFileSizeMB: 1})
			defer Cleanup(files)
			if err == nil || len(files) != 0 {
				t.Fatalf("silently truncated: %d files, %v", len(files), err)
			}
		})
	}
}
func TestAggregateLimitAndCleanup(t *testing.T) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range []string{"../../a", "b", "c"} {
		f, _ := w.Create(name)
		f.Write([]byte("1234"))
	}
	w.Close()
	path := filepath.Join(t.TempDir(), "a.zip")
	os.WriteFile(path, b.Bytes(), 0600)
	files, err := (&ZipExtractor{}).Extract(context.Background(), path, ExtractOptions{MaxTotalBytes: 6})
	if err == nil || len(files) != 1 {
		t.Fatalf("aggregate limit failed: %d %v", len(files), err)
	}
	temp := files[0].Path
	Cleanup(files)
	if _, err := os.Stat(temp); !os.IsNotExist(err) {
		t.Fatal("temporary file leaked")
	}
}

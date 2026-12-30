package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestDirectoryAdmission(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "0"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.txt", "b.bin", "c.bin"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("1234"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := New()
	s.RegisterEngine(&mockEngine{name: "mock"})
	s.SetExtensionFilters(nil, []string{"txt"})
	for _, tc := range []struct {
		files, bytes, want int64
		complete           bool
	}{
		{0, 0, 2, true}, {2, 8, 2, true}, {1, 0, 1, false}, {0, 7, 1, false}, {0, 3, 0, false},
	} {
		l := DefaultLimits()
		l.MaxDirectoryFiles, l.MaxDirectoryBytes = tc.files, tc.bytes
		if err := s.SetLimits(l); err != nil {
			t.Fatal(err)
		}
		results, d, err := s.ScanDirectoryWithStats(context.Background(), dir, false)
		if (err == nil) != tc.complete || d.WalkComplete != tc.complete || d.Filtered != 1 || d.PrunedDirectories != 1 || d.Submitted != tc.want || d.SubmittedBytes != 4*tc.want || d.RegularFiles != min(3, tc.want+2) {
			t.Fatalf("limits %+v: %+v %v", tc, d, err)
		}
		var completed int64
		for _, r := range results {
			if filepath.Ext(r.FilePath) == ".bin" && r.Error == nil {
				completed++
			}
		}
		if completed != tc.want {
			t.Fatalf("lost accepted work: %+v, completed %d", d, completed)
		}
	}
}

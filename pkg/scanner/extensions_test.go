package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirectoryExtensionPolicy(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.PDF", "b.txt", "c.zip", "d"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("sample"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := New()
	if s.UpdateEngines(context.Background()) == nil {
		t.Fatal("empty engine update succeeded")
	}
	s.RegisterEngine(&mockEngine{name: "test"})
	s.SetExtensionFilters([]string{"pdf", ".TXT"}, []string{"Txt"})
	snapshot := s.snapshot()
	s.SetExtensionFilters(nil, nil)
	got, err := snapshot.ScanDirectory(context.Background(), dir, true)
	check := func(want string) {
		t.Helper()
		found := false
		for _, r := range got {
			name := filepath.Base(r.FilePath)
			if r.Error != nil || (name != want && !strings.HasPrefix(name, want+"@")) {
				t.Fatalf("unexpected result %+v", r)
			}
			found = found || name == want
		}
		if err != nil || !found {
			t.Fatalf("missing %s, err %v", want, err)
		}
	}
	check("a.PDF")
	got, err = snapshot.ScanFile(context.Background(), filepath.Join(dir, "b.txt"))
	check("b.txt")
}

package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/afterdarksys/darkscan/pkg/builtin"
	"github.com/afterdarksys/darkscan/pkg/scanner"
)

func TestPartialDirectoryResponse(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("sample"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := scanner.New()
	s.RegisterEngine(builtin.New())
	limits := scanner.DefaultLimits()
	limits.MaxDirectoryFiles = 1
	if err := s.SetLimits(limits); err != nil {
		t.Fatal(err)
	}
	srv := &Server{scanner: s, scanRoot: dir}
	body, err := json.Marshal(ScanLocalRequest{Path: dir, Recursive: true})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.handleScanLocal(w, httptest.NewRequest("POST", "/scan/local", bytes.NewReader(body)))
	var resp ScanResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Success || resp.Error == "" || resp.Directory == nil || resp.Directory.WalkComplete || resp.Directory.Submitted != 1 || len(resp.Results) == 0 {
		t.Fatalf("%+v", resp)
	}
}

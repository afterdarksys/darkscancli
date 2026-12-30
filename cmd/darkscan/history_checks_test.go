package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/afterdarksys/darkscan/pkg/builtin"
	"github.com/afterdarksys/darkscan/pkg/config"
	"github.com/afterdarksys/darkscan/pkg/darkapi"
)

func TestIncrementalInvalidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample")
	clean := []byte("clean")
	if err := os.WriteFile(path, clean, 0600); err != nil {
		t.Fatal(err)
	}
	e := builtin.New()
	hash := fmt.Sprintf("%x", sha256.Sum256(clean))
	doc := receipt{DefinitionsSHA256: e.Digest(), BinarySHA256: "executable", Report: ScanReport{Results: []ExportScanResult{{ScanEngine: "Builtin", SHA256: hash}}}}
	for _, binary := range []string{"changed", "executable"} {
		engine, err := incremental(e, doc, binary)
		if err != nil {
			t.Fatal(err)
		}
		r, err := engine.Scan(context.Background(), path)
		if err != nil || r.Reused != (binary == "executable") {
			t.Fatalf("%+v %v", r, err)
		}
	}
	engine, err := incremental(e, doc, "executable")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("-----BEGIN PRIVATE KEY-----"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := engine.Scan(context.Background(), path)
	if err != nil || r.Reused || len(r.Threats) == 0 {
		t.Fatalf("%+v %v", r, err)
	}
	doc.Report.Summary.Incomplete = true
	if _, err = incremental(e, doc, "executable"); err == nil {
		t.Fatal("incomplete baseline accepted")
	}
}
func TestRetrospectiveBudgetAndPrivacy(t *testing.T) {
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte("sample")))
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.URL.RequestURI() != "/v1/hash/"+hash || r.ContentLength != 0 {
			t.Errorf("unexpected request %s", r.URL)
		}
		json.NewEncoder(w).Encode(map[string]any{"hash": hash, "is_malicious": true})
	}))
	defer srv.Close()
	c, err := darkapi.NewClient(config.DarkAPIConfig{APIKey: "test", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	doc := receipt{Report: ScanReport{Results: []ExportScanResult{
		{FilePath: "one", ScanEngine: "Builtin", SHA256: hash},
		{FilePath: "two", ScanEngine: "Builtin", SHA256: hash},
	}}}
	if _, err := recheck(context.Background(), doc, nil, c, 0); err == nil || requests.Load() != 0 {
		t.Fatal("request over budget")
	}
	r, err := recheck(context.Background(), doc, nil, c, 1)
	if err != nil || r.Checked != 1 || len(r.Matches) != 2 || requests.Load() != 1 {
		t.Fatal(r, err)
	}
}

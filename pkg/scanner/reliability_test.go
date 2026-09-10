package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type contentEngine struct {
	mockEngine
	fail   bool
	cancel context.CancelFunc
}

func (e *contentEngine) Scan(ctx context.Context, path string) (*ScanResult, error) {
	if e.cancel != nil {
		e.cancel()
	}
	if e.fail {
		return nil, errors.New("engine unavailable")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return &ScanResult{FilePath: path, ScanEngine: e.Name(), Infected: bytes.Contains(b, []byte("test-marker"))}, nil
}
func zipBytes(t *testing.T, name string, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, err := w.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
func writeTarget(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestNestedArchivesAndContainerScanned(t *testing.T) {
	s := New()
	s.RegisterEngine(&contentEngine{mockEngine: mockEngine{name: "content"}})
	data := zipBytes(t, "nested.zip", zipBytes(t, "payload.txt", []byte("test-marker")))
	results, err := s.ScanReader(context.Background(), bytes.NewReader(data), "outer.zip")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 {
		t.Fatalf("wanted container and both descendants: %+v", results)
	}
	last := results[2]
	if !last.Infected || last.FilePath != "outer.zip->nested.zip->payload.txt" {
		t.Fatalf("lost nested detection: %+v", last)
	}
}
func TestEngineFailurePreserved(t *testing.T) {
	s := New()
	s.RegisterEngine(&contentEngine{mockEngine: mockEngine{name: "failed"}, fail: true})
	results, err := s.ScanFile(context.Background(), writeTarget(t, []byte("x")))
	if err != nil || len(results) < 1 || results[0].Error == nil {
		t.Fatalf("failure lost: %+v %v", results, err)
	}
}
func TestDirectoryCancellationDoesNotHang(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 100; i++ {
		if err := os.WriteFile(filepath.Join(dir, strings.Repeat("x", i+1)), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New()
	s.RegisterEngine(&contentEngine{mockEngine: mockEngine{name: "cancel"}, cancel: cancel})
	done := make(chan error, 1)
	go func() { _, err := s.ScanDirectory(ctx, dir, true); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled directory scan hung")
	}
}
func TestMissingDirectoryReturnsWalkError(t *testing.T) {
	s := New()
	s.RegisterEngine(&mockEngine{name: "mock"})
	_, err := s.ScanDirectory(context.Background(), filepath.Join(t.TempDir(), "missing"), true)
	if err == nil {
		t.Fatal("walk error swallowed")
	}
}
func TestLimitsAreVisible(t *testing.T) {
	s := New()
	s.RegisterEngine(&contentEngine{mockEngine: mockEngine{name: "content"}})
	l := DefaultLimits()
	l.MaxArchiveDepth = 1
	if err := s.SetLimits(l); err != nil {
		t.Fatal(err)
	}
	data := zipBytes(t, "nested.zip", zipBytes(t, "x", []byte("x")))
	results, err := s.ScanReader(context.Background(), bytes.NewReader(data), "outer.zip")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range results {
		found = found || r.Error != nil
	}
	if !found {
		t.Fatal("depth limit silently succeeded")
	}
	l.MaxFileBytes = 2
	if err := s.SetLimits(l); err != nil {
		t.Fatal(err)
	}
	_, err = s.ScanReader(context.Background(), strings.NewReader("123"), "large")
	if err == nil {
		t.Fatal("oversized stream accepted")
	}
	results, err = s.ScanFile(context.Background(), writeTarget(t, []byte("123")))
	if err != nil || results[0].Error == nil {
		t.Fatal("oversized file silently succeeded")
	}
}
func TestResultErrorJSONRoundTrip(t *testing.T) {
	input := ScanResult{FilePath: "x", ScanEngine: "failed", Error: errors.New("engine failed")}
	b, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var got ScanResult
	if err = json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Error == nil || got.Error.Error() != input.Error.Error() || got.FilePath != "x" {
		t.Fatalf("bad round trip: %s %+v", b, got)
	}
}
func TestCopyBoundedCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := CopyBounded(ctx, io.Discard, strings.NewReader("x"), 10)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

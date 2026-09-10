package darkapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestHashEngineRealContractAndCache(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		hash := strings.TrimPrefix(r.URL.Path, "/v1/hash/")
		json.NewEncoder(w).Encode(map[string]any{"hash": hash, "is_malicious": true, "malware_names": []string{"Test.Family"}})
	}))
	defer srv.Close()
	e, err := NewHashEngine(newTestClient(t, srv.URL), 1)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := e.ScanReader(context.Background(), strings.NewReader("sample"), "file")
			if err != nil || r == nil || !r.Infected {
				t.Errorf("%+v %v", r, err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("duplicate calls: %d", calls.Load())
	}
	if _, err := e.ScanReader(context.Background(), strings.NewReader("other"), "other"); err == nil {
		t.Fatal("request budget ignored")
	}
}
func TestHashVerdictRejectsIncompleteResponse(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for _, body := range []string{`{}`, `{"hash":"` + hash + `"}`, `{"hash":"wrong","is_malicious":false}`, `{"hash":"` + hash + `","is_malicious":"false"}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		_, err := newTestClient(t, srv.URL).HashVerdict(context.Background(), hash)
		srv.Close()
		if err == nil {
			t.Fatalf("accepted %s", body)
		}
	}
}
func TestRedirectCannotReceiveCredentials(t *testing.T) {
	var calls atomic.Int32
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer dest.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, dest.URL, http.StatusFound) }))
	defer source.Close()
	if _, err := newTestClient(t, source.URL).LookupHash(context.Background(), "x"); err == nil {
		t.Fatal("redirect accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("followed redirect with credentials")
	}
}
func TestReflectedKeyRedacted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		json.NewEncoder(w).Encode(map[string]string{"error": testKey})
	}))
	defer srv.Close()
	_, err := newTestClient(t, srv.URL).LookupHash(context.Background(), "x")
	if err == nil || strings.Contains(err.Error(), testKey) {
		t.Fatal("reflected key not redacted")
	}
}

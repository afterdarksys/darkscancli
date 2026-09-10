package client

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewClientRequiresToken(t *testing.T) {
	if _, err := NewClient("", "", "", time.Second, time.Second); err == nil {
		t.Fatal("expected missing token to be rejected")
	}
}

func TestNewClientRejectsRemotePlainHTTP(t *testing.T) {
	if _, err := NewClient(
		"http://daemon.example.com", "", "secret", time.Second, time.Millisecond,
	); err == nil {
		t.Fatal("expected remote plaintext HTTP to be rejected")
	}
}

func TestHealthRedirectDoesNotForwardToken(t *testing.T) {
	var count atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count.Add(1) }))
	defer destination.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, http.StatusFound) }))
	defer source.Close()
	if checkHealth(source.URL, "secret", time.Second) {
		t.Fatal("redirect is not healthy")
	}
	if count.Load() != 0 {
		t.Fatal("credentials forwarded")
	}
}
func TestUnixDiscoveryUsesSocket(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("unix socket unavailable: %v", err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ping" || r.Header.Get("Authorization") != "Bearer test" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
	})}
	go server.Serve(listener)
	defer server.Close()
	c, err := NewClient("", socket, "test", time.Second, time.Second)
	if err != nil || c == nil {
		t.Fatalf("socket discovery failed: %v", err)
	}
}

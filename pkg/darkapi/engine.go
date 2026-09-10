package darkapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/afterdarksys/darkscan/pkg/scanner"
)

// HashVerdict matches api/app.py and api/free_tier_routes.py in darkapi.io.
// A false is_malicious value means no known match, not proof of safety.
type HashVerdict struct {
	Hash          string   `json:"hash"`
	IsMalicious   *bool    `json:"is_malicious"`
	MalwareNames  []string `json:"malware_names"`
	MalwareFamily string   `json:"malware_family"`
	ThreatLevel   string   `json:"threat_level"`
}

func (c *Client) HashVerdict(ctx context.Context, hash string) (*HashVerdict, error) {
	hash = strings.ToLower(hash)
	decoded, err := hex.DecodeString(hash)
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("darkapi: SHA-256 must be 64 hexadecimal characters")
	}
	raw, err := c.LookupHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	var v HashVerdict
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("darkapi: decode hash verdict: %w", err)
	}
	if v.Hash != hash || v.IsMalicious == nil {
		return nil, fmt.Errorf("darkapi: missing or mismatched hash verdict")
	}
	return &v, nil
}

type cachedVerdict struct {
	verdict *HashVerdict
	expires time.Time
}

// HashEngine sends only SHA-256 values. It never uploads files, paths, or findings.
// Requests are serialized to bound load and deduplicate simultaneous identical files.
type HashEngine struct {
	client    *Client
	gate      chan struct{}
	mu        sync.Mutex
	cache     map[string]cachedVerdict
	remaining int
}

func NewHashEngine(c *Client, maxRequests int) (*HashEngine, error) {
	if c == nil || maxRequests < 1 {
		return nil, fmt.Errorf("darkapi: client and positive request budget required")
	}
	return &HashEngine{client: c, gate: make(chan struct{}, 1), cache: map[string]cachedVerdict{}, remaining: maxRequests}, nil
}
func (e *HashEngine) Name() string                 { return "DarkAPI" }
func (e *HashEngine) Update(context.Context) error { return nil }
func (e *HashEngine) Close() error                 { return nil }
func (e *HashEngine) Scan(ctx context.Context, path string) (*scanner.ScanResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return e.ScanReader(ctx, f, path)
}
func (e *HashEngine) ScanReader(ctx context.Context, r io.Reader, name string) (*scanner.ScanResult, error) {
	h := sha256.New()
	if _, err := scanner.CopyBounded(ctx, h, r, scanner.DefaultLimits().MaxFileBytes); err != nil {
		return nil, err
	}
	hash := hex.EncodeToString(h.Sum(nil))
	select {
	case e.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-e.gate }()
	e.mu.Lock()
	entry, ok := e.cache[hash]
	e.mu.Unlock()
	v := entry.verdict
	if !ok || time.Now().After(entry.expires) {
		if e.remaining <= 0 {
			return nil, fmt.Errorf("darkapi: scan request budget exhausted")
		}
		e.remaining--
		var err error
		v, err = e.client.HashVerdict(ctx, hash)
		if err != nil {
			return nil, err
		}
		e.mu.Lock()
		if len(e.cache) >= 4096 {
			e.cache = map[string]cachedVerdict{}
		}
		e.cache[hash] = cachedVerdict{v, time.Now().Add(5 * time.Minute)}
		e.mu.Unlock()
	}
	result := &scanner.ScanResult{FilePath: name, ScanEngine: e.Name(), SHA256: hash, ThreatIntel: v, Infected: *v.IsMalicious}
	if result.Infected {
		names := v.MalwareNames
		if len(names) == 0 && v.MalwareFamily != "" {
			names = []string{v.MalwareFamily}
		}
		if len(names) == 0 {
			names = []string{"KnownMaliciousHash"}
		}
		for _, name := range names {
			result.Threats = append(result.Threats, scanner.Threat{Name: name, Severity: "high", Description: "SHA-256 matched DarkAPI threat intelligence.", Engine: e.Name()})
		}
	}
	return result, nil
}

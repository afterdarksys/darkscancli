package archive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

var ErrEncrypted = errors.New("file is encrypted, password required")

type ExtractedFile struct {
	Name    string
	Path    string
	Size    int64
	IsMem   bool
	Content []byte // If extracted to memory
}

type ExtractOptions struct {
	InMemory         bool
	MaxMemoryMB      int64
	MaxFileSizeMB    int64
	MaxTotalBytes    int64
	MaxFiles         int
	PasswordCallback func(path string) (string, error)
}

type Extractor interface {
	Name() string
	CanHandle(path string) bool
	Extract(ctx context.Context, path string, opts ExtractOptions) ([]ExtractedFile, error)
}

type Manager struct {
	extractors []Extractor
}

func NewManager() *Manager {
	return &Manager{
		extractors: make([]Extractor, 0),
	}
}

func (m *Manager) Register(e Extractor) {
	m.extractors = append(m.extractors, e)
}

func (m *Manager) Extract(ctx context.Context, path string, opts ExtractOptions) ([]ExtractedFile, error) {
	for _, e := range m.extractors {
		if e.CanHandle(path) {
			return e.Extract(ctx, path, opts)
		}
	}
	return nil, nil // No extractor found, not an error just unsupported
}

// Cleanup removes only temporary files created by an extractor.
func Cleanup(files []ExtractedFile) {
	for _, f := range files {
		if !f.IsMem && f.Path != "" {
			os.Remove(f.Path)
		}
	}
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// extractionBudget bounds actual expanded bytes and entries, never silently truncating.
type extractionBudget struct {
	opts      ExtractOptions
	remaining int64
	files     int
}

func newBudget(opts ExtractOptions) *extractionBudget {
	if opts.MaxFileSizeMB <= 0 {
		opts.MaxFileSizeMB = 100
	}
	if opts.MaxTotalBytes <= 0 {
		opts.MaxTotalBytes = 500 << 20
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 10000
	}
	return &extractionBudget{opts: opts, remaining: opts.MaxTotalBytes}
}
func (b *extractionBudget) extract(ctx context.Context, r io.Reader, name string, size int64) (ExtractedFile, error) {
	if b.files >= b.opts.MaxFiles {
		return ExtractedFile{}, fmt.Errorf("archive entry limit exceeded")
	}
	limit := b.opts.MaxFileSizeMB << 20
	if limit > b.remaining {
		limit = b.remaining
	}
	if size < 0 || size > limit {
		return ExtractedFile{}, fmt.Errorf("archive expansion limit exceeded for %q", name)
	}
	// Spool to disk: a hostile archive cannot multiply per-entry memory budgets.
	f, err := os.CreateTemp("", "darkscan-ext-*")
	if err != nil {
		return ExtractedFile{}, err
	}
	n, copyErr := io.Copy(f, io.LimitReader(contextReader{ctx, r}, limit+1))
	closeErr := f.Close()
	if copyErr == nil {
		copyErr = closeErr
	}
	if n > limit {
		copyErr = fmt.Errorf("archive expansion limit exceeded for %q", name)
	}
	if copyErr != nil {
		os.Remove(f.Name())
		return ExtractedFile{}, copyErr
	}
	b.files++
	b.remaining -= n
	return ExtractedFile{Name: name, Path: f.Name(), Size: n}, nil
}

package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/afterdarksys/darkscan/pkg/archive"
	"github.com/afterdarksys/darkscan/pkg/fsutil"
	"github.com/afterdarksys/darkscan/pkg/vfs"
	"github.com/afterdarksys/darkscan/pkg/worker"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"sync"
)

type ScanResult struct {
	Reused     bool   `json:"reused,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	FilePath   string
	Infected   bool
	Threats    []Threat
	ScanEngine string
	Error      error
	// ThreatIntel carries optional threat-intelligence enrichment (e.g. a
	// DarkAPI.io hash lookup) attached to infected results. It is nil when no
	// enricher is configured or the file is clean.
	ThreatIntel interface{} `json:"threat_intel,omitempty"`
}

// ThreatIntelFunc enriches an infected file with external threat intelligence
// keyed by its SHA-256 hash. It must be safe for concurrent use.
type ThreatIntelFunc func(ctx context.Context, sha256hex string) (interface{}, error)

type Threat struct {
	Name        string
	Severity    string
	Description string
	Engine      string
}

type Engine interface {
	Name() string
	Scan(ctx context.Context, path string) (*ScanResult, error)
	ScanReader(ctx context.Context, r io.Reader, name string) (*ScanResult, error)
	Update(ctx context.Context) error
	Close() error
}

// Limits apply to each top-level file and its complete archive tree.
type Limits struct {
	MaxFileBytes    int64
	MaxArchiveBytes int64
	MaxArchiveFiles int
	MaxArchiveDepth int
	Workers         int
	// Zero disables the respective directory admission limit.
	MaxDirectoryFiles int64
	MaxDirectoryBytes int64
}

func DefaultLimits() Limits {
	return Limits{MaxFileBytes: 100 << 20, MaxArchiveBytes: 500 << 20, MaxArchiveFiles: 10000, MaxArchiveDepth: 5, Workers: 4}
}

type Scanner struct {
	engines          []Engine
	middlewares      []Middleware
	mu               sync.RWMutex
	archiveManager   *archive.Manager
	passwordCallback func(string) (string, error)
	threatIntel      ThreatIntelFunc
	limits           Limits
	include, exclude map[string]bool
	FS               vfs.FileSystem
}

func New() *Scanner {
	am := archive.NewManager()
	am.Register(&archive.ZipExtractor{})
	am.Register(&archive.TarExtractor{})
	return &Scanner{archiveManager: am, limits: DefaultLimits()}
}

// Configure before starting scans. In-flight scans use immutable snapshots.
func (s *Scanner) SetLimits(l Limits) error {
	if l.MaxDirectoryFiles < 0 || l.MaxDirectoryBytes < 0 || l.MaxFileBytes < 1 || l.MaxFileBytes > 1<<40 || l.MaxArchiveBytes < 1 || l.MaxArchiveBytes > 1<<40 || l.MaxArchiveFiles < 1 || l.MaxArchiveDepth < 0 || l.MaxArchiveDepth > 100 || l.Workers < 1 || l.Workers > 128 {
		return fmt.Errorf("invalid scan limits")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.limits = l
	return nil
}
func (s *Scanner) SetVFS(fs vfs.FileSystem) { s.mu.Lock(); defer s.mu.Unlock(); s.FS = fs }
func (s *Scanner) snapshot() *Scanner {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return &Scanner{engines: append([]Engine(nil), s.engines...), middlewares: append([]Middleware(nil), s.middlewares...), archiveManager: s.archiveManager, passwordCallback: s.passwordCallback, threatIntel: s.threatIntel, limits: s.limits, include: s.include, exclude: s.exclude, FS: s.FS}
}
func (s *Scanner) WithVFS(fs vfs.FileSystem) *Scanner { c := s.snapshot(); c.FS = fs; return c }
func (s *Scanner) EngineNames() []string {
	var names []string
	for _, engine := range s.snapshot().engines {
		names = append(names, engine.Name())
	}
	return names
}

func (s *Scanner) RegisterEngine(e Engine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.engines = append(s.engines, e)
}
func (s *Scanner) RegisterMiddleware(m Middleware) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.middlewares = append(s.middlewares, m)
}
func (s *Scanner) SetPasswordCallback(cb func(string) (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.passwordCallback = cb
}
func (s *Scanner) SetThreatIntelEnricher(fn ThreatIntelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.threatIntel = fn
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

// CopyBounded checks cancellation between reads and rejects oversized input.
func CopyBounded(ctx context.Context, w io.Writer, r io.Reader, limit int64) (int64, error) {
	if limit < 1 || limit > 1<<40 {
		return 0, fmt.Errorf("invalid byte limit")
	}
	n, err := io.Copy(w, io.LimitReader(contextReader{ctx, r}, limit+1))
	if err != nil {
		return n, err
	}
	if n > limit {
		return n, fmt.Errorf("input exceeds %d byte limit", limit)
	}
	return n, nil
}
func spool(ctx context.Context, r io.Reader, name string, limit int64) (string, error) {
	ext := filepath.Ext(filepath.Base(name))
	if len(ext) > 16 {
		ext = ""
	}
	f, err := os.CreateTemp("", "darkscan-stream-*"+ext)
	if err != nil {
		return "", err
	}
	_, err = CopyBounded(ctx, f, r, limit)
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
func ScanReaderToTemp(ctx context.Context, r io.Reader, name string, fn func(context.Context, string) (*ScanResult, error)) (*ScanResult, error) {
	path, err := spool(ctx, r, name, DefaultLimits().MaxFileBytes)
	if err != nil {
		return nil, err
	}
	defer os.Remove(path)
	res, err := fn(ctx, path)
	if res != nil {
		res.FilePath = name
	}
	return res, err
}
func (s *Scanner) acquireLocalFile(ctx context.Context, path string) (string, func(), error) {
	if s.FS == nil {
		return path, func() {}, nil
	}
	f, err := s.FS.Open(path)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	// Only an actual OS file is a usable local path; remote Name() is not one.
	if f, ok := f.(*os.File); ok {
		return f.Name(), func() {}, nil
	}
	tmp, err := spool(ctx, f, path, s.limits.MaxFileBytes)
	if err != nil {
		return "", nil, err
	}
	return tmp, func() { os.Remove(tmp) }, nil
}
func errorResult(path, engine string, err error) *ScanResult {
	return &ScanResult{FilePath: path, ScanEngine: engine, Error: err}
}
func (s *Scanner) ScanFile(ctx context.Context, path string) ([]*ScanResult, error) {
	return s.snapshot().scanTarget(ctx, path)
}
func (s *Scanner) scanTarget(ctx context.Context, path string) ([]*ScanResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(s.engines) == 0 {
		return nil, fmt.Errorf("no scan engines registered")
	}
	var info os.FileInfo
	var err error
	if s.FS != nil {
		info, err = s.FS.Stat(path)
	} else {
		info, err = os.Lstat(path)
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	if info.Size() > s.limits.MaxFileBytes {
		return []*ScanResult{errorResult(path, "Scanner", fmt.Errorf("file exceeds %d byte limit", s.limits.MaxFileBytes))}, nil
	}
	local, cleanup, err := s.acquireLocalFile(ctx, path)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	budget := &treeBudget{bytes: s.limits.MaxArchiveBytes, files: s.limits.MaxArchiveFiles}
	results, err := s.scanLocal(ctx, local, path, 0, budget)
	// Extended attributes are separate streams; they receive the same file-size limit.
	if err == nil {
		var attrs []string
		var listErr error
		if s.FS != nil {
			attrs, listErr = s.FS.ListXattrs(path)
		} else {
			attrs, listErr = fsutil.ListXattrs(path)
		}
		if listErr != nil {
			results = append(results, errorResult(path, "Scanner", fmt.Errorf("list extended attributes: %w", listErr)))
		}
		for _, attr := range attrs {
			if err := ctx.Err(); err != nil {
				return results, err
			}
			var val []byte
			var xerr error
			if s.FS != nil {
				val, xerr = s.FS.GetXattr(path, attr)
			} else {
				val, xerr = fsutil.GetXattr(path, attr)
			}
			if xerr != nil {
				results = append(results, errorResult(path+"@"+attr, "Scanner", xerr))
				continue
			}
			if len(val) > 0 {
				// Share the archive budget with attribute streams.
				if int64(len(val)) > budget.bytes || budget.files <= 0 {
					results = append(results, errorResult(path+"@"+attr, "Scanner", fmt.Errorf("attribute budget exceeded")))
					break
				}
				budget.bytes -= int64(len(val))
				budget.files--
				tmp, e := spool(ctx, bytes.NewReader(val), path+"@"+attr, s.limits.MaxFileBytes)
				if e != nil {
					results = append(results, errorResult(path+"@"+attr, "Scanner", e))
					continue
				}
				more, e := s.scanLocal(ctx, tmp, path+"@"+attr, 0, budget)
				os.Remove(tmp)
				results = append(results, more...)
				if e != nil {
					return results, e
				}
			}
		}
	}
	return results, err
}

type treeBudget struct {
	bytes int64
	files int
}

func (s *Scanner) scanLocal(ctx context.Context, local, report string, depth int, budget *treeBudget) ([]*ScanResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, m := range s.middlewares {
		res, err := m.PreScan(ctx, report)
		if err != nil {
			return nil, err
		}
		if res != nil {
			return res, nil
		}
	}
	var results []*ScanResult
	// Scan the container itself as well as its contents (Office macros, polyglots).
	for _, engine := range s.engines {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		res, err := engine.Scan(ctx, local)
		if res == nil && err == nil {
			err = fmt.Errorf("engine returned no result")
		}
		if res != nil {
			res.FilePath = report
			if err != nil {
				res.Error = err
			}
			results = append(results, res)
		} else {
			results = append(results, errorResult(report, engine.Name(), err))
		}
	}
	s.enrichInfected(ctx, report, local, results)
	supported := (&archive.ZipExtractor{}).CanHandle(local) || (&archive.TarExtractor{}).CanHandle(local)
	if supported {
		if depth >= s.limits.MaxArchiveDepth || budget.bytes <= 0 || budget.files <= 0 {
			results = append(results, errorResult(report, "Archive", fmt.Errorf("archive depth or expansion budget exceeded")))
		} else {
			files, err := s.archiveManager.Extract(ctx, local, archive.ExtractOptions{MaxFileSizeMB: (s.limits.MaxFileBytes + (1 << 20) - 1) >> 20, MaxTotalBytes: budget.bytes, MaxFiles: budget.files, PasswordCallback: s.passwordCallback})
			defer archive.Cleanup(files)
			for _, f := range files {
				budget.bytes -= f.Size
				budget.files--
			}
			if err != nil {
				results = append(results, errorResult(report, "Archive", err))
			}
			for _, f := range files {
				if f.Size > s.limits.MaxFileBytes {
					results = append(results, errorResult(report+"->"+f.Name, "Scanner", fmt.Errorf("member exceeds file size limit")))
					continue
				}
				more, e := s.scanLocal(ctx, f.Path, report+"->"+f.Name, depth+1, budget)
				results = append(results, more...)
				if e != nil {
					if ctx.Err() != nil {
						return results, ctx.Err()
					}
					results = append(results, errorResult(report+"->"+f.Name, "Scanner", e))
				}
			}
		}
	}
	for _, m := range s.middlewares {
		if err := m.PostScan(ctx, report, results); err != nil {
			results = append(results, errorResult(report, "Middleware", err))
		}
	}
	return results, ctx.Err()
}
func (s *Scanner) ScanReader(ctx context.Context, r io.Reader, name string) ([]*ScanResult, error) {
	s = s.snapshot()
	if len(s.engines) == 0 {
		return nil, fmt.Errorf("no scan engines registered")
	}
	tmp, err := spool(ctx, r, name, s.limits.MaxFileBytes)
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp)
	return s.scanLocal(ctx, tmp, name, 0, &treeBudget{s.limits.MaxArchiveBytes, s.limits.MaxArchiveFiles})
}
func (s *Scanner) ScanDirectory(ctx context.Context, path string, recursive bool) ([]*ScanResult, error) {
	results, _, err := s.ScanDirectoryWithStats(ctx, path, recursive)
	return results, err
}

// ScanDirectoryWithStats drains admitted work even if traversal hits a limit.
func (s *Scanner) ScanDirectoryWithStats(ctx context.Context, path string, recursive bool) ([]*ScanResult, DirectoryStats, error) {
	var stats DirectoryStats
	s = s.snapshot()
	if len(s.engines) == 0 {
		return nil, stats, fmt.Errorf("no scan engines registered")
	}
	pool := worker.NewPool(s.limits.Workers, func(ctx context.Context, p string) (interface{}, error) { return s.scanTarget(ctx, p) })
	pool.Start(ctx)
	walkDone := make(chan error, 1)
	go func() {
		fn := func(p string, info os.FileInfo, err error) error {
			if e := ctx.Err(); e != nil {
				return e
			}
			if err != nil {
				return err
			}
			if info.IsDir() {
				if !recursive && p != path {
					stats.PrunedDirectories++
					return filepath.SkipDir
				}
				return nil
			}
			if !info.Mode().IsRegular() {
				stats.NonRegular++
				return nil
			}
			stats.RegularFiles++
			if !s.accepts(p) {
				stats.Filtered++
				return nil
			}
			if max := s.limits.MaxDirectoryFiles; max > 0 && stats.Submitted >= max {
				return fmt.Errorf("directory file limit (%d) reached before %s", max, p)
			}
			size := info.Size()
			if size < 0 || size > math.MaxInt64-stats.SubmittedBytes {
				return fmt.Errorf("invalid directory entry size for %s", p)
			}
			if max := s.limits.MaxDirectoryBytes; max > 0 && size > max-stats.SubmittedBytes {
				return fmt.Errorf("directory byte limit (%d) exceeded at %s", max, p)
			}
			if err := pool.SubmitContext(ctx, worker.Job{Path: p}); err != nil {
				return err
			}
			stats.Submitted++
			stats.SubmittedBytes += size
			return nil
		}
		var err error
		if s.FS != nil {
			err = s.FS.Walk(path, fn)
		} else {
			err = fsutil.Walk(path, fn)
		}
		walkDone <- err
		pool.Wait()
	}()
	var results []*ScanResult
	for res := range pool.Results() {
		if v, ok := res.Value.([]*ScanResult); ok {
			results = append(results, v...)
		}
		if res.Err != nil {
			results = append(results, errorResult(res.Path, "Scanner", res.Err))
		}
	}
	err := <-walkDone
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	stats.WalkComplete = err == nil
	return results, stats, err
}
func (s *Scanner) UpdateEngines(ctx context.Context) error {
	s = s.snapshot()
	if len(s.engines) == 0 {
		return fmt.Errorf("no scan engines registered")
	}
	for _, e := range s.engines {
		if err := e.Update(ctx); err != nil {
			return fmt.Errorf("%s: %w", e.Name(), err)
		}
	}
	return nil
}

// Close must be called after all scans and shared WithVFS copies finish.
func (s *Scanner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, e := range s.engines {
		if err := e.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// enrichInfected attaches threat-intelligence data to infected results using
// the configured enricher. It computes the file SHA-256 once and is a no-op when
// no enricher is set or nothing is infected. Errors are logged, never returned.
func (s *Scanner) enrichInfected(ctx context.Context, reportPath, localPath string, results []*ScanResult) {
	if s.threatIntel == nil {
		return
	}

	anyInfected := false
	for _, r := range results {
		if r != nil && r.Infected {
			anyInfected = true
			break
		}
	}
	if !anyInfected {
		return
	}

	hash, err := sha256File(localPath)
	if err != nil {
		log.Printf("threat-intel enrichment: hashing %s failed: %v", reportPath, err)
		return
	}

	intel, err := s.threatIntel(ctx, hash)
	if err != nil {
		log.Printf("threat-intel enrichment for %s failed: %v", reportPath, err)
		return
	}
	if intel == nil {
		return
	}
	for _, r := range results {
		if r != nil && r.Infected {
			r.ThreatIntel = intel
		}
	}
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

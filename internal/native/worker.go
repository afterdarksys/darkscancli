// Package native runs native scanner calls in disposable child processes.
package native

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/afterdarksys/darkscan/pkg/clamav"
	"github.com/afterdarksys/darkscan/pkg/sandbox"
	"github.com/afterdarksys/darkscan/pkg/scanner"
	"github.com/afterdarksys/darkscan/pkg/yara"
)

const workerArg = "__darkscan_native_worker"
const maxReply = 1 << 20

type request struct {
	Engine, Rules, Path string
	MemoryMiB           uint64
}
type worker struct {
	req     request
	timeout time.Duration
}

func open(r request) (scanner.Engine, error) {
	switch r.Engine {
	case "ClamAV":
		return clamav.New(r.Rules)
	case "YARA":
		return yara.New(r.Rules)
	case "UnicornSandbox":
		if sandbox.Available() {
			return sandbox.New(), nil
		}
	}
	return nil, fmt.Errorf("native engine unavailable: %s", r.Engine)
}

func New(ctx context.Context, name, rules string, isolated bool, seconds int, memory uint64) (scanner.Engine, error) {
	r := request{Engine: name, Rules: rules, MemoryMiB: memory}
	if !isolated {
		return open(r)
	}
	if seconds == 0 {
		seconds = 120
	}
	if seconds < 1 || seconds > 86400 {
		return nil, fmt.Errorf("native timeout must be 1..86400 seconds")
	}
	w := &worker{r, time.Duration(seconds) * time.Second}
	if err := w.Update(ctx); err != nil {
		return nil, err
	}
	return w, nil
}

// Serve handles one request before normal CLI argument parsing.
func Serve() bool {
	if len(os.Args) != 2 || os.Args[1] != workerArg {
		return false
	}
	var r request
	err := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10)).Decode(&r)
	var result *scanner.ScanResult
	if err == nil {
		err = limitMemory(r.MemoryMiB)
	}
	if err == nil {
		var engine scanner.Engine
		engine, err = open(r)
		if err == nil {
			defer engine.Close()
			if r.Path != "" {
				result, err = engine.Scan(context.Background(), r.Path)
			}
		}
	}
	if result == nil {
		result = &scanner.ScanResult{ScanEngine: r.Engine}
		if err == nil && r.Path != "" {
			err = fmt.Errorf("native worker returned no result")
		}
	}
	if err != nil {
		result.Error = err
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(1)
	}
	return true
}

func (w *worker) Name() string                     { return w.req.Engine }
func (w *worker) Close() error                     { return nil }
func (w *worker) Update(ctx context.Context) error { _, err := w.call(ctx, ""); return err }
func (w *worker) ScanReader(ctx context.Context, r io.Reader, name string) (*scanner.ScanResult, error) {
	return scanner.ScanReaderToTemp(ctx, r, name, w.Scan)
}
func (w *worker) Scan(ctx context.Context, path string) (*scanner.ScanResult, error) {
	if path == "" {
		return nil, fmt.Errorf("empty native input")
	}
	return w.call(ctx, path)
}
func (w *worker) call(ctx context.Context, path string) (*scanner.ScanResult, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	req := w.req
	req.Path = path
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, workerArg)
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(payload)
	cmd.WaitDelay = time.Second
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(pipe, maxReply+1))
	if readErr != nil || len(data) > maxReply {
		cancel()
		cmd.Wait()
		return nil, fmt.Errorf("%s worker invalid or oversized response", w.Name())
	}
	err = cmd.Wait()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s worker: %w", w.Name(), ctx.Err())
	}
	if err != nil {
		return nil, fmt.Errorf("%s worker failed: %w", w.Name(), err)
	}
	var res scanner.ScanResult
	if json.Unmarshal(data, &res) != nil || res.ScanEngine != w.Name() {
		return nil, fmt.Errorf("invalid %s worker response", w.Name())
	}
	res.FilePath = path
	return &res, res.Error
}
